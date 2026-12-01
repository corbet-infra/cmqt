//! `cmqt flush` HTTP mode: OTLP/HTTP (`POST .../v1/metrics`, protobuf or JSON, optionally gzip)
//! behind a TLS-terminating proxy, one bearer token per sender.
//!
//! Each request is converted, packed into independently compressed datagrams and SEALED at once.
//! With `amqp_url` the sealed datagrams are published into a durable queue (publisher confirms,
//! persistent), and a drain task paces them out to the box, so the queue's memory is RabbitMQ's
//! and the AMQP hop only ever carries ciphertext. Without it they are sent directly.
//!
//! Logs (`POST .../v1/logs`) take the same road as their own lane: converted to JSON lines,
//! compressed per batch, cut into fragments and sealed with a sealer of their own, into their own
//! queue. The drains share one `Pacer`, which gives logs only the rate metrics leave unused.

use crate::flush::{COUNTERS, Config, prepare_zstd};
use crate::metrics::{self, Counters};
use crate::pace::Pacer;
use crate::wire::{self, Sealer};
use futures_lite::StreamExt;
use lapin::{
    BasicProperties, Channel, Connection, ConnectionProperties, options::*, types::FieldTable,
};
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::runtime::{Handle, Runtime};

/// Largest body after decompression (an OTLP batch is far below this).
const MAX_BODY: u64 = 8 * 1024 * 1024;
static CACHE: std::sync::OnceLock<(std::sync::Mutex<crate::cache::Cache>, String)> =
    std::sync::OnceLock::new();
/// Web Push, when `[webpush]` is configured.
static PUSH: std::sync::OnceLock<crate::webpush::Handle> = std::sync::OnceLock::new();
const DEFAULT_QUEUE: &str = "relay_datagrams";
const DEFAULT_LOG_QUEUE: &str = "relay_log_datagrams";
/// Without a queue a log request waits for unused rate itself; longer than this and it gets a 503.
const LOG_DIRECT_MAX_WAIT: Duration = Duration::from_secs(20);
/// Log requests handled at once (one sending, one reading or waiting for it); a further one gets
/// a 503. There are three request threads, so one always stays free for metrics.
const LOG_REQUESTS_MAX: usize = 2;
static LOG_REQUESTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One of the `LOG_REQUESTS_MAX` places, held while a log request is handled.
struct LogSlot;

impl LogSlot {
    fn take() -> Option<LogSlot> {
        use std::sync::atomic::Ordering;
        let slot = LogSlot;
        (LOG_REQUESTS.fetch_add(1, Ordering::Relaxed) < LOG_REQUESTS_MAX).then_some(slot)
    }
}

impl Drop for LogSlot {
    fn drop(&mut self) {
        LOG_REQUESTS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Token file: one `name:token` or bare `token` per line; `#` comments.
pub fn load_tokens(path: &str) -> Result<Vec<(String, String)>, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("tokens {path}: {e}"))?;
    let v: Vec<(String, String)> = s
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| match l.rsplit_once(':') {
            Some((n, t)) => (n.to_string(), t.to_string()),
            None => (String::new(), l.to_string()),
        })
        .filter(|(_, t)| t.len() >= 16)
        .collect();
    if v.is_empty() {
        return Err(format!("tokens {path}: no token of at least 16 characters"));
    }
    Ok(v)
}

pub fn eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// The device name of the matching token (`Some("")` for a bare token), `None` when none matches.
pub fn authorized<'a>(header: Option<&str>, tokens: &'a [(String, String)]) -> Option<&'a str> {
    let t = header?.strip_prefix("Bearer ")?;
    // Check every token (no early exit) so timing does not reveal which matched.
    tokens.iter().fold(None, |hit, (n, k)| {
        if eq(k.as_bytes(), t.trim().as_bytes()) {
            Some(n.as_str())
        } else {
            hit
        }
    })
}

/// `/v1/<device>/<subsystem>` or `/sd/v1/<device>/<subsystem>`.
pub fn sd_path(url: &str) -> Option<(&str, &str)> {
    let p = url.split('?').next()?;
    let p = p.strip_prefix("/sd").unwrap_or(p);
    let mut it = p.strip_prefix("/v1/")?.split('/');
    let (d, s) = (it.next()?, it.next()?);
    (it.next().is_none() && !d.is_empty() && !s.is_empty() && d != "metrics").then_some((d, s))
}

/// `/v1/<device>` or `/sd/v1/<device>`: the device-level discovery (all subsystems in one answer).
pub fn sd_device_path(url: &str) -> Option<&str> {
    let p = url.split('?').next()?;
    let p = p.strip_prefix("/sd").unwrap_or(p);
    let d = p.strip_prefix("/v1/")?;
    (!d.is_empty() && !d.contains('/') && d != "metrics").then_some(d)
}

/// Where sealed datagrams go.
// One value per process: the size difference costs nothing.
#[allow(clippy::large_enum_variant)]
enum Sink {
    Direct {
        sock: std::net::UdpSocket,
        pacer: Arc<Mutex<Pacer>>,
    },
    Queue(Publisher),
}

struct Publisher {
    handle: Handle,
    url: String,
    queue: String,
    max_bytes: i64,
    /// Longest one publish may take, connecting and the confirm included (`None`: no limit).
    timeout: Option<Duration>,
    chan: Option<Channel>,
}

/// The error text of a publish that ran into `Publisher::timeout`.
const PUBLISH_TIMEOUT: &str = "publish timed out";
/// A log publish waits this long for its confirm. A broker that never answers must not hold a
/// request thread for good; the sender gets a 503 and sends the request again.
const LOG_PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);

impl Publisher {
    async fn channel(&mut self) -> Result<&Channel, String> {
        if self.chan.as_ref().is_none_or(|c| !c.status().connected()) {
            let conn = Connection::connect(&self.url, ConnectionProperties::default())
                .await
                .map_err(|e| e.to_string())?;
            let ch = conn.create_channel().await.map_err(|e| e.to_string())?;
            let ch = declare(&conn, &ch, &self.queue, self.max_bytes).await?;
            ch.confirm_select(ConfirmSelectOptions::default())
                .await
                .map_err(|e| e.to_string())?;
            self.chan = Some(ch);
        }
        self.chan.as_ref().ok_or_else(|| "no channel".to_string())
    }
    fn publish(&mut self, sealed: &[u8]) -> Result<(), String> {
        let h = self.handle.clone();
        let q = self.queue.clone();
        let limit = self.timeout;
        let attempt = async {
            let ch = self.channel().await?;
            let confirm = ch
                .basic_publish(
                    "".into(),
                    q.as_str().into(),
                    BasicPublishOptions::default(),
                    sealed,
                    BasicProperties::default().with_delivery_mode(2),
                )
                .await
                .map_err(|e| e.to_string())?
                .await
                .map_err(|e| e.to_string())?;
            if confirm.is_ack() {
                Ok(())
            } else {
                Err("publish not confirmed".to_string())
            }
        };
        let r = match limit {
            None => h.block_on(attempt),
            Some(t) => h.block_on(async {
                tokio::time::timeout(t, attempt)
                    .await
                    .unwrap_or_else(|_| Err(PUBLISH_TIMEOUT.to_string()))
            }),
        };
        if r.is_err() {
            self.chan = None;
        }
        r
    }
}

/// Cap of the datagram queue: when the box is unreachable the queue holds sealed datagrams in the
/// plan's disk; past 64 MiB the oldest are dropped (a gap the box counts) instead of filling it.
const QUEUE_MAX_BYTES: i64 = 64 << 20;

fn queue_args(max_bytes: i64) -> FieldTable {
    let mut t = FieldTable::default();
    t.insert(
        "x-max-length-bytes".into(),
        lapin::types::AMQPValue::LongLongInt(max_bytes),
    );
    t.insert(
        "x-overflow".into(),
        lapin::types::AMQPValue::LongString("drop-head".into()),
    );
    t
}

/// Declare with the cap as queue arguments (the platform exposes no policy API: the management
/// plugin is not reachable). Arguments of an existing queue cannot change, so a mismatch
/// (PRECONDITION_FAILED, which closes the channel) deletes the queue once and declares it anew.
/// Returns the channel to use afterwards (a new one after a recreate).
async fn declare(
    conn: &Connection,
    ch: &Channel,
    queue: &str,
    max_bytes: i64,
) -> Result<Channel, String> {
    let opts = QueueDeclareOptions {
        durable: true,
        ..Default::default()
    };
    match ch
        .queue_declare(queue.into(), opts, queue_args(max_bytes))
        .await
    {
        Ok(_) => Ok(ch.clone()),
        Err(e) if e.to_string().contains("PRECONDITION") || e.to_string().contains("406") => {
            eprintln!(
                "cmqt flush: queue {queue} has other arguments; deleting and declaring it again once"
            );
            let ch2 = conn.create_channel().await.map_err(|e| e.to_string())?;
            ch2.queue_delete(queue.into(), QueueDeleteOptions::default())
                .await
                .map_err(|e| e.to_string())?;
            ch2.queue_declare(queue.into(), opts, queue_args(max_bytes))
                .await
                .map_err(|e| e.to_string())?;
            Ok(ch2)
        }
        Err(e) => Err(e.to_string()),
    }
}

/// One drain: the metrics queue, or (`logs`) the log queue.
struct Drain {
    url: String,
    queue: String,
    max_bytes: i64,
    target: String,
    prefetch: u16,
    pacer: Arc<Mutex<Pacer>>,
    logs: bool,
    c: Arc<Counters>,
}

/// Drain a datagram queue: pace, send the already sealed bytes, acknowledge. Each lane runs its
/// own drain on its own connection; they meet only in the pacer, where metrics go first.
///
/// The log drain finishes a started batch before the next one without any logic of its own: a
/// request publishes the fragments of a batch one after the other under the log lock, the queue is
/// first in, first out, and this is its only consumer, sending one delivery at a time.
async fn drain(a: Drain) {
    let Drain {
        url,
        queue,
        max_bytes,
        target,
        prefetch,
        pacer,
        logs,
        c,
    } = a;
    let (tag, datagrams, bytes, send_errors, amqp_errors) = if logs {
        (
            "cmqt-log-drain",
            "cmqt_flush_log_datagrams_total",
            "cmqt_flush_log_bytes_total",
            "cmqt_flush_log_send_errors_total",
            "cmqt_flush_log_amqp_errors_total",
        )
    } else {
        (
            "cmqt-drain",
            "cmqt_flush_datagrams_total",
            "cmqt_flush_bytes_total",
            "cmqt_flush_send_errors_total",
            "cmqt_flush_amqp_errors_total",
        )
    };
    let sock = match tokio::net::UdpSocket::bind(if target.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await
    {
        Ok(s) => s,
        Err(e) => return eprintln!("cmqt flush: drain bind: {e}"),
    };
    if let Err(e) = sock.connect(&target).await {
        return eprintln!("cmqt flush: drain target {target}: {e}");
    }
    loop {
        let r: Result<(), String> = async {
            let conn = Connection::connect(&url, ConnectionProperties::default())
                .await
                .map_err(|e| e.to_string())?;
            let ch = conn.create_channel().await.map_err(|e| e.to_string())?;
            let ch = declare(&conn, &ch, &queue, max_bytes).await?;
            ch.basic_qos(prefetch, BasicQosOptions::default())
                .await
                .map_err(|e| e.to_string())?;
            let mut consumer = ch
                .basic_consume(
                    queue.as_str().into(),
                    tag.into(),
                    BasicConsumeOptions::default(),
                    FieldTable::default(),
                )
                .await
                .map_err(|e| e.to_string())?;
            eprintln!("cmqt flush: draining {queue}");
            while let Some(d) = consumer.next().await {
                let d = d.map_err(|e| e.to_string())?;
                if logs {
                    // Only with rate the metrics lane left unused; ask again after every wait.
                    loop {
                        let wait = lock(&pacer).log(Instant::now());
                        if wait.is_zero() {
                            break;
                        }
                        tokio::time::sleep(wait).await;
                    }
                } else {
                    let wait = lock(&pacer).metrics(Instant::now());
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                }
                match sock.send(&d.data).await {
                    Ok(_) => {
                        c.add(datagrams, 1);
                        c.add(bytes, d.data.len() as u64);
                        d.ack(BasicAckOptions::default())
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    // ICMP port unreachable from a stopped receiver: lost like any datagram in an outage (counted).
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        c.add(send_errors, 1);
                        d.ack(BasicAckOptions::default())
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    Err(e) => {
                        eprintln!("cmqt flush: send: {e}");
                        c.add(send_errors, 1);
                        d.nack(BasicNackOptions {
                            requeue: true,
                            ..Default::default()
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
            Err("consumer stream ended".into())
        }
        .await;
        c.add(amqp_errors, 1);
        eprintln!(
            "cmqt flush: drain of {queue} ended: {}; reconnecting in 5 s",
            r.err().unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

struct State {
    sealer: Sealer,
    sink: Sink,
}

/// The log lane. It has its own lock, so a long log request never holds up a metrics request.
struct LogState {
    /// Not the metrics sealer: log datagrams wait in their own queue while metrics overtake them,
    /// so in one sequence space they would fall out of the receiver's replay window.
    sealer: Sealer,
    /// Counter of batches of this process, from a random start.
    batch_id: u32,
    out: LogOut,
}

// One value per process: the size difference costs nothing.
#[allow(clippy::large_enum_variant)]
enum LogOut {
    Direct {
        sock: std::net::UdpSocket,
        pacer: Arc<Mutex<Pacer>>,
    },
    Queue(Publisher),
}

pub fn run(mut cfg: Config) -> Result<(), String> {
    let listen = cfg.http_listen.clone().ok_or("http_listen missing")?;
    let tokens = load_tokens(cfg.tokens_file.as_deref().ok_or("tokens_file missing")?)?;
    let counters = Counters::new(COUNTERS);
    if let Some(m) = &cfg.metrics_listen {
        metrics::serve(m, counters.clone())?;
    }
    let sealer = Sealer::new(wire::load_key(&cfg.key_file)?);
    let log_sealer = sealer.sibling();
    let pacer = Arc::new(Mutex::new(Pacer::new(
        cfg.rate_pps,
        cfg.burst,
        cfg.log_rate_pps,
    )));
    let udp = |target: &str| -> Result<std::net::UdpSocket, String> {
        let sock = std::net::UdpSocket::bind(if target.starts_with('[') {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .map_err(|e| e.to_string())?;
        sock.connect(target)
            .map_err(|e| format!("target {target}: {e}"))?;
        Ok(sock)
    };
    let rt: Runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (sink, log_out) = if let Some(url) = cfg.amqp_url.take() {
        let queue = cfg
            .datagram_queue
            .clone()
            .unwrap_or_else(|| DEFAULT_QUEUE.into());
        let log_queue = cfg
            .log_queue
            .clone()
            .unwrap_or_else(|| DEFAULT_LOG_QUEUE.into());
        if log_queue == queue {
            return Err(format!(
                "log_queue {log_queue}: must differ from the metrics datagram queue"
            ));
        }
        let log_max = i64::try_from(cfg.log_queue_max_bytes)
            .map_err(|_| "log_queue_max_bytes: too large".to_string())?;
        rt.spawn(drain(Drain {
            url: url.clone(),
            queue: queue.clone(),
            max_bytes: QUEUE_MAX_BYTES,
            target: cfg.target.clone(),
            prefetch: cfg.prefetch,
            pacer: pacer.clone(),
            logs: false,
            c: counters.clone(),
        }));
        // The log lane's drain starts with the process, so log datagrams queued before a restart
        // go out at once. It is a task of its own: a log queue that cannot be declared is logged
        // and retried there, and neither the metrics drain nor the start waits for it.
        rt.spawn(drain(Drain {
            url: url.clone(),
            queue: log_queue.clone(),
            max_bytes: log_max,
            target: cfg.target.clone(),
            prefetch: cfg.prefetch,
            pacer: pacer.clone(),
            logs: true,
            c: counters.clone(),
        }));
        (
            Sink::Queue(Publisher {
                handle: rt.handle().clone(),
                url: url.clone(),
                queue,
                max_bytes: QUEUE_MAX_BYTES,
                timeout: None,
                chan: None,
            }),
            LogOut::Queue(Publisher {
                handle: rt.handle().clone(),
                url,
                queue: log_queue,
                max_bytes: log_max,
                timeout: Some(LOG_PUBLISH_TIMEOUT),
                chan: None,
            }),
        )
    } else {
        (
            Sink::Direct {
                sock: udp(&cfg.target)?,
                pacer: pacer.clone(),
            },
            LogOut::Direct {
                sock: udp(&cfg.target)?,
                pacer: pacer.clone(),
            },
        )
    };
    wire::set_format(cfg.datagram_format)?;
    if let Some(m) = &cfg.maintenance_file {
        maint_load(m);
    }
    if let Some(r) = &cfg.record_lines {
        crate::flush::set_record(r);
    }
    if cfg.screen_password_file.is_some() {
        let pw = std::fs::read_to_string(
            cfg.screen_password_file
                .as_deref()
                .ok_or("screen_password_file missing")?,
        )
        .map_err(|e| e.to_string())?;
        let _ = CACHE.set((
            Mutex::new(crate::cache::Cache::new(
                (cfg.cache_floor_mib << 20).max(1 << 20),
            )),
            pw.trim().to_string(),
        ));
    }
    if let Some(w) = &cfg.webpush {
        // Push is an extra: whatever is wrong with it, the relay starts and carries metrics and
        // logs as before, with push off.
        let started = if CACHE.get().is_none() {
            Err("it needs screen_password_file (the login of its subscribe endpoint)".to_string())
        } else {
            crate::webpush::start(w, counters.clone())
        };
        match started {
            Ok(push) => {
                let _ = PUSH.set(push);
            }
            Err(e) => {
                counters.add("cmqt_flush_push_config_errors_total", 1);
                eprintln!("cmqt flush: push is OFF: {e}");
            }
        }
    }
    if let Some(kc) = cfg.keep.clone() {
        crate::keep::init(kc)?;
    }
    let focus: crate::watch::SharedFocus = Default::default();
    if let Some(w) = cfg.watch.clone() {
        crate::watch::spawn(w, focus.clone())?;
    }
    if let Some(m) = cfg.maintenance_mqtt.clone() {
        crate::maintpub::spawn(m)?;
    }
    // Governors (D76), every 5 seconds: CPU share over a 30 s window paces ingest; the history cache
    // gets the RAM that is left below the total target. Every 5 minutes both go into the log
    // together with this process's resident memory and its peak.
    {
        let (cpu_t, ram_t, floor, ceil) = (
            cfg.cpu_target,
            cfg.ram_target_mib << 20,
            cfg.cache_floor_mib << 20,
            cfg.cache_mib << 20,
        );
        std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            let mut win = crate::govern::CpuWindow::new(30.0);
            let (mut n, mut rss_peak) = (0u64, 0usize);
            loop {
                let (cpu, rss) = crate::govern::sample();
                rss_peak = rss_peak.max(rss);
                win.push(t0.elapsed().as_secs_f64(), cpu);
                let share = win.share();
                let d = crate::govern::next_delay_ms(
                    crate::govern::DELAY_MS.load(std::sync::atomic::Ordering::Relaxed),
                    share,
                    cpu_t,
                );
                crate::govern::DELAY_MS.store(d, std::sync::atomic::Ordering::Relaxed);
                crate::govern::CPU_SHARE_MILLI.store(
                    (share * 1000.0).round() as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
                crate::govern::RSS_BYTES.store(rss as u64, std::sync::atomic::Ordering::Relaxed);
                let mut ch = String::new();
                if let Some((c, _)) = CACHE.get() {
                    let mut g = c.lock().unwrap_or_else(|e| e.into_inner());
                    g.cap = crate::govern::cache_cap(rss, g.bytes(), ram_t, floor, ceil);
                    crate::govern::CACHE_BYTES
                        .store(g.bytes() as u64, std::sync::atomic::Ordering::Relaxed);
                    ch = format!(
                        " | cache {} B (cap {}), {} topics, oldest {:?} ms, evicted {}",
                        g.bytes(),
                        g.cap,
                        g.series_count(),
                        g.oldest_ms(),
                        g.evicted_blocks
                    );
                }
                if n % 60 == 0 {
                    let own = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
                    let f = |k: &str| {
                        own.lines()
                            .find(|l| l.starts_with(k))
                            .unwrap_or("")
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                    };
                    eprintln!(
                        "cmqt flush: cpu {share:.3} of {cpu_t} (delay {d} ms) | total rss {} B of {ram_t}, peak {rss_peak} | self {} | {}{ch}",
                        rss,
                        f("VmRSS:"),
                        f("VmHWM:")
                    );
                }
                n += 1;
                std::thread::sleep(Duration::from_secs(5));
            }
        });
    }
    let server =
        tiny_http::Server::http(&listen).map_err(|e| format!("http listen {listen}: {e}"))?;
    eprintln!("cmqt flush: OTLP/HTTP on {listen}");
    let server = Arc::new(server);
    let state = Arc::new(Mutex::new(State { sealer, sink }));
    let logs = Arc::new(Mutex::new(LogState {
        sealer: log_sealer,
        batch_id: rand::random::<u32>(),
        out: log_out,
    }));
    let tokens = Arc::new(tokens);
    // The relay's own metrics (probe results, its counters) take the road of a device's metrics
    // after conversion, from threads of their own.
    let own = Emitter {
        state: state.clone(),
        c: counters.clone(),
        gate: Arc::default(),
    };
    if let Some(path) = cfg.probes_file.clone() {
        let own = own.clone();
        crate::probe::spawn(path, Arc::new(move |l| own.emit(l)), counters.clone())?;
    }
    if cfg.self_metrics.is_none_or(|s| s.enabled) {
        crate::selfmetrics::spawn(Arc::new(move |l| own.emit(l)), counters.clone())?;
    }
    let mut hs = Vec::new();
    for _ in 0..3 {
        let (server, state, logs, tokens, c, focus) = (
            server.clone(),
            state.clone(),
            logs.clone(),
            tokens.clone(),
            counters.clone(),
            focus.clone(),
        );
        hs.push(std::thread::spawn(move || {
            for rq in server.incoming_requests() {
                handle(rq, &tokens, &state, &logs, &c, &focus);
            }
        }));
    }
    for h in hs {
        let _ = h.join();
    }
    Err("http server ended".into())
}

fn handle(
    mut rq: tiny_http::Request,
    tokens: &[(String, String)],
    state: &Mutex<State>,
    logs: &Mutex<LogState>,
    c: &Counters,
    focus: &crate::watch::SharedFocus,
) {
    let hdr = |n: &'static str| {
        rq.headers()
            .iter()
            .find(|h| h.field.equiv(n))
            .map(|h| h.value.as_str().to_string())
    };
    let auth = hdr("Authorization");
    let gz = hdr("Content-Encoding").is_some_and(|e| e.eq_ignore_ascii_case("gzip"));
    let path_ok = rq
        .url()
        .split('?')
        .next()
        .is_some_and(|p| p.ends_with("/v1/metrics"));
    let logs_ok = rq
        .url()
        .split('?')
        .next()
        .is_some_and(|p| p.ends_with("/v1/logs"));
    if let Some(p) = rq
        .url()
        .split('?')
        .next()
        .filter(|p| p.ends_with("/maintenance"))
    {
        let admin = p.ends_with("/admin/maintenance");
        maintenance_request(rq, auth.as_deref(), admin);
        return;
    }
    if let Some(push) = PUSH.get()
        && rq
            .url()
            .split('?')
            .next()
            .is_some_and(crate::webpush::is_push_path)
    {
        let screen_password = CACHE.get().map(|(_, pw)| pw.as_str());
        push_request(rq, push, auth.as_deref(), tokens, screen_password);
        return;
    }
    if crate::keep::enabled()
        && rq
            .url()
            .split('?')
            .next()
            .is_some_and(|p| p.ends_with("/keep") || p.ends_with("/keep/export"))
    {
        keep_request(rq, auth.as_deref());
        return;
    }
    if *rq.method() == tiny_http::Method::Get
        && rq.url().contains("/api/v1/messages")
        && let Some((cache, pw)) = CACHE.get()
    {
        let (code, body) = messages(rq.url(), auth.as_deref(), cache, pw);
        let mut r = tiny_http::Response::from_string(body).with_status_code(code);
        if let Ok(h) = tiny_http::Header::from_bytes("Content-Type", "application/json") {
            r = r.with_header(h);
        }
        let _ = rq.respond(r);
        return;
    }
    let who = authorized(auth.as_deref(), tokens);
    let sd = sd_path(rq.url())
        .map(|(d, s)| (d.to_string(), Some(s.to_string())))
        .or_else(|| sd_device_path(rq.url()).map(|d| (d.to_string(), None)));
    if who.is_some()
        && *rq.method() == tiny_http::Method::Get
        && let Some((device, sub)) = sd
    {
        let (code, body) = if who != Some(device.as_str()) {
            (403, String::new())
        } else if sub.is_none() {
            (
                200,
                crate::watch::sd_device_body(
                    &focus.lock().unwrap_or_else(|e| e.into_inner()),
                    std::time::Instant::now(),
                    &device,
                ),
            )
        } else if !sub
            .as_deref()
            .is_some_and(|s| crate::watch::SUBSYSTEMS.contains(&s))
        {
            (404, String::new())
        } else if focus.lock().unwrap_or_else(|e| e.into_inner()).in_focus(
            std::time::Instant::now(),
            &device,
            sub.as_deref().unwrap_or_default(),
        ) {
            (200, r#"[{"targets":["focus"],"labels":{}}]"#.to_string())
        } else {
            (200, "[]".to_string())
        };
        c.add("cmqt_flush_sd_requests_total", 1);
        let mut r = tiny_http::Response::from_string(body).with_status_code(code);
        if let Ok(h) = tiny_http::Header::from_bytes("Content-Type", "application/json") {
            r = r.with_header(h);
        }
        if let Ok(h) = tiny_http::Header::from_bytes("Cache-Control", "no-store") {
            r = r.with_header(h);
        }
        let _ = rq.respond(r);
        return;
    }
    let status = if who.is_none() {
        c.add("cmqt_flush_http_unauthorized_total", 1);
        401
    } else if *rq.method() != tiny_http::Method::Post || !(path_ok || logs_ok) {
        404
    } else if rq.body_length().is_some_and(|n| n as u64 > MAX_BODY) {
        // Larger than any body that is taken: refused by its announced length, nothing is read
        // (the HTTP library then closes the connection instead of taking the body in).
        400
    } else {
        let _slot = if logs_ok {
            let Some(slot) = LogSlot::take() else {
                c.add("cmqt_flush_log_busy_total", 1);
                let _ = rq.respond(tiny_http::Response::empty(503));
                return;
            };
            Some(slot)
        } else {
            None
        };
        let pace = crate::govern::delay();
        if !pace.is_zero() {
            std::thread::sleep(pace);
        }
        let mut body = Vec::new();
        let r = if gz {
            flate2::read::GzDecoder::new(rq.as_reader())
                .take(MAX_BODY + 1)
                .read_to_end(&mut body)
        } else {
            rq.as_reader().take(MAX_BODY + 1).read_to_end(&mut body)
        };
        if r.is_err() || body.len() as u64 > MAX_BODY {
            400
        } else {
            c.add("cmqt_flush_http_bytes_in_total", body.len() as u64);
            if logs_ok {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos() as u64);
                let status = match crate::logs::prepare(&body, now, c) {
                    Err(e) => {
                        eprintln!("cmqt flush: http: dropping log request: {e}");
                        c.add("cmqt_flush_log_bad_requests_total", 1);
                        400
                    }
                    Ok(frames) => send_logs(&frames, logs, c),
                };
                let _ = rq.respond(tiny_http::Response::empty(status));
                return;
            }
            match prepare_zstd(&body, c) {
                Err(e) => {
                    eprintln!("cmqt flush: http: dropping request: {e}");
                    c.add("cmqt_flush_bad_messages_total", 1);
                    400
                }
                Ok(dg) => send(&dg, state, c),
            }
        }
    };
    let _ = rq.respond(tiny_http::Response::empty(status));
}

/// `/hist/keep` (admin login): GET lists the orders and the measured size; POST `{"prefix","end"}`
/// (end in unix seconds, optional) orders a keep after writing out what RAM holds; DELETE
/// `?prefix=` stops one. `/hist/keep/export?topic=&start=&end=` streams the kept messages.
fn keep_request(mut rq: tiny_http::Request, auth: Option<&str>) {
    let json = |code: u16, body: String| {
        let mut r = tiny_http::Response::from_string(body).with_status_code(code);
        if let Ok(h) = tiny_http::Header::from_bytes("Content-Type", "application/json") {
            r = r.with_header(h);
        }
        r
    };
    if !crate::keep::admin_ok(auth) {
        let _ = rq.respond(tiny_http::Response::empty(401));
        return;
    }
    let url = rq.url().to_string();
    let path = url.split('?').next().unwrap_or("");
    if path.ends_with("/keep/export") {
        let prefix = qparam(&url, "topic").unwrap_or_default();
        let start = qparam(&url, "start").and_then(|v| ts_ms(&v)).unwrap_or(0);
        let end = qparam(&url, "end")
            .and_then(|v| ts_ms(&v))
            .unwrap_or(i64::MAX);
        let mut hs = Vec::new();
        if let Ok(h) = tiny_http::Header::from_bytes("Content-Type", "application/x-ndjson") {
            hs.push(h);
        }
        let r = tiny_http::Response::new(
            tiny_http::StatusCode(200),
            hs,
            crate::keep::Export::new(prefix, start, end),
            None,
            None,
        );
        let _ = rq.respond(r);
        return;
    }
    let resp = match rq.method() {
        tiny_http::Method::Get => json(200, crate::keep::status_json()),
        tiny_http::Method::Delete => match qparam(&url, "prefix") {
            Some(p) if !p.is_empty() => match crate::keep::remove_order(&p) {
                Ok(()) => json(200, r#"{"status":"ok"}"#.into()),
                Err((c, e)) => json(
                    c,
                    serde_json::json!({"status":"error","error":e}).to_string(),
                ),
            },
            _ => json(400, r#"{"status":"error","error":"prefix"}"#.into()),
        },
        tiny_http::Method::Post => {
            let mut body = String::new();
            let _ = rq.as_reader().take(4096).read_to_string(&mut body);
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let prefix = v["prefix"].as_str().unwrap_or("").to_string();
            let end = v["end"].as_f64().map(|s| (s * 1000.0) as i64);
            match (prefix.is_empty(), CACHE.get()) {
                (false, Some((cache, _))) => match crate::keep::add_order(&prefix, end, cache) {
                    Ok(n) => json(
                        200,
                        serde_json::json!({"status":"ok","blocks_written":n}).to_string(),
                    ),
                    Err((c, e)) => json(
                        c,
                        serde_json::json!({"status":"error","error":e}).to_string(),
                    ),
                },
                _ => json(400, r#"{"status":"error","error":"prefix"}"#.into()),
            }
        }
        _ => json(405, String::new()),
    };
    let _ = rq.respond(resp);
}

fn qparam(url: &str, k: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    q.split('&').find_map(|p| {
        let (a, b) = p.split_once('=')?;
        (a == k).then(|| pct_decode(b))
    })
}
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let (mut o, mut i) = (Vec::new(), 0);
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    o.push(v);
                    i += 3;
                    continue;
                }
                o.push(b'%');
            }
            b'+' => o.push(b' '),
            c => o.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}
fn ts_ms(v: &str) -> Option<i64> {
    v.parse::<f64>().ok().map(|f| (f * 1000.0) as i64)
}

/// Feed one message of the box (tile link) into the history cache, if it is on.
pub fn cache_put(topic: &str, payload: &[u8]) {
    if let Some((c, _)) = CACHE.get() {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        c.lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(topic, ts, payload);
    }
    if crate::keep::enabled() {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        crate::keep::observe(topic, ts, payload);
    }
}

static MAINT: Mutex<Option<(String, i64)>> = Mutex::new(None);
static MAINT_FILE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The maintenance marker `(reason, since in ms)`; while set, the box-silence watcher does not page.
pub fn maintenance() -> Option<(String, i64)> {
    MAINT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub(crate) fn maint_json() -> String {
    match maintenance() {
        Some((r, s)) => {
            serde_json::json!({"maintenance": {"reason": r, "since": s as f64 / 1000.0}})
                .to_string()
        }
        None => r#"{"maintenance":null}"#.to_string(),
    }
}

fn maint_set(v: Option<(String, i64)>) {
    *MAINT.lock().unwrap_or_else(|e| e.into_inner()) = v.clone();
    crate::maintpub::changed();
    if let Some(p) = MAINT_FILE.get() {
        let _ = match v {
            Some((r, s)) => {
                std::fs::write(p, serde_json::json!({"reason": r, "since": s}).to_string())
            }
            None => std::fs::remove_file(p).or(Ok(())),
        };
    }
}

fn maint_load(path: &str) {
    let _ = MAINT_FILE.set(path.to_string());
    if let Ok(s) = std::fs::read_to_string(path)
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&s)
        && let Some(r) = v["reason"].as_str()
    {
        *MAINT.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((r.to_string(), v["since"].as_i64().unwrap_or(0)));
    }
}

/// `/admin/maintenance` (admin login): POST `{"reason"}` sets, DELETE clears, GET shows. The public
/// `/maintenance` (GET) shows the same marker to the status page.
fn maintenance_request(mut rq: tiny_http::Request, auth: Option<&str>, admin: bool) {
    let json = |code: u16, body: String| {
        let mut r = tiny_http::Response::from_string(body).with_status_code(code);
        if let Ok(h) = tiny_http::Header::from_bytes("Content-Type", "application/json") {
            r = r.with_header(h);
        }
        if let Ok(h) = tiny_http::Header::from_bytes("Cache-Control", "no-store") {
            r = r.with_header(h);
        }
        r
    };
    if !admin {
        let _ = rq.respond(json(200, maint_json()));
        return;
    }
    if !crate::keep::admin_ok(auth) {
        let _ = rq.respond(tiny_http::Response::empty(401));
        return;
    }
    let resp = match rq.method() {
        tiny_http::Method::Get => json(200, maint_json()),
        tiny_http::Method::Delete => {
            maint_set(None);
            eprintln!("cmqt flush: maintenance cleared");
            json(200, maint_json())
        }
        tiny_http::Method::Post => {
            let mut body = String::new();
            let _ = rq.as_reader().take(4096).read_to_string(&mut body);
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            match v["reason"]
                .as_str()
                .map(str::trim)
                .filter(|r| !r.is_empty() && r.len() <= 200)
            {
                Some(r) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0);
                    maint_set(Some((r.to_string(), now)));
                    eprintln!("cmqt flush: maintenance set: {r}");
                    json(200, maint_json())
                }
                None => json(400, r#"{"error":"reason: 1 to 200 characters"}"#.into()),
            }
        }
        _ => json(405, String::new()),
    };
    let _ = rq.respond(resp);
}

pub fn cache_topics(prefix: &str) -> Vec<String> {
    CACHE
        .get()
        .map(|(c, _)| {
            c.lock()
                .unwrap_or_else(|e| e.into_inner())
                .topics_with(prefix)
        })
        .unwrap_or_default()
}

pub fn cache_entries(topic: &str) -> Vec<(i64, Vec<u8>)> {
    CACHE
        .get()
        .map(|(c, _)| c.lock().unwrap_or_else(|e| e.into_inner()).entries(topic))
        .unwrap_or_default()
}

/// HTTP Basic as the user `screen` with the password `pw`.
fn screen_ok(auth: Option<&str>, pw: &str) -> bool {
    use base64::Engine;
    auth.and_then(|a| a.strip_prefix("Basic "))
        .and_then(|b| {
            base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .ok()
        })
        .is_some_and(|d| eq(&d, format!("screen:{pw}").as_bytes()))
}

/// The push endpoints (`webpush::Handle::request`): `subscribe` and `test` take the screen
/// login, `send` a device token, `vapid` nothing. Who may ask is settled BEFORE any body is read,
/// and a body is read only where one is wanted and announced as small enough. A page on another
/// origin is answered only when that origin is in `allow_origins` (CORS, preflight included).
fn push_request(
    mut rq: tiny_http::Request,
    push: &crate::webpush::Handle,
    auth: Option<&str>,
    tokens: &[(String, String)],
    screen_password: Option<&str>,
) {
    use crate::webpush::{Body, Handle};
    let origin = rq
        .headers()
        .iter()
        .find(|h| h.field.equiv("Origin"))
        .map(|h| h.value.as_str().to_string());
    let cors = push.svc.cors(origin.as_deref());
    let path = rq.url().split('?').next().unwrap_or("").to_string();
    let method = rq.method().to_string();
    let preflight = method == "OPTIONS";
    let (status, body) = if preflight {
        (if cors.is_some() { 204 } else { 403 }, String::new())
    } else {
        let screen = screen_password.is_some_and(|pw| screen_ok(auth, pw));
        let device = authorized(auth, tokens);
        match Handle::precheck(&method, &path, screen, device.is_some(), rq.body_length()) {
            Err(answer) => answer,
            Ok(wanted) => {
                let mut b = Vec::new();
                if wanted == Body::Read {
                    // Exactly the announced bytes, which `precheck` found small enough.
                    let n = rq.body_length().unwrap_or(0) as u64;
                    let _ = rq.as_reader().take(n).read_to_end(&mut b);
                }
                push.request_at(Instant::now(), &method, &path, screen, device, &b)
            }
        }
    };
    let mut headers = vec![
        ("Content-Type", "application/json"),
        ("Cache-Control", "no-store"),
    ];
    if let Some(o) = cors {
        headers.extend([("Access-Control-Allow-Origin", o), ("Vary", "Origin")]);
        if preflight {
            headers.extend([
                ("Access-Control-Allow-Methods", "GET, POST, DELETE"),
                (
                    "Access-Control-Allow-Headers",
                    "Authorization, Content-Type",
                ),
                ("Access-Control-Max-Age", "600"),
            ]);
        }
    }
    let mut r = tiny_http::Response::from_string(body).with_status_code(status);
    for (k, v) in headers {
        if let Ok(h) = tiny_http::Header::from_bytes(k, v) {
            r = r.with_header(h);
        }
    }
    let _ = rq.respond(r);
}

/// `GET .../api/v1/messages?topic=<prefix>&start=<s>&end=<s>&limit=<n>`: the box's output history as
/// `{"status":"success","data":[{"topic","t":<s>,"payload":<json or string>}]}`; HTTP Basic, user `screen`.
fn messages(
    url: &str,
    auth: Option<&str>,
    cache: &Mutex<crate::cache::Cache>,
    pw: &str,
) -> (u16, String) {
    if !screen_ok(auth, pw) {
        return (401, String::new());
    }
    let topic = qparam(url, "topic").unwrap_or_default();
    let start = qparam(url, "start").and_then(|v| ts_ms(&v)).unwrap_or(0);
    let end = qparam(url, "end")
        .and_then(|v| ts_ms(&v))
        .unwrap_or(i64::MAX);
    let limit = qparam(url, "limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1000)
        .min(10_000);
    let ram = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .range(&topic, start, end, limit);
    let r = if crate::keep::enabled() {
        crate::keep::merge(crate::keep::db_range(&topic, start, end), ram, limit)
    } else {
        ram
    };
    let data: Vec<serde_json::Value> = r
        .into_iter()
        .map(|(k, t, p)| {
            let payload = serde_json::from_slice(&p).unwrap_or_else(|_| {
                serde_json::Value::String(String::from_utf8_lossy(&p).into_owned())
            });
            serde_json::json!({"topic": k, "t": t as f64 / 1000.0, "payload": payload})
        })
        .collect();
    (
        200,
        serde_json::json!({"status":"success","data":data}).to_string(),
    )
}

/// Hands the relay's own metric lines to the metrics lane.
#[derive(Clone)]
struct Emitter {
    state: Arc<Mutex<State>>,
    c: Arc<Counters>,
    gate: Arc<Gate>,
}

/// After a failed batch of the relay's own lines, further ones are dropped for this long.
const OWN_BACKOFF: Duration = Duration::from_secs(30);

/// Lets one batch of the relay's own lines at a time towards the state lock, and none shortly
/// after a failure. While the broker is down a publish can take long with that lock held; the
/// relay's own batches must not line up there in front of the devices' requests.
#[derive(Default)]
struct Gate {
    busy: std::sync::atomic::AtomicBool,
    failed: Mutex<Option<Instant>>,
}

impl Gate {
    /// `true`: go ahead, and call `leave` afterwards. `false`: drop the batch.
    fn enter(&self, now: Instant) -> bool {
        use std::sync::atomic::Ordering;
        if self.busy.swap(true, Ordering::Acquire) {
            return false;
        }
        let recent =
            lock(&self.failed).is_some_and(|t| now.saturating_duration_since(t) < OWN_BACKOFF);
        if recent {
            self.busy.store(false, Ordering::Release);
        }
        !recent
    }

    fn leave(&self, ok: bool, now: Instant) {
        *lock(&self.failed) = (!ok).then_some(now);
        self.busy.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Whose datagrams are handed over: a device's request, or the relay's own lines (probe results,
/// its counters). The road is the same; only the error counters differ, so the devices' loss
/// counters never contain the relay's own batches.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Device,
    Own,
}

impl Emitter {
    /// Pack, seal and hand over like a device's converted request. Nothing is kept: a batch that
    /// may not go now (`Gate`) or fails is dropped and counted, the next round brings new values.
    fn emit(&self, lines: &[String]) {
        if !self.gate.enter(Instant::now()) {
            self.c.add("cmqt_flush_internal_dropped_total", 1);
            return;
        }
        let (packed, oversize) = crate::influx::pack_zstd(lines, wire::MAX_PAYLOAD);
        self.c.add("cmqt_flush_oversize_lines_total", oversize);
        let ok = hand_over(&packed, &self.state, &self.c, Origin::Own) == 200;
        self.gate.leave(ok, Instant::now());
    }
}

/// A device's request: hand its datagrams over and count it.
fn send(dg: &[Vec<u8>], state: &Mutex<State>, c: &Counters) -> u16 {
    let status = hand_over(dg, state, c, Origin::Device);
    if status == 200 {
        c.add("cmqt_flush_messages_total", 1);
    }
    status
}

/// Seal and hand over, in order: sealing and publishing share one lock so the queue keeps the
/// sequence order.
fn hand_over(dg: &[Vec<u8>], state: &Mutex<State>, c: &Counters, origin: Origin) -> u16 {
    let (queue_errors, send_errors) = match origin {
        Origin::Device => (
            "cmqt_flush_queue_errors_total",
            "cmqt_flush_send_errors_total",
        ),
        Origin::Own => (
            "cmqt_flush_internal_send_errors_total",
            "cmqt_flush_internal_send_errors_total",
        ),
    };
    let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
    let State { sealer, sink } = &mut *st;
    for p in dg {
        let sealed = sealer.seal_zstd(p);
        match sink {
            Sink::Queue(q) => {
                if let Err(e) = q.publish(&sealed) {
                    eprintln!("cmqt flush: queue: {e}");
                    c.add(queue_errors, 1);
                    return 503;
                }
            }
            Sink::Direct { sock, pacer } => {
                let wait = lock(pacer).metrics(Instant::now());
                if !wait.is_zero() {
                    std::thread::sleep(wait);
                }
                match sock.send(&sealed) {
                    Ok(_) => {
                        c.add("cmqt_flush_datagrams_total", 1);
                        c.add("cmqt_flush_bytes_total", sealed.len() as u64);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        c.add(send_errors, 1)
                    }
                    Err(e) => {
                        eprintln!("cmqt flush: send: {e}");
                        c.add(send_errors, 1);
                        return 503;
                    }
                }
            }
        }
    }
    200
}

/// Cut every batch frame into fragments, seal them and hand them over in order: into the log
/// queue, or (without a queue) to the socket as unused rate allows. A request that fails part way
/// gets a 503 and is sent again whole by its sender; the receiver drops the half batch.
fn send_logs(frames: &[Vec<u8>], logs: &Mutex<LogState>, c: &Counters) -> u16 {
    let mut st = lock(logs);
    let LogState {
        sealer,
        batch_id,
        out,
    } = &mut *st;
    let start = Instant::now();
    for frame in frames {
        // A 64 KiB batch always fits `MAX_FRAGMENTS`.
        let Some((count, pieces)) = wire::fragments(frame) else {
            continue;
        };
        let id = *batch_id;
        *batch_id = id.wrapping_add(1);
        for (i, data) in pieces {
            match out {
                LogOut::Queue(publisher) => {
                    let sealed = sealer.seal_fragment(id, i, count, data);
                    if let Err(e) = publisher.publish(&sealed) {
                        eprintln!("cmqt flush: log queue: {e}");
                        c.add(
                            if e == PUBLISH_TIMEOUT {
                                "cmqt_flush_log_queue_timeouts_total"
                            } else {
                                "cmqt_flush_log_queue_errors_total"
                            },
                            1,
                        );
                        return 503;
                    }
                }
                LogOut::Direct { sock, pacer } => {
                    loop {
                        let wait = lock(pacer).log(Instant::now());
                        if wait.is_zero() {
                            break;
                        }
                        if start.elapsed() + wait > LOG_DIRECT_MAX_WAIT {
                            c.add("cmqt_flush_log_busy_total", 1);
                            return 503;
                        }
                        std::thread::sleep(wait);
                    }
                    let sealed = sealer.seal_fragment(id, i, count, data);
                    match sock.send(&sealed) {
                        Ok(_) => {
                            c.add("cmqt_flush_log_datagrams_total", 1);
                            c.add("cmqt_flush_log_bytes_total", sealed.len() as u64);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                            c.add("cmqt_flush_log_send_errors_total", 1)
                        }
                        Err(e) => {
                            eprintln!("cmqt flush: log send: {e}");
                            c.add("cmqt_flush_log_send_errors_total", 1);
                            return 503;
                        }
                    }
                }
            }
            c.add("cmqt_flush_log_fragments_total", 1);
        }
    }
    c.add("cmqt_flush_log_requests_total", 1);
    200
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn at_most_two_log_requests_hold_a_slot() {
        let (a, b) = (LogSlot::take(), LogSlot::take());
        assert!(a.is_some() && b.is_some());
        assert!(LogSlot::take().is_none());
        drop(a);
        assert!(LogSlot::take().is_some());
    }

    #[test]
    fn a_publish_into_a_silent_broker_times_out() {
        // A listener that accepts and never speaks AMQP.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let mut p = Publisher {
            handle: rt.handle().clone(),
            url: format!("amqp://{}/%2f", l.local_addr().unwrap()),
            queue: "q".into(),
            max_bytes: 1 << 20,
            timeout: Some(Duration::from_millis(300)),
            chan: None,
        };
        let start = Instant::now();
        assert_eq!(p.publish(b"sealed"), Err(PUBLISH_TIMEOUT.to_string()));
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(p.chan.is_none());
    }

    #[test]
    fn own_batches_go_one_at_a_time_and_pause_after_a_failure() {
        let g = Gate::default();
        let t0 = Instant::now();
        assert!(g.enter(t0));
        // One is on its way: the next is dropped, not queued.
        assert!(!g.enter(t0));
        g.leave(true, t0);
        assert!(g.enter(t0));
        g.leave(false, t0);
        // Just failed: dropped until the pause is over, then one tries again.
        assert!(!g.enter(t0 + Duration::from_secs(1)));
        assert!(!g.enter(t0 + OWN_BACKOFF - Duration::from_millis(1)));
        assert!(g.enter(t0 + OWN_BACKOFF));
        g.leave(true, t0 + OWN_BACKOFF);
        assert!(g.enter(t0 + OWN_BACKOFF));
    }

    #[test]
    fn a_failed_own_batch_stays_out_of_the_device_error_counters() {
        use chacha20poly1305::KeyInit;
        // A broker that is not there: the port of a closed listener.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let state = Arc::new(Mutex::new(State {
            sealer: Sealer::new(
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&[1; 32]).unwrap(),
            ),
            sink: Sink::Queue(Publisher {
                handle: rt.handle().clone(),
                url: format!("amqp://127.0.0.1:{port}/%2f"),
                queue: "q".into(),
                max_bytes: 1 << 20,
                timeout: Some(Duration::from_secs(5)),
                chan: None,
            }),
        }));
        let c = Counters::new(COUNTERS);
        let own = Emitter {
            state: state.clone(),
            c: c.clone(),
            gate: Arc::default(),
        };
        let lines = vec!["corbet_probe_up,host=a,software=b value=1 1".to_string()];
        own.emit(&lines);
        assert_eq!(c.get("cmqt_flush_internal_send_errors_total"), 1);
        assert_eq!(c.get("cmqt_flush_queue_errors_total"), 0);
        assert_eq!(c.get("cmqt_flush_send_errors_total"), 0);
        // Right after the failure the next own batch is dropped without touching the queue.
        own.emit(&lines);
        assert_eq!(c.get("cmqt_flush_internal_dropped_total"), 1);
        assert_eq!(c.get("cmqt_flush_internal_send_errors_total"), 1);
        // A device's request still counts where it always did.
        let (packed, _) = crate::influx::pack_zstd(&lines, wire::MAX_PAYLOAD);
        assert_eq!(send(&packed, &state, &c), 503);
        assert_eq!(c.get("cmqt_flush_queue_errors_total"), 1);
        assert_eq!(c.get("cmqt_flush_internal_send_errors_total"), 1);
        assert_eq!(c.get("cmqt_flush_messages_total"), 0);
    }

    #[test]
    fn a_refused_push_request_is_answered_without_its_body_and_frees_the_thread() {
        use base64::Engine;
        use std::io::Write;
        let _one_at_a_time = lock(&STALLING);
        let d = crate::webpush::tests::dir("http");
        let (push, _rx, _c) = crate::webpush::tests::service(&d.join("s.json"));
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let addr = server.server_addr().to_ip().unwrap();
        let tokens = vec![("box".to_string(), "0123456789abcdefTOKEN".to_string())];
        // ONE request thread: a request that held it would starve every later one.
        std::thread::spawn({
            let server = server.clone();
            move || {
                for rq in server.incoming_requests() {
                    let auth = rq
                        .headers()
                        .iter()
                        .find(|h| h.field.equiv("Authorization"))
                        .map(|h| h.value.as_str().to_string());
                    push_request(rq, &push, auth.as_deref(), &tokens, Some("pw"));
                }
            }
        });
        // Send a request head and nothing after it; the connection stays open with the caller.
        let ask = |head: &str| {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(head.as_bytes()).unwrap();
            let (mut got, mut buf) = (Vec::new(), [0u8; 512]);
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                    other => panic!("no answer to {head:?}: {other:?}"),
                }
            }
            let status = String::from_utf8_lossy(&got)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            (s, status)
        };
        // Announces a megabyte, sends none of it, has no login.
        let (_open1, status) =
            ask("POST /push/subscribe HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n");
        assert!(status.contains(" 401"), "{status}");
        let (_open2, status) = ask(
            "POST /push/send HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong-token-wrong-token\r\nContent-Length: 2000\r\n\r\n",
        );
        assert!(status.contains(" 401"), "{status}");
        // The screen login, and a length above the limit: refused by the length alone.
        let basic = base64::engine::general_purpose::STANDARD.encode("screen:pw");
        let (_open3, status) = ask(&format!(
            "POST /push/subscribe HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {basic}\r\nContent-Length: 1000000\r\n\r\n"
        ));
        assert!(status.contains(" 413"), "{status}");
        // All three connections are still open and silent, and the one request thread answers.
        let (_s, status) = ask("GET /push/vapid HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(status.contains(" 200"), "{status}");
        let _ = std::fs::remove_dir_all(&d);
    }

    const TOKEN: &str = "0123456789abcdefTOKEN";

    /// The relay's request handling (`handle`) behind ONE request thread, sending directly to a
    /// local UDP socket: a request that held that thread would starve every later one.
    fn intake() -> (std::net::SocketAddr, Arc<Counters>) {
        use chacha20poly1305::KeyInit;
        // Process-wide: the screen login and the push endpoints, set by whichever test is first.
        let _ = CACHE.set((
            Mutex::new(crate::cache::Cache::new(1 << 20)),
            "pw".to_string(),
        ));
        PUSH.get_or_init(|| {
            let d = crate::webpush::tests::dir("intake");
            let (push, rx, _) = crate::webpush::tests::service(&d.join("s.json"));
            std::mem::forget(rx);
            push
        });
        let box_side = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = box_side.local_addr().unwrap();
        std::mem::forget(box_side);
        let udp = || {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            s.connect(target).unwrap();
            s
        };
        let sealer =
            Sealer::new(chacha20poly1305::ChaCha20Poly1305::new_from_slice(&[1; 32]).unwrap());
        let pacer = Arc::new(Mutex::new(Pacer::new(200.0, 20.0, 100.0)));
        let logs = Mutex::new(LogState {
            sealer: sealer.sibling(),
            batch_id: 0,
            out: LogOut::Direct {
                sock: udp(),
                pacer: pacer.clone(),
            },
        });
        let state = Mutex::new(State {
            sealer,
            sink: Sink::Direct { sock: udp(), pacer },
        });
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let c = Counters::new(COUNTERS);
        let tokens = vec![("srv".to_string(), TOKEN.to_string())];
        let focus: crate::watch::SharedFocus = Default::default();
        std::thread::spawn({
            let c = c.clone();
            move || {
                for rq in server.incoming_requests() {
                    handle(rq, &tokens, &state, &logs, &c, &focus);
                }
            }
        });
        (addr, c)
    }

    /// The tests that leave connections stalled run one at a time.
    static STALLING: Mutex<()> = Mutex::new(());

    /// Send `request` and return the connection (still open) and the status line of the answer.
    fn ask(addr: std::net::SocketAddr, request: &str) -> (std::net::TcpStream, String) {
        ask_within(addr, request, Duration::from_secs(5))
    }

    /// `ask`, waiting up to `patience` for the answer.
    fn ask_within(
        addr: std::net::SocketAddr,
        request: &str,
        patience: Duration,
    ) -> (std::net::TcpStream, String) {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(patience)).unwrap();
        let status = exchange(&mut s, request);
        (s, status)
    }

    /// Send `request` on an open connection; the status line of the answer.
    fn exchange(s: &mut std::net::TcpStream, request: &str) -> String {
        head_of(s, request).lines().next().unwrap_or("").to_string()
    }

    /// Send `request` on an open connection; the head of the answer, lower case.
    fn head_of(s: &mut std::net::TcpStream, request: &str) -> String {
        use std::io::Write;
        s.write_all(request.as_bytes()).unwrap();
        let (mut got, mut buf) = (Vec::new(), [0u8; 512]);
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut buf) {
                Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                other => panic!("no answer to {request:?}: {other:?}"),
            }
        }
        String::from_utf8_lossy(&got).to_lowercase()
    }

    /// What still comes from the server on `s` after `more` was sent: nothing, when the
    /// connection was ended and `more` never read as a request.
    fn after(s: &mut std::net::TcpStream, more: &str) -> String {
        use std::io::Write;
        let _ = s.write_all(more.as_bytes());
        // Nothing more will be sent: the server need not wait for it.
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest);
        String::from_utf8_lossy(&rest).into_owned()
    }

    /// A complete metrics POST with a valid token.
    fn metrics_post() -> String {
        let body = r#"{"resourceMetrics":[]}"#;
        format!(
            "POST /v1/metrics HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    /// A request on an early path announces a body of 100 000 bytes and never sends it. It gets
    /// `status`, and with its connection still open the one request thread takes a metrics POST.
    fn stalled_then_metrics(request_line: &str, headers: &str, status: &str) {
        let _one_at_a_time = lock(&STALLING);
        let (addr, c) = intake();
        let (_open, got) = ask(
            addr,
            &format!(
                "{request_line} HTTP/1.1\r\nHost: x\r\n{headers}Content-Length: 100000\r\n\r\n"
            ),
        );
        assert!(got.contains(status), "{request_line}: {got}");
        let (_s, got) = ask(addr, &metrics_post());
        assert!(got.contains(" 200"), "metrics after {request_line}: {got}");
        assert_eq!(c.get("cmqt_flush_messages_total"), 1);
    }

    fn bearer_header() -> String {
        format!("Authorization: Bearer {TOKEN}\r\n")
    }

    #[test]
    fn stalled_body_public_maintenance() {
        stalled_then_metrics("GET /maintenance", "", " 200");
    }

    #[test]
    fn stalled_body_admin_maintenance_without_login() {
        stalled_then_metrics("POST /admin/maintenance", "", " 401");
    }

    #[test]
    fn stalled_body_messages_without_login() {
        stalled_then_metrics("GET /hist/api/v1/messages?topic=x", "", " 401");
    }

    #[test]
    fn stalled_body_discovery_of_a_device() {
        // The device asks for its own discovery; another device's is refused. Both are answers.
        stalled_then_metrics("GET /sd/v1/srv", &bearer_header(), " 200");
        stalled_then_metrics("GET /sd/v1/other/cpu", &bearer_header(), " 403");
    }

    #[test]
    fn stalled_body_metrics_and_logs_without_a_token() {
        stalled_then_metrics("POST /v1/metrics", "", " 401");
        stalled_then_metrics(
            "POST /v1/logs",
            "Authorization: Bearer not-a-token-not-a-token\r\n",
            " 401",
        );
    }

    #[test]
    fn stalled_body_unknown_path_and_wrong_method() {
        stalled_then_metrics("POST /v1/nowhere", &bearer_header(), " 404");
        stalled_then_metrics("PUT /v1/metrics", &bearer_header(), " 404");
        stalled_then_metrics("GET /", "", " 401");
    }

    #[test]
    fn stalled_body_push_paths() {
        stalled_then_metrics("POST /push/subscribe", "", " 401");
        stalled_then_metrics(
            "POST /push/send",
            "Authorization: Bearer not-a-token-not-a-token\r\n",
            " 401",
        );
        stalled_then_metrics("GET /push/vapid", "", " 200");
        stalled_then_metrics("PATCH /push/send", "", " 405");
        stalled_then_metrics(
            "OPTIONS /push/subscribe",
            "Origin: https://elsewhere.example\r\n",
            " 403",
        );
    }

    #[test]
    fn an_unread_body_ends_the_connection_and_is_never_read_as_a_request() {
        let _one_at_a_time = lock(&STALLING);
        let (addr, c) = intake();
        // Refused without its body being read: the answer says the connection ends.
        for length in [5000, 100_000] {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let head = head_of(
                &mut s,
                &format!(
                    "POST /v1/metrics HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\n"
                ),
            );
            assert!(head.starts_with("http/1.1 401"), "{head}");
            assert!(head.contains("\r\nconnection: close\r\n"), "{head}");
            // What follows on this connection, a whole valid request, is never answered.
            assert_eq!(after(&mut s, &metrics_post()), "");
        }
        assert_eq!(c.get("cmqt_flush_messages_total"), 0);
        // A new connection is served.
        assert!(ask(addr, &metrics_post()).1.contains(" 200"));
    }

    #[test]
    fn an_unread_chunked_body_ends_the_connection_and_is_never_read_as_a_request() {
        let _one_at_a_time = lock(&STALLING);
        let (addr, c) = intake();
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let head = head_of(
            &mut s,
            "POST /v1/metrics HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        assert!(head.starts_with("http/1.1 401"), "{head}");
        assert!(head.contains("\r\nconnection: close\r\n"), "{head}");
        // The "body": a complete, valid, authorised request where the first chunk would start.
        // Upstream read it as the next request of this connection and answered it.
        assert_eq!(after(&mut s, &metrics_post()), "");
        assert_eq!(c.get("cmqt_flush_messages_total"), 0);
        // The same on a path that answers 200 without reading: the public maintenance marker.
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let head = head_of(
            &mut s,
            "GET /maintenance HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert!(head.contains("\r\nconnection: close\r\n"), "{head}");
        assert_eq!(after(&mut s, &metrics_post()), "");
        assert_eq!(c.get("cmqt_flush_messages_total"), 0);
        assert!(ask(addr, &metrics_post()).1.contains(" 200"));
    }

    #[test]
    fn a_body_of_unknown_length_ends_the_connection_and_is_never_read_as_a_request() {
        let _one_at_a_time = lock(&STALLING);
        let (addr, c) = intake();
        for lengths in [
            "Content-Length: 99999999999999999999999999\r\n",
            "Content-Length: abc\r\n",
            "Content-Length: -1\r\n",
            "Content-Length: 0\r\nContent-Length: 400\r\n",
            "Content-Length: 400\r\nContent-Length: 0\r\n",
        ] {
            for (line, headers, status) in [
                ("POST /v1/metrics", String::new(), "http/1.1 401"),
                ("GET /maintenance", String::new(), "http/1.1 200"),
                // With a valid token: the body is taken as empty, an empty OTLP request.
                ("POST /v1/metrics", bearer_header(), "http/1.1 200"),
            ] {
                let mut s = std::net::TcpStream::connect(addr).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let head = head_of(
                    &mut s,
                    &format!("{line} HTTP/1.1\r\nHost: x\r\n{headers}{lengths}\r\n"),
                );
                assert!(head.starts_with(status), "{line} {lengths:?}: {head}");
                assert!(
                    head.contains("\r\nconnection: close\r\n"),
                    "{line} {lengths:?}: {head}"
                );
                assert_eq!(after(&mut s, &metrics_post()), "", "{line} {lengths:?}");
            }
        }
        // The five authorised empty requests, and none of the fifteen that followed them.
        assert_eq!(c.get("cmqt_flush_messages_total"), 5);
        assert!(ask(addr, &metrics_post()).1.contains(" 200"));
    }

    #[test]
    fn an_idle_connection_outlives_the_request_timeout() {
        // Between two requests a connection may be silent for longer than the 10 s that a
        // read inside a request may take: a proxy that reuses it does not meet a closing one.
        let (addr, c) = intake();
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert!(exchange(&mut s, &metrics_post()).contains(" 200"));
        std::thread::sleep(Duration::from_secs(12));
        assert!(exchange(&mut s, &metrics_post()).contains(" 200"));
        assert_eq!(c.get("cmqt_flush_messages_total"), 2);
    }

    /// Slow (76 s): `cargo test -p cmqt-relay -- --ignored idle`.
    #[test]
    #[ignore]
    fn an_idle_connection_is_closed_after_75_seconds() {
        let (addr, _c) = intake();
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(90))).unwrap();
        assert!(exchange(&mut s, &metrics_post()).contains(" 200"));
        let start = Instant::now();
        let mut end = [0u8; 1];
        assert_eq!(s.read(&mut end).unwrap_or(0), 0);
        let waited = start.elapsed();
        assert!(
            waited >= Duration::from_secs(74) && waited < Duration::from_secs(80),
            "{waited:?}"
        );
    }

    /// Slow (31 s): `cargo test -p cmqt-relay -- --ignored trickled`.
    #[test]
    #[ignore]
    fn a_trickled_request_head_is_cut_off_after_30_seconds() {
        use std::io::Write;
        let (addr, c) = intake();
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        // One byte every two seconds: never silent for the read timeout, never complete.
        let head = format!(
            "GET /maintenance HTTP/1.1\r\nHost: x\r\nX-Slow: {}\r\n\r\n",
            "a".repeat(100)
        );
        let start = Instant::now();
        let mut answer = Vec::new();
        'send: for b in head.as_bytes() {
            if s.write_all(&[*b]).is_err() {
                break;
            }
            for _ in 0..40 {
                let mut buf = [0u8; 256];
                match s.read(&mut buf) {
                    Ok(0) => break 'send,
                    Ok(n) => answer.extend_from_slice(&buf[..n]),
                    Err(_) => {}
                }
            }
        }
        let waited = start.elapsed();
        assert!(
            waited >= Duration::from_secs(29) && waited < Duration::from_secs(36),
            "{waited:?}"
        );
        assert!(
            String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 408"),
            "{:?}",
            String::from_utf8_lossy(&answer)
        );
        assert_eq!(c.get("cmqt_flush_messages_total"), 0);
    }

    #[test]
    fn a_request_with_two_kinds_of_length_ends_the_connection() {
        let _one_at_a_time = lock(&STALLING);
        let (addr, c) = intake();
        let bearer = bearer_header();
        // Transfer-Encoding and Content-Length together: read as chunked and answered, but
        // whoever sits in front may have believed the other one, so nothing follows it.
        let body = r#"{"resourceMetrics":[]}"#;
        for length in [0, 5, 22, 4000] {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let head = head_of(
                &mut s,
                &format!(
                    "POST /v1/metrics HTTP/1.1\r\nHost: x\r\n{bearer}Transfer-Encoding: chunked\r\nContent-Length: {length}\r\n\r\n16\r\n{body}\r\n0\r\n\r\n"
                ),
            );
            assert!(head.starts_with("http/1.1 200"), "{length}: {head}");
            assert!(
                head.contains("\r\nconnection: close\r\n"),
                "{length}: {head}"
            );
            assert_eq!(after(&mut s, &metrics_post()), "", "{length}");
        }
        // The four requests themselves, and none of those sent after them.
        assert_eq!(c.get("cmqt_flush_messages_total"), 4);
    }

    #[test]
    fn the_wait_before_closing_is_bounded_in_time() {
        use std::io::Write;
        let _one_at_a_time = lock(&STALLING);
        let (addr, _c) = intake();
        let (mut s, got) = ask(
            addr,
            "POST /v1/metrics HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n",
        );
        assert!(got.contains(" 401"), "{got}");
        // The client keeps the connection busy with a byte a second: far from 64 KiB, never
        // silent for the read timeout. The server ends it after 10 s all the same.
        s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let start = Instant::now();
        let closed = loop {
            let _ = s.write_all(b"x");
            let mut buf = [0u8; 16];
            let mut gone = false;
            for _ in 0..20 {
                match s.read(&mut buf) {
                    Ok(0) => gone = true,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => gone = true,
                    _ => {}
                }
            }
            if gone || start.elapsed() > Duration::from_secs(30) {
                break start.elapsed();
            }
        };
        assert!(
            closed >= Duration::from_secs(9) && closed < Duration::from_secs(14),
            "{closed:?}"
        );
    }

    #[test]
    fn a_last_request_with_an_unread_body_still_gets_its_answer_read() {
        use std::io::Write;
        let _one_at_a_time = lock(&STALLING);
        let (addr, _c) = intake();
        // The client says this is its last request (or speaks HTTP/1.0), is refused, and goes
        // on sending its body. The server takes what comes instead of resetting the
        // connection, so the answer is not lost on the way.
        for request in [
            "POST /v1/metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 60000\r\n\r\n",
            "POST /v1/metrics HTTP/1.0\r\nContent-Length: 60000\r\n\r\n",
        ] {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            s.write_all(request.as_bytes()).unwrap();
            // The body goes out before the answer is looked at, in pieces, as a sender does.
            for _ in 0..60 {
                std::thread::sleep(Duration::from_millis(5));
                s.write_all(&[b'x'; 1000])
                    .expect("the server must not reset while the body comes");
            }
            let _ = s.shutdown(std::net::Shutdown::Write);
            let mut all = Vec::new();
            let read = s.read_to_end(&mut all);
            assert!(read.is_ok(), "{request:?}: {read:?}");
            let text = String::from_utf8_lossy(&all);
            assert!(text.contains(" 401"), "{request:?}: {text}");
        }
    }

    #[test]
    fn a_body_read_to_its_end_keeps_the_connection() {
        let (addr, c) = intake();
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let bearer = bearer_header();
        // A body above the library's small-body buffer, read by the intake to its end.
        let body = format!("{}{}", r#"{"resourceMetrics":[]}"#, " ".repeat(5000));
        let large = format!(
            "POST /v1/metrics HTTP/1.1\r\nHost: x\r\n{bearer}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        // A chunked body, read to its last chunk.
        let chunked = format!(
            "POST /v1/metrics HTTP/1.1\r\nHost: x\r\n{bearer}Transfer-Encoding: chunked\r\n\r\n16\r\n{}\r\n0\r\n\r\n",
            r#"{"resourceMetrics":[]}"#
        );
        // A small body of a refused request: the library has taken it in with the head.
        let refused =
            "POST /v1/metrics HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n0123456789";
        for (request, status) in [
            (large.as_str(), "http/1.1 200"),
            (chunked.as_str(), "http/1.1 200"),
            (refused, "http/1.1 401"),
            (large.as_str(), "http/1.1 200"),
        ] {
            let head = head_of(&mut s, request);
            assert!(head.starts_with(status), "{head}");
            assert!(!head.contains("connection: close"), "{head}");
        }
        // All four went over the one connection.
        assert_eq!(c.get("cmqt_flush_messages_total"), 3);
    }

    #[test]
    fn an_absurd_content_length_is_refused_and_not_allocated() {
        let _one_at_a_time = lock(&STALLING);
        let (addr, c) = intake();
        let basic = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode("screen:pw")
        };
        // The largest length a header can announce, and one that is merely enormous (a terabyte).
        for length in [usize::MAX.to_string(), (1u64 << 40).to_string()] {
            for (line, headers, status) in [
                ("POST /v1/metrics", String::new(), " 401"),
                ("POST /v1/metrics", bearer_header(), " 400"),
                ("POST /v1/logs", bearer_header(), " 400"),
                (
                    "POST /push/subscribe",
                    format!("Authorization: Basic {basic}\r\n"),
                    " 413",
                ),
                ("POST /push/send", bearer_header(), " 413"),
                ("GET /maintenance", String::new(), " 200"),
            ] {
                let (_open, got) = ask(
                    addr,
                    &format!(
                        "{line} HTTP/1.1\r\nHost: x\r\n{headers}Content-Length: {length}\r\n\r\n"
                    ),
                );
                assert!(got.contains(status), "{line} with {length}: {got}");
                // The process is alive and its one request thread is free.
                assert!(
                    ask(addr, &metrics_post()).1.contains(" 200"),
                    "after {line} with {length}"
                );
            }
        }
        assert_eq!(c.get("cmqt_flush_messages_total"), 12);
    }

    #[test]
    fn a_wanted_body_that_never_comes_frees_the_thread_within_the_timeout() {
        let _one_at_a_time = lock(&STALLING);
        let (addr, c) = intake();
        // A connection that says nothing at all.
        let mut idle = std::net::TcpStream::connect(addr).unwrap();
        idle.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        // A valid token and a body that is wanted, announced and never sent: the request thread
        // reads it, and the read ends with the connection's read timeout of 10 s.
        let start = Instant::now();
        let (_open, got) = ask_within(
            addr,
            &format!(
                "POST /v1/metrics HTTP/1.1\r\nHost: x\r\n{}Content-Length: 5000\r\n\r\n",
                bearer_header()
            ),
            Duration::from_secs(20),
        );
        let waited = start.elapsed();
        assert!(got.contains(" 400"), "{got}");
        assert!(
            waited >= Duration::from_secs(9) && waited < Duration::from_secs(14),
            "{waited:?}"
        );
        // The thread is free again at once.
        let start = Instant::now();
        assert!(ask(addr, &metrics_post()).1.contains(" 200"));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(c.get("cmqt_flush_messages_total"), 1);
        // The silent connection is still there (the idle wait is longer) and is served.
        idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert!(exchange(&mut idle, &metrics_post()).contains(" 200"));
    }

    #[test]
    fn bearer() {
        let t = vec![("srv".to_string(), "abcdefghijklmnop".to_string())];
        assert_eq!(authorized(Some("Bearer abcdefghijklmnop"), &t), Some("srv"));
        assert_eq!(authorized(Some("Bearer abcdefghijklmnoq"), &t), None);
        assert_eq!(authorized(Some("abcdefghijklmnop"), &t), None);
        assert_eq!(authorized(None, &t), None);
    }

    #[test]
    fn sd_paths() {
        assert_eq!(sd_path("/v1/srv/cpu"), Some(("srv", "cpu")));
        assert_eq!(
            sd_path("/sd/v1/office.mac.vm.srv/disk-io?x=1"),
            Some(("office.mac.vm.srv", "disk-io"))
        );
        assert_eq!(sd_path("/v1/metrics"), None);
        assert_eq!(sd_path("/v1/a/b/c"), None);
        assert_eq!(sd_device_path("/sd/v1/srv?x=1"), Some("srv"));
        assert_eq!(sd_device_path("/v1/srv"), Some("srv"));
        assert_eq!(sd_device_path("/v1/metrics"), None);
        assert_eq!(sd_device_path("/v1/srv/cpu"), None);
    }
}
