//! `cmqt flush <config.toml>`: durable RabbitMQ queue in, sealed paced UDP out.

use crate::metrics::{self, Counters};
use crate::wire::{self, Bucket, MAX_PAYLOAD, Sealer};
use crate::{influx, otlp};
use futures_lite::StreamExt;
use lapin::{Connection, ConnectionProperties, options::*, types::FieldTable};
use serde::Deserialize;
use std::time::Duration;
use tokio::net::UdpSocket;

fn default_ram_target() -> usize {
    240
}
fn default_cache_floor() -> usize {
    16
}
fn default_format() -> u8 {
    2
}
fn default_cpu_target() -> f64 {
    0.23
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// `amqp://user:pass@host:5672/vhost`; `CMQT_AMQP_URL` overrides it.
    /// Without it (and without `http_listen`) the input is the RabbitMQ queue.
    pub amqp_url: Option<String>,
    /// Pre-declared durable queue (this tool never declares it).
    #[serde(default)]
    pub queue: String,
    /// OTLP/HTTP input instead of RabbitMQ, e.g. `[::]:8300`. When unset, the
    /// platform variables `IP` and `PORT` (alwaysdata sites) are used if both exist.
    pub http_listen: Option<String>,
    /// File with one bearer token per line (`name:token` or `token`); needed for HTTP.
    pub tokens_file: Option<String>,
    /// HTTP mode with `amqp_url`: devices' requests are packed, compressed and sealed at once and
    /// published as ready datagrams into this durable queue; the drain task paces them to the box.
    /// Declared (idempotently) by this tool. Default `relay_datagrams`.
    pub datagram_queue: Option<String>,
    /// Box-silence watcher (HTTP mode): MQTT over WebSocket plus ntfy.
    pub watch: Option<crate::watch::Config>,
    /// The maintenance marker as retained MQTT topics for the status pages (a login with write rights on them).
    pub maintenance_mqtt: Option<crate::maintpub::Config>,
    /// History cache cap in MiB (0 = off) and the file holding the `screen` password that guards
    /// `/hist/api/v1/query_range` (HTTP Basic, user `screen`).
    /// Optional hard ceiling for the history cache in MiB (0 = none). The cache is on whenever
    /// `screen_password_file` is set; its size follows `ram_target_mib` (see `govern`).
    #[serde(default)]
    pub cache_mib: usize,
    /// Target for the TOTAL resident memory of the relay processes (flush and Mosquitto); the cache
    /// grows into what is left and evicts the oldest blocks before reaching it.
    #[serde(default = "default_ram_target")]
    pub ram_target_mib: usize,
    /// Smallest cache the governor keeps, in MiB.
    #[serde(default = "default_cache_floor")]
    pub cache_floor_mib: usize,
    /// CPU target as a share of one core, flush plus Mosquitto; above it ingest is paced.
    #[serde(default = "default_cpu_target")]
    pub cpu_target: f64,
    /// Append the converted line protocol of ingested requests to this file until it holds 8 MiB
    /// (recorded real traffic for training the zstd dictionary, see docs/relay-datagram.md). Off when unset.
    pub record_lines: Option<String>,
    /// File holding the maintenance marker (`{"reason","since"}`), so it survives a restart; admin endpoint `/admin/maintenance`.
    pub maintenance_file: Option<String>,
    /// Long-term keep in PostgreSQL (D78); needs the history cache.
    pub keep: Option<crate::keep::Config>,
    /// Datagram format sent to the box: 2 (zstd frames) or 3 (frames with the trained dictionary).
    /// Switch to 3 only after the box's `cmqt unseal` understands it.
    #[serde(default = "default_format")]
    pub datagram_format: u8,
    pub screen_password_file: Option<String>,
    pub key_file: String,
    /// Box address, e.g. `[2001:db8::1]:9514`.
    pub target: String,
    /// Paced datagrams per second (token bucket) and burst size.
    #[serde(default = "default_rate")]
    pub rate_pps: f64,
    #[serde(default = "default_burst")]
    pub burst: f64,
    #[serde(default = "default_prefetch")]
    pub prefetch: u16,
    pub metrics_listen: Option<String>,
    /// HTTP mode with `amqp_url`: durable queue of the sealed LOG datagrams (fragments of log
    /// batches, `POST .../v1/logs`), apart from `datagram_queue` and drained only with the rate
    /// metrics leave unused. Declared (idempotently) by this tool. Default `relay_log_datagrams`.
    pub log_queue: Option<String>,
    /// Cap of `log_queue` in bytes; past it the oldest log datagrams are dropped.
    #[serde(default = "default_log_queue_max_bytes")]
    pub log_queue_max_bytes: u64,
    /// Most log datagrams per second. They are sent within `rate_pps`, never on top of it, and
    /// only with what metrics do not use.
    #[serde(default = "default_log_rate")]
    pub log_rate_pps: f64,
    /// HTTP mode: TOML file listing public HTTPS names to check from this host (see
    /// `docs/relay-probes.md`); read again when it changes. Unset: no probing.
    pub probes_file: Option<String>,
    /// HTTP mode: the counters of this process as series, every 60 s. On unless
    /// `[self_metrics] enabled = false`.
    pub self_metrics: Option<SelfMetrics>,
    /// HTTP mode: Web Push to subscribed phones (see `docs/relay-webpush.md`); needs
    /// `screen_password_file`. Unset: the push endpoints do not exist.
    pub webpush: Option<crate::webpush::Config>,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct SelfMetrics {
    pub enabled: bool,
}
fn default_log_queue_max_bytes() -> u64 {
    64 << 20
}
fn default_log_rate() -> f64 {
    100.0
}
fn default_rate() -> f64 {
    200.0
}
fn default_burst() -> f64 {
    20.0
}
fn default_prefetch() -> u16 {
    8
}

pub const COUNTERS: &[(&str, &str)] = &[
    (
        "cmqt_flush_messages_total",
        "Queue messages consumed and acknowledged.",
    ),
    (
        "cmqt_flush_bad_messages_total",
        "Messages that were not valid OTLP metrics (acknowledged and dropped).",
    ),
    (
        "cmqt_flush_points_total",
        "Data points converted to line protocol.",
    ),
    (
        "cmqt_flush_skipped_points_total",
        "Points skipped: no value, NaN or infinity, or the no-recorded-value flag.",
    ),
    (
        "cmqt_flush_exp_histogram_buckets_dropped_total",
        "Exponential histogram points sent as count and sum only.",
    ),
    (
        "cmqt_flush_oversize_lines_total",
        "Lines longer than a datagram payload, dropped.",
    ),
    ("cmqt_flush_datagrams_total", "Sealed datagrams sent."),
    ("cmqt_flush_bytes_total", "Bytes of sealed datagrams sent."),
    (
        "cmqt_flush_send_errors_total",
        "UDP send failures (the message is requeued).",
    ),
    (
        "cmqt_flush_amqp_errors_total",
        "AMQP session failures (reconnect after a pause).",
    ),
    (
        "cmqt_flush_queue_errors_total",
        "Publishes into the datagram queue that failed (the request got a 503).",
    ),
    (
        "cmqt_flush_sd_requests_total",
        "Foveal discovery requests answered (authorized).",
    ),
    (
        "cmqt_flush_http_unauthorized_total",
        "OTLP/HTTP requests without a valid bearer token.",
    ),
    (
        "cmqt_flush_http_bytes_in_total",
        "OTLP/HTTP request body bytes after decompression.",
    ),
    (
        "cmqt_flush_log_requests_total",
        "OTLP log requests converted and handed over completely.",
    ),
    (
        "cmqt_flush_log_bad_requests_total",
        "Log requests that were not valid OTLP logs (answered 400).",
    ),
    (
        "cmqt_flush_log_busy_total",
        "Log requests answered 503: two others were in flight, or (without a queue) no unused rate within 20 s.",
    ),
    (
        "cmqt_flush_log_records_total",
        "Log records converted to a JSON line.",
    ),
    (
        "cmqt_flush_log_truncated_records_total",
        "Log records whose message was cut to fit 16 KiB.",
    ),
    (
        "cmqt_flush_log_oversize_records_total",
        "Log records dropped: above 16 KiB even without their message.",
    ),
    (
        "cmqt_flush_log_batches_total",
        "Log batches compressed (at most 64 KiB of lines each).",
    ),
    (
        "cmqt_flush_log_fragments_total",
        "Log fragments sealed and handed to the log queue or the socket.",
    ),
    (
        "cmqt_flush_log_datagrams_total",
        "Sealed log datagrams sent.",
    ),
    (
        "cmqt_flush_log_bytes_total",
        "Bytes of sealed log datagrams sent.",
    ),
    (
        "cmqt_flush_log_send_errors_total",
        "UDP send failures of log datagrams.",
    ),
    (
        "cmqt_flush_log_queue_errors_total",
        "Publishes into the log queue that failed (the request got a 503).",
    ),
    (
        "cmqt_flush_log_queue_timeouts_total",
        "Publishes into the log queue not confirmed within 10 s (the request got a 503).",
    ),
    (
        "cmqt_flush_probes_total",
        "Outside probes run (one HTTPS request each).",
    ),
    (
        "cmqt_flush_probe_config_errors_total",
        "Changes of the probes file that were unreadable or malformed (the previous list stayed).",
    ),
    (
        "cmqt_flush_probe_panics_total",
        "Probes that ended in a panic (no result was emitted).",
    ),
    (
        "cmqt_flush_internal_dropped_total",
        "Batches of the relay's own metrics dropped unsent: another was still being handed over, or one failed within the last 30 s.",
    ),
    (
        "cmqt_flush_internal_send_errors_total",
        "Batches of the relay's own metrics (probes, counters) that could not be handed over; not in the queue or send errors.",
    ),
    (
        "cmqt_flush_push_requests_total",
        "Push messages accepted for sending (send and test requests).",
    ),
    (
        "cmqt_flush_push_dropped_total",
        "Push messages refused with 503 because 16 were already waiting.",
    ),
    (
        "cmqt_flush_push_sent_total",
        "Push messages a push service accepted, counted per subscription.",
    ),
    (
        "cmqt_flush_push_failed_total",
        "Push messages a push service refused or that did not reach it, per subscription.",
    ),
    (
        "cmqt_flush_push_rate_limited_total",
        "Push messages refused with 429: more than 30 in ten minutes.",
    ),
    (
        "cmqt_flush_push_config_errors_total",
        "Starts with [webpush] configured but unusable (key, screen login); push stayed off.",
    ),
    (
        "cmqt_flush_push_store_errors_total",
        "Subscription file problems: unreadable at start, or a change that could not be made.",
    ),
    (
        "cmqt_flush_push_thread_errors_total",
        "Sends made from the dispatcher itself because no thread could be started.",
    ),
    (
        "cmqt_flush_http_answer_threads_total",
        "Answers given on a thread of their own because the request announced a body (every answer but the 200 of the intake).",
    ),
    (
        "cmqt_flush_http_unread_inline_total",
        "Answers given on the request thread although the request announced a body, because 16 answer threads were already waiting for their clients.",
    ),
    (
        "cmqt_flush_push_removed_total",
        "Subscriptions removed because their push service reported them gone (404 or 410).",
    ),
    (
        "cmqt_flush_log_amqp_errors_total",
        "AMQP session failures of the log drain (reconnect after a pause).",
    ),
];

/// HTTP mode is selected by `tokens_file`. `http_listen` defaults to the platform's IP and PORT.
/// `Ok(true)` means run `http::run`; `Ok(false)` the RabbitMQ consumer of `run`.
pub fn resolve_http(cfg: &mut Config) -> Result<bool, String> {
    if cfg.tokens_file.is_none() {
        return Ok(false);
    }
    if cfg.http_listen.is_none() {
        let (Ok(ip), Ok(port)) = (std::env::var("IP"), std::env::var("PORT")) else {
            return Err("http mode needs http_listen or the platform variables IP and PORT".into());
        };
        cfg.http_listen = Some(if ip.contains(':') {
            format!("[{ip}]:{port}")
        } else {
            format!("{ip}:{port}")
        });
    }
    if let Ok(u) = std::env::var("CMQT_AMQP_URL") {
        cfg.amqp_url = Some(u);
    }
    Ok(true)
}

pub async fn run(mut cfg: Config) -> Result<(), String> {
    if let Ok(u) = std::env::var("CMQT_AMQP_URL") {
        cfg.amqp_url = Some(u);
    }
    let url = cfg
        .amqp_url
        .clone()
        .ok_or("amqp_url missing (config or CMQT_AMQP_URL)")?;
    let mut sealer = Sealer::new(wire::load_key(&cfg.key_file)?);
    let mut bucket = Bucket::new(cfg.rate_pps, cfg.burst);
    let counters = Counters::new(COUNTERS);
    if let Some(m) = &cfg.metrics_listen {
        metrics::serve(m, counters.clone())?;
    }
    let sock = UdpSocket::bind(if cfg.target.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await
    .map_err(|e| e.to_string())?;
    sock.connect(&cfg.target)
        .await
        .map_err(|e| format!("target {}: {e}", cfg.target))?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    loop {
        let s = session(&cfg, &url, &sock, &mut sealer, &mut bucket, &counters);
        tokio::select! {
            r = s => {
                counters.add("cmqt_flush_amqp_errors_total", 1);
                eprintln!("cmqt flush: session ended: {}; reconnecting in 5 s", r.err().unwrap_or_default());
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = term.recv() => return Ok(()),
        }
    }
}

async fn session(
    cfg: &Config,
    url: &str,
    sock: &UdpSocket,
    sealer: &mut Sealer,
    bucket: &mut Bucket,
    c: &Counters,
) -> Result<(), String> {
    let conn = Connection::connect(url, ConnectionProperties::default())
        .await
        .map_err(|e| e.to_string())?;
    let ch = conn.create_channel().await.map_err(|e| e.to_string())?;
    ch.basic_qos(cfg.prefetch, BasicQosOptions::default())
        .await
        .map_err(|e| e.to_string())?;
    let mut consumer = ch
        .basic_consume(
            cfg.queue.as_str().into(),
            "cmqt-flush".into(),
            BasicConsumeOptions::default(),
            FieldTable::default(),
        )
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("cmqt flush: consuming {}", cfg.queue);
    while let Some(d) = consumer.next().await {
        let d = d.map_err(|e| e.to_string())?;
        let datagrams = match prepare(&d.data, c) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("cmqt flush: dropping message: {e}");
                c.add("cmqt_flush_bad_messages_total", 1);
                d.ack(BasicAckOptions::default())
                    .await
                    .map_err(|e| e.to_string())?;
                continue;
            }
        };
        let mut failed = false;
        for p in &datagrams {
            let wait = bucket.take();
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
            let sealed = sealer.seal(p);
            match sock.send(&sealed).await {
                Ok(_) => {
                    c.add("cmqt_flush_datagrams_total", 1);
                    c.add("cmqt_flush_bytes_total", sealed.len() as u64);
                }
                Err(e) => {
                    eprintln!("cmqt flush: send: {e}");
                    c.add("cmqt_flush_send_errors_total", 1);
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            d.nack(BasicNackOptions {
                requeue: true,
                ..Default::default()
            })
            .await
            .map_err(|e| e.to_string())?;
            tokio::time::sleep(Duration::from_secs(1)).await;
        } else {
            c.add("cmqt_flush_messages_total", 1);
            d.ack(BasicAckOptions::default())
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Err("consumer stream ended".into())
}

static RECORD: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
const RECORD_MAX: u64 = 8 << 20;

pub fn set_record(path: &str) {
    let _ = RECORD.set(path.into());
}

fn record(lines: &[String]) {
    use std::io::Write;
    let Some(p) = RECORD.get() else { return };
    if std::fs::metadata(p).is_ok_and(|m| m.len() >= RECORD_MAX) {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(p)
    {
        let mut buf = String::new();
        for l in lines {
            buf.push_str(l);
            buf.push('\n');
        }
        let _ = f.write_all(buf.as_bytes());
    }
}

/// One request body to compressed datagram payloads (each an independent zstd frame, at most
/// `MAX_PAYLOAD` bytes compressed).
pub fn prepare_zstd(body: &[u8], c: &Counters) -> Result<Vec<Vec<u8>>, String> {
    let req = otlp::decode(body)?;
    let mut lines = Vec::new();
    let t = influx::convert(&req, &mut lines);
    record(&lines);
    let (packed, oversize) = influx::pack_zstd(&lines, MAX_PAYLOAD);
    c.add("cmqt_flush_points_total", t.points);
    c.add("cmqt_flush_skipped_points_total", t.skipped);
    c.add(
        "cmqt_flush_exp_histogram_buckets_dropped_total",
        t.exp_buckets_dropped,
    );
    c.add("cmqt_flush_oversize_lines_total", oversize);
    Ok(packed)
}

/// One queue message to datagram payloads (plaintext line protocol).
pub fn prepare(body: &[u8], c: &Counters) -> Result<Vec<Vec<u8>>, String> {
    let req = otlp::decode(body)?;
    let mut lines = Vec::new();
    let t = influx::convert(&req, &mut lines);
    let (packed, oversize) = influx::pack(&lines, MAX_PAYLOAD);
    c.add("cmqt_flush_points_total", t.points);
    c.add("cmqt_flush_skipped_points_total", t.skipped);
    c.add(
        "cmqt_flush_exp_histogram_buckets_dropped_total",
        t.exp_buckets_dropped,
    );
    c.add("cmqt_flush_oversize_lines_total", oversize);
    Ok(packed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_config_without_the_log_keys_still_loads_with_their_defaults() {
        let old: Config = toml::from_str(
            "key_file = \"/k\"\ntarget = \"[::1]:9514\"\ntokens_file = \"/t\"\nrate_pps = 150.0\n",
        )
        .unwrap();
        assert!(old.log_queue.is_none());
        assert_eq!(old.log_queue_max_bytes, 64 << 20);
        assert_eq!((old.rate_pps, old.log_rate_pps), (150.0, 100.0));
        let new: Config = toml::from_str(
            "key_file = \"/k\"\ntarget = \"[::1]:9514\"\nlog_queue = \"q\"\nlog_queue_max_bytes = 1048576\nlog_rate_pps = 20.0\n",
        )
        .unwrap();
        assert_eq!(new.log_queue.as_deref(), Some("q"));
        assert_eq!((new.log_queue_max_bytes, new.log_rate_pps), (1 << 20, 20.0));
    }

    #[test]
    fn probes_and_self_metrics_keys_are_optional() {
        let base = "key_file = \"/k\"\ntarget = \"[::1]:9514\"\n";
        let old: Config = toml::from_str(base).unwrap();
        assert!(old.probes_file.is_none());
        // Self-metrics are on unless switched off.
        assert!(old.self_metrics.is_none_or(|s| s.enabled));
        let new: Config = toml::from_str(&format!(
            "{base}probes_file = \"/p.toml\"\n[self_metrics]\nenabled = false\n"
        ))
        .unwrap();
        assert_eq!(new.probes_file.as_deref(), Some("/p.toml"));
        assert!(!new.self_metrics.is_none_or(|s| s.enabled));
    }

    #[test]
    fn the_webpush_section_is_optional_and_strict() {
        let base = "key_file = \"/k\"\ntarget = \"[::1]:9514\"\n";
        assert!(toml::from_str::<Config>(base).unwrap().webpush.is_none());
        let section = "[webpush]\nvapid_private_key_file = \"/v\"\nsubject = \"mailto:a@example.org\"\nsubscriptions_file = \"/s.json\"\n";
        let w = toml::from_str::<Config>(&format!("{base}{section}"))
            .unwrap()
            .webpush
            .unwrap();
        assert_eq!(
            (w.subject.as_str(), w.allow_origins.len()),
            ("mailto:a@example.org", 0)
        );
        let w = toml::from_str::<Config>(&format!(
            "{base}{section}allow_origins = [\"https://status.example.org\"]\n"
        ))
        .unwrap();
        assert_eq!(
            w.webpush.unwrap().allow_origins,
            ["https://status.example.org"]
        );
        // A section without its key file, or with an unknown key, is refused.
        assert!(
            toml::from_str::<Config>(&format!(
                "{base}[webpush]\nsubject = \"mailto:a@example.org\"\n"
            ))
            .is_err()
        );
        assert!(toml::from_str::<Config>(&format!("{base}{section}ttl = 60\n")).is_err());
    }
}
