//! `cmqt unseal <config.toml>`: UDP/IPv6 in, verified lines to VictoriaMetrics out; log batches
//! (version 4 fragments, reassembled) to VictoriaLogs when `log_forward_url` is set.

use crate::metrics::{self, Counters};
use crate::reassemble::{Pushed, Reassembler};
use crate::wire::{self, OpenError, Replay, Verdict};
use serde::Deserialize;
use socket2::{Domain, Socket, Type};
use std::net::SocketAddr;
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// UDP listen address, e.g. `[::]:9514`.
    pub listen: String,
    pub key_file: String,
    /// Socket receive buffer in bytes; the kernel clamps it to `net.core.rmem_max`.
    #[serde(default = "default_rcvbuf")]
    pub rcvbuf: usize,
    #[serde(default = "default_forward")]
    pub forward_url: String,
    /// Prometheus text endpoint, e.g. `127.0.0.1:9515`.
    pub metrics_listen: Option<String>,
    /// Forward when this many bytes are collected, or after `batch_ms`.
    #[serde(default = "default_batch_bytes")]
    pub batch_bytes: usize,
    #[serde(default = "default_batch_ms")]
    pub batch_ms: u64,
    /// Where completed log batches (newline-delimited JSON) are POSTed, e.g.
    /// `http://127.0.0.1:9428/insert/jsonline?_stream_fields=host_name,unit&_msg_field=_msg&_time_field=_time`.
    /// Unset: log fragments are counted and discarded.
    pub log_forward_url: Option<String>,
    /// File holding the retired dictionary of datagram version 3 (zstd dictionary id 3), so datagrams
    /// of a sender that still sends version 3 are understood. Unset: version 3 is refused (counted
    /// malformed). The file is not part of the source tree; remove this key once no sender sends 3.
    pub legacy_dict_file: Option<String>,
}
fn default_rcvbuf() -> usize {
    8 << 20
}
fn default_forward() -> String {
    "http://127.0.0.1:8428/influx/write".into()
}
fn default_batch_bytes() -> usize {
    64 << 10
}
fn default_batch_ms() -> u64 {
    200
}

pub const COUNTERS: &[(&str, &str)] = &[
    (
        "cmqt_unseal_received_total",
        "Datagrams that authenticated and were accepted.",
    ),
    (
        "cmqt_unseal_gap_total",
        "Datagrams skipped by sequence jumps (presumed lost).",
    ),
    (
        "cmqt_unseal_late_total",
        "Datagrams that arrived after a gap was counted; lost = gap - late.",
    ),
    (
        "cmqt_unseal_auth_failures_total",
        "Datagrams that failed authentication.",
    ),
    (
        "cmqt_unseal_replays_total",
        "Authenticated datagrams rejected as duplicates or too old.",
    ),
    (
        "cmqt_unseal_malformed_total",
        "Datagrams too short or of an unknown version.",
    ),
    (
        "cmqt_unseal_forwarded_total",
        "Datagrams whose lines VictoriaMetrics accepted.",
    ),
    (
        "cmqt_unseal_forward_errors_total",
        "Datagrams whose lines could not be forwarded after one retry.",
    ),
    (
        "cmqt_unseal_queue_dropped_total",
        "Datagrams dropped because the forward queue was full.",
    ),
    (
        "cmqt_unseal_log_received_total",
        "Log datagrams (version 4) that authenticated and were accepted; not in received.",
    ),
    (
        "cmqt_unseal_log_gap_total",
        "Log datagrams skipped by sequence jumps of the log sender prefix; not in gap.",
    ),
    (
        "cmqt_unseal_log_late_total",
        "Log datagrams that arrived after a gap was counted; not in late.",
    ),
    (
        "cmqt_unseal_log_replays_total",
        "Authenticated log datagrams rejected as duplicates or too old; not in replays.",
    ),
    (
        "cmqt_unseal_log_auth_failures_total",
        "Datagrams with the log version byte that failed authentication.",
    ),
    (
        "cmqt_unseal_log_discarded_total",
        "Log fragments discarded because no log_forward_url is configured.",
    ),
    (
        "cmqt_unseal_log_malformed_fragments_total",
        "Authenticated log fragments with a bad fragment header.",
    ),
    (
        "cmqt_unseal_log_duplicate_fragments_total",
        "Log fragments whose index was already held for their batch.",
    ),
    (
        "cmqt_unseal_log_batches_total",
        "Log batches completed and decompressed.",
    ),
    (
        "cmqt_unseal_log_incomplete_dropped_total",
        "Log batches dropped because a fragment was still missing after 120 s.",
    ),
    (
        "cmqt_unseal_log_bound_dropped_total",
        "Incomplete log batches dropped to stay within 256 batches and 2 MiB.",
    ),
    (
        "cmqt_unseal_log_decompress_failures_total",
        "Completed log batches whose zstd frame was bad or larger than the limit.",
    ),
    (
        "cmqt_unseal_log_forwarded_total",
        "Log batches VictoriaLogs accepted.",
    ),
    (
        "cmqt_unseal_log_forward_errors_total",
        "Log batches that could not be forwarded after one retry.",
    ),
    (
        "cmqt_unseal_log_queue_dropped_total",
        "Log batches dropped because the log forward queue was full.",
    ),
];

/// What the log forwarder names its body. VictoriaLogs 1.52.0 answers 200 to a jsonline POST
/// declared as a form and ingests nothing.
const LOG_CONTENT_TYPE: &str = "application/stream+json";

/// What differs between the two forwarders: the counters of the payloads sent or given up, and
/// the Content-Type header (`None`: no such header, as the metrics forwarder always sent).
#[derive(Clone, Copy)]
struct Sink {
    forwarded: &'static str,
    errors: &'static str,
    content_type: Option<&'static str>,
}
const METRICS_SINK: Sink = Sink {
    forwarded: "cmqt_unseal_forwarded_total",
    errors: "cmqt_unseal_forward_errors_total",
    content_type: None,
};
const LOG_SINK: Sink = Sink {
    forwarded: "cmqt_unseal_log_forwarded_total",
    errors: "cmqt_unseal_log_forward_errors_total",
    content_type: Some(LOG_CONTENT_TYPE),
};

/// Completed log batches waiting for the log forwarder (a batch is at most 64 KiB of lines).
const LOG_CHANNEL: usize = 64;

/// The log side of the receiver: fragments in, completed batches to the log forwarder.
#[derive(Default)]
pub struct Logs {
    /// `None` without `log_forward_url`: fragments are counted and discarded.
    pub tx: Option<SyncSender<Vec<u8>>>,
    pub reassembler: Reassembler,
}

pub fn run(cfg: Config) -> Result<(), String> {
    let aead = wire::load_key(&cfg.key_file)?;
    if let Some(p) = &cfg.legacy_dict_file {
        wire::set_legacy_dict(p)?;
    }
    let counters = Counters::new(COUNTERS);
    if let Some(m) = &cfg.metrics_listen {
        metrics::serve(m, counters.clone())?;
    }
    let addr: SocketAddr = cfg
        .listen
        .parse()
        .map_err(|e| format!("listen {}: {e}", cfg.listen))?;
    let sock =
        Socket::new(Domain::for_address(addr), Type::DGRAM, None).map_err(|e| e.to_string())?;
    sock.set_recv_buffer_size(cfg.rcvbuf)
        .map_err(|e| e.to_string())?;
    sock.bind(&addr.into())
        .map_err(|e| format!("bind {addr}: {e}"))?;
    let got = sock.recv_buffer_size().unwrap_or(0);
    // Linux reports twice the effective size.
    eprintln!(
        "cmqt unseal: listening on {addr}, receive buffer {} bytes (requested {})",
        got / 2,
        cfg.rcvbuf
    );
    if got / 2 < cfg.rcvbuf {
        eprintln!(
            "cmqt unseal: WARNING receive buffer clamped; raise net.core.rmem_max to at least {}",
            cfg.rcvbuf
        );
    }
    let sock: std::net::UdpSocket = sock.into();

    let (tx, rx) = sync_channel::<Vec<u8>>(4096);
    let c = counters.clone();
    let (url, max, wait) = (
        cfg.forward_url.clone(),
        cfg.batch_bytes,
        Duration::from_millis(cfg.batch_ms),
    );
    std::thread::spawn(move || forwarder(rx, url, max, wait, c, METRICS_SINK));
    let mut logs = Logs::default();
    if let Some(url) = cfg.log_forward_url.clone() {
        let (ltx, lrx) = sync_channel::<Vec<u8>>(LOG_CHANNEL);
        let (c, max, wait) = (
            counters.clone(),
            cfg.batch_bytes,
            Duration::from_millis(cfg.batch_ms),
        );
        std::thread::spawn(move || forwarder(lrx, url, max, wait, c, LOG_SINK));
        logs.tx = Some(ltx);
    }

    let mut replay = Replay::default();
    let mut buf = [0u8; 2048];
    loop {
        let n = match sock.recv_from(&mut buf) {
            Ok((n, _)) => n,
            Err(e) => {
                eprintln!("cmqt unseal: recv: {e}");
                continue;
            }
        };
        accept_any(
            &aead,
            &mut replay,
            &counters,
            &buf[..n],
            &tx,
            &mut logs,
            Instant::now(),
        );
    }
}

/// Handle one datagram of any version: a log fragment (version 4) goes to the reassembler,
/// everything else to `accept`. Every datagram also ages out stale incomplete batches.
pub fn accept_any(
    aead: &chacha20poly1305::ChaCha20Poly1305,
    replay: &mut Replay,
    c: &Counters,
    d: &[u8],
    tx: &SyncSender<Vec<u8>>,
    logs: &mut Logs,
    now: Instant,
) {
    c.add(
        "cmqt_unseal_log_incomplete_dropped_total",
        logs.reassembler.expire(now),
    );
    if d.first() != Some(&wire::VERSION_LOG_FRAGMENT) {
        return accept(aead, replay, c, d, tx);
    }
    let o = match wire::open_fragment(aead, d) {
        Err(OpenError::Auth) => return c.add("cmqt_unseal_log_auth_failures_total", 1),
        // Too short to be anything: malformed, as before.
        Err(_) => return c.add("cmqt_unseal_malformed_total", 1),
        Ok(o) => o,
    };
    // Its own counters: the loss alert on the metrics ones must not see the log lane.
    if !account(replay, c, o.prefix, o.seq, &LOG_ACCOUNT) {
        return;
    }
    let Some(ltx) = &logs.tx else {
        return c.add("cmqt_unseal_log_discarded_total", 1);
    };
    let (pushed, bound) = logs.reassembler.push(o.prefix, &o.payload, now);
    c.add("cmqt_unseal_log_bound_dropped_total", bound);
    match pushed {
        Pushed::Pending => {}
        Pushed::Duplicate => c.add("cmqt_unseal_log_duplicate_fragments_total", 1),
        Pushed::Malformed => c.add("cmqt_unseal_log_malformed_fragments_total", 1),
        // Its batch is in `bound` already.
        Pushed::Refused => {}
        Pushed::Complete(frame) => match zstd::bulk::decompress(&frame, wire::MAX_DECOMPRESSED) {
            Err(_) => c.add("cmqt_unseal_log_decompress_failures_total", 1),
            Ok(lines) => {
                c.add("cmqt_unseal_log_batches_total", 1);
                if ltx.try_send(lines).is_err() {
                    c.add("cmqt_unseal_log_queue_dropped_total", 1);
                }
            }
        },
    }
}

/// The counters of one lane's datagram accounting.
struct Account {
    received: &'static str,
    gap: &'static str,
    late: &'static str,
    replays: &'static str,
}
const METRICS_ACCOUNT: Account = Account {
    received: "cmqt_unseal_received_total",
    gap: "cmqt_unseal_gap_total",
    late: "cmqt_unseal_late_total",
    replays: "cmqt_unseal_replays_total",
};
const LOG_ACCOUNT: Account = Account {
    received: "cmqt_unseal_log_received_total",
    gap: "cmqt_unseal_log_gap_total",
    late: "cmqt_unseal_log_late_total",
    replays: "cmqt_unseal_log_replays_total",
};

/// Replay check and the received/gap/late accounting of one authenticated datagram; `false`: a
/// replay, drop it.
fn account(replay: &mut Replay, c: &Counters, prefix: u32, seq: u64, a: &Account) -> bool {
    match replay.check(prefix, seq) {
        Verdict::Replay => {
            c.add(a.replays, 1);
            false
        }
        v => {
            c.add(a.received, 1);
            match v {
                Verdict::New { lost } => c.add(a.gap, lost),
                _ => c.add(a.late, 1),
            }
            true
        }
    }
}

/// Handle one datagram: authenticate, account, queue for forwarding.
pub fn accept(
    aead: &chacha20poly1305::ChaCha20Poly1305,
    replay: &mut Replay,
    c: &Counters,
    d: &[u8],
    tx: &SyncSender<Vec<u8>>,
) {
    match wire::open(aead, d) {
        Err(OpenError::Auth) => c.add("cmqt_unseal_auth_failures_total", 1),
        Err(_) => c.add("cmqt_unseal_malformed_total", 1), // short, unknown version, or a bad zstd frame
        Ok(o) => {
            if account(replay, c, o.prefix, o.seq, &METRICS_ACCOUNT)
                && tx.try_send(o.payload).is_err()
            {
                c.add("cmqt_unseal_queue_dropped_total", 1);
            }
        }
    }
}

/// Collect payloads into one HTTP body and POST it to `url` (VictoriaMetrics, or VictoriaLogs for
/// the log forwarder).
fn forwarder(
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    url: String,
    max: usize,
    wait: Duration,
    c: std::sync::Arc<Counters>,
    sink: Sink,
) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let mut body: Vec<u8> = Vec::new();
    let mut parts = 0u64;
    let mut first = Instant::now();
    loop {
        let r = rx.recv_timeout(
            wait.saturating_sub(first.elapsed())
                .max(Duration::from_millis(1)),
        );
        match r {
            Ok(p) => {
                if body.is_empty() {
                    first = Instant::now();
                }
                body.extend_from_slice(&p);
                parts += 1;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if !body.is_empty() && (body.len() >= max || first.elapsed() >= wait) {
            let ok = (0..2).any(|i| {
                if i == 1 {
                    std::thread::sleep(Duration::from_millis(200));
                }
                post(&agent, &url, &body, sink.content_type)
            });
            c.add(if ok { sink.forwarded } else { sink.errors }, parts);
            body.clear();
            parts = 0;
        }
    }
}

/// One POST of `body`; `true` on a 2xx answer. Without `content_type` the request is the metrics
/// forwarder's as it always was (the HTTP client's default headers).
fn post(agent: &ureq::Agent, url: &str, body: &[u8], content_type: Option<&str>) -> bool {
    match content_type {
        None => agent.post(url).send(body).is_ok(),
        Some(t) => agent.post(url).header("Content-Type", t).send(body).is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Sealer;
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
    use std::sync::mpsc::sync_channel;

    #[test]
    fn counts_received_gaps_auth_and_replays() {
        let aead = || ChaCha20Poly1305::new_from_slice(&[3u8; 32]).unwrap();
        let mut s = Sealer::with_prefix(aead(), 9);
        let ds: Vec<_> = (0..6)
            .map(|i| s.seal(format!("m value={i}\n").as_bytes()))
            .collect();
        let c = Counters::new(COUNTERS);
        let (tx, rx) = sync_channel(64);
        let mut r = Replay::default();
        let a = aead();
        for i in [0, 1, 4, 4, 3] {
            accept(&a, &mut r, &c, &ds[i], &tx);
        }
        let mut bad = ds[5].clone();
        bad[20] ^= 1;
        accept(&a, &mut r, &c, &bad, &tx);
        accept(&a, &mut r, &c, &[1, 2, 3], &tx);
        assert_eq!(c.get("cmqt_unseal_received_total"), 4);
        assert_eq!(c.get("cmqt_unseal_gap_total"), 2);
        assert_eq!(c.get("cmqt_unseal_late_total"), 1);
        assert_eq!(c.get("cmqt_unseal_replays_total"), 1);
        assert_eq!(c.get("cmqt_unseal_auth_failures_total"), 1);
        assert_eq!(c.get("cmqt_unseal_malformed_total"), 1);
        assert_eq!(rx.try_iter().count(), 4);
    }

    #[test]
    fn zstd_datagram_is_decompressed_and_a_bomb_is_refused() {
        let aead = || ChaCha20Poly1305::new_from_slice(&[3u8; 32]).unwrap();
        let mut s = Sealer::with_prefix(aead(), 1);
        let c = Counters::new(COUNTERS);
        let (tx, rx) = sync_channel(8);
        let mut r = Replay::default();
        let line = b"m value=1 1\n".repeat(40);
        accept(
            &aead(),
            &mut r,
            &c,
            &s.seal_zstd(&wire::compress(&line)),
            &tx,
        );
        assert_eq!(rx.try_recv().unwrap(), line);
        let bomb = wire::compress(&vec![b'a'; 1 << 20]);
        accept(&aead(), &mut r, &c, &s.seal_zstd(&bomb), &tx);
        assert_eq!(c.get("cmqt_unseal_malformed_total"), 1);
        assert!(rx.try_recv().is_err());
    }

    fn key() -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new_from_slice(&[3u8; 32]).unwrap()
    }

    /// A log batch as the sender makes it: JSON lines, one zstd frame, sealed fragments.
    fn sealed_batch(s: &mut Sealer, batch_id: u32, lines: &[u8]) -> Vec<Vec<u8>> {
        let frame = zstd::bulk::compress(lines, 3).unwrap();
        let (count, pieces) = wire::fragments(&frame).unwrap();
        pieces
            .map(|(i, d)| s.seal_fragment(batch_id, i, count, d))
            .collect()
    }

    /// Lines that do not compress away: `n` records with a pseudo-random field.
    fn lines(n: usize) -> Vec<u8> {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut o = Vec::new();
        for i in 0..n {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            o.extend_from_slice(
                format!("{{\"_time\":\"2026-01-01T00:00:00.{i:09}Z\",\"_msg\":\"{x:016x}\"}}\n")
                    .as_bytes(),
            );
        }
        o
    }

    struct Rig {
        c: std::sync::Arc<Counters>,
        replay: Replay,
        tx: SyncSender<Vec<u8>>,
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        logs: Logs,
        lrx: Option<std::sync::mpsc::Receiver<Vec<u8>>>,
        t0: Instant,
    }
    impl Rig {
        fn new(log_forward: bool) -> Self {
            let (tx, rx) = sync_channel(64);
            let mut logs = Logs::default();
            let lrx = log_forward.then(|| {
                let (ltx, lrx) = sync_channel(LOG_CHANNEL);
                logs.tx = Some(ltx);
                lrx
            });
            Rig {
                c: Counters::new(COUNTERS),
                replay: Replay::default(),
                tx,
                rx,
                logs,
                lrx,
                t0: Instant::now(),
            }
        }
        fn take(&mut self, d: &[u8], after: Duration) {
            let now = self.t0 + after;
            accept_any(
                &key(),
                &mut self.replay,
                &self.c,
                d,
                &self.tx,
                &mut self.logs,
                now,
            );
        }
        fn batches(&self) -> Vec<Vec<u8>> {
            self.lrx.as_ref().unwrap().try_iter().collect()
        }
    }

    #[test]
    fn log_batches_of_one_and_of_many_fragments_arrive_whole() {
        let mut s = Sealer::with_prefix(key(), 4);
        let (small, large) = (lines(3), lines(900));
        let (a, b) = (
            sealed_batch(&mut s, 10, &small),
            sealed_batch(&mut s, 11, &large),
        );
        assert_eq!(a.len(), 1);
        assert!(b.len() >= 8, "{}", b.len());
        let mut r = Rig::new(true);
        for d in a.iter().chain(&b) {
            r.take(d, Duration::ZERO);
        }
        assert_eq!(r.batches(), vec![small, large]);
        let n = (a.len() + b.len()) as u64;
        assert_eq!(r.c.get("cmqt_unseal_log_received_total"), n);
        // The metrics counters do not see the log lane.
        assert_eq!(r.c.get("cmqt_unseal_received_total"), 0);
        assert_eq!(r.c.get("cmqt_unseal_log_batches_total"), 2);
        assert_eq!(r.c.get("cmqt_unseal_gap_total"), 0);
        // Nothing of it reached the metrics forwarder.
        assert!(r.rx.try_recv().is_err());
    }

    #[test]
    fn reordered_and_repeated_fragments_between_metrics_still_complete() {
        // Metrics and logs have a sealer each, as the sender does it.
        let mut metrics = Sealer::with_prefix(key(), 1);
        let mut logs = Sealer::with_prefix(key(), 2);
        let body = lines(900);
        let mut f = sealed_batch(&mut logs, 77, &body);
        assert!(f.len() >= 8);
        f.reverse();
        f.swap(2, 7);
        let mut r = Rig::new(true);
        for (i, d) in f.iter().enumerate() {
            r.take(
                &metrics.seal(format!("m value={i}\n").as_bytes()),
                Duration::ZERO,
            );
            r.take(d, Duration::ZERO);
            if i % 4 == 0 {
                // A repeated datagram never reaches the reassembler: the replay window stops it.
                r.take(d, Duration::ZERO);
            }
        }
        assert_eq!(r.batches(), vec![body]);
        assert_eq!(r.rx.try_iter().count(), f.len());
        assert_eq!(
            r.c.get("cmqt_unseal_log_replays_total"),
            f.len().div_ceil(4) as u64
        );
        assert_eq!(r.c.get("cmqt_unseal_replays_total"), 0);
        assert_eq!(r.c.get("cmqt_unseal_log_duplicate_fragments_total"), 0);
        assert_eq!(r.c.get("cmqt_unseal_log_received_total"), f.len() as u64);
        assert_eq!(r.c.get("cmqt_unseal_received_total"), f.len() as u64);
        // A fragment sealed twice (new sequence, same index) is the reassembler's duplicate.
        let frame = zstd::bulk::compress(&lines(400), 3).unwrap();
        let (count, mut pieces) = wire::fragments(&frame).unwrap();
        let (i, d) = pieces.next().unwrap();
        r.take(&logs.seal_fragment(78, i, count, d), Duration::ZERO);
        r.take(&logs.seal_fragment(78, i, count, d), Duration::ZERO);
        assert_eq!(r.c.get("cmqt_unseal_log_duplicate_fragments_total"), 1);
    }

    #[test]
    fn a_log_batch_overtaken_by_200_metrics_datagrams_is_still_accepted() {
        // The log lane's own prefix: what waits in the log queue is not old in the metrics window.
        let mut metrics = Sealer::with_prefix(key(), 1);
        let mut logs = metrics.sibling();
        metrics.seal(b"m value=0\n"); // both lanes have sent before
        let body = lines(900);
        let early = sealed_batch(&mut logs, 5, &body);
        assert!(early.len() >= 8);
        let mut r = Rig::new(true);
        for i in 0..200 {
            let d = metrics.seal(format!("m value={i}\n").as_bytes());
            r.take(&d, Duration::ZERO);
            // The metrics forwarder's channel in this rig holds 64.
            assert!(r.rx.try_recv().is_ok());
        }
        for d in &early {
            r.take(d, Duration::from_secs(5));
        }
        assert_eq!(r.batches(), vec![body]);
        assert_eq!(r.c.get("cmqt_unseal_replays_total"), 0);
        assert_eq!(r.c.get("cmqt_unseal_gap_total"), 0);
        assert_eq!(r.c.get("cmqt_unseal_late_total"), 0);
        assert_eq!(r.c.get("cmqt_unseal_received_total"), 200);
        assert_eq!(
            r.c.get("cmqt_unseal_log_received_total"),
            early.len() as u64
        );
        for name in ["replays", "gap", "late"] {
            assert_eq!(
                r.c.get(&format!("cmqt_unseal_log_{name}_total")),
                0,
                "{name}"
            );
        }
        assert_eq!(r.c.get("cmqt_unseal_queue_dropped_total"), 0);
        // In ONE sequence space the same fragments are too old and refused: why the lanes differ.
        let mut one = Sealer::with_prefix(key(), 9);
        let early = sealed_batch(&mut one, 6, &lines(3));
        let mut r = Rig::new(true);
        for i in 0..200 {
            r.take(
                &one.seal(format!("m value={i}\n").as_bytes()),
                Duration::ZERO,
            );
            let _ = r.rx.try_recv();
        }
        r.take(&early[0], Duration::ZERO);
        assert_eq!(r.c.get("cmqt_unseal_log_replays_total"), 1);
        assert!(r.batches().is_empty());
    }

    #[test]
    fn a_batch_missing_a_fragment_is_dropped_after_the_timeout() {
        let mut s = Sealer::with_prefix(key(), 4);
        let f = sealed_batch(&mut s, 1, &lines(300));
        let complete = sealed_batch(&mut s, 2, &lines(2));
        let mut r = Rig::new(true);
        for d in f.iter().skip(1) {
            r.take(d, Duration::ZERO);
        }
        assert_eq!(r.c.get("cmqt_unseal_log_incomplete_dropped_total"), 0);
        // Any later datagram ages it out; that one's own batch is not affected.
        r.take(&complete[0], crate::reassemble::TIMEOUT);
        assert_eq!(r.c.get("cmqt_unseal_log_incomplete_dropped_total"), 1);
        assert_eq!(r.c.get("cmqt_unseal_log_batches_total"), 1);
        assert_eq!(r.batches().len(), 1);
        // The missing fragment was a sequence gap, counted like any lost datagram.
        // A lost log datagram is a gap of the log lane only: the loss alert reads the metrics one.
        let later = sealed_batch(&mut s, 3, &lines(2));
        s.seal(b"lost");
        let after = sealed_batch(&mut s, 4, &lines(2));
        r.take(&later[0], crate::reassemble::TIMEOUT);
        r.take(&after[0], crate::reassemble::TIMEOUT);
        assert_eq!(r.c.get("cmqt_unseal_log_gap_total"), 1);
        assert_eq!(r.c.get("cmqt_unseal_gap_total"), 0);
        assert_eq!(r.logs.reassembler.held(), (0, 0));
    }

    #[test]
    fn a_bad_frame_and_a_bomb_are_counted_and_not_forwarded() {
        let mut s = Sealer::with_prefix(key(), 4);
        let mut r = Rig::new(true);
        r.take(
            &s.seal_fragment(1, 0, 1, b"not a zstd frame"),
            Duration::ZERO,
        );
        let bomb = zstd::bulk::compress(&vec![b'a'; wire::MAX_DECOMPRESSED + 1], 3).unwrap();
        r.take(&s.seal_fragment(2, 0, 1, &bomb), Duration::ZERO);
        // Authenticated, but no fragment header.
        let mut plain = Sealer::with_prefix(key(), 5);
        let mut d = plain.seal(b"short");
        d[0] = wire::VERSION_LOG_FRAGMENT;
        r.take(&d, Duration::ZERO);
        // The version byte is authenticated.
        assert_eq!(r.c.get("cmqt_unseal_log_auth_failures_total"), 1);
        assert_eq!(r.c.get("cmqt_unseal_auth_failures_total"), 0);
        r.take(&s.seal_fragment(3, 0, 1, b""), Duration::ZERO);
        assert_eq!(r.c.get("cmqt_unseal_log_malformed_fragments_total"), 1);
        assert_eq!(r.c.get("cmqt_unseal_log_decompress_failures_total"), 2);
        assert_eq!(r.c.get("cmqt_unseal_log_batches_total"), 0);
        assert!(r.batches().is_empty());
    }

    #[test]
    fn without_log_forward_url_version_4_is_counted_and_discarded() {
        let mut metrics = Sealer::with_prefix(key(), 1);
        let mut logs = Sealer::with_prefix(key(), 2);
        let f = sealed_batch(&mut logs, 1, &lines(300));
        let mut r = Rig::new(false);
        r.take(&metrics.seal(b"m value=1\n"), Duration::ZERO);
        for d in &f {
            r.take(d, Duration::ZERO);
        }
        r.take(&metrics.seal(b"m value=2\n"), Duration::ZERO);
        assert_eq!(r.c.get("cmqt_unseal_log_discarded_total"), f.len() as u64);
        assert_eq!(r.c.get("cmqt_unseal_received_total"), 2);
        assert_eq!(r.c.get("cmqt_unseal_malformed_total"), 0);
        assert_eq!(r.c.get("cmqt_unseal_log_received_total"), f.len() as u64);
        assert_eq!(r.logs.reassembler.held(), (0, 0));
        // Metrics pass as before.
        assert_eq!(
            r.rx.try_iter().collect::<Vec<_>>(),
            vec![b"m value=1\n".to_vec(), b"m value=2\n".to_vec()]
        );
    }

    #[test]
    fn a_config_without_the_log_key_still_loads() {
        let old: Config = toml::from_str("listen = \"[::]:9514\"\nkey_file = \"/k\"\n").unwrap();
        assert!(old.log_forward_url.is_none());
        assert_eq!(old.forward_url, "http://127.0.0.1:8428/influx/write");
        let new: Config = toml::from_str(
            "listen = \"[::]:9514\"\nkey_file = \"/k\"\nlog_forward_url = \"http://127.0.0.1:9428/insert/jsonline\"\n",
        )
        .unwrap();
        assert_eq!(
            new.log_forward_url.as_deref(),
            Some("http://127.0.0.1:9428/insert/jsonline")
        );
    }

    /// What `post` puts on the wire: the request as a one-shot local server reads it, lower case.
    fn posted(content_type: Option<&str>, status: &str) -> (bool, String) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/insert/jsonline?x=1", l.local_addr().unwrap());
        let status = status.to_string();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !got.ends_with(b"{\"_msg\":\"a\"}\n") {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            let _ = s.write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
            String::from_utf8_lossy(&got).to_lowercase()
        });
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .into();
        let ok = post(&agent, &url, b"{\"_msg\":\"a\"}\n", content_type);
        (ok, server.join().unwrap())
    }

    #[test]
    fn the_log_forwarder_names_its_body_and_the_metrics_one_sends_what_it_did() {
        let (ok, head) = posted(Some(LOG_CONTENT_TYPE), "204 No Content");
        assert!(ok);
        assert!(
            head.starts_with("post /insert/jsonline?x=1 http/1.1\r\n"),
            "{head}"
        );
        assert_eq!(head.matches("content-type:").count(), 1, "{head}");
        assert!(
            head.contains("\r\ncontent-type: application/stream+json\r\n"),
            "{head}"
        );
        // The metrics forwarder passes no type, and the client adds none: its request stays as it was.
        let (ok, head) = posted(None, "200 OK");
        assert!(ok);
        assert!(!head.contains("content-type"), "{head}");
        // Anything but 2xx is a failure.
        assert!(!posted(Some(LOG_CONTENT_TYPE), "500 Internal Server Error").0);
    }
}
