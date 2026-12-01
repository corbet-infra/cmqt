//! Outside probes: `cmqt flush` (HTTP mode) checks public HTTPS names from the relay's host and
//! emits the results as ordinary metrics into the metrics path (see `docs/relay-probes.md`).
//!
//! One scheduler thread spreads the probes over the interval; each probe runs on a short-lived
//! thread of its own (at most `MAX_IN_FLIGHT`), so a hanging target never holds a request thread
//! or a drain. A probe is one blocking TLS connection by hand (rustls over a `TcpStream`): that
//! gives the leaf certificate, which an HTTP client does not hand out.

use crate::metrics::Counters;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// Probes running at once; a due probe waits for a free place.
pub const MAX_IN_FLIGHT: usize = 4;
/// Most probes a file may list.
pub const MAX_PROBES: usize = 256;
/// Bytes of the answer read at most: the status line is all that is needed.
const HEAD_MAX: usize = 8 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    defaults: Defaults,
    #[serde(default)]
    probe: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Defaults {
    interval_s: u64,
    timeout_s: u64,
    user_agent: String,
}

impl Default for Defaults {
    fn default() -> Self {
        Defaults {
            interval_s: 60,
            timeout_s: 10,
            user_agent: "corbet-o11y-probe/1".into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    software: String,
    host: String,
    #[serde(default = "default_path")]
    path: String,
    #[serde(default)]
    expect: Expect,
}

fn default_path() -> String {
    "/".into()
}

/// Which HTTP status counts as up.
#[derive(Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Expect {
    #[default]
    #[serde(rename = "below-500")]
    Below500,
    #[serde(rename = "200")]
    Exactly200,
    #[serde(rename = "below-400")]
    Below400,
}

impl Expect {
    pub fn matches(self, status: u16) -> bool {
        match self {
            Expect::Below500 => (100..500).contains(&status),
            Expect::Exactly200 => status == 200,
            Expect::Below400 => (100..400).contains(&status),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub software: String,
    pub host: String,
    pub path: String,
    pub expect: Expect,
    /// Always 443 from a file; a test points it at its listener.
    pub port: u16,
}

/// A valid probes file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub interval: Duration,
    pub timeout: Duration,
    pub user_agent: String,
    pub probes: Vec<Arc<Probe>>,
}

impl Default for Plan {
    fn default() -> Self {
        let d = Defaults::default();
        Plan {
            interval: Duration::from_secs(d.interval_s),
            timeout: Duration::from_secs(d.timeout_s),
            user_agent: d.user_agent,
            probes: Vec::new(),
        }
    }
}

/// Visible ASCII without the characters that would end a header line or a request target.
fn plain(s: &str, also_space: bool) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.bytes()
            .all(|b| b.is_ascii_graphic() || (also_space && b == b' '))
}

/// Parse and check a probes file. Any bad value refuses the whole file.
pub fn parse(text: &str) -> Result<Plan, String> {
    let f: File = toml::from_str(text).map_err(|e| e.to_string())?;
    let d = f.defaults;
    if !(1..=86_400).contains(&d.interval_s) {
        return Err(format!("interval_s {}: 1 to 86400", d.interval_s));
    }
    if d.timeout_s == 0 || d.timeout_s > d.interval_s {
        return Err(format!(
            "timeout_s {}: 1 up to interval_s ({})",
            d.timeout_s, d.interval_s
        ));
    }
    if !plain(&d.user_agent, true) {
        return Err("user_agent: 1 to 200 visible ASCII characters".into());
    }
    if f.probe.len() > MAX_PROBES {
        return Err(format!("{} probes: at most {MAX_PROBES}", f.probe.len()));
    }
    let mut probes = Vec::with_capacity(f.probe.len());
    for (i, e) in f.probe.into_iter().enumerate() {
        let n = i + 1;
        if !plain(&e.software, false) {
            return Err(format!(
                "probe {n}: software: 1 to 200 visible ASCII characters"
            ));
        }
        let host_ok = !e.host.is_empty()
            && e.host.len() <= 253
            && e.host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && ServerName::try_from(e.host.as_str()).is_ok();
        if !host_ok {
            return Err(format!(
                "probe {n}: host {:?}: a DNS name (no scheme, port or path)",
                e.host
            ));
        }
        if !e.path.starts_with('/') || !plain(&e.path, false) {
            return Err(format!(
                "probe {n}: path {:?}: starts with / and has no spaces",
                e.path
            ));
        }
        probes.push(Arc::new(Probe {
            software: e.software,
            host: e.host,
            path: e.path,
            expect: e.expect,
            port: 443,
        }));
    }
    Ok(Plan {
        interval: Duration::from_secs(d.interval_s),
        timeout: Duration::from_secs(d.timeout_s),
        user_agent: d.user_agent,
        probes,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Poll {
    Unchanged,
    Loaded,
    /// The file changed and is unreadable or malformed; the previous plan stays.
    Failed(String),
}

/// The probes file, read again when its modification time or size changes.
pub struct Loader {
    path: String,
    /// What the file looked like at the last attempt (`None`: it could not be examined).
    seen: Option<Option<(SystemTime, u64)>>,
    pub plan: Plan,
}

impl Loader {
    pub fn new(path: &str) -> Self {
        Loader {
            path: path.into(),
            seen: None,
            plan: Plan::default(),
        }
    }

    /// One look at the file. A failure is reported once per change of the file.
    pub fn poll(&mut self) -> Poll {
        let now = std::fs::metadata(&self.path)
            .ok()
            .and_then(|m| Some((m.modified().ok()?, m.len())));
        if self.seen == Some(now) {
            return Poll::Unchanged;
        }
        self.seen = Some(now);
        let parsed = std::fs::read_to_string(&self.path)
            .map_err(|e| e.to_string())
            .and_then(|t| parse(&t));
        match parsed {
            Ok(p) => {
                self.plan = p;
                Poll::Loaded
            }
            Err(e) => Poll::Failed(format!("{}: {e}", self.path)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Dns,
    Connect,
    Tls,
    Timeout,
    Status,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Dns => "dns",
            Reason::Connect => "connect",
            Reason::Tls => "tls",
            Reason::Timeout => "timeout",
            Reason::Status => "status",
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct Outcome {
    /// The HTTP status, 0 when there was none.
    pub status: u16,
    pub duration: f64,
    /// The leaf certificate's notAfter as Unix time; `None` without a verified handshake.
    pub not_after: Option<i64>,
    pub failure: Option<Reason>,
}

pub(crate) fn timed_out(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// The socket under a hard deadline: every single read and write gets only the time that is left
/// until it, and none once it has passed. So no run of small reads (a server that trickles bytes,
/// inside the TLS handshake as well) can outlive the probe's timeout.
pub(crate) struct Bounded<'a> {
    pub(crate) sock: &'a TcpStream,
    pub(crate) deadline: Instant,
}

impl Bounded<'_> {
    fn arm(&self) -> std::io::Result<()> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.sock.set_read_timeout(Some(left))?;
        self.sock.set_write_timeout(Some(left))
    }
}

impl Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.sock.read(buf)
    }
}

impl Write for Bounded<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.sock.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.sock.flush()
    }
}

/// The status of `HTTP/1.x NNN ...`.
pub(crate) fn status_of(line: &[u8]) -> Option<u16> {
    // The reason phrase is optional, so the code may be the last thing before the line end.
    let l = std::str::from_utf8(line).ok()?.trim_end();
    let mut it = l.split(' ');
    if !it.next()?.starts_with("HTTP/") {
        return None;
    }
    let code = it.next()?;
    (code.len() == 3).then(|| code.parse().ok()).flatten()
}

/// Resolve `host`, connect and complete a verified TLS handshake for that name, all before
/// `deadline`. The socket comes back unwrapped: the caller puts it under `Bounded` again.
pub(crate) fn open(
    host: &str,
    port: u16,
    tls: &Arc<rustls::ClientConfig>,
    deadline: Instant,
) -> Result<(TcpStream, rustls::ClientConnection), Reason> {
    open_where(host, port, tls, deadline, |_| true)
}

/// `open`, connecting only to the resolved addresses `allowed` accepts; with none left the
/// failure is `Connect`.
pub(crate) fn open_where(
    host: &str,
    port: u16,
    tls: &Arc<rustls::ClientConfig>,
    deadline: Instant,
    allowed: impl Fn(&std::net::IpAddr) -> bool,
) -> Result<(TcpStream, rustls::ClientConnection), Reason> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| Reason::Dns)?
        .collect();
    if addrs.is_empty() {
        return Err(Reason::Dns);
    }
    let addrs: Vec<_> = addrs.into_iter().filter(|a| allowed(&a.ip())).collect();
    if addrs.is_empty() {
        return Err(Reason::Connect);
    }
    // Every address gets an equal share of the time that is left.
    let (mut sock, mut slow) = (None, false);
    for (i, a) in addrs.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            slow = true;
            break;
        }
        match TcpStream::connect_timeout(a, left / (addrs.len() - i) as u32) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => slow |= timed_out(&e),
        }
    }
    let sock = sock.ok_or(if slow {
        Reason::Timeout
    } else {
        Reason::Connect
    })?;
    let name = ServerName::try_from(host.to_string()).map_err(|_| Reason::Tls)?;
    let mut conn = rustls::ClientConnection::new(tls.clone(), name).map_err(|_| Reason::Tls)?;
    let mut io = Bounded {
        sock: &sock,
        deadline,
    };
    while conn.is_handshaking() {
        conn.complete_io(&mut io).map_err(|e| {
            if timed_out(&e) {
                Reason::Timeout
            } else {
                Reason::Tls
            }
        })?;
    }
    Ok((sock, conn))
}

fn attempt(
    p: &Probe,
    user_agent: &str,
    tls: &Arc<rustls::ClientConfig>,
    deadline: Instant,
    o: &mut Outcome,
) -> Result<(), Reason> {
    let (sock, mut conn) = open(&p.host, p.port, tls, deadline)?;
    let mut sock = Bounded {
        sock: &sock,
        deadline,
    };
    // The handshake verified the chain and the name.
    o.not_after = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|c| not_after(c));
    let io = |e: std::io::Error| {
        if timed_out(&e) {
            Reason::Timeout
        } else {
            Reason::Status
        }
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        p.path, p.host, user_agent
    );
    let mut stream = rustls::Stream::new(&mut conn, &mut sock);
    stream.write_all(request.as_bytes()).map_err(io)?;
    let mut head = Vec::with_capacity(256);
    let mut buf = [0u8; 1024];
    let line_end = loop {
        if let Some(n) = head.iter().position(|b| *b == b'\n') {
            break n;
        }
        if head.len() >= HEAD_MAX {
            return Err(Reason::Status);
        }
        match stream.read(&mut buf).map_err(io)? {
            0 => return Err(Reason::Status),
            n => head.extend_from_slice(&buf[..n]),
        }
    };
    o.status = status_of(&head[..line_end]).ok_or(Reason::Status)?;
    if p.expect.matches(o.status) {
        Ok(())
    } else {
        Err(Reason::Status)
    }
}

/// One HTTPS GET of `p`, bounded by `timeout` as a whole. Redirects are not followed and the body
/// is not read.
pub fn probe(
    p: &Probe,
    user_agent: &str,
    timeout: Duration,
    tls: &Arc<rustls::ClientConfig>,
) -> Outcome {
    let start = Instant::now();
    let mut o = Outcome {
        status: 0,
        duration: 0.0,
        not_after: None,
        failure: None,
    };
    o.failure = attempt(p, user_agent, tls, start + timeout, &mut o).err();
    o.duration = start.elapsed().as_secs_f64();
    o
}

/// One DER element: its tag, its content and what follows it.
fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, d) = d.split_first()?;
    let (&l, d) = d.split_first()?;
    let (len, d) = if l < 0x80 {
        (usize::from(l), d)
    } else {
        let n = usize::from(l & 0x7f);
        if n == 0 || n > 4 || d.len() < n {
            return None;
        }
        let len = d[..n].iter().fold(0usize, |a, b| a << 8 | usize::from(*b));
        (len, &d[n..])
    };
    (d.len() >= len).then(|| (tag, &d[..len], &d[len..]))
}

/// A DER UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) as Unix time.
fn der_time(tag: u8, t: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(t).ok()?.strip_suffix('Z')?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (tag, s.len()) {
        (0x17, 12) => {
            let yy: i64 = s[..2].parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..])
        }
        (0x18, 14) => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let f = |i: usize| rest[i..i + 2].parse::<i64>().ok();
    let (mo, d, h, mi, sec) = (f(0)?, f(2)?, f(4)?, f(6)?, f(8)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    // Days from the civil date (after Howard Hinnant).
    let y = if mo <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + sec)
}

/// The notAfter of an X.509 certificate (DER): Certificate > tbsCertificate > validity, after the
/// optional version, the serial number, the signature algorithm and the issuer.
pub fn not_after(cert: &[u8]) -> Option<i64> {
    let (0x30, cert, _) = tlv(cert)? else {
        return None;
    };
    let (0x30, mut tbs, _) = tlv(cert)? else {
        return None;
    };
    if let (0xa0, _, rest) = tlv(tbs)? {
        tbs = rest;
    }
    for tag in [0x02, 0x30, 0x30] {
        let (t, _, rest) = tlv(tbs)?;
        if t != tag {
            return None;
        }
        tbs = rest;
    }
    let (0x30, validity, _) = tlv(tbs)? else {
        return None;
    };
    let (_, _, rest) = tlv(validity)?;
    let (tag, t, _) = tlv(rest)?;
    der_time(tag, t)
}

/// The metric lines of one probe result, in the shape `influx::convert` gives a device's metrics.
pub fn lines(p: &Probe, o: &Outcome, ts: u64, out: &mut Vec<String>) {
    let mut tags = std::collections::BTreeMap::new();
    tags.insert("software".to_string(), p.software.clone());
    tags.insert("host".to_string(), p.host.clone());
    let up = if o.failure.is_none() { 1.0 } else { 0.0 };
    crate::influx::line(out, "corbet_probe_up", &tags, None, up, ts);
    crate::influx::line(
        out,
        "corbet_probe_http_status",
        &tags,
        None,
        f64::from(o.status),
        ts,
    );
    crate::influx::line(
        out,
        "corbet_probe_duration_seconds",
        &tags,
        None,
        o.duration,
        ts,
    );
    if let Some(t) = o.not_after {
        let name = "corbet_probe_cert_not_after_seconds";
        crate::influx::line(out, name, &tags, None, t as f64, ts);
    }
    if let Some(r) = o.failure {
        let reason = Some(("reason", r.as_str().to_string()));
        crate::influx::line(out, "corbet_probe_failure", &tags, reason, 1.0, ts);
    }
}

/// The TLS client of the probes: the webpki roots, as the crate's other TLS clients.
pub fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    tls_config_with(roots)
}

fn tls_config_with(roots: rustls::RootCertStore) -> Result<Arc<rustls::ClientConfig>, String> {
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// When each of `n` probes is first due: spread evenly over one interval.
pub fn spread(start: Instant, n: usize, interval: Duration) -> Vec<Instant> {
    (0..n)
        .map(|i| start + interval.mul_f64(i as f64 / n.max(1) as f64))
        .collect()
}

pub type Emit = Arc<dyn Fn(&[String]) + Send + Sync>;

/// Start the scheduler thread. `emit` takes the lines of one probe result.
pub fn spawn(path: String, emit: Emit, c: Arc<Counters>) -> Result<(), String> {
    let tls = tls_config()?;
    std::thread::Builder::new()
        .name("probes".into())
        .spawn(move || schedule(&path, &tls, &emit, &c))
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// One of the `MAX_IN_FLIGHT` places; dropping it frees the place, on a panic's unwind too.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn schedule(path: &str, tls: &Arc<rustls::ClientConfig>, emit: &Emit, c: &Arc<Counters>) {
    let mut loader = Loader::new(path);
    let mut due: Vec<Instant> = Vec::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    loop {
        match loader.poll() {
            Poll::Unchanged => {}
            Poll::Loaded => {
                let p = &loader.plan;
                due = spread(Instant::now(), p.probes.len(), p.interval);
                eprintln!(
                    "cmqt flush: probes: {} from {path}, every {:?}",
                    p.probes.len(),
                    p.interval
                );
            }
            Poll::Failed(e) => {
                c.add("cmqt_flush_probe_config_errors_total", 1);
                eprintln!("cmqt flush: probes: {e}; keeping the previous list");
            }
        }
        let plan = &loader.plan;
        let now = Instant::now();
        for (p, at) in plan.probes.iter().zip(due.iter_mut()) {
            if *at > now {
                continue;
            }
            // No free place: this probe and the ones after it stay due for the next round.
            if in_flight.fetch_add(1, Ordering::Relaxed) >= MAX_IN_FLIGHT {
                in_flight.fetch_sub(1, Ordering::Relaxed);
                break;
            }
            *at += plan.interval;
            if *at <= now {
                // Late by more than an interval: no catching up in a burst.
                *at = now + plan.interval;
            }
            let (p, ua, timeout) = (p.clone(), plan.user_agent.clone(), plan.timeout);
            let (tls, emit, c, slot) = (tls.clone(), emit.clone(), c.clone(), in_flight.clone());
            let started = std::thread::Builder::new()
                .name("probe".into())
                .spawn(move || {
                    // The place is given back when this thread ends, however it ends.
                    let slot = Slot(slot);
                    let run = std::panic::AssertUnwindSafe(|| probe(&p, &ua, timeout, &tls));
                    let Ok(o) = std::panic::catch_unwind(run) else {
                        c.add("cmqt_flush_probe_panics_total", 1);
                        return;
                    };
                    drop(slot);
                    c.add("cmqt_flush_probes_total", 1);
                    let ts = SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .map_or(0, |d| d.as_nanos() as u64);
                    let mut out = Vec::with_capacity(5);
                    lines(&p, &o, ts, &mut out);
                    emit(&out);
                });
            if started.is_err() {
                in_flight.fetch_sub(1, Ordering::Relaxed);
            }
        }
        // Wake for the next due probe, and at least every second for the file and free places.
        let next = due.iter().min().map_or(Duration::from_secs(1), |t| {
            t.saturating_duration_since(Instant::now())
        });
        std::thread::sleep(next.clamp(Duration::from_millis(50), Duration::from_secs(1)));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::TcpListener;

    /// The notAfter the test certificate is made with: 2126-11-06T00:00:00Z.
    const CERT_NOT_AFTER: i64 = 4_949_596_800;

    /// A self-signed certificate for `localhost` and its key (PKCS#8 DER), made once per test
    /// run: no key material lives in the repository.
    pub(crate) fn identity() -> &'static (CertificateDer<'static>, Vec<u8>) {
        static ID: std::sync::OnceLock<(CertificateDer<'static>, Vec<u8>)> =
            std::sync::OnceLock::new();
        ID.get_or_init(|| {
            let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            params.not_after = rcgen::date_time_ymd(2126, 11, 6);
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            (cert.der().clone(), key.serialize_der())
        })
    }

    pub(crate) fn cert() -> CertificateDer<'static> {
        identity().0.clone()
    }

    /// A client that trusts only the test certificate.
    pub(crate) fn trusting() -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert()).unwrap();
        tls_config_with(roots).unwrap()
    }

    /// A TLS server on localhost (certificate for `localhost`) answering every connection with
    /// `answer`; the requests it read come back through the channel.
    fn server(answer: &'static str) -> (u16, std::sync::mpsc::Receiver<String>) {
        server_with(answer, Duration::ZERO)
    }

    /// `server` with a pause before every byte of the answer.
    fn server_with(
        answer: &'static str,
        pause: Duration,
    ) -> (u16, std::sync::mpsc::Receiver<String>) {
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity().1.clone())),
        )
        .unwrap();
        let cfg = Arc::new(cfg);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for sock in l.incoming() {
                let Ok(mut sock) = sock else { return };
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let Ok(mut conn) = rustls::ServerConnection::new(cfg.clone()) else {
                    return;
                };
                let mut s = rustls::Stream::new(&mut conn, &mut sock);
                let (mut got, mut buf) = (Vec::new(), [0u8; 1024]);
                while !got.ends_with(b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                if got.is_empty() {
                    continue; // the client refused the handshake
                }
                if pause.is_zero() {
                    let _ = s.write_all(answer.as_bytes());
                } else {
                    for b in answer.as_bytes() {
                        std::thread::sleep(pause);
                        if s.write_all(&[*b]).and_then(|()| s.flush()).is_err() {
                            break;
                        }
                    }
                }
                s.conn.send_close_notify();
                let _ = s.flush();
                if tx.send(String::from_utf8_lossy(&got).into_owned()).is_err() {
                    return;
                }
            }
        });
        (port, rx)
    }

    /// As `server`, but the answer goes out one byte per 200 ms.
    fn slow_server() -> (u16, std::sync::mpsc::Receiver<String>) {
        server_with(
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            Duration::from_millis(200),
        )
    }

    /// A TCP relay in front of `port` that hands the server's bytes to the client one per 200 ms
    /// (the client's bytes at once); returns its port.
    fn trickle(port: u16) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let front = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((client, _)) = l.accept() else { return };
            let Ok(upstream) = TcpStream::connect(("127.0.0.1", port)) else {
                return;
            };
            let (mut c2, mut u2) = (client.try_clone().unwrap(), upstream.try_clone().unwrap());
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut c2, &mut u2);
            });
            let (mut upstream, mut client) = (upstream, client);
            let mut b = [0u8; 1];
            while matches!(upstream.read(&mut b), Ok(1)) {
                std::thread::sleep(Duration::from_millis(200));
                if client.write_all(&b).is_err() {
                    break;
                }
            }
        });
        front
    }

    fn target(host: &str, port: u16, path: &str, expect: Expect) -> Probe {
        Probe {
            software: "immich".into(),
            host: host.into(),
            path: path.into(),
            expect,
            port,
        }
    }

    fn run(p: &Probe, tls: &Arc<rustls::ClientConfig>) -> Outcome {
        probe(p, "corbet-o11y-probe/1", Duration::from_secs(5), tls)
    }

    #[test]
    fn a_healthy_target_is_up_with_its_status_and_certificate_end() {
        let (port, requests) = server("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let o = run(
            &target("localhost", port, "/health?x=1", Expect::Exactly200),
            &trusting(),
        );
        assert_eq!((o.status, o.failure), (200, None));
        assert_eq!(o.not_after, Some(CERT_NOT_AFTER));
        assert!(o.duration > 0.0 && o.duration < 5.0);
        assert_eq!(
            requests.recv().unwrap(),
            "GET /health?x=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: corbet-o11y-probe/1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn a_redirect_is_reported_and_not_followed() {
        let (port, requests) =
            server("HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        let tls = trusting();
        let o = run(&target("localhost", port, "/", Expect::Below400), &tls);
        assert_eq!((o.status, o.failure), (302, None));
        let o = run(&target("localhost", port, "/", Expect::Exactly200), &tls);
        assert_eq!((o.status, o.failure), (302, Some(Reason::Status)));
        assert_eq!(o.not_after, Some(CERT_NOT_AFTER));
        // Two probes, two requests: none for /elsewhere.
        let got: Vec<_> = requests.try_iter().collect();
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|r| r.starts_with("GET / HTTP/1.1\r\n")));
    }

    #[test]
    fn a_server_error_and_a_non_http_answer_fail_with_status() {
        let (port, _r) = server("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
        let o = run(
            &target("localhost", port, "/", Expect::Below500),
            &trusting(),
        );
        assert_eq!((o.status, o.failure), (503, Some(Reason::Status)));
        let (port, _r) = server("SSH-2.0-nonsense\r\n");
        let o = run(
            &target("localhost", port, "/", Expect::Below500),
            &trusting(),
        );
        assert_eq!((o.status, o.failure), (0, Some(Reason::Status)));
        assert_eq!(o.not_after, Some(CERT_NOT_AFTER));
    }

    #[test]
    fn an_untrusted_certificate_and_a_wrong_name_fail_with_tls() {
        let (port, _r) = server("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        // The public roots do not know the test certificate.
        let o = run(
            &target("localhost", port, "/", Expect::Below500),
            &tls_config().unwrap(),
        );
        assert_eq!(
            (o.status, o.not_after, o.failure),
            (0, None, Some(Reason::Tls))
        );
        // Trusted, but issued for `localhost`, not for the address.
        let o = run(
            &target("127.0.0.1", port, "/", Expect::Below500),
            &trusting(),
        );
        assert_eq!(
            (o.status, o.not_after, o.failure),
            (0, None, Some(Reason::Tls))
        );
    }

    #[test]
    fn a_closed_port_fails_with_connect_and_a_silent_one_with_timeout() {
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let o = run(
            &target("127.0.0.1", closed, "/", Expect::Below500),
            &trusting(),
        );
        assert_eq!(
            (o.status, o.not_after, o.failure),
            (0, None, Some(Reason::Connect))
        );
        // Accepts (the kernel does) and never answers the handshake.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = target(
            "127.0.0.1",
            silent.local_addr().unwrap().port(),
            "/",
            Expect::Below500,
        );
        let o = probe(&p, "ua", Duration::from_millis(300), &trusting());
        assert_eq!(
            (o.status, o.not_after, o.failure),
            (0, None, Some(Reason::Timeout))
        );
        assert!(o.duration >= 0.3 && o.duration < 3.0, "{}", o.duration);
    }

    #[test]
    fn a_trickling_server_cannot_outlive_the_timeout() {
        // In the answer: a valid handshake, then the status line one byte per 200 ms.
        let (port, _r) = slow_server();
        let p = target("localhost", port, "/", Expect::Below500);
        let o = probe(&p, "ua", Duration::from_secs(1), &trusting());
        assert_eq!((o.status, o.failure), (0, Some(Reason::Timeout)));
        assert!(o.duration >= 1.0 && o.duration < 1.6, "{}", o.duration);
        // In the handshake: a relay hands the server's bytes on one per 200 ms, each of them a
        // successful read for the TLS layer.
        let (port, _r) = server("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let p = target("localhost", trickle(port), "/", Expect::Below500);
        let o = probe(&p, "ua", Duration::from_secs(1), &trusting());
        assert_eq!(
            (o.status, o.not_after, o.failure),
            (0, None, Some(Reason::Timeout))
        );
        assert!(o.duration >= 1.0 && o.duration < 1.6, "{}", o.duration);
    }

    #[test]
    fn a_freed_place_survives_a_panic() {
        let places = Arc::new(AtomicUsize::new(1));
        let slot = Slot(places.clone());
        let r = std::thread::spawn(move || {
            let _slot = slot;
            panic!("inside a probe");
        })
        .join();
        assert!(r.is_err());
        assert_eq!(places.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn status_lines() {
        for (line, status) in [
            (&b"HTTP/1.1 200 OK\r"[..], Some(200)),
            (b"HTTP/1.1 200\r", Some(200)),
            (b"HTTP/1.1 200 \r", Some(200)),
            (b"HTTP/1.1 200", Some(200)),
            (b"HTTP/1.0 404 Not Found\r", Some(404)),
            (b"HTTP/1.0 301\r", Some(301)),
            (b"HTTP/2 204\r", Some(204)),
            (b"HTTP/1.1 20\r", None),
            (b"HTTP/1.1 2000 OK\r", None),
            (b"HTTP/1.1 abc OK\r", None),
            (b"HTTP/1.1\r", None),
            (b"SSH-2.0-x\r", None),
            (b"", None),
        ] {
            assert_eq!(
                status_of(line),
                status,
                "{:?}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn a_status_line_without_a_reason_phrase_is_up() {
        let (port, _r) = server("HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n");
        let o = run(
            &target("localhost", port, "/", Expect::Exactly200),
            &trusting(),
        );
        assert_eq!((o.status, o.failure), (200, None));
        let (port, _r) = server("HTTP/1.0 204 No Content\r\n\r\n");
        let o = run(
            &target("localhost", port, "/", Expect::Below400),
            &trusting(),
        );
        assert_eq!((o.status, o.failure), (204, None));
    }

    #[test]
    fn expect_matching() {
        for (e, up, down) in [
            (
                Expect::Below500,
                vec![100, 200, 301, 404, 499],
                vec![0, 99, 500, 503, 600],
            ),
            (
                Expect::Below400,
                vec![200, 204, 302, 399],
                vec![0, 400, 404, 500],
            ),
            (
                Expect::Exactly200,
                vec![200],
                vec![0, 201, 204, 301, 404, 500],
            ),
        ] {
            assert!(up.iter().all(|s| e.matches(*s)), "{e:?}");
            assert!(!down.iter().any(|s| e.matches(*s)), "{e:?}");
        }
    }

    #[test]
    fn file_defaults_and_values() {
        let p = parse("").unwrap();
        assert_eq!(p, Plan::default());
        assert_eq!(
            (p.interval, p.timeout),
            (Duration::from_secs(60), Duration::from_secs(10))
        );
        assert_eq!(p.user_agent, "corbet-o11y-probe/1");
        let p = parse(
            r#"
            [defaults]
            interval_s = 120
            user_agent = "check 2"
            [[probe]]
            software = "immich"
            host = "immich.corbet.ch"
            [[probe]]
            software = "nix-cache"
            host = "nix.cache.corbet.ch"
            path = "/nix-cache-info"
            expect = "200"
            [[probe]]
            software = "gofer"
            host = "gofer.mail.corbet.ch"
            expect = "below-400"
            "#,
        )
        .unwrap();
        assert_eq!(
            (p.interval, p.timeout),
            (Duration::from_secs(120), Duration::from_secs(10))
        );
        assert_eq!(p.user_agent, "check 2");
        assert_eq!(
            *p.probes[0],
            Probe {
                software: "immich".into(),
                host: "immich.corbet.ch".into(),
                path: "/".into(),
                expect: Expect::Below500,
                port: 443
            }
        );
        assert_eq!(
            (p.probes[1].path.as_str(), p.probes[1].expect),
            ("/nix-cache-info", Expect::Exactly200)
        );
        assert_eq!(p.probes[2].expect, Expect::Below400);
    }

    #[test]
    fn bad_values_refuse_the_file() {
        let probe =
            |extra: &str| format!("[[probe]]\nsoftware = \"a\"\nhost = \"a.example\"\n{extra}\n");
        for bad in [
            "[defaults]\ninterval_s = 0".to_string(),
            "[defaults]\ninterval_s = 100000".to_string(),
            "[defaults]\ntimeout_s = 0".to_string(),
            "[defaults]\ninterval_s = 5\ntimeout_s = 6".to_string(),
            "[defaults]\nuser_agent = \"\"".to_string(),
            "[defaults]\nuser_agent = \"a\\r\\nX: y\"".to_string(),
            "[defaults]\nretries = 3".to_string(),
            probe("expect = \"201\""),
            probe("expect = 200"),
            probe("path = \"health\""),
            probe("path = \"/a b\""),
            probe("path = \"/a\\r\\nHost: other\""),
            probe("port = 8443"),
            "[[probe]]\nhost = \"a.example\"".to_string(),
            "[[probe]]\nsoftware = \"a\"".to_string(),
            "[[probe]]\nsoftware = \"\"\nhost = \"a.example\"".to_string(),
            "[[probe]]\nsoftware = \"a\"\nhost = \"\"".to_string(),
            "[[probe]]\nsoftware = \"a\"\nhost = \"https://a.example\"".to_string(),
            "[[probe]]\nsoftware = \"a\"\nhost = \"a.example:8443\"".to_string(),
            "[[probe]]\nsoftware = \"a\"\nhost = \"a.example/path\"".to_string(),
            "[[probe]]\nsoftware = \"a\"\nhost = \"a example\"".to_string(),
            "[[probe]".to_string(),
            probe("").repeat(MAX_PROBES + 1),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse(&probe("").repeat(MAX_PROBES)).unwrap().probes.len(),
            MAX_PROBES
        );
    }

    #[test]
    fn a_changed_file_is_read_again_and_a_bad_one_keeps_the_old_list() {
        let dir = std::env::temp_dir().join(format!("cmqt-probes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("probes.toml");
        let one = "[[probe]]\nsoftware = \"a\"\nhost = \"a.example\"\n";
        let mut l = Loader::new(path.to_str().unwrap());
        // No file yet: one failure, then silence.
        assert!(matches!(l.poll(), Poll::Failed(_)));
        assert_eq!(l.poll(), Poll::Unchanged);
        std::fs::write(&path, one).unwrap();
        assert_eq!(l.poll(), Poll::Loaded);
        assert_eq!(l.poll(), Poll::Unchanged);
        assert_eq!(l.plan.probes.len(), 1);
        // Malformed: reported once, the list stays.
        std::fs::write(&path, format!("{one}[[probe]]\nsoftware = 7\n")).unwrap();
        let Poll::Failed(e) = l.poll() else {
            panic!("expected a failure")
        };
        assert!(e.contains("probes.toml"), "{e}");
        assert_eq!(l.poll(), Poll::Unchanged);
        assert_eq!(l.plan.probes[0].host, "a.example");
        // Repaired, with a second probe.
        std::fs::write(
            &path,
            format!("{one}[[probe]]\nsoftware = \"b\"\nhost = \"b.example\"\n"),
        )
        .unwrap();
        assert_eq!(l.poll(), Poll::Loaded);
        assert_eq!(l.plan.probes.len(), 2);
        // Removed: one failure, the list stays.
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(l.poll(), Poll::Failed(_)));
        assert_eq!(l.poll(), Poll::Unchanged);
        assert_eq!(l.plan.probes.len(), 2);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn the_lines_of_a_result() {
        let p = target("immich.corbet.ch", 443, "/", Expect::Below500);
        let mut out = Vec::new();
        let up = Outcome {
            status: 200,
            duration: 0.25,
            not_after: Some(1_800_000_000),
            failure: None,
        };
        lines(&p, &up, 1_700_000_000_000_000_000, &mut out);
        assert_eq!(
            out,
            [
                "corbet_probe_up,host=immich.corbet.ch,software=immich value=1 1700000000000000000",
                "corbet_probe_http_status,host=immich.corbet.ch,software=immich value=200 1700000000000000000",
                "corbet_probe_duration_seconds,host=immich.corbet.ch,software=immich value=0.25 1700000000000000000",
                "corbet_probe_cert_not_after_seconds,host=immich.corbet.ch,software=immich value=1800000000 1700000000000000000",
            ]
        );
        // A failed handshake: no status, no certificate line, the reason as a tag.
        out.clear();
        let down = Outcome {
            status: 0,
            duration: 10.0,
            not_after: None,
            failure: Some(Reason::Tls),
        };
        lines(&p, &down, 5, &mut out);
        assert_eq!(
            out,
            [
                "corbet_probe_up,host=immich.corbet.ch,software=immich value=0 5",
                "corbet_probe_http_status,host=immich.corbet.ch,software=immich value=0 5",
                "corbet_probe_duration_seconds,host=immich.corbet.ch,software=immich value=10 5",
                "corbet_probe_failure,host=immich.corbet.ch,reason=tls,software=immich value=1 5",
            ]
        );
        // A wrong status keeps the certificate line.
        out.clear();
        let wrong = Outcome {
            status: 503,
            failure: Some(Reason::Status),
            ..up
        };
        lines(&p, &wrong, 5, &mut out);
        assert_eq!(out.len(), 5);
        assert!(out[4].starts_with("corbet_probe_failure,host=immich.corbet.ch,reason=status,"));
        for r in [
            Reason::Dns,
            Reason::Connect,
            Reason::Tls,
            Reason::Timeout,
            Reason::Status,
        ] {
            assert!(["dns", "connect", "tls", "timeout", "status"].contains(&r.as_str()));
        }
        // They fit one datagram and pack like any device lines.
        let (packed, oversize) = crate::influx::pack_zstd(&out, crate::wire::MAX_PAYLOAD);
        assert_eq!((packed.len(), oversize), (1, 0));
    }

    #[test]
    fn certificate_times() {
        assert_eq!(not_after(&cert()), Some(CERT_NOT_AFTER));
        // UTCTime: years below 50 are 20xx, from 50 on 19xx.
        assert_eq!(der_time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(der_time(0x17, b"240229235959Z"), Some(1_709_251_199));
        assert_eq!(der_time(0x17, b"491231235959Z"), Some(2_524_607_999));
        assert_eq!(der_time(0x18, b"20500101000000Z"), Some(2_524_608_000));
        for bad in [
            &b"240229235959"[..],
            b"2402292359Z",
            b"24022923595aZ",
            b"241329235959Z",
            b"",
        ] {
            assert_eq!(der_time(0x17, bad), None);
        }
        // Not a certificate, and a truncated one.
        assert_eq!(not_after(b"\x30\x03\x02\x01\x01"), None);
        let der = cert();
        assert_eq!(not_after(&der[..der.len() / 3]), None);
        assert_eq!(not_after(&[]), None);
    }

    #[test]
    fn probes_are_spread_over_the_interval() {
        let t0 = Instant::now();
        let due = spread(t0, 4, Duration::from_secs(60));
        let offsets: Vec<_> = due.iter().map(|t| (*t - t0).as_secs()).collect();
        assert_eq!(offsets, [0, 15, 30, 45]);
        assert!(spread(t0, 0, Duration::from_secs(60)).is_empty());
    }
}
