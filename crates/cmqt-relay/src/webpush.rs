//! Web Push from `cmqt flush` (HTTP mode): the rare alert that needs a person goes to the
//! subscribed phones through the browsers' push services (RFC 8030), VAPID-signed (RFC 8292) and
//! encrypted for each subscription (RFC 8291), so the push service cannot read it. See
//! `docs/relay-webpush.md`.
//!
//! A request only queues a message. One dispatcher thread takes the queue and sends to every
//! subscription on short-lived threads of their own (at most `MAX_IN_FLIGHT`), each one blocking
//! HTTPS request by hand like the outside probes. Nothing here touches a request thread, the
//! tokio worker or a drain.

use crate::metrics::Counters;
use crate::probe::{self, Bounded};
use crate::webpush_crypto::{self as crypto, Vapid};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The VAPID signing key: PEM (PKCS#8 or SEC1), the raw 32-byte P-256 scalar, or that scalar
    /// as base64url text. Mode 0600.
    pub vapid_private_key_file: String,
    /// The contact a push service may use: a `mailto:` or `https:` URL.
    pub subject: String,
    /// JSON file of the subscriptions; this tool owns it and replaces it atomically.
    pub subscriptions_file: String,
    /// Origins of pages that may call the push endpoints from another origin (CORS), e.g.
    /// `["https://status.corbet.ch"]`. Empty: same-origin calls only.
    #[serde(default)]
    pub allow_origins: Vec<String>,
}

pub const MAX_SUBSCRIPTIONS: usize = 16;
/// Largest body of a send request, and so the largest notification text.
pub const MAX_MESSAGE: usize = 3 * 1024;
/// Messages waiting for the dispatcher; a further one is refused.
const QUEUE: usize = 16;
/// Subscriptions one message is sent to at once.
const MAX_IN_FLIGHT: usize = 4;
/// How long a push service keeps an undelivered message, in seconds.
const TTL: &str = "86400";
/// One request to a push service, as a whole.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// Validity of a VAPID token (a push service accepts at most 24 hours).
const TOKEN_S: u64 = 12 * 3600;
/// Messages accepted from ONE credential (a device token, or the screen login) within
/// `RATE_WINDOW`; a further one of that credential is refused (429). Whoever holds a token cannot
/// keep the relay busy with TLS handshakes to the push services, nor use up another's messages.
const RATE_MAX: usize = 30;
const RATE_WINDOW: Duration = Duration::from_secs(600);
/// Bytes of a push service's answer read at most.
const ANSWER_MAX: usize = 8 * 1024;

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Where a subscription's endpoint URL points.
#[derive(Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    /// Path and query: the request target.
    pub target: String,
    /// The VAPID audience: scheme, host and a port other than 443.
    pub origin: String,
}

/// An `https://host[:port]/path` URL of visible ASCII.
pub fn parse_endpoint(url: &str) -> Option<Endpoint> {
    let rest = url.strip_prefix("https://")?;
    if url.len() > 2048 || !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains('#') {
        return None;
    }
    let (authority, target) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok().filter(|p| *p != 0)?),
        None => (authority, 443),
    };
    let host = host.to_ascii_lowercase();
    let name_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && rustls::pki_types::ServerName::try_from(host.as_str()).is_ok();
    if !name_ok {
        return None;
    }
    let origin = if port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    };
    Some(Endpoint {
        host,
        port,
        target: target.to_string(),
        origin,
    })
}

/// `true` for an address on the public Internet. A push service is one; the relay's own host,
/// its neighbours and private networks are not, and a subscription must not make the relay post
/// to them. (No list of push service names: browsers change them. Chrome's is a different host
/// today than a year ago.)
pub fn public_address(ip: &std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_multicast()
                || a.is_documentation()
                || o[0] == 0 // 0.0.0.0/8, "this network"
                || (o[0] == 100 && o[1] & 0xc0 == 64) // 100.64.0.0/10, shared address space
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24, protocol assignments
                || (o[0] == 198 && o[1] & 0xfe == 18) // 198.18.0.0/15, benchmarking
                || o[0] >= 240) // 240.0.0.0/4, reserved
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => public_address(&IpAddr::V4(v4)),
            None => {
                let s = a.segments();
                !(a.is_loopback()
                    || a.is_unspecified()
                    || a.is_multicast()
                    || s[0] & 0xfe00 == 0xfc00 // fc00::/7, unique local
                    || s[0] & 0xffc0 == 0xfe80 // fe80::/10, link local
                    || s[0] & 0xffc0 == 0xfec0 // fec0::/10, site local (deprecated)
                    || s[0] & 0xfe00 == 0x0200 // 0200::/7, overlay meshes
                    // 64:ff9b::/96 and 64:ff9b:1::/48, NAT64: an IPv4 address in disguise
                    || (s[0] == 0x64 && s[1] == 0xff9b && (s[2] == 1 || s[2..6] == [0, 0, 0, 0])))
            }
        },
    }
}

/// `true` for a host name that can be a push service's: a DNS name with a dot, not an address
/// literal and not a local name. Where it resolves to is checked when a message is sent.
fn named_host(host: &str) -> bool {
    host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && !host.ends_with(".localhost")
        && !host.ends_with(".local")
        && !host.ends_with(".internal")
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Subscription {
    pub endpoint: String,
    /// The user agent's public key, base64url (65 bytes).
    pub p256dh: String,
    /// The authentication secret, base64url (16 bytes).
    pub auth: String,
    /// Unix time it was stored.
    pub added: u64,
}

/// A browser's `PushSubscription` as JSON.
#[derive(Deserialize)]
struct Incoming {
    endpoint: String,
    keys: Option<IncomingKeys>,
}

#[derive(Deserialize)]
struct IncomingKeys {
    p256dh: String,
    auth: String,
}

/// Check a `PushSubscription` and make the stored form of it. `any_host` lifts the check of the
/// host (tests).
pub fn subscription_from(json: &[u8], any_host: bool, now: u64) -> Result<Subscription, String> {
    let i: Incoming = serde_json::from_slice(json).map_err(|e| format!("subscription: {e}"))?;
    let ep = parse_endpoint(&i.endpoint).ok_or("endpoint: not an https URL")?;
    if !any_host && !named_host(&ep.host) {
        return Err(format!("endpoint: {} is not a public host name", ep.host));
    }
    let keys = i.keys.ok_or("keys: missing")?;
    let (p256dh, auth) = (crypto::b64d(&keys.p256dh), crypto::b64d(&keys.auth));
    let (Some(p256dh), Some(auth)) = (p256dh, auth) else {
        return Err("keys: not base64url".into());
    };
    if !crypto::usable_keys(&p256dh, &auth) {
        return Err("keys: p256dh must be a P-256 point of 65 bytes, auth 16 bytes".into());
    }
    Ok(Subscription {
        endpoint: i.endpoint,
        p256dh: crypto::b64(&p256dh),
        auth: crypto::b64(&auth),
        added: now,
    })
}

#[derive(Serialize, Deserialize, Default)]
struct StoreFile {
    subscriptions: Vec<Subscription>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Added {
    New,
    /// The endpoint was known; its keys were replaced.
    Updated,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    Full,
    /// The file is there but could not be read or parsed at start: it is left alone.
    Unreadable,
    Io(String),
}

/// The subscriptions, in memory and in their file. Every change is written before it counts.
pub struct Store {
    path: std::path::PathBuf,
    subs: Vec<Subscription>,
    /// Why the file could not be used. Such a store holds nothing and takes no change, so the
    /// file (which may hold every subscription) is never written over.
    pub unreadable: Option<String>,
}

impl Store {
    /// Read the file. An absent one is an empty store. One that exists and cannot be read or
    /// parsed makes an unreadable store: the relay comes up, push has no subscriptions, and
    /// subscribing is refused until the file is repaired or removed and the relay restarted.
    pub fn open(path: &str) -> Store {
        let path = std::path::PathBuf::from(path);
        let (subs, unreadable) = match std::fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), None),
            Err(e) => (Vec::new(), Some(e.to_string())),
            Ok(raw) => match serde_json::from_slice::<StoreFile>(&raw) {
                Ok(f) => (f.subscriptions, None),
                Err(e) => (Vec::new(), Some(e.to_string())),
            },
        };
        Store {
            path,
            subs,
            unreadable,
        }
    }

    pub fn list(&self) -> Vec<Subscription> {
        self.subs.clone()
    }

    pub fn len(&self) -> usize {
        self.subs.len()
    }

    /// Write `subs` beside the file and rename it over it, so a reader or a crash sees the old
    /// or the new file, never a part. Mode 0600: an endpoint URL is a capability.
    fn write(&self, subs: &[Subscription]) -> Result<(), StoreError> {
        let io = |e: std::io::Error| StoreError::Io(format!("{}: {e}", self.path.display()));
        let json = serde_json::to_vec_pretty(&StoreFile {
            subscriptions: subs.to_vec(),
        })
        .map_err(|e| StoreError::Io(e.to_string()))?;
        let tmp = self.path.with_extension("tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(io)?;
        f.write_all(&json).map_err(io)?;
        f.sync_all().map_err(io)?;
        std::fs::rename(&tmp, &self.path).map_err(io)
    }

    /// Store a subscription; one with a known endpoint replaces the old entry.
    pub fn add(&mut self, s: Subscription) -> Result<Added, StoreError> {
        if self.unreadable.is_some() {
            return Err(StoreError::Unreadable);
        }
        let mut subs = self.subs.clone();
        let outcome = match subs.iter().position(|x| x.endpoint == s.endpoint) {
            Some(i) => {
                subs[i] = s;
                Added::Updated
            }
            None if subs.len() >= MAX_SUBSCRIPTIONS => return Err(StoreError::Full),
            None => {
                subs.push(s);
                Added::New
            }
        };
        self.write(&subs)?;
        self.subs = subs;
        Ok(outcome)
    }

    /// Remove the subscription of `endpoint`; `false` when there was none.
    pub fn remove(&mut self, endpoint: &str) -> Result<bool, StoreError> {
        if self.unreadable.is_some() {
            return Err(StoreError::Unreadable);
        }
        let subs: Vec<_> = self
            .subs
            .iter()
            .filter(|s| s.endpoint != endpoint)
            .cloned()
            .collect();
        if subs.len() == self.subs.len() {
            return Ok(false);
        }
        self.write(&subs)?;
        self.subs = subs;
        Ok(true)
    }
}

/// What a notification says; this JSON is the encrypted payload the service worker reads.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
    /// Notifications with the same tag replace each other on the phone.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    /// Opened by a tap: a path of the page (same origin), never another site.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
}

/// `true` for a path on the page's own origin: one leading slash (two would name another host),
/// no backslash (browsers read it as a slash) and nothing but visible ASCII.
fn page_path(url: &str) -> bool {
    url.starts_with('/')
        && !url.starts_with("//")
        && !url.contains('\\')
        && url.bytes().all(|b| b.is_ascii_graphic())
}

/// Parse and check a send request's body; the result is the payload to encrypt.
pub fn message_payload(body: &[u8]) -> Result<Vec<u8>, String> {
    if body.len() > MAX_MESSAGE {
        return Err(format!("message: at most {MAX_MESSAGE} bytes"));
    }
    let m: Message = serde_json::from_slice(body).map_err(|e| format!("message: {e}"))?;
    if m.title.trim().is_empty() {
        return Err("message: title is empty".into());
    }
    if !(m.url.is_empty() || page_path(&m.url)) {
        return Err("message: url must be a path of the page, starting with one /".into());
    }
    let payload = serde_json::to_vec(&m).map_err(|e| e.to_string())?;
    if payload.len() > MAX_MESSAGE {
        return Err(format!("message: at most {MAX_MESSAGE} bytes"));
    }
    Ok(payload)
}

/// The fixed message of `POST /push/test`.
fn test_payload() -> Vec<u8> {
    serde_json::to_vec(&Message {
        title: "Test alert".into(),
        body: "Web Push from the relay reaches this phone.".into(),
        tag: "test".into(),
        url: String::new(),
    })
    .unwrap_or_default()
}

/// One request to a push service (only to a public address, unless `any_address`): the status and, when it is neither success nor "gone", the
/// start of the answer's body (push services say there what they did not like).
fn post(
    ep: &Endpoint,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
    tls: &Arc<rustls::ClientConfig>,
    any_address: bool,
) -> Result<(u16, String), String> {
    let deadline = Instant::now() + timeout;
    let (sock, mut conn) = probe::open_where(&ep.host, ep.port, tls, deadline, |ip| {
        any_address || public_address(ip)
    })
    .map_err(|r| r.as_str().to_string())?;
    let mut io = Bounded {
        sock: &sock,
        deadline,
    };
    let mut s = rustls::Stream::new(&mut conn, &mut io);
    let host = ep.origin.strip_prefix("https://").unwrap_or(&ep.host);
    let mut head = format!("POST {} HTTP/1.1\r\nHost: {host}\r\n", ep.target);
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let err = |e: std::io::Error| {
        if probe::timed_out(&e) {
            "timeout".to_string()
        } else {
            e.to_string()
        }
    };
    s.write_all(head.as_bytes()).map_err(err)?;
    s.write_all(body).map_err(err)?;
    let mut got = Vec::with_capacity(512);
    let mut buf = [0u8; 1024];
    let mut status = None;
    // The status line is needed; of a refusal also the body, until the server closes.
    while got.len() < ANSWER_MAX {
        if status.is_none()
            && let Some(n) = got.iter().position(|b| *b == b'\n')
        {
            let code = probe::status_of(&got[..n]).ok_or("not an HTTP answer")?;
            if (200..300).contains(&code) || code == 404 || code == 410 {
                return Ok((code, String::new()));
            }
            status = Some(code);
        }
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if status.is_none() => return Err(err(e)),
            Err(_) => break,
        }
    }
    let status = status.ok_or("no answer")?;
    let text = String::from_utf8_lossy(&got);
    let said = text.split_once("\r\n\r\n").map_or("", |x| x.1);
    let said: String = said.chars().filter(|c| !c.is_control()).take(200).collect();
    Ok((status, said))
}

#[derive(Debug, PartialEq, Eq)]
enum Sent {
    Delivered,
    /// 404 or 410: the subscription no longer exists.
    Gone,
    Failed(String),
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Tally {
    pub sent: u64,
    pub failed: u64,
    pub removed: u64,
}

pub struct Service {
    vapid: Vapid,
    subject: String,
    pub store: Mutex<Store>,
    tls: Arc<rustls::ClientConfig>,
    /// Accept endpoints of any host and address (tests: the push service is on localhost).
    any_host: bool,
    allow_origins: Vec<String>,
    /// Send on threads of their own (always, outside the test of the fallback).
    threads: bool,
    c: Arc<Counters>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Service {
    /// The origin to name in `Access-Control-Allow-Origin` for a request from `origin`.
    pub fn cors<'a>(&self, origin: Option<&'a str>) -> Option<&'a str> {
        origin.filter(|o| self.allow_origins.iter().any(|a| a == o))
    }

    fn send_one(&self, sub: &Subscription, payload: &[u8]) -> Sent {
        let attempt = || -> Result<(u16, String), String> {
            let ep = parse_endpoint(&sub.endpoint).ok_or("endpoint")?;
            let (ua_public, auth) = (crypto::b64d(&sub.p256dh), crypto::b64d(&sub.auth));
            let body = crypto::encrypt(payload, &ua_public.ok_or("p256dh")?, &auth.ok_or("auth")?)?;
            let token = self
                .vapid
                .authorization(&ep.origin, &self.subject, now_s() + TOKEN_S)?;
            let headers = [
                ("Authorization", token.as_str()),
                ("Content-Encoding", "aes128gcm"),
                ("Content-Type", "application/octet-stream"),
                ("TTL", TTL),
                ("Urgency", "high"),
            ];
            post(&ep, &headers, &body, SEND_TIMEOUT, &self.tls, self.any_host)
        };
        match attempt() {
            Ok((200..=299, _)) => Sent::Delivered,
            Ok((404 | 410, _)) => Sent::Gone,
            Ok((status, said)) => Sent::Failed(format!("{status} {said}")),
            Err(e) => Sent::Failed(e),
        }
    }

    /// Send `payload` to every subscription, at most `MAX_IN_FLIGHT` at once, and drop the
    /// subscriptions a push service reports gone.
    pub fn deliver(&self, payload: &[u8]) -> Tally {
        let subs = lock(&self.store).list();
        let mut t = Tally::default();
        for chunk in subs.chunks(MAX_IN_FLIGHT) {
            let results: Vec<Sent> = std::thread::scope(|s| {
                let running: Vec<_> = chunk
                    .iter()
                    .map(|sub| {
                        if !self.threads {
                            return Err(std::io::Error::other("threads are off"));
                        }
                        std::thread::Builder::new()
                            .name("push-send".into())
                            .spawn_scoped(s, move || self.send_one(sub, payload))
                    })
                    .collect();
                running
                    .into_iter()
                    .zip(chunk)
                    .map(|(h, sub)| match h {
                        Ok(h) => h.join().unwrap_or(Sent::Failed("panic".into())),
                        // No thread to be had: counted, and sent from this one instead.
                        Err(_) => {
                            self.c.add("cmqt_flush_push_thread_errors_total", 1);
                            self.send_one(sub, payload)
                        }
                    })
                    .collect()
            });
            for (sub, r) in chunk.iter().zip(results) {
                // The endpoint URL is a capability: only its host goes into the log.
                let host = parse_endpoint(&sub.endpoint).map_or_else(String::new, |e| e.host);
                match r {
                    Sent::Delivered => t.sent += 1,
                    Sent::Gone => {
                        eprintln!("cmqt flush: push: subscription at {host} is gone; removed");
                        if let Err(e) = lock(&self.store).remove(&sub.endpoint) {
                            self.c.add("cmqt_flush_push_store_errors_total", 1);
                            eprintln!("cmqt flush: push: {e:?}");
                        }
                        t.removed += 1;
                    }
                    Sent::Failed(e) => {
                        eprintln!("cmqt flush: push to {host} failed: {e}");
                        t.failed += 1;
                    }
                }
            }
        }
        self.c.add("cmqt_flush_push_sent_total", t.sent);
        self.c.add("cmqt_flush_push_failed_total", t.failed);
        self.c.add("cmqt_flush_push_removed_total", t.removed);
        t
    }
}

/// The running feature: the service and the queue to its dispatcher.
pub struct Handle {
    pub svc: Arc<Service>,
    tx: SyncSender<Vec<u8>>,
    /// Per credential, when its last messages were accepted (at most `RATE_MAX` each). The keys
    /// are authenticated credentials only: as many as there are tokens, plus the screen login.
    recent: Mutex<HashMap<String, VecDeque<Instant>>>,
}

/// What `Handle::precheck` lets through: whether the request's body is to be read.
#[derive(Debug, PartialEq, Eq)]
pub enum Body {
    Read,
    Ignore,
}

impl Handle {
    fn new(svc: Service) -> (Handle, Receiver<Vec<u8>>) {
        let (tx, rx) = sync_channel(QUEUE);
        (
            Handle {
                svc: Arc::new(svc),
                tx,
                recent: Mutex::default(),
            },
            rx,
        )
    }

    /// Queue a payload for all subscriptions: 202; 429 beyond `RATE_MAX` messages of the
    /// credential `who` in `RATE_WINDOW`; 503 when the queue is full.
    fn queue(&self, payload: Vec<u8>, who: &str, now: Instant) -> (u16, String) {
        let n = lock(&self.svc.store).len();
        let mut all = lock(&self.recent);
        let recent = all.entry(who.to_string()).or_default();
        while recent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= RATE_WINDOW)
        {
            recent.pop_front();
        }
        if recent.len() >= RATE_MAX {
            self.svc.c.add("cmqt_flush_push_rate_limited_total", 1);
            return (
                429,
                r#"{"error":"too many messages in ten minutes"}"#.into(),
            );
        }
        if self.tx.try_send(payload).is_err() {
            self.svc.c.add("cmqt_flush_push_dropped_total", 1);
            return (503, r#"{"error":"too many messages waiting"}"#.into());
        }
        recent.push_back(now);
        self.svc.c.add("cmqt_flush_push_requests_total", 1);
        (
            202,
            serde_json::json!({"status": "queued", "subscriptions": n}).to_string(),
        )
    }

    /// What can be said about a request before any of its body is read: whether it is
    /// authorised, and whether the body it announces (`length`, its Content-Length) is wanted
    /// and small enough. `Err` is the answer to give without reading anything.
    pub fn precheck(
        method: &str,
        path: &str,
        screen: bool,
        device: bool,
        length: Option<usize>,
    ) -> Result<Body, (u16, String)> {
        let error = |code: u16, e: &str| Err((code, serde_json::json!({"error": e}).to_string()));
        let what = path.rsplit_once("/push/").map_or("", |x| x.1);
        let (authorised, body) = match (method, what) {
            ("GET", "vapid") => (true, Body::Ignore),
            ("POST" | "DELETE", "subscribe") => (screen, Body::Read),
            ("POST", "send") => (device, Body::Read),
            ("POST", "test") => (screen, Body::Ignore),
            (_, "vapid" | "subscribe" | "send" | "test") => return error(405, "method"),
            _ => return error(404, "not found"),
        };
        if !authorised {
            return error(401, "unauthorized");
        }
        if body == Body::Read {
            match length {
                None => return error(411, "Content-Length is required"),
                Some(n) if n > MAX_MESSAGE => return error(413, "too large"),
                Some(_) => {}
            }
        }
        Ok(body)
    }

    /// Answer a request to one of the push endpoints: status and JSON body. `screen` and `device`
    /// say whether the request carried the screen login or a device token (as one unnamed device).
    #[cfg(test)]
    pub fn request(
        &self,
        method: &str,
        path: &str,
        screen: bool,
        device: bool,
        body: &[u8],
    ) -> (u16, String) {
        self.request_at(
            Instant::now(),
            method,
            path,
            screen,
            device.then_some(""),
            body,
        )
    }

    /// `request` with the clock given and the device named: `device` is the name of the token
    /// the request carried, `None` without a valid one.
    pub fn request_at(
        &self,
        now: Instant,
        method: &str,
        path: &str,
        screen: bool,
        device: Option<&str>,
        body: &[u8],
    ) -> (u16, String) {
        let error = |code: u16, e: &str| (code, serde_json::json!({"error": e}).to_string());
        let unauthorized = || error(401, "unauthorized");
        let what = path.rsplit_once("/push/").map_or("", |x| x.1);
        let svc = &self.svc;
        match (method, what) {
            ("GET", "vapid") => (
                200,
                serde_json::json!({"publicKey": svc.vapid.public}).to_string(),
            ),
            ("POST", "subscribe") if !screen => unauthorized(),
            ("POST", "subscribe") => {
                let sub = match subscription_from(body, svc.any_host, now_s()) {
                    Ok(s) => s,
                    Err(e) => return error(400, &e),
                };
                let mut store = lock(&svc.store);
                match store.add(sub) {
                    Ok(a) => (
                        if a == Added::New { 201 } else { 200 },
                        serde_json::json!({"status": "subscribed", "subscriptions": store.len()})
                            .to_string(),
                    ),
                    Err(StoreError::Full) => error(
                        409,
                        &format!("{MAX_SUBSCRIPTIONS} subscriptions are stored; remove one first"),
                    ),
                    Err(e) => {
                        svc.c.add("cmqt_flush_push_store_errors_total", 1);
                        eprintln!("cmqt flush: push: subscription not stored: {e:?}");
                        error(500, "the subscription could not be stored")
                    }
                }
            }
            ("DELETE", "subscribe") if !screen => unauthorized(),
            ("DELETE", "subscribe") => {
                #[derive(Deserialize)]
                struct Which {
                    endpoint: String,
                }
                let Ok(w) = serde_json::from_slice::<Which>(body) else {
                    return error(400, "endpoint: missing");
                };
                match lock(&svc.store).remove(&w.endpoint) {
                    Ok(removed) => (200, serde_json::json!({"removed": removed}).to_string()),
                    Err(e) => {
                        svc.c.add("cmqt_flush_push_store_errors_total", 1);
                        eprintln!("cmqt flush: push: subscription not removed: {e:?}");
                        error(500, "the subscription could not be removed")
                    }
                }
            }
            ("POST", "send") => match (device, message_payload(body)) {
                (None, _) => unauthorized(),
                (Some(name), Ok(p)) => self.queue(p, &format!("device:{name}"), now),
                (Some(_), Err(e)) => error(400, &e),
            },
            ("POST", "test") if !screen => unauthorized(),
            ("POST", "test") => self.queue(test_payload(), "screen", now),
            (_, "vapid" | "subscribe" | "send" | "test") => error(405, "method"),
            _ => error(404, "not found"),
        }
    }
}

/// `true` for the paths `Handle::request` answers.
pub fn is_push_path(path: &str) -> bool {
    path.rsplit_once("/push/")
        .is_some_and(|x| matches!(x.1, "vapid" | "subscribe" | "send" | "test"))
}

/// Load the key and the subscriptions and start the dispatcher thread.
pub fn start(cfg: &Config, c: Arc<Counters>) -> Result<Handle, String> {
    let s = &cfg.subject;
    let subject_ok = s.bytes().all(|b| b.is_ascii_graphic())
        && (s.starts_with("https://")
            || s.strip_prefix("mailto:").is_some_and(|a| a.contains('@')));
    if !subject_ok {
        return Err(format!("webpush subject {s:?}: a mailto: or https: URL"));
    }
    if let Some(o) = cfg
        .allow_origins
        .iter()
        .find(|o| !o.starts_with("https://"))
    {
        return Err(format!("webpush allow_origins {o:?}: an https origin"));
    }
    let (handle, rx) = Handle::new(Service {
        vapid: Vapid::load(&cfg.vapid_private_key_file)?,
        subject: s.clone(),
        store: Mutex::new(Store::open(&cfg.subscriptions_file)),
        tls: probe::tls_config()?,
        any_host: false,
        allow_origins: cfg.allow_origins.clone(),
        threads: true,
        c,
    });
    let svc = handle.svc.clone();
    std::thread::Builder::new()
        .name("push".into())
        .spawn(move || {
            for payload in rx {
                // Whatever goes wrong with one message, the next one is still sent.
                let sent = std::panic::AssertUnwindSafe(|| svc.deliver(&payload));
                if std::panic::catch_unwind(sent).is_err() {
                    svc.c.add("cmqt_flush_push_failed_total", 1);
                }
            }
        })
        .map_err(|e| format!("push dispatcher thread: {e}"))?;
    let store = lock(&handle.svc.store);
    match &store.unreadable {
        Some(e) => {
            handle.svc.c.add("cmqt_flush_push_store_errors_total", 1);
            eprintln!(
                "cmqt flush: push: {} cannot be used ({e}); it is left as it is, there are no subscriptions and none can be added until it is repaired or removed",
                cfg.subscriptions_file
            );
        }
        None => eprintln!(
            "cmqt flush: push: {} subscriptions from {}",
            store.len(),
            cfg.subscriptions_file
        ),
    }
    drop(store);
    Ok(handle)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::probe::tests::{cert, identity, trusting};
    use crate::webpush_crypto::tests::{decrypt, ua_keys};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::TcpListener;

    /// A scratch directory of this test.
    pub(crate) fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cmqt-push-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A push service on localhost answering every request with `answer`; what it received
    /// (request head, body) comes back through the channel.
    fn push_service_at(answer: &'static str) -> (u16, Receiver<(String, Vec<u8>)>) {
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
                let (mut got, mut buf) = (Vec::new(), [0u8; 2048]);
                // The head, then as many bytes as Content-Length says.
                let (head, body) = loop {
                    if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&got[..i + 4]).into_owned();
                        let n: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        if got.len() >= i + 4 + n {
                            break (head, got[i + 4..i + 4 + n].to_vec());
                        }
                    }
                    match s.read(&mut buf) {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => break (String::new(), Vec::new()),
                    }
                };
                if head.is_empty() {
                    continue;
                }
                let _ = s.write_all(answer.as_bytes());
                s.conn.send_close_notify();
                let _ = s.flush();
                if tx.send((head, body)).is_err() {
                    return;
                }
            }
        });
        (port, rx)
    }

    /// A VAPID key for the test run (raw scalar).
    fn vapid() -> Vapid {
        Vapid::from_bytes(&ua_keys().0).unwrap()
    }

    pub(crate) fn service(file: &std::path::Path) -> (Handle, Receiver<Vec<u8>>, Arc<Counters>) {
        let c = Counters::new(crate::flush::COUNTERS);
        let (h, rx) = Handle::new(Service {
            vapid: vapid(),
            subject: "mailto:ops@example.org".into(),
            store: Mutex::new(Store::open(file.to_str().unwrap())),
            tls: trusting(),
            any_host: true,
            allow_origins: vec!["https://status.example.org".into()],
            threads: true,
            c: c.clone(),
        });
        (h, rx, c)
    }

    /// A browser's subscription for `endpoint` and the private key that reads its messages.
    fn subscription(endpoint: &str) -> (String, Vec<u8>, [u8; 16]) {
        let (private, public) = ua_keys();
        let auth = [9u8; 16];
        let json = serde_json::json!({
            "endpoint": endpoint,
            "expirationTime": null,
            "keys": {"p256dh": crypto::b64(&public), "auth": crypto::b64(&auth)}
        });
        (json.to_string(), private, auth)
    }

    fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
    }

    #[test]
    fn endpoints_are_https_urls_of_public_hosts() {
        let e = parse_endpoint("https://fcm.googleapis.com/fcm/send/abc:def-_?x=1").unwrap();
        assert_eq!(
            (
                e.host.as_str(),
                e.port,
                e.target.as_str(),
                e.origin.as_str()
            ),
            (
                "fcm.googleapis.com",
                443,
                "/fcm/send/abc:def-_?x=1",
                "https://fcm.googleapis.com"
            )
        );
        let e = parse_endpoint("https://Web.Push.Apple.com:8443").unwrap();
        assert_eq!(
            (
                e.host.as_str(),
                e.port,
                e.target.as_str(),
                e.origin.as_str()
            ),
            (
                "web.push.apple.com",
                8443,
                "/",
                "https://web.push.apple.com:8443"
            )
        );
        for bad in [
            "http://fcm.googleapis.com/x",
            "https:///x",
            "https://user@fcm.googleapis.com/x",
            "https://fcm.googleapis.com:0/x",
            "https://fcm.googleapis.com:99999/x",
            "https://fcm.googleapis.com/a b",
            "https://fcm.googleapis.com/a\r\nX: y",
            "https://fcm.googleapis.com/a#frag",
            "fcm.googleapis.com/x",
            "",
        ] {
            assert!(parse_endpoint(bad).is_none(), "{bad}");
        }
        // A push service is named, and public.
        for host in [
            "fcm.googleapis.com",
            "jmt17.google.com",
            "web.push.apple.com",
        ] {
            assert!(named_host(host), "{host}");
        }
        for host in [
            "localhost",
            "127.0.0.1",
            "10.0.0.5",
            "box.internal",
            "printer.local",
            "a.localhost",
        ] {
            assert!(!named_host(host), "{host}");
        }
        for ip in [
            "8.8.8.8",
            "17.57.144.10",
            "2a00:1450:4001:81b::200a",
            "::ffff:8.8.8.8",
        ] {
            assert!(public_address(&ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn every_non_public_range_is_refused() {
        // (range, an address inside it, the addresses just outside it that are public).
        for (range, inside, outside) in [
            ("0.0.0.0/8", "0.1.2.3", vec!["1.0.0.1"]),
            (
                "10.0.0.0/8",
                "10.255.0.1",
                vec!["9.255.255.255", "11.0.0.0"],
            ),
            (
                "100.64.0.0/10",
                "100.127.255.254",
                vec!["100.63.255.255", "100.128.0.0"],
            ),
            (
                "127.0.0.0/8",
                "127.8.8.8",
                vec!["126.255.255.255", "128.0.0.0"],
            ),
            (
                "169.254.0.0/16",
                "169.254.169.254",
                vec!["169.253.255.255", "169.255.0.0"],
            ),
            (
                "172.16.0.0/12",
                "172.31.255.255",
                vec!["172.15.255.255", "172.32.0.0"],
            ),
            (
                "192.0.0.0/24",
                "192.0.0.170",
                vec!["191.255.255.255", "192.0.1.0"],
            ),
            ("192.0.2.0/24", "192.0.2.9", vec!["192.0.3.0"]),
            (
                "192.168.0.0/16",
                "192.168.42.6",
                vec!["192.167.255.255", "192.169.0.0"],
            ),
            (
                "198.18.0.0/15",
                "198.19.255.255",
                vec!["198.17.255.255", "198.20.0.0"],
            ),
            (
                "198.51.100.0/24",
                "198.51.100.7",
                vec!["198.51.99.255", "198.51.101.0"],
            ),
            (
                "203.0.113.0/24",
                "203.0.113.7",
                vec!["203.0.112.255", "203.0.114.0"],
            ),
            ("224.0.0.0/4", "239.255.255.250", vec!["223.255.255.255"]),
            ("240.0.0.0/4", "240.0.0.1", vec![]),
            ("255.255.255.255", "255.255.255.255", vec![]),
            ("::", "::", vec![]),
            ("::1", "::1", vec![]),
            (
                "::ffff:0:0/96 of a private address",
                "::ffff:192.168.1.1",
                vec!["::ffff:8.8.8.8"],
            ),
            ("::ffff:0:0/96 of loopback", "::ffff:127.0.0.1", vec![]),
            (
                "64:ff9b::/96",
                "64:ff9b::c0a8:101",
                vec!["64:ff9a:ffff::1", "64:ff9b:0:1::1"],
            ),
            ("64:ff9b:1::/48", "64:ff9b:1:abcd::1", vec!["64:ff9b:2::1"]),
            ("200::/7", "201:1234::1", vec!["400::1"]),
            ("fc00::/7", "fd12:3456::1", vec!["fbff::1"]),
            ("fe80::/10", "febf::1", vec![]),
            ("fec0::/10", "feff::1", vec![]),
            ("ff00::/8", "ff02::1", vec![]),
        ] {
            assert!(
                !public_address(&inside.parse().unwrap()),
                "{range}: {inside}"
            );
            for ip in outside {
                assert!(public_address(&ip.parse().unwrap()), "beside {range}: {ip}");
            }
        }
    }

    #[test]
    fn a_subscription_is_checked_before_it_is_stored() {
        let (json, _, _) = subscription("https://fcm.googleapis.com/fcm/send/abc");
        let s = subscription_from(json.as_bytes(), false, 42).unwrap();
        assert_eq!(
            (s.endpoint.as_str(), s.added),
            ("https://fcm.googleapis.com/fcm/send/abc", 42)
        );
        assert_eq!(
            (
                crypto::b64d(&s.p256dh).unwrap().len(),
                crypto::b64d(&s.auth).unwrap().len()
            ),
            (65, 16)
        );
        // A local name or an address is refused, unless the check is lifted.
        for local in [
            "https://localhost:8443/abc",
            "https://127.0.0.1/abc",
            "https://srv.internal/abc",
        ] {
            let (other, _, _) = subscription(local);
            let e = subscription_from(other.as_bytes(), false, 0).unwrap_err();
            assert!(e.contains("public host"), "{e}");
            assert!(subscription_from(other.as_bytes(), true, 0).is_ok());
        }
        let with = |keys: serde_json::Value| {
            serde_json::json!({"endpoint": "https://fcm.googleapis.com/x", "keys": keys})
                .to_string()
        };
        let good: serde_json::Value = serde_json::from_str(&json).unwrap();
        let (p, a) = (good["keys"]["p256dh"].clone(), good["keys"]["auth"].clone());
        for bad in [
            r#"{"endpoint":"https://fcm.googleapis.com/x"}"#.to_string(),
            r#"{"keys":{"p256dh":"a","auth":"b"}}"#.to_string(),
            with(serde_json::json!({"p256dh": p, "auth": "AAAA"})),
            with(serde_json::json!({"p256dh": "AAAA", "auth": a})),
            with(serde_json::json!({"p256dh": "not base64 !", "auth": a})),
            with(serde_json::json!({"p256dh": crypto::b64(&[4u8; 65]), "auth": a})),
            "not json".to_string(),
        ] {
            assert!(
                subscription_from(bad.as_bytes(), false, 0).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_store_dedupes_caps_and_writes_whole_files() {
        let d = dir("store");
        let file = d.join("subscriptions.json");
        let sub = |n: usize| Subscription {
            endpoint: format!("https://fcm.googleapis.com/fcm/send/{n}"),
            p256dh: format!("key{n}"),
            auth: "auth".into(),
            added: n as u64,
        };
        let mut s = Store::open(file.to_str().unwrap());
        assert_eq!(s.len(), 0);
        assert_eq!(s.add(sub(1)), Ok(Added::New));
        assert_eq!(s.add(sub(2)), Ok(Added::New));
        // The same endpoint again replaces the entry (new keys after a re-subscribe).
        let again = Subscription {
            p256dh: "newer".into(),
            ..sub(1)
        };
        assert_eq!(s.add(again.clone()), Ok(Added::Updated));
        assert_eq!(s.list(), vec![again.clone(), sub(2)]);
        // The file is complete JSON, private, and no temporary file is left.
        let on_disk: StoreFile = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(on_disk.subscriptions, s.list());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        // A second process start reads the same.
        assert_eq!(Store::open(file.to_str().unwrap()).list(), s.list());
        // The cap.
        for n in 3..=MAX_SUBSCRIPTIONS {
            assert_eq!(s.add(sub(n)), Ok(Added::New));
        }
        assert_eq!(s.add(sub(99)), Err(StoreError::Full));
        assert_eq!(s.add(again), Ok(Added::Updated)); // a known one still updates
        assert_eq!(s.len(), MAX_SUBSCRIPTIONS);
        // Removal, and removal of something unknown.
        assert_eq!(s.remove(&sub(2).endpoint), Ok(true));
        assert_eq!(s.remove(&sub(2).endpoint), Ok(false));
        assert_eq!(
            Store::open(file.to_str().unwrap()).len(),
            MAX_SUBSCRIPTIONS - 1
        );
        // A change that cannot be written does not count: the directory is gone.
        std::fs::remove_dir_all(&d).unwrap();
        assert!(matches!(s.add(sub(99)), Err(StoreError::Io(_))));
        assert!(matches!(s.remove(&sub(3).endpoint), Err(StoreError::Io(_))));
        assert_eq!(s.len(), MAX_SUBSCRIPTIONS - 1);
    }

    #[test]
    fn an_unreadable_store_file_is_left_alone_and_takes_no_change() {
        let d = dir("unreadable");
        let file = d.join("subscriptions.json");
        // Absent: an empty store that can be written.
        assert!(Store::open(file.to_str().unwrap()).unreadable.is_none());
        // Present and not parseable (a half-written or hand-edited file).
        std::fs::write(&file, b"{ \"subscriptions\": [ {").unwrap();
        let (h, _rx, c) = service(&file);
        assert!(lock(&h.svc.store).unreadable.is_some());
        assert_eq!(lock(&h.svc.store).len(), 0);
        let (json, _, _) = subscription("https://localhost:1/s");
        let (code, body) = h.request("POST", "/push/subscribe", true, false, json.as_bytes());
        assert_eq!((code, body.contains("could not be stored")), (500, true));
        assert_eq!(
            h.request("DELETE", "/push/subscribe", true, false, json.as_bytes())
                .0,
            500
        );
        assert_eq!(c.get("cmqt_flush_push_store_errors_total"), 2);
        // Sending finds nobody, and nothing was written over.
        assert_eq!(h.svc.deliver(br#"{"title":"x"}"#), Tally::default());
        assert_eq!(std::fs::read(&file).unwrap(), b"{ \"subscriptions\": [ {");
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        // Present and not readable at all (a directory in its place).
        let other = d.join("as-directory.json");
        std::fs::create_dir(&other).unwrap();
        let mut s = Store::open(other.to_str().unwrap());
        assert!(s.unreadable.is_some());
        assert_eq!(s.remove("x"), Err(StoreError::Unreadable));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn without_a_thread_a_message_is_sent_from_the_dispatcher_itself() {
        let d = dir("nothread");
        let c = Counters::new(crate::flush::COUNTERS);
        let (h, _rx) = Handle::new(Service {
            vapid: vapid(),
            subject: "mailto:ops@example.org".into(),
            store: Mutex::new(Store::open(d.join("s.json").to_str().unwrap())),
            tls: trusting(),
            any_host: true,
            allow_origins: Vec::new(),
            threads: false,
            c: c.clone(),
        });
        let (port, received) = push_service_at("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
        for n in 0..3 {
            let (json, _, _) = subscription(&format!("https://localhost:{port}/s{n}"));
            assert_eq!(
                h.request("POST", "/push/subscribe", true, false, json.as_bytes())
                    .0,
                201
            );
        }
        assert_eq!(
            h.svc.deliver(br#"{"title":"x"}"#),
            Tally {
                sent: 3,
                failed: 0,
                removed: 0
            }
        );
        assert_eq!(c.get("cmqt_flush_push_thread_errors_total"), 3);
        assert_eq!(received.try_iter().count(), 3);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn who_may_ask_is_settled_before_any_body_is_read() {
        let check = |m: &str, p: &str, screen: bool, device: bool, len: Option<usize>| {
            Handle::precheck(m, p, screen, device, len).map_err(|e| e.0)
        };
        // Not authorised: refused whatever the body announces, also a huge or missing length.
        for len in [Some(0), Some(100), Some(1 << 30), None] {
            assert_eq!(check("POST", "/push/subscribe", false, true, len), Err(401));
            assert_eq!(
                check("DELETE", "/push/subscribe", false, true, len),
                Err(401)
            );
            assert_eq!(check("POST", "/push/send", true, false, len), Err(401));
            assert_eq!(check("POST", "/push/test", false, true, len), Err(401));
        }
        // Authorised: a body is read only where one is wanted, and only an announced small one.
        assert_eq!(
            check("POST", "/push/subscribe", true, false, Some(400)),
            Ok(Body::Read)
        );
        assert_eq!(
            check("DELETE", "/push/subscribe", true, false, Some(80)),
            Ok(Body::Read)
        );
        assert_eq!(
            check("POST", "/push/send", false, true, Some(MAX_MESSAGE)),
            Ok(Body::Read)
        );
        assert_eq!(
            check("POST", "/push/send", false, true, Some(MAX_MESSAGE + 1)),
            Err(413)
        );
        assert_eq!(
            check("POST", "/push/subscribe", true, false, Some(1 << 30)),
            Err(413)
        );
        assert_eq!(check("POST", "/push/send", false, true, None), Err(411));
        // No body is read for these, whatever is announced.
        for len in [Some(0), Some(1 << 30), None] {
            assert_eq!(
                check("GET", "/push/vapid", false, false, len),
                Ok(Body::Ignore)
            );
            assert_eq!(
                check("POST", "/push/test", true, false, len),
                Ok(Body::Ignore)
            );
        }
        assert_eq!(check("PUT", "/push/send", true, true, Some(1)), Err(405));
        assert_eq!(check("GET", "/push/other", true, true, Some(1)), Err(404));
    }

    #[test]
    fn at_most_thirty_messages_in_ten_minutes_per_credential() {
        let d = dir("rate");
        let (h, rx, c) = service(&d.join("s.json"));
        let t0 = Instant::now();
        let send = |who: &str, after: Duration| {
            let r = h.request_at(
                t0 + after,
                "POST",
                "/push/send",
                false,
                Some(who),
                br#"{"title":"x"}"#,
            );
            let _ = rx.try_recv(); // the dispatcher of this test: keep the queue empty
            r.0
        };
        let test = |after: Duration| {
            let r = h.request_at(t0 + after, "POST", "/push/test", true, None, b"");
            let _ = rx.try_recv();
            r.0
        };
        for i in 0..RATE_MAX {
            assert_eq!(
                send("noisy", Duration::from_secs(i as u64)),
                202,
                "message {i}"
            );
        }
        // The 31st of the same token is refused ...
        assert_eq!(send("noisy", Duration::from_secs(60)), 429);
        assert_eq!(c.get("cmqt_flush_push_rate_limited_total"), 1);
        // ... while another token and the screen login have their own thirty.
        for i in 0..RATE_MAX {
            assert_eq!(
                send("box", Duration::from_secs(60 + i as u64)),
                202,
                "box {i}"
            );
            assert_eq!(test(Duration::from_secs(60 + i as u64)), 202, "test {i}");
        }
        assert_eq!(send("box", Duration::from_secs(120)), 429);
        assert_eq!(test(Duration::from_secs(120)), 429);
        assert_eq!(c.get("cmqt_flush_push_rate_limited_total"), 3);
        assert_eq!(c.get("cmqt_flush_push_requests_total"), 3 * RATE_MAX as u64);
        // Ten minutes after its first one a token has room for one again, and only one.
        assert_eq!(send("noisy", RATE_WINDOW - Duration::from_secs(1)), 429);
        assert_eq!(send("noisy", RATE_WINDOW), 202);
        assert_eq!(send("noisy", RATE_WINDOW), 429);
        // A refused or an invalid message does not use up the budget.
        let late = t0 + RATE_WINDOW * 3;
        assert_eq!(
            h.request_at(late, "POST", "/push/send", false, Some("noisy"), b"{}")
                .0,
            400
        );
        assert_eq!(
            h.request_at(late, "POST", "/push/send", false, None, br#"{"title":"x"}"#)
                .0,
            401
        );
        for i in 0..RATE_MAX {
            assert_eq!(
                send("noisy", RATE_WINDOW * 3 + Duration::from_secs(i as u64)),
                202
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_message_is_signed_encrypted_and_sent_to_every_subscription() {
        let d = dir("send");
        let (h, _rx, c) = service(&d.join("subscriptions.json"));
        let (port, received) = push_service_at("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
        let endpoint = format!("https://localhost:{port}/push/v1/token-of-this-phone?x=1");
        let (json, ua_private, auth) = subscription(&endpoint);
        assert_eq!(
            h.request("POST", "/push/subscribe", true, false, json.as_bytes())
                .0,
            201
        );
        let payload =
            message_payload(br#"{"title":"Disk full","body":"srv: 97 %","tag":"disk","url":"/"}"#)
                .unwrap();
        assert_eq!(
            h.svc.deliver(&payload),
            Tally {
                sent: 1,
                failed: 0,
                removed: 0
            }
        );
        assert_eq!(c.get("cmqt_flush_push_sent_total"), 1);

        let (head, body) = received.recv().unwrap();
        assert!(
            head.starts_with("POST /push/v1/token-of-this-phone?x=1 HTTP/1.1\r\n"),
            "{head}"
        );
        assert_eq!(
            header(&head, "Host"),
            Some(format!("localhost:{port}").as_str())
        );
        assert_eq!(header(&head, "Content-Encoding"), Some("aes128gcm"));
        assert_eq!(
            header(&head, "Content-Type"),
            Some("application/octet-stream")
        );
        assert_eq!(header(&head, "TTL"), Some("86400"));
        assert_eq!(header(&head, "Urgency"), Some("high"));
        assert_eq!(
            header(&head, "Content-Length"),
            Some(body.len().to_string().as_str())
        );
        // Authorization: vapid t=<JWT signed by our key for this push service>, k=<our key>.
        let (t, k) = header(&head, "Authorization")
            .and_then(|v| v.strip_prefix("vapid t="))
            .and_then(|v| v.split_once(", k="))
            .unwrap();
        assert_eq!(k, h.svc.vapid.public);
        let parts: Vec<&str> = t.split('.').collect();
        let claims: serde_json::Value =
            serde_json::from_slice(&crypto::b64d(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["aud"], format!("https://localhost:{port}"));
        assert_eq!(claims["sub"], "mailto:ops@example.org");
        let exp = claims["exp"].as_u64().unwrap();
        assert!(exp > now_s() && exp <= now_s() + 24 * 3600);
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
            crypto::b64d(k).unwrap(),
        )
        .verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &crypto::b64d(parts[2]).unwrap(),
        )
        .unwrap();
        // Only the subscription's private key reads the body.
        assert_eq!(decrypt(&body, &ua_private, &auth).unwrap(), payload);
        assert!(!body.windows(9).any(|w| w == b"Disk full"));
        assert!(decrypt(&body, &ua_keys().0, &auth).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_gone_subscription_is_removed_and_a_refused_one_kept() {
        let d = dir("gone");
        let file = d.join("subscriptions.json");
        let (h, _rx, c) = service(&file);
        let (ok, _r1) = push_service_at("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
        let (gone, _r2) = push_service_at("HTTP/1.1 410 Gone\r\nContent-Length: 0\r\n\r\n");
        let (missing, _r3) = push_service_at("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        let (refused, _r4) = push_service_at(
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 24\r\n\r\n{\"reason\":\"BadJwtToken\"}",
        );
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        for port in [ok, gone, missing, refused, closed] {
            let (json, _, _) = subscription(&format!("https://localhost:{port}/s"));
            assert_eq!(
                h.request("POST", "/push/subscribe", true, false, json.as_bytes())
                    .0,
                201
            );
        }
        let t = h.svc.deliver(br#"{"title":"x"}"#);
        assert_eq!(
            t,
            Tally {
                sent: 1,
                failed: 2,
                removed: 2
            }
        );
        assert_eq!(c.get("cmqt_flush_push_removed_total"), 2);
        assert_eq!(c.get("cmqt_flush_push_failed_total"), 2);
        let left: Vec<String> = lock(&h.svc.store)
            .list()
            .into_iter()
            .map(|s| s.endpoint)
            .collect();
        assert_eq!(
            left,
            [ok, refused, closed].map(|p| format!("https://localhost:{p}/s"))
        );
        // The file agrees.
        assert_eq!(Store::open(file.to_str().unwrap()).len(), 3);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_refusal_carries_what_the_push_service_said() {
        let (port, _r) = push_service_at(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 22\r\n\r\n{\"reason\":\"BadTopic\"}\n",
        );
        let ep = parse_endpoint(&format!("https://localhost:{port}/s")).unwrap();
        let r = post(
            &ep,
            &[("TTL", "60")],
            b"body",
            Duration::from_secs(5),
            &trusting(),
            true,
        );
        assert_eq!(r, Ok((400, "{\"reason\":\"BadTopic\"}".to_string())));
        // Without the test's exemption a local address is never connected to.
        let r = post(&ep, &[], b"", Duration::from_secs(5), &trusting(), false);
        assert_eq!(r, Err("connect".to_string()));
        // An untrusted certificate: no request is sent.
        let r = post(
            &ep,
            &[],
            b"",
            Duration::from_secs(5),
            &probe::tls_config().unwrap(),
            true,
        );
        assert_eq!(r, Err("tls".to_string()));
    }

    #[test]
    fn requests_are_authorised_checked_and_queued() {
        let d = dir("requests");
        let (h, rx, c) = service(&d.join("subscriptions.json"));
        let status = |m: &str, p: &str, screen: bool, device: bool, b: &[u8]| {
            h.request(m, p, screen, device, b).0
        };
        // The public key is public.
        let (code, body) = h.request("GET", "/relay/push/vapid", false, false, b"");
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["publicKey"], h.svc.vapid.public);
        // Subscribing, unsubscribing and the test need the screen login; a device token is not it.
        let (json, _, _) = subscription("https://localhost:1/s");
        assert_eq!(
            status("POST", "/push/subscribe", false, true, json.as_bytes()),
            401
        );
        assert_eq!(
            status("DELETE", "/push/subscribe", false, true, json.as_bytes()),
            401
        );
        assert_eq!(status("POST", "/push/test", false, true, b""), 401);
        assert_eq!(status("POST", "/push/subscribe", true, false, b"{}"), 400);
        assert_eq!(
            status("POST", "/push/subscribe", true, false, json.as_bytes()),
            201
        );
        assert_eq!(
            status("POST", "/push/subscribe", true, false, json.as_bytes()),
            200
        );
        // Sending needs a device token; the screen login is not it.
        let msg = br#"{"title":"Disk full","body":"srv: 97 %"}"#;
        assert_eq!(status("POST", "/push/send", true, false, msg), 401);
        for bad in [
            &b"{}"[..],
            br#"{"title":" "}"#,
            br#"{"title":"x","url":"javascript:alert(1)"}"#,
            br#"{"title":"x","url":"http://plain.example"}"#,
            br#"{"title":"x","url":"https://other.example/x"}"#,
            br#"{"title":"x","url":"//other.example/x"}"#,
            br#"{"title":"x","url":"/\\other.example/x"}"#,
            br#"{"title":"x","url":"/a b"}"#,
            br#"{"title":"x","url":"srv"}"#,
            br#"{"title":"x","sound":"loud"}"#,
            b"not json",
        ] {
            assert_eq!(status("POST", "/push/send", false, true, bad), 400);
        }
        for good in [
            &br#"{"title":"x","url":"/"}"#[..],
            br#"{"title":"x","url":"/srv?tab=disk#top"}"#,
        ] {
            assert!(message_payload(good).is_ok());
        }
        let long = format!(r#"{{"title":"{}"}}"#, "x".repeat(MAX_MESSAGE));
        assert_eq!(
            status("POST", "/push/send", false, true, long.as_bytes()),
            400
        );
        assert!(rx.try_recv().is_err());
        let (code, body) = h.request("POST", "/push/send", false, true, msg);
        assert_eq!(code, 202);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["subscriptions"],
            1
        );
        let queued: Message = serde_json::from_slice(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(
            (
                queued.title.as_str(),
                queued.body.as_str(),
                queued.tag.as_str()
            ),
            ("Disk full", "srv: 97 %", "")
        );
        // The fixed test message.
        assert_eq!(status("POST", "/push/test", true, false, b""), 202);
        let test: Message = serde_json::from_slice(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(
            (test.title.as_str(), test.tag.as_str()),
            ("Test alert", "test")
        );
        assert_eq!(c.get("cmqt_flush_push_requests_total"), 2);
        // A full queue refuses instead of holding the request.
        for _ in 0..QUEUE {
            assert_eq!(status("POST", "/push/send", false, true, msg), 202);
        }
        assert_eq!(status("POST", "/push/send", false, true, msg), 503);
        assert_eq!(c.get("cmqt_flush_push_dropped_total"), 1);
        // Removal, methods and paths.
        assert_eq!(
            h.request("DELETE", "/push/subscribe", true, false, json.as_bytes())
                .1,
            r#"{"removed":true}"#
        );
        assert_eq!(
            h.request("DELETE", "/push/subscribe", true, false, json.as_bytes())
                .1,
            r#"{"removed":false}"#
        );
        assert_eq!(status("PUT", "/push/send", true, true, msg), 405);
        assert_eq!(status("POST", "/push/vapid", true, true, b""), 405);
        assert_eq!(status("GET", "/push/other", true, true, b""), 404);
        assert!(is_push_path("/push/send") && is_push_path("/relay/push/vapid"));
        assert!(
            !is_push_path("/push/")
                && !is_push_path("/v1/metrics")
                && !is_push_path("/push/send/x")
        );
        // CORS: only a listed origin is named.
        assert_eq!(
            h.svc.cors(Some("https://status.example.org")),
            Some("https://status.example.org")
        );
        assert_eq!(h.svc.cors(Some("https://evil.example")), None);
        assert_eq!(h.svc.cors(None), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
