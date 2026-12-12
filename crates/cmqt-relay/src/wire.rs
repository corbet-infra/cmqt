//! Sealed datagram format (see `docs/relay-datagram.md`; version 1 below), key loading,
//! replay window and sequence gap accounting.
//!
//! ```text
//! offset  size  field
//! 0       1     version (1)
//! 1       4     sender prefix, random per process start (big endian)
//! 5       8     sequence number, starts at 0 per prefix (big endian)
//! 13      n+16  ChaCha20-Poly1305 ciphertext and tag
//! nonce = prefix || sequence (12 bytes), AAD = the 13 header bytes
//! plaintext = InfluxDB line protocol, newline terminated lines
//! ```

use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;

/// Version 1: the plaintext is line protocol. Version 2: the plaintext is one zstd frame of line
/// protocol (every datagram compressed on its own, none depends on another).
///
/// Version 3 (retired, receive only): as version 2, but the frame is compressed with a dictionary
/// (id 3) that is NOT part of this source tree. A receiver opens it only when the dictionary file is
/// given at run time (`set_legacy_dict`); nothing sends it any more.
///
/// Version 5: as version 2, but the frame is compressed with the trained dictionary `dict/relay-v5.zdict`
/// (dictionary id 5), shipped inside both `cmqt flush` and `cmqt unseal`. The receiver must understand
/// version 5 before the relay sends it. (Version 4 is the log fragment below.)
pub const VERSION: u8 = 1;
pub const VERSION_ZSTD: u8 = 2;
pub const VERSION_DICT_LEGACY: u8 = 3;
pub const VERSION_DICT: u8 = 5;
/// Version 4: one fragment of a log batch. The plaintext is `batch_id` (u32), `index` (u16),
/// `count` (u16), all big endian, then the fragment's bytes of the batch's zstd frame (level 3, no
/// dictionary). `open` does not accept it; `open_fragment` does.
pub const VERSION_LOG_FRAGMENT: u8 = 4;
/// Bytes of `batch_id`, `index` and `count` before the fragment's data.
pub const FRAGMENT_HEADER: usize = 8;
/// Most fragments one batch may have: a 64 KiB batch needs at most 61, the rest is margin.
pub const MAX_FRAGMENTS: usize = 256;
static DICT: &[u8] = include_bytes!("../dict/relay-v5.zdict");
/// Id of the retired dictionary of version 3 (the zstd header of the file given to `set_legacy_dict` must carry it).
const LEGACY_DICT_ID: u32 = 3;
/// Largest legacy dictionary file accepted.
const LEGACY_DICT_MAX: usize = 1 << 20;
static LEGACY_DICT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
const LEVEL: i32 = 3;

thread_local! {
    static COMPRESSOR: std::cell::RefCell<Option<zstd::bulk::Compressor<'static>>> = const { std::cell::RefCell::new(None) };
    static DECOMPRESSOR: std::cell::RefCell<Option<zstd::bulk::Decompressor<'static>>> = const { std::cell::RefCell::new(None) };
    static LEGACY_DECOMPRESSOR: std::cell::RefCell<Option<zstd::bulk::Decompressor<'static>>> = const { std::cell::RefCell::new(None) };
}

static FORMAT_DICT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Datagram format the flusher sends: 2 (plain zstd frames) or 5 (dictionary). The receiver must
/// understand 5 before the flusher is switched to it. 3 is retired: its dictionary is not in this tree.
pub fn set_format(v: u8) -> Result<(), String> {
    match v {
        VERSION_ZSTD | VERSION_DICT => {
            FORMAT_DICT.store(v == VERSION_DICT, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        VERSION_DICT_LEGACY => Err(
            "datagram_format 3 is retired (its dictionary is no longer shipped): use 5, or 2 for plain zstd".into(),
        ),
        _ => Err(format!("datagram_format {v}: expected 2 or 5")),
    }
}

/// One independent zstd frame of `raw` in the configured format (5: with the dictionary); the
/// context is reused per thread.
pub fn compress(raw: &[u8]) -> Vec<u8> {
    if !FORMAT_DICT.load(std::sync::atomic::Ordering::Relaxed) {
        return zstd::bulk::compress(raw, LEVEL).unwrap_or_default();
    }
    compress_dict(raw)
}

fn compress_dict(raw: &[u8]) -> Vec<u8> {
    COMPRESSOR.with(|c| {
        let mut c = c.borrow_mut();
        if c.is_none() {
            *c = zstd::bulk::Compressor::with_dictionary(LEVEL, DICT).ok();
        }
        c.as_mut()
            .and_then(|c| c.compress(raw).ok())
            .unwrap_or_default()
    })
}

/// Inverse of `compress` for format 5, at most `max` bytes out.
pub fn decompress(frame: &[u8], max: usize) -> Result<Vec<u8>, ()> {
    DECOMPRESSOR.with(|d| {
        let mut d = d.borrow_mut();
        if d.is_none() {
            *d = zstd::bulk::Decompressor::with_dictionary(DICT).ok();
        }
        d.as_mut().ok_or(())?.decompress(frame, max).map_err(|_| ())
    })
}
/// Make a receiver understand the retired version 3 with the dictionary in `path`, read at run time.
/// The file must be a zstd dictionary with id 3 (the one version 3 senders used). Without this call a
/// version 3 datagram is refused.
pub fn set_legacy_dict(path: &str) -> Result<(), String> {
    let d = std::fs::read(path).map_err(|e| format!("legacy dictionary {path}: {e}"))?;
    if d.len() < 8 || d.len() > LEGACY_DICT_MAX || d[..4] != 0xEC30_A437u32.to_le_bytes() {
        return Err(format!("legacy dictionary {path}: not a zstd dictionary"));
    }
    let id = u32::from_le_bytes(d[4..8].try_into().unwrap());
    if id != LEGACY_DICT_ID {
        return Err(format!(
            "legacy dictionary {path}: id {id}, expected {LEGACY_DICT_ID}"
        ));
    }
    zstd::bulk::Decompressor::with_dictionary(&d)
        .map_err(|e| format!("legacy dictionary {path}: {e}"))?;
    LEGACY_DICT
        .set(d)
        .map_err(|_| "legacy dictionary set twice".to_string())
}

/// Inverse of the version 3 compression, at most `max` bytes out; `Err` when no legacy dictionary is set.
fn decompress_legacy(frame: &[u8], max: usize) -> Result<Vec<u8>, ()> {
    LEGACY_DECOMPRESSOR.with(|d| {
        let mut d = d.borrow_mut();
        if d.is_none() {
            let dict = LEGACY_DICT.get().ok_or(())?;
            *d = zstd::bulk::Decompressor::with_dictionary(dict).ok();
        }
        d.as_mut().ok_or(())?.decompress(frame, max).map_err(|_| ())
    })
}
/// Largest decompressed payload `open` accepts (a datagram is below 1.3 KB; this bounds a bomb).
pub const MAX_DECOMPRESSED: usize = 256 * 1024;
pub const HEADER: usize = 13;
pub const TAG: usize = 16;
/// Largest plaintext the flusher packs (well below the IPv6 minimum MTU of 1280).
pub const MAX_PAYLOAD: usize = 1100;
/// Largest piece of a batch's frame one fragment carries.
pub const FRAGMENT_DATA_MAX: usize = MAX_PAYLOAD - FRAGMENT_HEADER;

/// Key file: 32 raw bytes, or 64 hex characters (trailing newline allowed).
/// Group and other permission bits make the file unusable (except a systemd credential, 0440 under /run/credentials/).
pub fn load_key(path: &str) -> Result<ChaCha20Poly1305, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("key file {path}: {e}"))?;
    let mode = meta.permissions().mode() & 0o777;
    // systemd credentials (LoadCredential=) are root-owned 0440 inside a 0700 per-service directory.
    let credential = path.starts_with("/run/credentials/") && mode == 0o440;
    if mode & 0o177 != 0 && !credential {
        return Err(format!(
            "key file {path} has mode {mode:o}; it must be 0600 (no group/other access)"
        ));
    }
    let raw = std::fs::read(path).map_err(|e| format!("key file {path}: {e}"))?;
    let key: Vec<u8> = if raw.len() == 32 {
        raw
    } else {
        let t = String::from_utf8_lossy(&raw);
        let t = t.trim();
        if t.len() != 64 || !t.is_ascii() {
            return Err(format!(
                "key file {path}: expected 32 raw bytes or 64 hex characters"
            ));
        }
        (0..32)
            .map(|i| {
                u8::from_str_radix(&t[2 * i..2 * i + 2], 16)
                    .map_err(|_| format!("key file {path}: bad hex"))
            })
            .collect::<Result<_, _>>()?
    };
    ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())
}

pub struct Sealer {
    aead: ChaCha20Poly1305,
    prefix: u32,
    seq: u64,
}

impl Sealer {
    pub fn new(aead: ChaCha20Poly1305) -> Self {
        Self::with_prefix(aead, rand::random::<u32>())
    }
    pub fn with_prefix(aead: ChaCha20Poly1305, prefix: u32) -> Self {
        Sealer {
            aead,
            prefix,
            seq: 0,
        }
    }
    /// A second sealer with the same key and ANOTHER prefix, counting from 0: a stream of its own
    /// for the receiver's replay window, and no nonce in common with this one.
    pub fn sibling(&self) -> Sealer {
        let mut prefix = rand::random::<u32>();
        while prefix == self.prefix {
            prefix = rand::random::<u32>();
        }
        Self::with_prefix(self.aead.clone(), prefix)
    }
    pub fn seal(&mut self, payload: &[u8]) -> Vec<u8> {
        self.seal_version(VERSION, payload)
    }
    /// Seal an already compressed payload as version 2.
    pub fn seal_zstd(&mut self, compressed: &[u8]) -> Vec<u8> {
        let v = if FORMAT_DICT.load(std::sync::atomic::Ordering::Relaxed) {
            VERSION_DICT
        } else {
            VERSION_ZSTD
        };
        self.seal_version(v, compressed)
    }
    /// Seal fragment `index` of the `count` fragments of batch `batch_id` as version 4; `data` is
    /// at most `FRAGMENT_DATA_MAX` bytes of the batch's frame.
    pub fn seal_fragment(&mut self, batch_id: u32, index: u16, count: u16, data: &[u8]) -> Vec<u8> {
        debug_assert!(data.len() <= FRAGMENT_DATA_MAX && index < count);
        let mut p = Vec::with_capacity(FRAGMENT_HEADER + data.len());
        p.extend_from_slice(&batch_id.to_be_bytes());
        p.extend_from_slice(&index.to_be_bytes());
        p.extend_from_slice(&count.to_be_bytes());
        p.extend_from_slice(data);
        self.seal_version(VERSION_LOG_FRAGMENT, &p)
    }
    fn seal_version(&mut self, version: u8, payload: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; HEADER];
        hdr[0] = version;
        hdr[1..5].copy_from_slice(&self.prefix.to_be_bytes());
        hdr[5..13].copy_from_slice(&self.seq.to_be_bytes());
        self.seq += 1;
        let ct = self
            .aead
            .encrypt(
                &nonce(&hdr),
                Payload {
                    msg: payload,
                    aad: &hdr,
                },
            )
            .expect("chacha20poly1305 encrypt cannot fail for small input");
        let mut out = Vec::with_capacity(HEADER + ct.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&ct);
        out
    }
}

fn nonce(hdr: &[u8]) -> chacha20poly1305::Nonce {
    let mut n = [0u8; 12];
    n.copy_from_slice(&hdr[1..13]);
    n.into()
}

#[derive(Debug, PartialEq, Eq)]
pub enum OpenError {
    Short,
    Version(u8),
    Auth,
    /// Authenticated, but the zstd frame is bad or too large, or it is a version 3 frame and no legacy
    /// dictionary was given.
    Decompress,
}

pub struct Opened {
    pub prefix: u32,
    pub seq: u64,
    pub payload: Vec<u8>,
}

pub fn open(aead: &ChaCha20Poly1305, d: &[u8]) -> Result<Opened, OpenError> {
    if d.len() < HEADER + TAG {
        return Err(OpenError::Short);
    }
    if d[0] != VERSION
        && d[0] != VERSION_ZSTD
        && d[0] != VERSION_DICT
        && d[0] != VERSION_DICT_LEGACY
    {
        return Err(OpenError::Version(d[0]));
    }
    let mut payload = decrypt(aead, d)?;
    if d[0] == VERSION_DICT {
        payload = decompress(&payload, MAX_DECOMPRESSED).map_err(|_| OpenError::Decompress)?;
    } else if d[0] == VERSION_DICT_LEGACY {
        payload =
            decompress_legacy(&payload, MAX_DECOMPRESSED).map_err(|_| OpenError::Decompress)?;
    } else if d[0] == VERSION_ZSTD {
        payload = zstd::bulk::decompress(&payload, MAX_DECOMPRESSED)
            .map_err(|_| OpenError::Decompress)?;
    }
    Ok(Opened {
        prefix: u32::from_be_bytes(d[1..5].try_into().unwrap()),
        seq: u64::from_be_bytes(d[5..13].try_into().unwrap()),
        payload,
    })
}

fn decrypt(aead: &ChaCha20Poly1305, d: &[u8]) -> Result<Vec<u8>, OpenError> {
    aead.decrypt(
        &nonce(&d[..HEADER]),
        Payload {
            msg: &d[HEADER..],
            aad: &d[..HEADER],
        },
    )
    .map_err(|_| OpenError::Auth)
}

/// Open a version 4 datagram; the payload is the fragment plaintext (see `parse_fragment`).
pub fn open_fragment(aead: &ChaCha20Poly1305, d: &[u8]) -> Result<Opened, OpenError> {
    if d.len() < HEADER + TAG {
        return Err(OpenError::Short);
    }
    if d[0] != VERSION_LOG_FRAGMENT {
        return Err(OpenError::Version(d[0]));
    }
    Ok(Opened {
        prefix: u32::from_be_bytes(d[1..5].try_into().unwrap()),
        seq: u64::from_be_bytes(d[5..13].try_into().unwrap()),
        payload: decrypt(aead, d)?,
    })
}

/// The number of fragments of a batch frame and its pieces with their index. `None`: the frame is
/// empty or needs more than `MAX_FRAGMENTS`.
pub fn fragments(frame: &[u8]) -> Option<(u16, impl Iterator<Item = (u16, &[u8])>)> {
    let count = frame.len().div_ceil(FRAGMENT_DATA_MAX);
    if count == 0 || count > MAX_FRAGMENTS {
        return None;
    }
    let pieces = frame
        .chunks(FRAGMENT_DATA_MAX)
        .zip(0u16..)
        .map(|(d, i)| (i, d));
    Some((count as u16, pieces))
}

pub struct Fragment<'a> {
    pub batch_id: u32,
    pub index: u16,
    pub count: u16,
    pub data: &'a [u8],
}

/// The fields of a fragment plaintext. `None`: no data, `count` of 0 or above `MAX_FRAGMENTS`, or
/// `index` not below `count`.
pub fn parse_fragment(p: &[u8]) -> Option<Fragment<'_>> {
    if p.len() <= FRAGMENT_HEADER {
        return None;
    }
    let f = Fragment {
        batch_id: u32::from_be_bytes(p[0..4].try_into().ok()?),
        index: u16::from_be_bytes(p[4..6].try_into().ok()?),
        count: u16::from_be_bytes(p[6..8].try_into().ok()?),
        data: &p[FRAGMENT_HEADER..],
    };
    (f.count != 0 && usize::from(f.count) <= MAX_FRAGMENTS && f.index < f.count).then_some(f)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Accepted; `lost` datagrams were skipped by the sequence jump.
    New { lost: u64 },
    /// Accepted out of order; it was counted as lost before, take one back.
    Late,
    /// Already seen, or older than the window: reject.
    Replay,
}

struct Window {
    prefix: u32,
    highest: u64,
    /// Bit i set: sequence `highest - i` was seen.
    seen: u128,
}

/// Replay window of 128 sequence numbers per sender prefix; the 8 most
/// recent prefixes are kept (a sender restart makes a new prefix).
#[derive(Default)]
pub struct Replay {
    windows: VecDeque<Window>,
}

const MAX_PREFIXES: usize = 8;

impl Replay {
    /// Call only for datagrams that authenticated.
    pub fn check(&mut self, prefix: u32, seq: u64) -> Verdict {
        let Some(w) = self.windows.iter_mut().find(|w| w.prefix == prefix) else {
            if self.windows.len() == MAX_PREFIXES {
                self.windows.pop_front();
            }
            self.windows.push_back(Window {
                prefix,
                highest: seq,
                seen: 1,
            });
            return Verdict::New { lost: 0 };
        };
        if seq > w.highest {
            let shift = seq - w.highest;
            w.seen = if shift >= 128 {
                1
            } else {
                (w.seen << shift) | 1
            };
            w.highest = seq;
            Verdict::New { lost: shift - 1 }
        } else {
            let d = w.highest - seq;
            if d >= 128 || w.seen & (1u128 << d) != 0 {
                Verdict::Replay
            } else {
                w.seen |= 1u128 << d;
                Verdict::Late
            }
        }
    }
}

/// Paced sending: a token bucket of datagrams.
pub struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: std::time::Instant,
}

impl Bucket {
    pub fn new(rate_per_s: f64, burst: f64) -> Self {
        Bucket {
            rate: rate_per_s.max(1.0),
            burst: burst.max(1.0),
            tokens: burst.max(1.0),
            last: std::time::Instant::now(),
        }
    }
    /// Take one token; returns how long to wait before sending.
    pub fn take(&mut self) -> std::time::Duration {
        self.take_at(std::time::Instant::now())
    }
    pub fn rate(&self) -> f64 {
        self.rate
    }
    /// Tokens missing to a full bucket, as of the last refill.
    pub fn missing(&self) -> f64 {
        self.burst - self.tokens
    }
    /// Refill up to `now`; returns the tokens that did not fit (the bucket was full: nobody needed them).
    pub fn refill(&mut self, now: std::time::Instant) -> f64 {
        let raw = self.tokens + now.saturating_duration_since(self.last).as_secs_f64() * self.rate;
        self.tokens = raw.min(self.burst);
        self.last = self.last.max(now);
        (raw - self.burst).max(0.0)
    }
    /// `take` with the clock given.
    pub fn take_at(&mut self, now: std::time::Instant) -> std::time::Duration {
        self.refill(now);
        self.tokens -= 1.0;
        if self.tokens >= 0.0 {
            std::time::Duration::ZERO
        } else {
            std::time::Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aead() -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new_from_slice(&[7u8; 32]).unwrap()
    }

    #[test]
    fn roundtrip_and_header() {
        let mut s = Sealer::with_prefix(aead(), 0xdead_beef);
        let d0 = s.seal(b"a value=1\n");
        let d1 = s.seal(b"b value=2\n");
        assert_eq!(d0[0], VERSION);
        assert_eq!(d0.len(), HEADER + 10 + TAG);
        let o = open(&aead(), &d1).unwrap();
        assert_eq!(
            (o.prefix, o.seq, o.payload.as_slice()),
            (0xdead_beef, 1, &b"b value=2\n"[..])
        );
        assert_eq!(open(&aead(), &d0).unwrap().seq, 0);
    }

    #[test]
    fn tamper_wrong_key_version_short() {
        let mut s = Sealer::with_prefix(aead(), 1);
        let d = s.seal(b"x value=1\n");
        for i in [1usize, 7, 14, d.len() - 1] {
            let mut t = d.clone();
            t[i] ^= 1;
            assert_eq!(open(&aead(), &t).err(), Some(OpenError::Auth), "byte {i}");
        }
        let other = ChaCha20Poly1305::new_from_slice(&[8u8; 32]).unwrap();
        assert_eq!(open(&other, &d).err(), Some(OpenError::Auth));
        let mut v = d.clone();
        v[0] = 4;
        assert_eq!(open(&aead(), &v).err(), Some(OpenError::Version(4)));
        assert_eq!(open(&aead(), &d[..20]).err(), Some(OpenError::Short));
    }

    #[test]
    fn nonces_differ_per_datagram_and_prefix() {
        let mut a = Sealer::with_prefix(aead(), 1);
        let mut b = Sealer::with_prefix(aead(), 2);
        let n: Vec<_> = [a.seal(b"p"), a.seal(b"p"), b.seal(b"p"), b.seal(b"p")]
            .iter()
            .map(|d| d[1..13].to_vec())
            .collect();
        for i in 0..4 {
            for j in i + 1..4 {
                assert_ne!(n[i], n[j]);
            }
        }
    }

    #[test]
    fn replay_gaps_and_late() {
        let mut r = Replay::default();
        assert_eq!(r.check(1, 0), Verdict::New { lost: 0 });
        assert_eq!(r.check(1, 1), Verdict::New { lost: 0 });
        assert_eq!(r.check(1, 1), Verdict::Replay);
        assert_eq!(r.check(1, 5), Verdict::New { lost: 3 });
        assert_eq!(r.check(1, 3), Verdict::Late);
        assert_eq!(r.check(1, 3), Verdict::Replay);
        assert_eq!(r.check(1, 300), Verdict::New { lost: 294 });
        assert_eq!(r.check(1, 5), Verdict::Replay); // fell out of the window
        // a restarted sender has a new prefix and starts at 0 without a gap
        assert_eq!(r.check(2, 0), Verdict::New { lost: 0 });
        assert_eq!(r.check(1, 301), Verdict::New { lost: 0 });
    }

    #[test]
    fn prefixes_are_bounded() {
        let mut r = Replay::default();
        for p in 0..100 {
            r.check(p, 0);
        }
        assert_eq!(r.windows.len(), MAX_PREFIXES);
        assert_eq!(r.check(0, 0), Verdict::New { lost: 0 }); // evicted, treated as new
    }

    #[test]
    fn bucket_paces() {
        let mut b = Bucket::new(100.0, 2.0);
        assert!(b.take().is_zero());
        assert!(b.take().is_zero());
        let w = b.take();
        assert!(
            w > std::time::Duration::from_millis(5) && w <= std::time::Duration::from_millis(11),
            "{w:?}"
        );
    }

    #[test]
    fn key_file_mode_enforced() {
        let dir = std::env::temp_dir().join(format!("cmqt-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("k");
        std::fs::write(&p, "00".repeat(32)).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_key(p.to_str().unwrap()).unwrap_err().contains("0600"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_key(p.to_str().unwrap()).is_ok());
        std::fs::write(&p, [1u8; 32]).unwrap();
        assert!(load_key(p.to_str().unwrap()).is_ok());
        std::fs::write(&p, "short").unwrap();
        assert!(load_key(p.to_str().unwrap()).is_err());
        std::fs::remove_file(&p).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn fragment_datagram_layout_and_limits() {
        let mut s = Sealer::with_prefix(aead(), 5);
        let frame: Vec<u8> = (0..2 * FRAGMENT_DATA_MAX + 1).map(|i| i as u8).collect();
        let (count, pieces) = fragments(&frame).unwrap();
        assert_eq!(count, 3);
        let sealed: Vec<_> = pieces
            .map(|(i, d)| s.seal_fragment(0x0102_0304, i, count, d))
            .collect();
        // The largest fragment fills a datagram exactly as the largest metrics payload does.
        assert_eq!(sealed[0].len(), HEADER + MAX_PAYLOAD + TAG);
        assert_eq!(sealed[2].len(), HEADER + FRAGMENT_HEADER + 1 + TAG);
        assert_eq!(sealed[1][0], VERSION_LOG_FRAGMENT);
        // `open` keeps refusing the version; `open_fragment` takes only this one.
        assert_eq!(
            open(&aead(), &sealed[1]).err(),
            Some(OpenError::Version(VERSION_LOG_FRAGMENT))
        );
        let metrics = s.seal(b"m value=1\n");
        assert_eq!(
            open_fragment(&aead(), &metrics).err(),
            Some(OpenError::Version(VERSION))
        );
        let o = open_fragment(&aead(), &sealed[1]).unwrap();
        assert_eq!((o.prefix, o.seq), (5, 1));
        assert_eq!(&o.payload[..8], &[1, 2, 3, 4, 0, 1, 0, 3]);
        let f = parse_fragment(&o.payload).unwrap();
        assert_eq!((f.batch_id, f.index, f.count), (0x0102_0304, 1, 3));
        assert_eq!(f.data, &frame[FRAGMENT_DATA_MAX..2 * FRAGMENT_DATA_MAX]);
        let mut t = sealed[1].clone();
        t[30] ^= 1;
        assert_eq!(open_fragment(&aead(), &t).err(), Some(OpenError::Auth));
        assert!(fragments(&[]).is_none());
        assert!(fragments(&vec![0; MAX_FRAGMENTS * FRAGMENT_DATA_MAX]).is_some());
        assert!(fragments(&vec![0; MAX_FRAGMENTS * FRAGMENT_DATA_MAX + 1]).is_none());
    }

    #[test]
    fn a_sibling_sealer_has_another_prefix_and_its_own_sequence() {
        let mut a = Sealer::with_prefix(aead(), 1);
        a.seal(b"x");
        let mut b = a.sibling();
        let (da, db) = (a.seal(b"x"), b.seal(b"x"));
        assert_ne!(da[1..5], db[1..5]);
        assert_eq!(open(&aead(), &da).unwrap().seq, 1);
        assert_eq!(open(&aead(), &db).unwrap().seq, 0);
    }

    #[test]
    fn version_2_and_5_both_open() {
        let mut s = Sealer::new(aead());
        let line = b"cpu,host=a value=1 1\n".repeat(20);
        let v5 = s.seal_version(VERSION_DICT, &compress_dict(&line));
        let v2 = s.seal_version(VERSION_ZSTD, &zstd::bulk::compress(&line, 3).unwrap());
        assert_eq!(v5[0], 5);
        assert_eq!(open(&aead(), &v5).unwrap().payload, line);
        assert_eq!(open(&aead(), &v2).unwrap().payload, line);
    }

    #[test]
    fn the_shipped_dictionary_is_the_neutral_one() {
        // zstd dictionary header: magic, then the id
        assert_eq!(DICT[..4], 0xEC30_A437u32.to_le_bytes());
        assert_eq!(u32::from_le_bytes(DICT[4..8].try_into().unwrap()), 5);
    }

    #[test]
    fn format_3_is_not_sendable_any_more() {
        assert!(set_format(3).unwrap_err().contains("retired"));
        assert!(set_format(4).is_err());
    }

    /// A stand-in for the retired dictionary: trained on throwaway text, its id set to 3. The real one
    /// is not in this tree; it is given to a receiver at run time.
    fn stand_in_legacy_dict() -> Vec<u8> {
        let samples: Vec<Vec<u8>> = (0..4000)
            .map(|i| {
                format!(
                    "legacy_metric_{},zone=example-{},instance=192.0.2.{}:9100 value={} 1767225600000000000\n",
                    i % 17,
                    i % 5,
                    i % 200,
                    i * 7
                )
                .repeat(3)
                .into_bytes()
            })
            .collect();
        let mut d = zstd::dict::from_samples(&samples, 4096).unwrap();
        d[4..8].copy_from_slice(&LEGACY_DICT_ID.to_le_bytes());
        d
    }

    #[test]
    fn version_3_opens_only_with_a_legacy_dictionary_given_at_run_time() {
        let dict = stand_in_legacy_dict();
        let line =
            b"legacy_metric_1,zone=example-1,instance=192.0.2.9:9100 value=7 1767225600000000000\n"
                .repeat(8);
        let frame = zstd::bulk::Compressor::with_dictionary(3, &dict)
            .unwrap()
            .compress(&line)
            .unwrap();
        let mut s = Sealer::new(aead());
        let v3 = s.seal_version(VERSION_DICT_LEGACY, &frame);
        // no dictionary yet: authenticated, but refused
        assert_eq!(open(&aead(), &v3).err(), Some(OpenError::Decompress));
        // a file that is not a dictionary, or has another id, is refused at start
        let dir = std::env::temp_dir().join(format!("cmqt-legacy-dict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let junk = dir.join("junk");
        std::fs::write(&junk, b"not a dictionary at all").unwrap();
        assert!(
            set_legacy_dict(junk.to_str().unwrap())
                .unwrap_err()
                .contains("not a zstd dictionary")
        );
        let mut other = dict.clone();
        other[4..8].copy_from_slice(&9u32.to_le_bytes());
        let wrong = dir.join("wrong");
        std::fs::write(&wrong, &other).unwrap();
        assert!(
            set_legacy_dict(wrong.to_str().unwrap())
                .unwrap_err()
                .contains("id 9")
        );
        assert!(set_legacy_dict(dir.join("missing").to_str().unwrap()).is_err());
        // the right file opens it
        let good = dir.join("legacy.zdict");
        std::fs::write(&good, &dict).unwrap();
        set_legacy_dict(good.to_str().unwrap()).unwrap();
        assert_eq!(open(&aead(), &v3).unwrap().payload, line);
        // and a version 5 frame is still the new dictionary's
        let v5 = s.seal_version(VERSION_DICT, &compress_dict(&line));
        assert_eq!(open(&aead(), &v5).unwrap().payload, line);
        std::fs::remove_file(&junk).unwrap();
        std::fs::remove_file(&wrong).unwrap();
        std::fs::remove_file(&good).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}
