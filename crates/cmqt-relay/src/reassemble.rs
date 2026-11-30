//! Receiver side of log fragments (`wire::VERSION_LOG_FRAGMENT`): collect the fragments of a batch
//! per (sender prefix, batch id) and hand out the batch's zstd frame once all are there.
//!
//! Bounded: at most `MAX_BATCHES` incomplete batches and `MAX_HELD` bytes of held fragments; the
//! oldest incomplete batch gives way; these bounds are the protection. A batch incomplete for
//! `TIMEOUT` is dropped as well. The clock is a parameter, so nothing here sleeps or reads the time.

use crate::wire::{self, Fragment};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const MAX_BATCHES: usize = 256;
pub const MAX_HELD: usize = 2 << 20;
/// Long, because the sender paces log fragments behind metrics: during a metrics backlog, or with
/// a low `log_rate_pps`, the fragments of one batch legitimately arrive far apart.
pub const TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, PartialEq, Eq)]
pub enum Pushed {
    /// Stored; the batch is not complete yet.
    Pending,
    /// The last missing fragment: the batch's whole zstd frame.
    Complete(Vec<u8>),
    /// This index of this batch is already held.
    Duplicate,
    /// Not a fragment (`wire::parse_fragment`), or its `count` differs from the batch's.
    Malformed,
    /// It does not fit the bounds even alone; its batch is dropped.
    Refused,
}

struct Batch {
    prefix: u32,
    id: u32,
    /// One slot per fragment; an empty slot is a missing fragment (a fragment has data).
    parts: Vec<Vec<u8>>,
    got: usize,
    /// What this batch holds: fragment data plus the slots.
    bytes: usize,
    first: Instant,
}

#[derive(Default)]
pub struct Reassembler {
    /// Oldest first.
    batches: VecDeque<Batch>,
    held: usize,
}

impl Reassembler {
    /// Drop the batches whose first fragment is `TIMEOUT` old; returns how many.
    pub fn expire(&mut self, now: Instant) -> u64 {
        let mut n = 0;
        while self
            .batches
            .front()
            .is_some_and(|b| now.saturating_duration_since(b.first) >= TIMEOUT)
        {
            self.drop_oldest();
            n += 1;
        }
        n
    }

    fn drop_oldest(&mut self) {
        if let Some(b) = self.batches.pop_front() {
            self.held -= b.bytes;
        }
    }

    /// Take one fragment plaintext of sender `prefix`. The second value is the number of
    /// incomplete batches dropped to stay within the bounds, a `Refused` fragment's own included.
    pub fn push(&mut self, prefix: u32, payload: &[u8], now: Instant) -> (Pushed, u64) {
        let Some(Fragment {
            batch_id,
            index,
            count,
            data,
        }) = wire::parse_fragment(payload)
        else {
            return (Pushed::Malformed, 0);
        };
        if count == 1 {
            return (Pushed::Complete(data.to_vec()), 0);
        }
        let (index, count) = (usize::from(index), usize::from(count));
        let mut dropped = 0;
        let mut at = self
            .batches
            .iter()
            .position(|b| b.prefix == prefix && b.id == batch_id);
        if let Some(i) = at {
            let b = &self.batches[i];
            if b.parts.len() != count {
                return (Pushed::Malformed, 0);
            }
            if !b.parts[index].is_empty() {
                return (Pushed::Duplicate, 0);
            }
        }
        let slots = count * std::mem::size_of::<Vec<u8>>();
        let need = data.len() + if at.is_none() { slots } else { 0 };
        if need > MAX_HELD {
            return (Pushed::Refused, 1);
        }
        // Make room: the oldest incomplete batches go first, this fragment's own batch included.
        while self.held + need > MAX_HELD || (at.is_none() && self.batches.len() >= MAX_BATCHES) {
            self.drop_oldest();
            dropped += 1;
            at = match at {
                Some(0) => return (Pushed::Refused, dropped),
                Some(i) => Some(i - 1),
                None => None,
            };
        }
        let i = at.unwrap_or_else(|| {
            self.batches.push_back(Batch {
                prefix,
                id: batch_id,
                parts: vec![Vec::new(); count],
                got: 0,
                bytes: slots,
                first: now,
            });
            self.held += slots;
            self.batches.len() - 1
        });
        let b = &mut self.batches[i];
        b.parts[index] = data.to_vec();
        b.got += 1;
        b.bytes += data.len();
        self.held += data.len();
        if b.got < count {
            return (Pushed::Pending, dropped);
        }
        let Some(b) = self.batches.remove(i) else {
            return (Pushed::Pending, dropped);
        };
        self.held -= b.bytes;
        (Pushed::Complete(b.parts.concat()), dropped)
    }

    #[cfg(test)]
    pub fn held(&self) -> (usize, usize) {
        (self.batches.len(), self.held)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{FRAGMENT_DATA_MAX, MAX_FRAGMENTS};

    /// The fragment plaintexts of `frame`, as the sender cuts them.
    fn cut(batch_id: u32, frame: &[u8]) -> Vec<Vec<u8>> {
        let (count, pieces) = wire::fragments(frame).unwrap();
        pieces.map(|(i, d)| plain(batch_id, i, count, d)).collect()
    }

    fn plain(batch_id: u32, index: u16, count: u16, data: &[u8]) -> Vec<u8> {
        let mut p = batch_id.to_be_bytes().to_vec();
        p.extend_from_slice(&index.to_be_bytes());
        p.extend_from_slice(&count.to_be_bytes());
        p.extend_from_slice(data);
        p
    }

    fn frame(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn one_fragment_completes_at_once() {
        let mut r = Reassembler::default();
        let f = frame(700);
        let parts = cut(1, &f);
        assert_eq!(parts.len(), 1);
        assert_eq!(
            r.push(9, &parts[0], Instant::now()),
            (Pushed::Complete(f), 0)
        );
        assert_eq!(r.held(), (0, 0));
    }

    #[test]
    fn many_fragments_in_order_reordered_and_duplicated() {
        let now = Instant::now();
        let f = frame(10 * FRAGMENT_DATA_MAX + 17);
        let parts = cut(7, &f);
        assert_eq!(parts.len(), 11);
        // In order.
        let mut r = Reassembler::default();
        for p in &parts[..10] {
            assert_eq!(r.push(1, p, now), (Pushed::Pending, 0));
        }
        assert_eq!(r.push(1, &parts[10], now), (Pushed::Complete(f.clone()), 0));
        assert_eq!(r.held(), (0, 0));
        // Reordered, with duplicates on the way.
        let order = [10, 3, 0, 9, 1, 8, 2, 7, 4, 6];
        for (n, i) in order.iter().enumerate() {
            assert_eq!(r.push(1, &parts[*i], now), (Pushed::Pending, 0));
            if n % 3 == 0 {
                assert_eq!(r.push(1, &parts[*i], now), (Pushed::Duplicate, 0));
            }
        }
        assert_eq!(r.push(1, &parts[5], now), (Pushed::Complete(f), 0));
        assert_eq!(r.held(), (0, 0));
    }

    #[test]
    fn batches_of_two_senders_and_ids_do_not_mix() {
        let now = Instant::now();
        let (a, b, c) = (frame(3000), frame(2500), frame(2800));
        let (pa, pb, pc) = (cut(5, &a), cut(5, &b), cut(6, &c));
        let mut r = Reassembler::default();
        let mut done = Vec::new();
        for i in 0..3 {
            for (prefix, p) in [(1, &pa), (2, &pb), (1, &pc)] {
                if let (Pushed::Complete(f), _) = r.push(prefix, &p[i], now) {
                    done.push(f);
                }
            }
        }
        assert_eq!(done, vec![a, b, c]);
    }

    #[test]
    fn a_batch_with_a_missing_fragment_is_dropped_after_the_timeout() {
        let t0 = Instant::now();
        let parts = cut(3, &frame(4 * FRAGMENT_DATA_MAX));
        let mut r = Reassembler::default();
        for i in [0, 1, 3] {
            assert_eq!(r.push(1, &parts[i], t0), (Pushed::Pending, 0));
        }
        assert_eq!(r.expire(t0 + TIMEOUT - Duration::from_millis(1)), 0);
        assert_eq!(r.held().0, 1);
        assert_eq!(r.expire(t0 + TIMEOUT), 1);
        assert_eq!(r.held(), (0, 0));
        // The straggler starts a batch of its own, which ages out as well.
        assert_eq!(r.push(1, &parts[2], t0 + TIMEOUT), (Pushed::Pending, 0));
        assert_eq!(r.expire(t0 + TIMEOUT * 2), 1);
        assert_eq!(r.held(), (0, 0));
    }

    #[test]
    fn malformed_fragments_are_refused() {
        let now = Instant::now();
        let mut r = Reassembler::default();
        for p in [
            vec![0u8; 8],                                // no data
            plain(1, 0, 0, b"x"),                        // count 0
            plain(1, 2, 2, b"x"),                        // index beyond count
            plain(1, 0, MAX_FRAGMENTS as u16 + 1, b"x"), // count above the cap
        ] {
            assert_eq!(r.push(1, &p, now), (Pushed::Malformed, 0));
        }
        assert_eq!(r.push(1, &plain(1, 0, 3, b"x"), now), (Pushed::Pending, 0));
        // The same batch with another count.
        assert_eq!(
            r.push(1, &plain(1, 1, 4, b"x"), now),
            (Pushed::Malformed, 0)
        );
        assert_eq!(r.held().0, 1);
    }

    #[test]
    fn the_number_of_incomplete_batches_is_bounded() {
        let now = Instant::now();
        let mut r = Reassembler::default();
        let mut dropped = 0;
        for id in 0..MAX_BATCHES as u32 + 10 {
            let (p, d) = r.push(1, &plain(id, 0, 2, b"first half"), now);
            assert_eq!(p, Pushed::Pending);
            dropped += d;
        }
        assert_eq!(dropped, 10);
        assert_eq!(r.held().0, MAX_BATCHES);
        // The oldest ten are gone: their second half starts anew (and evicts one more each).
        assert_eq!(
            r.push(1, &plain(0, 1, 2, b"second"), now),
            (Pushed::Pending, 1)
        );
        // A kept one completes.
        let (p, d) = r.push(1, &plain(100, 1, 2, b" and second"), now);
        assert_eq!(
            (p, d),
            (Pushed::Complete(b"first half and second".to_vec()), 0)
        );
    }

    #[test]
    fn the_held_bytes_are_bounded() {
        let now = Instant::now();
        let mut r = Reassembler::default();
        let data = vec![7u8; FRAGMENT_DATA_MAX];
        let mut dropped = 0;
        // Every batch holds 60 of its 61 fragments (about 65 KiB): 2 MiB fit 31 of them.
        for id in 0..40u32 {
            for i in 0..60u16 {
                let (p, d) = r.push(1, &plain(id, i, 61, &data), now);
                assert_eq!(p, Pushed::Pending);
                dropped += d;
                assert!(r.held().1 <= MAX_HELD);
            }
        }
        assert!(dropped >= 8, "{dropped}");
        let (n, held) = r.held();
        assert_eq!(n as u64, 40 - dropped);
        assert!(held > MAX_HELD - 70_000 && held <= MAX_HELD, "{held}");
        // The newest batch survived and completes.
        let (p, _) = r.push(1, &plain(39, 60, 61, &data), now);
        assert!(matches!(p, Pushed::Complete(f) if f.len() == 61 * FRAGMENT_DATA_MAX));
    }

    #[test]
    fn a_refused_fragment_counts_its_batch_once() {
        let now = Instant::now();
        let mut r = Reassembler::default();
        let data = vec![7u8; FRAGMENT_DATA_MAX];
        // Batch 0 is the oldest; 31 younger ones nearly fill the 2 MiB.
        assert_eq!(
            r.push(1, &plain(0, 0, 61, &data), now),
            (Pushed::Pending, 0)
        );
        for id in 1..=31u32 {
            for i in 0..60u16 {
                assert_eq!(
                    r.push(1, &plain(id, i, 61, &data), now),
                    (Pushed::Pending, 0)
                );
            }
        }
        // Batch 0 grows until it does not fit: the oldest batch gives way, and that is itself.
        let mut i = 1;
        let last = loop {
            let p = r.push(1, &plain(0, i, 61, &data), now);
            if p != (Pushed::Pending, 0) {
                break p;
            }
            i += 1;
        };
        assert_eq!(last, (Pushed::Refused, 1));
        assert!(i > 1 && i < 60, "{i}");
        assert_eq!(r.held().0, 31);
        assert!(r.held().1 <= MAX_HELD);
    }
}
