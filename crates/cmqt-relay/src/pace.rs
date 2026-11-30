//! Pacing of two lanes to one receiver: metrics first, logs with what is left.
//!
//! The metrics lane owns the token bucket of `rate_pps` and `burst` and uses it exactly as it did
//! alone. The log lane never takes a token out of that bucket. It is credited only with tokens the
//! full bucket could not hold (tokens no metrics datagram needed), and spends those under its own
//! `log_rate_pps`. So the state the metrics lane sees is the same with and without logs, and both
//! lanes together stay within `rate_pps` over time.

use crate::wire::Bucket;
use std::time::{Duration, Instant};

/// Spare tokens and log tokens that may pile up: the largest run of log datagrams sent at once.
pub const LOG_BURST: f64 = 5.0;

pub struct Pacer {
    metrics: Bucket,
    /// Tokens that overflowed the full metrics bucket, at most `LOG_BURST`.
    spare: f64,
    log_rate: f64,
    log_tokens: f64,
    log_last: Instant,
}

impl Pacer {
    pub fn new(rate_pps: f64, burst: f64, log_rate_pps: f64) -> Self {
        Pacer {
            metrics: Bucket::new(rate_pps, burst),
            spare: 0.0,
            log_rate: log_rate_pps.max(1.0),
            log_tokens: LOG_BURST,
            log_last: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        self.spare = (self.spare + self.metrics.refill(now)).min(LOG_BURST);
        let dt = now.saturating_duration_since(self.log_last).as_secs_f64();
        self.log_tokens = (self.log_tokens + dt * self.log_rate).min(LOG_BURST);
        self.log_last = self.log_last.max(now);
    }

    /// One metrics datagram: how long to wait before sending it (as `Bucket::take`).
    pub fn metrics(&mut self, now: Instant) -> Duration {
        self.refill(now);
        self.metrics.take_at(now)
    }

    /// One log datagram: zero means send it now (it is paid for); otherwise wait that long and
    /// ask again. Nothing is reserved while waiting.
    pub fn log(&mut self, now: Instant) -> Duration {
        self.refill(now);
        if self.spare >= 1.0 && self.log_tokens >= 1.0 {
            self.spare -= 1.0;
            self.log_tokens -= 1.0;
            return Duration::ZERO;
        }
        // Spare tokens come only once the metrics bucket is full again.
        let for_spare = if self.spare >= 1.0 {
            0.0
        } else {
            (self.metrics.missing() + 1.0 - self.spare) / self.metrics.rate()
        };
        let for_log = (1.0 - self.log_tokens).max(0.0) / self.log_rate;
        Duration::from_secs_f64(for_spare.max(for_log)).max(Duration::from_millis(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Metrics arrivals (ms offsets) through a lone bucket and through a pacer whose log lane asks
    /// every millisecond for as much as it can get: the waits of every metrics datagram.
    fn run(arrivals: &[u64], end_ms: u64, with_logs: bool) -> (Vec<Duration>, u64) {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut p = Pacer::new(200.0, 20.0, 100.0);
        // Same start as the lone bucket of the old drain.
        p.metrics = Bucket::new(200.0, 20.0);
        p.metrics.refill(t0);
        p.log_last = t0;
        let (mut waits, mut logs, mut i) = (Vec::new(), 0u64, 0);
        for ms in 0..end_ms {
            while i < arrivals.len() && arrivals[i] == ms {
                waits.push(p.metrics(at(ms)));
                i += 1;
            }
            while with_logs && p.log(at(ms)).is_zero() {
                logs += 1;
            }
        }
        (waits, logs)
    }

    #[test]
    fn a_log_flood_does_not_change_any_metrics_wait() {
        // Quiet phase, a burst of 60 at once (beyond the bucket), steady 50 per second, a second burst.
        let mut arrivals: Vec<u64> = (0..10).map(|i| i * 37).collect();
        arrivals.extend(std::iter::repeat_n(500, 60));
        arrivals.extend((0..100).map(|i| 1000 + i * 20));
        arrivals.extend(std::iter::repeat_n(3200, 45));
        let (alone, _) = run(&arrivals, 5000, false);
        let (flooded, logs) = run(&arrivals, 5000, true);
        assert_eq!(alone.len(), flooded.len());
        assert!(
            alone.iter().any(|w| !w.is_zero()),
            "the bursts must be paced"
        );
        for (i, (a, b)) in alone.iter().zip(&flooded).enumerate() {
            // The same arithmetic in more refill steps: equal up to float rounding.
            assert!(
                a.abs_diff(*b) < Duration::from_nanos(100),
                "datagram {i}: {a:?} vs {b:?}"
            );
        }
        assert!(logs > 100, "logs do flow in the quiet time: {logs}");
        // Own cap: 100 per second for 5 s, plus the burst.
        assert!(logs <= 500 + LOG_BURST as u64, "{logs}");
        // Total budget: what the bucket hands out in 5 s (its start filling and the spare included).
        let total = arrivals.len() as u64 + logs;
        assert!(total <= 5 * 200 + 20 + LOG_BURST as u64, "{total}");
    }

    #[test]
    fn logs_get_nothing_while_metrics_use_the_whole_rate() {
        // 300 per second offered against a rate of 200: the bucket never fills up again.
        let arrivals: Vec<u64> = (0..1500).map(|i| i * 10 / 3).collect();
        let (_, logs) = run(&arrivals, 5000, true);
        assert_eq!(logs, 0);
    }

    #[test]
    fn logs_are_capped_by_their_own_rate_and_wait_is_sane() {
        let t0 = Instant::now();
        let mut p = Pacer::new(200.0, 20.0, 10.0);
        p.metrics.refill(t0);
        p.log_last = t0;
        let mut sent = 0;
        for ms in 0..2000 {
            if p.log(t0 + Duration::from_millis(ms)).is_zero() {
                sent += 1;
            }
        }
        assert!((20..=20 + LOG_BURST as u64).contains(&sent), "{sent}");
        let w = p.log(t0 + Duration::from_millis(2000));
        assert!(
            w >= Duration::from_millis(1) && w <= Duration::from_millis(100),
            "{w:?}"
        );
    }
}
