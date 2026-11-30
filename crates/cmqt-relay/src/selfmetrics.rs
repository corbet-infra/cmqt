//! The relay's own counters as series: every `INTERVAL` each counter of `flush::COUNTERS` and the
//! governor's last measurements go into the metrics path with the tag `job="relay"`, so every
//! loss the relay counts can be queried on the box.

use crate::metrics::Counters;
use crate::probe::Emit;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub const INTERVAL: Duration = Duration::from_secs(60);

/// The governor's values; `None` is left out.
#[derive(Default, Debug, PartialEq)]
pub struct Gauges {
    pub delay_ms: Option<u64>,
    pub cpu_share: Option<f64>,
    pub rss_bytes: Option<u64>,
    pub cache_bytes: Option<u64>,
}

impl Gauges {
    pub fn read() -> Self {
        let get = |a: &std::sync::atomic::AtomicU64| {
            Some(a.load(Ordering::Relaxed)).filter(|v| *v != u64::MAX)
        };
        let cpu = get(&crate::govern::CPU_SHARE_MILLI);
        Gauges {
            // The delay is only meaningful once the governor has measured.
            delay_ms: cpu.and(get(&crate::govern::DELAY_MS)),
            cpu_share: cpu.map(|m| m as f64 / 1000.0),
            rss_bytes: get(&crate::govern::RSS_BYTES),
            cache_bytes: get(&crate::govern::CACHE_BYTES),
        }
    }
}

/// One line per counter (its existing name) and per available gauge.
pub fn lines(c: &Counters, g: &Gauges, ts: u64, out: &mut Vec<String>) {
    let mut tags = crate::influx::Tags::new();
    tags.insert("job".to_string(), "relay".to_string());
    c.each(|name, v| crate::influx::line(out, name, &tags, None, v as f64, ts));
    let gauges = [
        ("cmqt_flush_governor_delay_ms", g.delay_ms.map(|v| v as f64)),
        ("cmqt_flush_cpu_share", g.cpu_share),
        ("cmqt_flush_rss_bytes", g.rss_bytes.map(|v| v as f64)),
        ("cmqt_flush_cache_bytes", g.cache_bytes.map(|v| v as f64)),
    ];
    for (name, v) in gauges {
        if let Some(v) = v {
            crate::influx::line(out, name, &tags, None, v, ts);
        }
    }
}

pub fn spawn(emit: Emit, c: Arc<Counters>) -> Result<(), String> {
    std::thread::Builder::new()
        .name("self-metrics".into())
        .spawn(move || {
            let mut out = Vec::new();
            loop {
                std::thread::sleep(INTERVAL);
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos() as u64);
                out.clear();
                lines(&c, &Gauges::read(), ts, &mut out);
                emit(&out);
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_counter_and_the_available_gauges_become_lines() {
        let c = Counters::new(crate::flush::COUNTERS);
        c.add("cmqt_flush_datagrams_total", 7);
        c.add("cmqt_flush_log_queue_timeouts_total", 2);
        let g = Gauges {
            delay_ms: Some(40),
            cpu_share: Some(0.125),
            rss_bytes: Some(123_456_789),
            cache_bytes: None,
        };
        let mut out = Vec::new();
        lines(&c, &g, 9, &mut out);
        assert_eq!(out.len(), crate::flush::COUNTERS.len() + 3);
        for (name, _) in crate::flush::COUNTERS {
            let value = match *name {
                "cmqt_flush_datagrams_total" => 7,
                "cmqt_flush_log_queue_timeouts_total" => 2,
                _ => 0,
            };
            assert!(
                out.contains(&format!("{name},job=relay value={value} 9")),
                "{name}"
            );
        }
        assert_eq!(
            out[crate::flush::COUNTERS.len()..],
            [
                "cmqt_flush_governor_delay_ms,job=relay value=40 9",
                "cmqt_flush_cpu_share,job=relay value=0.125 9",
                "cmqt_flush_rss_bytes,job=relay value=123456789 9",
            ]
        );
        // Without the governor's measurements only the counters go out.
        out.clear();
        lines(&c, &Gauges::default(), 9, &mut out);
        assert_eq!(out.len(), crate::flush::COUNTERS.len());
        // All of it is a handful of datagrams, no line too long.
        let (packed, oversize) = crate::influx::pack_zstd(&out, crate::wire::MAX_PAYLOAD);
        assert!(packed.len() <= 3 && oversize == 0, "{}", packed.len());
    }
}
