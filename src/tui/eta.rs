//! Throughput EMA + ETA for the ticker.

use std::time::{Duration, Instant};

/// Samples closer together than this are folded into the next one so the
/// instantaneous rate is not dominated by timer jitter.
const MIN_SAMPLE: Duration = Duration::from_millis(250);
/// Weight of the newest rate sample in the exponential moving average.
const ALPHA: f64 = 0.2;

#[derive(Debug, Clone)]
pub struct EtaTracker {
    total: Option<u64>,
    done: u64,
    ema_bps: Option<f64>,
    last_at: Option<Instant>,
    last_done: u64,
}

impl EtaTracker {
    pub fn new(total: Option<u64>) -> Self {
        Self {
            total,
            done: 0,
            ema_bps: None,
            last_at: None,
            last_done: 0,
        }
    }

    /// Record absolute progress (`done` bytes) at `now`. Progress never
    /// moves backwards; the first call only anchors the clock.
    pub fn update(&mut self, done: u64, now: Instant) {
        let done = done.max(self.done);
        self.done = done;
        let Some(last_at) = self.last_at else {
            self.last_at = Some(now);
            self.last_done = done;
            return;
        };
        let dt = now.saturating_duration_since(last_at);
        if dt < MIN_SAMPLE {
            return;
        }
        let inst = (done - self.last_done) as f64 / dt.as_secs_f64();
        self.ema_bps = Some(match self.ema_bps {
            Some(prev) => prev * (1.0 - ALPHA) + inst * ALPHA,
            None => inst,
        });
        self.last_at = Some(now);
        self.last_done = done;
    }

    pub fn rate_bps(&self) -> Option<f64> {
        self.ema_bps.filter(|r| *r > 0.0)
    }

    /// Whole seconds remaining; `None` until a rate and a total are known.
    pub fn eta_secs(&self) -> Option<u64> {
        let total = self.total?;
        let rate = self.rate_bps()?;
        Some((total.saturating_sub(self.done) as f64 / rate).ceil() as u64)
    }
}

/// `mm:ss`, or `h:mm:ss` from one hour up.
pub fn format_eta(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs / 60) % 60, secs % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

/// Compact binary size: `12K`, `3.4M`, `1.2G`.
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 || v >= 10.0 {
        format!("{:.0}{}", v, UNITS[i])
    } else {
        format!("{:.1}{}", v, UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eta_from_steady_rate() {
        let t0 = Instant::now();
        let mut e = EtaTracker::new(Some(10_000));
        assert_eq!(e.eta_secs(), None);
        e.update(0, t0);
        e.update(1_000, t0 + Duration::from_secs(1));
        assert_eq!(e.rate_bps().map(|r| r.round() as u64), Some(1_000));
        assert_eq!(e.eta_secs(), Some(9));
    }

    #[test]
    fn eta_unknown_without_total_and_ignores_jitter() {
        let t0 = Instant::now();
        let mut e = EtaTracker::new(None);
        e.update(0, t0);
        e.update(500, t0 + Duration::from_millis(10)); // too soon: no sample
        assert_eq!(e.rate_bps(), None);
        e.update(1_000, t0 + Duration::from_secs(1));
        assert!(e.rate_bps().is_some());
        assert_eq!(e.eta_secs(), None);
    }

    #[test]
    fn ema_smooths_rate_changes() {
        let t0 = Instant::now();
        let mut e = EtaTracker::new(Some(1_000_000));
        e.update(0, t0);
        e.update(1_000, t0 + Duration::from_secs(1)); // 1000 B/s
        e.update(6_000, t0 + Duration::from_secs(2)); // inst 5000 B/s
        let r = e.rate_bps().unwrap();
        assert!(r > 1_000.0 && r < 5_000.0, "ema {r}");
    }

    #[test]
    fn formats() {
        assert_eq!(format_eta(0), "00:00");
        assert_eq!(format_eta(75), "01:15");
        assert_eq!(format_eta(3_725), "1:02:05");
        assert_eq!(format_size(512), "512B");
        assert_eq!(format_size(12 * 1024), "12K");
        assert_eq!(format_size(3 * 1024 * 1024 + 400 * 1024), "3.4M");
    }
}
