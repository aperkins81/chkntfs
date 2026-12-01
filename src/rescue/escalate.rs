//! Mid-run adaptive I/O escalation for dying drives (v0.17).
//!
//! Tracks recent error density during imaging; when the rate worsens,
//! tightens AdaptiveOptions once (lower timeout, higher skip).

use crate::recover::AdaptiveOptions;

/// Sliding-window error-rate tracker.
#[derive(Debug, Clone)]
pub struct ErrorWindow {
    /// Recent samples: true = error/bad, false = ok.
    samples: Vec<bool>,
    capacity: usize,
    escalated: bool,
}

impl ErrorWindow {
    pub fn new(capacity: usize) -> Self {
        Self {
            samples: Vec::with_capacity(capacity),
            capacity: capacity.max(4),
            escalated: false,
        }
    }

    pub fn record(&mut self, is_error: bool) {
        if self.samples.len() == self.capacity {
            self.samples.remove(0);
        }
        self.samples.push(is_error);
    }

    #[allow(dead_code)] // used by tests + future mid-pass imaging hooks
    pub fn error_rate(&self) -> f64 {
        if self.samples.is_empty() {
            return 0.0;
        }
        let bad = self.samples.iter().filter(|&&e| e).count();
        bad as f64 / self.samples.len() as f64
    }

    #[allow(dead_code)] // used by tests + summary reporting
    pub fn escalated(&self) -> bool {
        self.escalated
    }

    /// If the recent half is meaningfully worse than the older half and we
    /// have not escalated yet, mark escalated and return tightened options.
    pub fn maybe_escalate(&mut self, current: &AdaptiveOptions) -> Option<AdaptiveOptions> {
        if self.escalated || self.samples.len() < self.capacity {
            return None;
        }
        let mid = self.samples.len() / 2;
        let old = &self.samples[..mid];
        let new = &self.samples[mid..];
        let old_rate = old.iter().filter(|&&e| e).count() as f64 / old.len() as f64;
        let new_rate = new.iter().filter(|&&e| e).count() as f64 / new.len() as f64;
        // Escalate when the recent window is at least 2× worse and ≥25% errors.
        if new_rate >= 0.25 && new_rate >= old_rate * 2.0 {
            self.escalated = true;
            Some(tighten(current))
        } else {
            None
        }
    }
}

/// Tighten adaptive tunables one step for a worsening drive.
pub fn tighten(opts: &AdaptiveOptions) -> AdaptiveOptions {
    AdaptiveOptions {
        io_timeout_ms: opts.io_timeout_ms.saturating_div(2).max(500),
        max_retries: opts.max_retries,
        skip_after: opts.skip_after.saturating_add(2).max(2),
        skip_bytes: opts.skip_bytes.saturating_mul(2).max(64 * 1024),
        min_read: opts.min_read,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalate_when_recent_errors_worsen() {
        let mut w = ErrorWindow::new(8);
        let base = AdaptiveOptions::with_overrides(Some(4000), Some(2), Some(65536));
        // First half clean.
        for _ in 0..4 {
            w.record(false);
        }
        // Second half mostly errors.
        for _ in 0..4 {
            w.record(true);
        }
        let next = w.maybe_escalate(&base).expect("should escalate");
        assert!(w.escalated());
        assert!(next.io_timeout_ms < base.io_timeout_ms);
        assert!(next.skip_after > base.skip_after);
        assert!(next.skip_bytes > base.skip_bytes);
        // Only once.
        assert!(w.maybe_escalate(&next).is_none());
    }

    #[test]
    fn no_escalate_when_stable() {
        let mut w = ErrorWindow::new(8);
        let base = AdaptiveOptions::default();
        for _ in 0..8 {
            w.record(false);
        }
        assert!(w.maybe_escalate(&base).is_none());
    }

    #[test]
    fn tighten_floors() {
        let o = AdaptiveOptions {
            io_timeout_ms: 800,
            max_retries: 1,
            skip_after: 1,
            skip_bytes: 1024,
            min_read: 0,
        };
        let t = tighten(&o);
        assert_eq!(t.io_timeout_ms, 500);
        assert!(t.skip_after >= 2);
        assert!(t.skip_bytes >= 64 * 1024);
    }
}
