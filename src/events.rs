//! Progress events for headless CLI and the TUI (v0.10).
//!
//! Core check/fix/recover loops emit through a [`ProgressSink`]. The CLI
//! passes [`NullSink`] so headless output stays unchanged; the TUI supplies
//! a sink that drives the cluster grid and ticker.

use std::fmt;

use crate::check::Severity;

/// High-level activity phase names used by the ticker / legend.
///
/// Variants beyond `Reading` are constructed by fix/recover paths and by the
/// TUI grid; keep them all even when a given binary path only emits a subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // TUI grid consumes the full precedence set (P2+)
pub enum ClusterState {
    Reading,
    Writing,
    Fixed,
    Recovered,
    Carved,
    Bad,
    Allocated,
    Free,
}

impl fmt::Display for ClusterState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ClusterState::Reading => "reading",
            ClusterState::Writing => "writing",
            ClusterState::Fixed => "fixed",
            ClusterState::Recovered => "recovered",
            ClusterState::Carved => "carved",
            ClusterState::Bad => "bad",
            ClusterState::Allocated => "allocated",
            ClusterState::Free => "free",
        })
    }
}

#[derive(Debug, Clone)]
pub enum ProgressEvent {
    /// Named phase beginning (e.g. "boot", "mft-scan", "apply", "carve").
    PhaseStart {
        name: &'static str,
    },
    /// Activity covering a contiguous LCN/cluster range.
    ClusterRange {
        start: u64,
        count: u64,
        state: ClusterState,
    },
    /// Unreadable byte range on the source device.
    Bad {
        offset: u64,
        len: u64,
    },
    /// A planned (or live) fix write.
    FixWrite {
        desc: String,
        offset: u64,
        len: u64,
    },
    /// One file recovered from the MFT / deleted / mft-carve path.
    Recovered {
        path: String,
        bytes: u64,
    },
    /// One signature-carved file.
    Carved {
        path: String,
        bytes: u64,
    },
    /// A check finding as it is recorded.
    CheckFinding {
        severity: Severity,
        code: String,
    },
    /// Lightweight running totals for the ticker.
    Stats {
        label: &'static str,
        value: u64,
    },
}

impl fmt::Display for ProgressEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProgressEvent::PhaseStart { name } => write!(f, "phase:{name}"),
            ProgressEvent::ClusterRange {
                start,
                count,
                state,
            } => write!(f, "cluster:{start}+{count} ({state})"),
            ProgressEvent::Bad { offset, len } => write!(f, "bad:{offset:#x}+{len}"),
            ProgressEvent::FixWrite { desc, offset, len } => {
                write!(f, "write:{desc} @{offset:#x}+{len}")
            }
            ProgressEvent::Recovered { path, bytes } => write!(f, "recovered:{path} ({bytes} B)"),
            ProgressEvent::Carved { path, bytes } => write!(f, "carved:{path} ({bytes} B)"),
            ProgressEvent::CheckFinding { severity, code } => {
                write!(f, "finding:{}:{code}", severity.label())
            }
            ProgressEvent::Stats { label, value } => write!(f, "stats:{label}={value}"),
        }
    }
}

/// Consumer of progress events. Must be cheap; never block on I/O.
pub trait ProgressSink {
    fn emit(&self, event: ProgressEvent);
}

/// No-op sink used by the headless CLI.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullSink;

impl ProgressSink for NullSink {
    fn emit(&self, _event: ProgressEvent) {}
}

/// Recording sink for tests / NullSink conformance helpers.
///
/// Kept public so the TUI (and integration tests) can assert on event streams.
#[derive(Debug, Default)]
#[allow(dead_code)] // constructed by tests + upcoming TUI snapshot harness
pub struct RecordingSink {
    pub events: std::sync::Mutex<Vec<ProgressEvent>>,
}

impl RecordingSink {
    #[allow(dead_code)] // used by unit tests and TUI harness
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(dead_code)] // used by unit tests and TUI harness
    pub fn len(&self) -> usize {
        self.events.lock().map(|v| v.len()).unwrap_or(0)
    }

    #[allow(dead_code)] // used by unit tests and TUI harness
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[allow(dead_code)] // used by unit tests and TUI harness
    pub fn phase_names(&self) -> Vec<&'static str> {
        self.events
            .lock()
            .map(|v| {
                v.iter()
                    .filter_map(|e| match e {
                        ProgressEvent::PhaseStart { name } => Some(*name),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Render every captured event (forces field reads for dead_code).
    #[allow(dead_code)] // used by unit tests and TUI harness
    pub fn summary(&self) -> String {
        self.events
            .lock()
            .map(|v| {
                v.iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default()
    }
}

impl ProgressSink for RecordingSink {
    fn emit(&self, event: ProgressEvent) {
        if let Ok(mut v) = self.events.lock() {
            v.push(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_sink_is_noop() {
        let s = NullSink;
        s.emit(ProgressEvent::PhaseStart { name: "boot" });
        s.emit(ProgressEvent::Stats {
            label: "x",
            value: 1,
        });
    }

    #[test]
    fn recording_sink_captures_phases() {
        let s = RecordingSink::new();
        s.emit(ProgressEvent::PhaseStart { name: "boot" });
        s.emit(ProgressEvent::PhaseStart { name: "mft-scan" });
        s.emit(ProgressEvent::ClusterRange {
            start: 0,
            count: 8,
            state: ClusterState::Reading,
        });
        s.emit(ProgressEvent::Bad {
            offset: 512,
            len: 512,
        });
        s.emit(ProgressEvent::FixWrite {
            desc: "sync-mftmirr".into(),
            offset: 0,
            len: 1024,
        });
        s.emit(ProgressEvent::Recovered {
            path: "a.txt".into(),
            bytes: 3,
        });
        s.emit(ProgressEvent::Carved {
            path: "carved/jpeg/00001.jpg".into(),
            bytes: 100,
        });
        s.emit(ProgressEvent::CheckFinding {
            severity: Severity::Warn,
            code: "boot.reserved".into(),
        });
        s.emit(ProgressEvent::Stats {
            label: "mft_records_total",
            value: 42,
        });
        // Touch every ClusterState variant via Display (precedence set for TUI).
        let _ = [
            ClusterState::Reading,
            ClusterState::Writing,
            ClusterState::Fixed,
            ClusterState::Recovered,
            ClusterState::Carved,
            ClusterState::Bad,
            ClusterState::Allocated,
            ClusterState::Free,
        ]
        .map(|s| s.to_string());
        assert_eq!(s.phase_names(), vec!["boot", "mft-scan"]);
        assert!(s.len() >= 3);
        let summary = s.summary();
        assert!(summary.contains("phase:boot"));
        assert!(summary.contains("write:sync-mftmirr"));
        assert!(summary.contains("recovered:a.txt"));
    }
}
