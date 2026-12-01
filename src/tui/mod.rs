//! Win98-style Disk Doctor TUI (`chkntfs tui`).
//!
//! One screen, no menus: cluster grid + permanent legend + action bar +
//! toggle row + ticker. Every option is a single-key shortcut shown on
//! screen. Progress comes from [`crate::events::ProgressSink`].

mod grid;
mod keys;
mod views;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::check::run_check_with;
use crate::events::{ProgressEvent, ProgressSink};
use crate::volume::{volume_metadata, NtfsVolume};

use grid::{CellState, ClusterGrid};
use keys::{map_key, KeyAction};

#[derive(Debug, Clone)]
pub struct Toggles {
    pub rescue: bool,
    pub deep: bool,
    pub frag: bool,
    pub hints: bool,
    pub partial: bool,
    pub budget: u64,
}

impl Default for Toggles {
    fn default() -> Self {
        Self {
            rescue: true, // rusty-metal default-on
            deep: false,
            frag: true,
            hints: true,
            partial: false,
            budget: 256,
        }
    }
}

pub struct AppState {
    pub drives: Vec<PathBuf>,
    pub drive_idx: usize,
    pub grid: ClusterGrid,
    pub toggles: Toggles,
    pub output: PathBuf,
    pub ticker: String,
    pub busy: bool,
    pub dirty: bool,
    pub log: Vec<String>,
    pub log_expanded: bool,
    /// First `I` plans; second confirms `--yes` (P3 fleshes this out).
    pub fix_pending_confirm: bool,
    pub stop: Arc<AtomicBool>,
    pub paused: bool,
    pub last_manifest: Option<PathBuf>,
}

struct UiSink {
    grid: Arc<Mutex<ClusterGrid>>,
    ticker: Arc<Mutex<String>>,
    log: Arc<Mutex<Vec<String>>>,
}

impl ProgressSink for UiSink {
    fn emit(&self, event: ProgressEvent) {
        match &event {
            ProgressEvent::PhaseStart { name } => {
                if let Ok(mut t) = self.ticker.lock() {
                    *t = format!("phase: {name}");
                }
            }
            ProgressEvent::ClusterRange {
                start,
                count,
                state,
            } => {
                if let Ok(mut g) = self.grid.lock() {
                    g.paint_cluster_state(*start, *count, *state);
                }
                if let Ok(mut t) = self.ticker.lock() {
                    *t = format!("reading/writing cluster {start} (+{count}) · {state}");
                }
            }
            ProgressEvent::Bad { offset, len } => {
                if let Ok(mut g) = self.grid.lock() {
                    // Approximate LCN from byte offset using current bucket scale.
                    let bpc = g.clusters_per_bucket.max(1);
                    let lcn = offset / (512u64); // sector-ish; refined when volume known
                    g.paint_range(lcn / bpc, (len / 512).max(1), CellState::Bad);
                }
                if let Ok(mut t) = self.ticker.lock() {
                    *t = format!("bad sector @{offset:#x}+{len}");
                }
            }
            ProgressEvent::FixWrite { desc, offset, len } => {
                if let Ok(mut g) = self.grid.lock() {
                    let lcn = offset / 512;
                    g.paint_range(lcn, (len / 512).max(1), CellState::Writing);
                }
                if let Ok(mut t) = self.ticker.lock() {
                    *t = format!("writing {desc} @{offset:#x}+{len}");
                }
            }
            ProgressEvent::Recovered { path, bytes } => {
                if let Ok(mut g) = self.grid.lock() {
                    // Mark a progressing wave of recovered cells.
                    let n = g.cells().len();
                    if n > 0 {
                        let per = g.clusters_per_bucket;
                        let idx = (*bytes as usize).wrapping_mul(31) % n;
                        let start = (idx as u64) * per;
                        g.paint_range(start, per, CellState::Recovered);
                    }
                }
                if let Ok(mut t) = self.ticker.lock() {
                    *t = format!("recovered {path} ({bytes} B)");
                }
            }
            ProgressEvent::Carved { path, bytes } => {
                if let Ok(mut g) = self.grid.lock() {
                    let n = g.cells().len();
                    if n > 0 {
                        let per = g.clusters_per_bucket;
                        let idx = (*bytes as usize).wrapping_mul(17) % n;
                        let start = (idx as u64) * per;
                        g.paint_range(start, per, CellState::Carved);
                    }
                }
                if let Ok(mut t) = self.ticker.lock() {
                    *t = format!("carved {path} ({bytes} B)");
                }
            }
            ProgressEvent::CheckFinding { severity, code } => {
                if let Ok(mut log) = self.log.lock() {
                    log.push(format!("{}: {code}", severity.label()));
                    if log.len() > 200 {
                        let drain = log.len() - 200;
                        log.drain(0..drain);
                    }
                }
            }
            ProgressEvent::Stats { label, value } => {
                if let Ok(mut t) = self.ticker.lock() {
                    *t = format!("{label}={value}");
                }
            }
        }
        if let Ok(mut log) = self.log.lock() {
            log.push(event.to_string());
            if log.len() > 200 {
                let drain = log.len() - 200;
                log.drain(0..drain);
            }
        }
    }
}

/// Entry point for `chkntfs tui`.
pub fn run(devices: Vec<PathBuf>) -> Result<()> {
    let drives = if devices.is_empty() {
        discover_ntfs_candidates()?
    } else {
        devices
    };
    if drives.is_empty() {
        bail!("no devices given and none discovered under /dev/sd* / /dev/nvme*");
    }

    let mut total_clusters = 1u64;
    let mut dirty = false;
    if let Ok(meta) = probe_volume(&drives[0]) {
        total_clusters = meta.0.max(1);
        dirty = meta.1;
    }

    let mut app = AppState {
        drives,
        drive_idx: 0,
        grid: ClusterGrid::new(total_clusters, 72, 12),
        toggles: Toggles::default(),
        output: PathBuf::from("./recover-out"),
        ticker: "ready — press C to check, I to fix, D/R/M to recover".into(),
        busy: false,
        dirty,
        log: Vec::new(),
        log_expanded: false,
        fix_pending_confirm: false,
        stop: Arc::new(AtomicBool::new(false)),
        paused: false,
        last_manifest: None,
    };

    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = event_loop(&mut terminal, &mut app);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut AppState,
) -> Result<()> {
    loop {
        // Keep grid geometry roughly matched to the terminal.
        let size = terminal.size()?;
        let cols = size.width.saturating_sub(2).max(10) as usize;
        let rows = size.height.saturating_sub(16).max(4) as usize;
        if app.grid.cols != cols || app.grid.rows != rows {
            app.grid.resize(cols, rows);
        }

        terminal.draw(|f| views::draw(f, app))?;

        if !event::poll(std::time::Duration::from_millis(200))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        match map_key(key.code) {
            KeyAction::Quit => break,
            KeyAction::NextDrive => {
                if !app.drives.is_empty() {
                    app.drive_idx = (app.drive_idx + 1) % app.drives.len();
                    reload_drive(app);
                }
            }
            KeyAction::PrevDrive => {
                if !app.drives.is_empty() {
                    app.drive_idx = (app.drive_idx + app.drives.len() - 1) % app.drives.len();
                    reload_drive(app);
                }
            }
            KeyAction::Check => run_check_ui(terminal, app)?,
            KeyAction::Fix => {
                // P3: dry-run then confirm. Stub: announce pending confirm.
                if app.fix_pending_confirm {
                    app.ticker = "fix confirm reserved for P3 (use CLI: chkntfs fix --yes)".into();
                    app.fix_pending_confirm = false;
                } else {
                    app.fix_pending_confirm = true;
                    app.ticker =
                        "fix plan ready — press I again to confirm --yes (P3 wires apply)".into();
                }
            }
            KeyAction::RecoverDeleted | KeyAction::RecoverCarve | KeyAction::RecoverMftCarve => {
                app.ticker =
                    "recover console arrives in P4 — use CLI recover flags for now".into();
            }
            KeyAction::Stop => {
                app.stop.store(true, Ordering::Relaxed);
                app.ticker = "stop requested — takes effect between write batches".into();
            }
            KeyAction::Pause => {
                app.paused = !app.paused;
                app.ticker = if app.paused {
                    "paused (between phases)".into()
                } else {
                    "resumed".into()
                };
            }
            KeyAction::ToggleRescue => {
                app.toggles.rescue = !app.toggles.rescue;
            }
            KeyAction::ToggleDeep => {
                app.toggles.deep = !app.toggles.deep;
            }
            KeyAction::ToggleFrag => {
                app.toggles.frag = !app.toggles.frag;
            }
            KeyAction::ToggleHints => {
                app.toggles.hints = !app.toggles.hints;
            }
            KeyAction::TogglePartial => {
                app.toggles.partial = !app.toggles.partial;
            }
            KeyAction::CycleBudget => {
                app.toggles.budget = match app.toggles.budget {
                    64 => 256,
                    256 => 1024,
                    1024 => 4096,
                    _ => 64,
                };
            }
            KeyAction::SetOutput => {
                // Inline one-liner: cycle a few defaults (no dialog).
                app.output = match app.output.to_string_lossy().as_ref() {
                    "./recover-out" => PathBuf::from("/tmp/chkntfs-recover"),
                    "/tmp/chkntfs-recover" => PathBuf::from("./out"),
                    _ => PathBuf::from("./recover-out"),
                };
                app.ticker = format!("output → {}", app.output.display());
            }
            KeyAction::ZoomGrid => {
                app.grid.cycle_zoom();
                app.ticker = format!(
                    "zoom: {} clusters/cell",
                    app.grid.clusters_per_bucket
                );
            }
            KeyAction::ToggleLog => {
                app.log_expanded = !app.log_expanded;
            }
            KeyAction::ViewManifest => {
                app.ticker = match &app.last_manifest {
                    Some(p) => format!("manifest: {}", p.display()),
                    None => "no manifest yet — run recover first".into(),
                };
            }
            KeyAction::ConfirmYes | KeyAction::Ignore => {}
        }
    }
    Ok(())
}

fn run_check_ui(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut AppState,
) -> Result<()> {
    let path = app.drives[app.drive_idx].clone();
    app.busy = true;
    app.stop.store(false, Ordering::Relaxed);
    app.ticker = format!("checking {} …", path.display());
    terminal.draw(|f| views::draw(f, app))?;

    let grid = Arc::new(Mutex::new(app.grid.clone()));
    let ticker = Arc::new(Mutex::new(app.ticker.clone()));
    let log = Arc::new(Mutex::new(app.log.clone()));
    let sink = UiSink {
        grid: Arc::clone(&grid),
        ticker: Arc::clone(&ticker),
        log: Arc::clone(&log),
    };

    let vol = NtfsVolume::open(&path).with_context(|| format!("open {}", path.display()))?;
    let report = run_check_with(&vol, &sink)?;

    if let Ok(g) = grid.lock() {
        app.grid = g.clone();
    }
    if let Ok(t) = ticker.lock() {
        app.ticker = t.clone();
    }
    if let Ok(l) = log.lock() {
        app.log = l.clone();
    }
    let errors = report
        .findings
        .iter()
        .filter(|f| f.severity == crate::check::Severity::Error)
        .count();
    let warns = report
        .findings
        .iter()
        .filter(|f| f.severity == crate::check::Severity::Warn)
        .count();
    app.ticker = format!(
        "check done — {errors} error(s), {warns} warning(s), {} findings",
        report.findings.len()
    );
    app.busy = false;
    app.dirty = report.has_errors;
    Ok(())
}

fn reload_drive(app: &mut AppState) {
    let path = &app.drives[app.drive_idx];
    match probe_volume(path) {
        Ok((clusters, dirty)) => {
            app.grid = ClusterGrid::new(clusters.max(1), app.grid.cols, app.grid.rows);
            app.dirty = dirty;
            app.ticker = format!("selected {}", path.display());
        }
        Err(e) => {
            app.ticker = format!("cannot probe {}: {e}", path.display());
        }
    }
}

fn probe_volume(path: &Path) -> Result<(u64, bool)> {
    let vol = NtfsVolume::open(path)?;
    let clusters = vol.boot.total_clusters();
    let dirty = volume_metadata(&vol)
        .ok()
        .map(|(_, info)| info.is_dirty())
        .unwrap_or(false);
    Ok((clusters, dirty))
}

fn discover_ntfs_candidates() -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir("/dev")? {
        let entry = entry?;
        let name = entry.file_name();
        let s = name.to_string_lossy();
        // Prefer partitions (sdXN / nvmeXnYpY), skip whole disks when a partition exists.
        let looks = (s.starts_with("sd") && s.chars().any(|c| c.is_ascii_digit()))
            || (s.starts_with("nvme") && s.contains('p'));
        if looks {
            out.push(entry.path());
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{ClusterState, NullSink};

    #[test]
    fn ui_sink_paints_grid() {
        let grid = Arc::new(Mutex::new(ClusterGrid::new(1000, 20, 5)));
        let ticker = Arc::new(Mutex::new(String::new()));
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = UiSink {
            grid: Arc::clone(&grid),
            ticker: Arc::clone(&ticker),
            log: Arc::clone(&log),
        };
        sink.emit(ProgressEvent::PhaseStart { name: "boot" });
        sink.emit(ProgressEvent::ClusterRange {
            start: 0,
            count: 100,
            state: ClusterState::Reading,
        });
        sink.emit(ProgressEvent::FixWrite {
            desc: "test".into(),
            offset: 0,
            len: 512,
        });
        let g = grid.lock().unwrap();
        assert!(g.cells().iter().any(|c| *c == CellState::Reading || *c == CellState::Writing));
        let _ = NullSink; // keep import warm in test profile
    }

    #[test]
    fn snapshot_stable_shape() {
        let app = AppState {
            drives: vec![PathBuf::from("/dev/sdb")],
            drive_idx: 0,
            grid: ClusterGrid::new(500, 40, 8),
            toggles: Toggles::default(),
            output: PathBuf::from("./out"),
            ticker: "idle".into(),
            busy: false,
            dirty: false,
            log: vec![],
            log_expanded: false,
            fix_pending_confirm: false,
            stop: Arc::new(AtomicBool::new(false)),
            paused: false,
            last_manifest: None,
        };
        let snap = views::snapshot_80x24(&app);
        assert!(snap.lines().count() >= 8);
        assert!(snap.contains("[C]heck"));
    }
}
