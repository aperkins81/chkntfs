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
use crate::fix::{self, FixPlan};
use crate::recover::manifest::RecoverStats;
use crate::recover::{run_recover_disk_with, RecoverOptions};
use crate::volume::{volume_metadata, NtfsVolume};

use grid::{CellState, ClusterGrid};
use keys::{map_key, KeyAction};

/// Which recover path `D` / `R` / `M` should launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoverMode {
    Deleted,
    Carve,
    MftCarve,
}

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
    /// First `I` plans (dry-run); second `I`/`Y` applies with `--yes`.
    pub fix_pending_confirm: bool,
    /// Plan built on first `I`; consumed on confirm.
    pub pending_fix_plan: Option<FixPlan>,
    pub stop: Arc<AtomicBool>,
    pub paused: bool,
    pub last_manifest: Option<PathBuf>,
    /// Simple pager over `recover-manifest.jsonl` (V key).
    pub manifest_view: bool,
    pub manifest_lines: Vec<String>,
    pub manifest_scroll: usize,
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
        pending_fix_plan: None,
        stop: Arc::new(AtomicBool::new(false)),
        paused: false,
        last_manifest: None,
        manifest_view: false,
        manifest_lines: Vec::new(),
        manifest_scroll: 0,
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
        // Manifest pager scroll (simple Up/Down / PgUp/PgDn).
        if app.manifest_view {
            use crossterm::event::KeyCode;
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    app.manifest_scroll = app.manifest_scroll.saturating_sub(1);
                    continue;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let max = app.manifest_lines.len().saturating_sub(1);
                    app.manifest_scroll = (app.manifest_scroll + 1).min(max);
                    continue;
                }
                KeyCode::PageUp => {
                    app.manifest_scroll = app.manifest_scroll.saturating_sub(10);
                    continue;
                }
                KeyCode::PageDown => {
                    let max = app.manifest_lines.len().saturating_sub(1);
                    app.manifest_scroll = (app.manifest_scroll + 10).min(max);
                    continue;
                }
                KeyCode::Esc | KeyCode::Char('v') | KeyCode::Char('q') => {
                    app.manifest_view = false;
                    app.ticker = "closed manifest view".into();
                    continue;
                }
                _ => {}
            }
        }
        match map_key(key.code) {
            KeyAction::Quit => {
                if app.manifest_view {
                    app.manifest_view = false;
                    app.ticker = "closed manifest view".into();
                } else {
                    break;
                }
            }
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
                if app.fix_pending_confirm {
                    run_apply_fix_ui(terminal, app)?;
                } else {
                    run_plan_fix_ui(terminal, app)?;
                }
            }
            KeyAction::ConfirmYes => {
                if app.fix_pending_confirm {
                    run_apply_fix_ui(terminal, app)?;
                }
            }
            KeyAction::RecoverDeleted => {
                run_recover_ui(terminal, app, RecoverMode::Deleted)?;
            }
            KeyAction::RecoverCarve => {
                run_recover_ui(terminal, app, RecoverMode::Carve)?;
            }
            KeyAction::RecoverMftCarve => {
                run_recover_ui(terminal, app, RecoverMode::MftCarve)?;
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
            KeyAction::ViewManifest => open_manifest_view(app),
            KeyAction::Ignore => {}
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

/// Build [`RecoverOptions`] from the live toggle row + recover mode key.
fn recover_options_from_toggles(app: &AppState, mode: RecoverMode) -> RecoverOptions {
    let t = &app.toggles;
    let mut opts = RecoverOptions {
        output: app.output.clone(),
        rescue: t.rescue,
        hash: false,
        include: None,
        max_size: None,
        deleted: false,
        deleted_partial: false,
        carve: false,
        fragmented: false,
        fragmented_budget: None,
        deleted_hints: false,
        mft_carve: false,
        dry_run: false,
        adaptive: Default::default(),
        // The TUI lets the user switch modes against one --output dir; a
        // session fingerprint mismatch would otherwise block that. Use the
        // CLI (`--output` + `--force-restart`) for resumable runs.
        resume: false,
        force_restart: false,
    };
    match mode {
        RecoverMode::Deleted => {
            opts.deleted = true;
            opts.deleted_partial = t.partial;
            opts.deleted_hints = t.hints;
        }
        RecoverMode::Carve => {
            opts.carve = true;
            opts.fragmented = t.frag;
            if t.frag {
                opts.fragmented_budget = Some(t.budget);
            }
        }
        RecoverMode::MftCarve => {
            opts.mft_carve = true;
        }
    }
    opts
}

fn mode_label(mode: RecoverMode) -> &'static str {
    match mode {
        RecoverMode::Deleted => "recover deleted",
        RecoverMode::Carve => "carve",
        RecoverMode::MftCarve => "mft-carve",
    }
}

fn format_recover_ticker(stats: &RecoverStats, manifest: &Path) -> String {
    format!(
        "recover done — ok:{} deleted:{} carved:{} errors:{} · V: {}",
        stats.extracted,
        stats.deleted,
        stats.carved + stats.mft_carved,
        stats.failed,
        manifest.display()
    )
}

fn run_recover_ui(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut AppState,
    mode: RecoverMode,
) -> Result<()> {
    let path = app.drives[app.drive_idx].clone();
    let opts = recover_options_from_toggles(app, mode);
    let label = mode_label(mode);

    app.busy = true;
    app.manifest_view = false;
    app.stop.store(false, Ordering::Relaxed);
    app.ticker = format!("{label} on {} → {} …", path.display(), opts.output.display());
    terminal.draw(|f| views::draw(f, app))?;

    let grid = Arc::new(Mutex::new(app.grid.clone()));
    let ticker = Arc::new(Mutex::new(app.ticker.clone()));
    let log = Arc::new(Mutex::new(app.log.clone()));
    let sink = UiSink {
        grid: Arc::clone(&grid),
        ticker: Arc::clone(&ticker),
        log: Arc::clone(&log),
    };

    let result = run_recover_disk_with(&path, &opts, &sink);

    if let Ok(g) = grid.lock() {
        app.grid = g.clone();
    }
    if let Ok(t) = ticker.lock() {
        app.ticker = t.clone();
    }
    if let Ok(l) = log.lock() {
        app.log = l.clone();
    }

    let manifest = opts.output.join("recover-manifest.jsonl");
    match result {
        Ok(stats) => {
            app.last_manifest = Some(manifest.clone());
            app.ticker = format_recover_ticker(&stats, &manifest);
            app.log.push(app.ticker.clone());
            if app.log.len() > 200 {
                let drain = app.log.len() - 200;
                app.log.drain(0..drain);
            }
        }
        Err(e) => {
            app.ticker = format!("{label} failed: {e}");
            app.log.push(app.ticker.clone());
        }
    }
    app.busy = false;
    Ok(())
}

fn run_plan_fix_ui(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut AppState,
) -> Result<()> {
    let path = app.drives[app.drive_idx].clone();
    app.busy = true;
    app.ticker = format!("planning fixes for {} …", path.display());
    terminal.draw(|f| views::draw(f, app))?;

    let vol = NtfsVolume::open(&path).with_context(|| format!("open {}", path.display()))?;
    let mut plan = fix::plan_fixes(&vol, /* clear_dirty: */ true)?;
    if app.toggles.deep {
        fix::plan_deep_fixes(&vol, &mut plan)?;
    }

    app.log.clear();
    if plan.is_empty() {
        app.log.push("volume needs no repairs".into());
        app.ticker = "dry-run: nothing to fix".into();
        app.fix_pending_confirm = false;
        app.pending_fix_plan = None;
        app.busy = false;
        return Ok(());
    }

    for action in &plan.actions {
        let bytes: u64 = action.writes.iter().map(|w| w.size()).sum();
        app.log.push(format!(
            "[{}] {} ({} write(s), {bytes} bytes)",
            action.code,
            action.description,
            action.writes.len()
        ));
    }
    app.log.push(format!(
        "total: {} bytes across {} action(s)",
        plan.total_bytes(),
        plan.actions.len()
    ));
    app.log.push(
        "dry-run — press I or Y to apply; S/P stop between write batches only".into(),
    );

    app.pending_fix_plan = Some(plan);
    app.fix_pending_confirm = true;
    app.ticker = format!(
        "fix plan ready ({} action(s)) — press I or Y to confirm --yes; stop between batches",
        app.pending_fix_plan
            .as_ref()
            .map(|p| p.actions.len())
            .unwrap_or(0)
    );
    app.busy = false;
    Ok(())
}

fn run_apply_fix_ui(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut AppState,
) -> Result<()> {
    let Some(plan) = app.pending_fix_plan.take() else {
        app.fix_pending_confirm = false;
        app.ticker = "no pending fix plan — press I to plan first".into();
        return Ok(());
    };
    app.fix_pending_confirm = false;

    let path = app.drives[app.drive_idx].clone();
    app.busy = true;
    app.stop.store(false, Ordering::Relaxed);
    app.ticker =
        "applying fixes — Stop/Pause takes effect between write batches (in-flight completes)"
            .into();
    terminal.draw(|f| views::draw(f, app))?;

    let grid = Arc::new(Mutex::new(app.grid.clone()));
    let ticker = Arc::new(Mutex::new(app.ticker.clone()));
    let log = Arc::new(Mutex::new(app.log.clone()));
    let sink = UiSink {
        grid: Arc::clone(&grid),
        ticker: Arc::clone(&ticker),
        log: Arc::clone(&log),
    };

    let vol_rw = NtfsVolume::open_rw(&path).with_context(|| format!("open_rw {}", path.display()))?;
    let written = fix::apply_plan_with(&vol_rw, &plan, &sink, Some(app.stop.as_ref()))?;

    if let Ok(g) = grid.lock() {
        app.grid = g.clone();
    }
    if let Ok(t) = ticker.lock() {
        app.ticker = t.clone();
    }
    if let Ok(l) = log.lock() {
        app.log = l.clone();
    }

    let stopped = app.stop.load(Ordering::Relaxed);
    if stopped {
        app.log.push(format!(
            "apply stopped between actions after {written} byte(s) written"
        ));
        app.ticker = format!(
            "fix aborted between batches — wrote {written} byte(s); press C to re-check"
        );
        app.busy = false;
        return Ok(());
    }

    app.log.push(format!("wrote {written} bytes"));
    match NtfsVolume::open(&path) {
        Ok(vol) => match fix::verify(&vol) {
            Ok(report) => {
                app.dirty = report.has_errors;
                let errors = report
                    .findings
                    .iter()
                    .filter(|f| f.severity == crate::check::Severity::Error)
                    .count();
                app.ticker = format!(
                    "fix done — wrote {written} B; re-check: {errors} error(s)"
                );
            }
            Err(e) => {
                app.ticker = format!("fix wrote {written} B; verify failed: {e}");
            }
        },
        Err(e) => {
            app.ticker = format!("fix wrote {written} B; re-open failed: {e}");
        }
    }
    app.busy = false;
    Ok(())
}

fn open_manifest_view(app: &mut AppState) {
    if app.manifest_view {
        app.manifest_view = false;
        app.ticker = "closed manifest view".into();
        return;
    }
    let Some(path) = app.last_manifest.clone() else {
        app.ticker = "no manifest yet — run recover (D/R/M) first".into();
        return;
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            app.manifest_lines = text.lines().map(|s| s.to_string()).collect();
            if app.manifest_lines.is_empty() {
                app.manifest_lines.push("(empty manifest)".into());
            }
            app.manifest_scroll = 0;
            app.manifest_view = true;
            app.log_expanded = false;
            app.ticker = format!(
                "manifest {} ({} lines) — ↑↓/jk scroll, V/Esc close",
                path.display(),
                app.manifest_lines.len()
            );
        }
        Err(e) => {
            app.ticker = format!("cannot read {}: {e}", path.display());
        }
    }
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
            pending_fix_plan: None,
            stop: Arc::new(AtomicBool::new(false)),
            paused: false,
            last_manifest: None,
            manifest_view: false,
            manifest_lines: Vec::new(),
            manifest_scroll: 0,
        };
        let snap = views::snapshot_80x24(&app);
        assert!(snap.lines().count() >= 8);
        assert!(snap.contains("[C]heck"));
    }

    #[test]
    fn toggles_default_rescue_on() {
        let t = Toggles::default();
        assert!(t.rescue);
        assert!(t.frag);
        assert!(t.hints);
        assert!(!t.partial);
    }

    #[test]
    fn recover_options_map_toggles_per_mode() {
        let app = AppState {
            drives: vec![PathBuf::from("/dev/sdb")],
            drive_idx: 0,
            grid: ClusterGrid::new(100, 10, 4),
            toggles: Toggles {
                rescue: true,
                deep: false,
                frag: true,
                hints: true,
                partial: true,
                budget: 4096,
            },
            output: PathBuf::from("/tmp/out"),
            ticker: String::new(),
            busy: false,
            dirty: false,
            log: vec![],
            log_expanded: false,
            fix_pending_confirm: false,
            pending_fix_plan: None,
            stop: Arc::new(AtomicBool::new(false)),
            paused: false,
            last_manifest: None,
            manifest_view: false,
            manifest_lines: Vec::new(),
            manifest_scroll: 0,
        };

        let d = recover_options_from_toggles(&app, RecoverMode::Deleted);
        assert!(d.deleted);
        assert!(d.deleted_partial);
        assert!(d.deleted_hints);
        assert!(d.rescue);
        assert!(!d.carve);
        assert!(!d.mft_carve);
        assert_eq!(d.output, PathBuf::from("/tmp/out"));

        let r = recover_options_from_toggles(&app, RecoverMode::Carve);
        assert!(r.carve);
        assert!(r.fragmented);
        assert_eq!(r.fragmented_budget, Some(4096));
        assert!(!r.deleted);
        assert!(!r.mft_carve);

        let m = recover_options_from_toggles(&app, RecoverMode::MftCarve);
        assert!(m.mft_carve);
        assert!(m.rescue);
        assert!(!m.deleted);
        assert!(!m.carve);
    }

    #[test]
    fn format_recover_ticker_includes_counts() {
        let stats = RecoverStats {
            extracted: 3,
            deleted: 2,
            carved: 5,
            failed: 1,
            mft_carved: 4,
            ..RecoverStats::default()
        };
        let s = format_recover_ticker(&stats, Path::new("/tmp/out/recover-manifest.jsonl"));
        assert!(s.contains("ok:3"));
        assert!(s.contains("deleted:2"));
        assert!(s.contains("carved:9")); // carved + mft_carved
        assert!(s.contains("errors:1"));
        assert!(s.contains("recover-manifest.jsonl"));
    }
}
