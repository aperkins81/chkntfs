//! Win98-style Disk Doctor TUI (`chkntfs tui`).
//!
//! One screen, no menus: cluster grid + permanent legend + action bar +
//! toggle row + ticker. Every option is a single-key shortcut shown on
//! screen. Progress comes from [`crate::events::ProgressSink`].

mod eta;
mod grid;
mod keys;
mod tree;
mod views;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::check::run_check_with;
use crate::events::{ClusterState, ProgressEvent, ProgressSink};
use crate::fix::{self, FixPlan};
use crate::recover::image::{MapFile, Status};
use crate::recover::manifest::{RecoverStats, MANIFEST_FILE};
use crate::recover::{
    run_recover_disk_stopped, ImageOptions, RecoverOptions,
};
use crate::recover::session::{fingerprint, session_path, RecoverSession};
use crate::volume::{volume_metadata, NtfsVolume};

use eta::{format_size, EtaTracker};
use grid::{CellState, ClusterGrid};
use keys::{map_key, KeyAction};
use tree::{build_tree, TreeEntry};

/// Fixed names under `--output` for the TUI imaging flow.
const IMAGE_FILE: &str = "disk.img";
const MAP_FILE: &str = "disk.map";
/// Sector granularity and first-pass block size used by the `G` action.
const IMAGE_SECTOR: u64 = 512;
const IMAGE_BLOCK: u64 = 64 * 1024;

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
    pub hash: bool,
    pub dry_run: bool,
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
            hash: false,
            dry_run: false,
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
    /// Best-effort hibernation / Fast Startup marker (`hiber::detect_hibernation`).
    pub hibernated: bool,
    pub log: Vec<String>,
    pub log_expanded: bool,
    /// First `I` plans (dry-run); second `I`/`Y` applies with `--yes`.
    pub fix_pending_confirm: bool,
    /// Plan built on first `I`; consumed on confirm.
    pub pending_fix_plan: Option<FixPlan>,
    pub stop: Arc<AtomicBool>,
    pub paused: bool,
    pub last_manifest: Option<PathBuf>,
    /// Recovered-output tree browser (V key).
    pub tree_view: bool,
    pub tree: Vec<TreeEntry>,
    pub tree_cursor: usize,
    /// Detail line for the selected tree row (Enter toggles).
    pub tree_detail: Option<String>,
    /// Imaged copy of the drive (`output/disk.img`); preferred by D/R/M.
    pub image_path: Option<PathBuf>,
    /// Bytes per NTFS cluster of the selected drive (grid scale).
    pub cluster_bytes: u64,
    /// Live throughput / ETA, filled while a long run is in flight.
    pub eta_secs: Option<u64>,
    pub rate_bps: Option<f64>,
}

impl AppState {
    pub fn new(drives: Vec<PathBuf>, grid: ClusterGrid, dirty: bool, cluster_bytes: u64) -> Self {
        Self {
            drives,
            drive_idx: 0,
            grid,
            toggles: Toggles::default(),
            output: PathBuf::from("./recover-out"),
            ticker: "ready — C check, I fix, D/R/M recover, G image, A auto-rescue".into(),
            busy: false,
            dirty,
            hibernated: false,
            log: Vec::new(),
            log_expanded: false,
            fix_pending_confirm: false,
            pending_fix_plan: None,
            stop: Arc::new(AtomicBool::new(false)),
            paused: false,
            last_manifest: None,
            tree_view: false,
            tree: Vec::new(),
            tree_cursor: 0,
            tree_detail: None,
            image_path: None,
            cluster_bytes: cluster_bytes.max(1),
            eta_secs: None,
            rate_bps: None,
        }
    }

    /// Device D/R/M read from: the imaged copy when present, else the drive.
    pub fn recover_source(&self) -> PathBuf {
        match &self.image_path {
            Some(p) if p.is_file() => p.clone(),
            _ => self.drives[self.drive_idx].clone(),
        }
    }

    fn using_image(&self) -> bool {
        matches!(&self.image_path, Some(p) if p.is_file())
    }
}

/// State shared between a worker thread (via [`UiSink`]) and the draw loop.
struct Live {
    grid: Arc<Mutex<ClusterGrid>>,
    ticker: Arc<Mutex<String>>,
    log: Arc<Mutex<Vec<String>>>,
    eta: Arc<Mutex<EtaTracker>>,
}

impl Live {
    fn new(app: &AppState, total_bytes: Option<u64>) -> Self {
        Self::from_parts(&app.grid, &app.ticker, &app.log, total_bytes)
    }

    fn from_parts(
        grid: &ClusterGrid,
        ticker: &str,
        log: &[String],
        total_bytes: Option<u64>,
    ) -> Self {
        Self {
            grid: Arc::new(Mutex::new(grid.clone())),
            ticker: Arc::new(Mutex::new(ticker.to_string())),
            log: Arc::new(Mutex::new(log.to_vec())),
            eta: Arc::new(Mutex::new(EtaTracker::new(total_bytes))),
        }
    }

    /// `range_bytes`: bytes per `ClusterRange` unit (cluster for check /
    /// recover / carve, sector for image and MFT carving).
    fn sink(
        &self,
        cluster_bytes: u64,
        range_bytes: u64,
        image_mode: bool,
        total_bytes: Option<u64>,
    ) -> UiSink {
        UiSink {
            grid: Arc::clone(&self.grid),
            ticker: Arc::clone(&self.ticker),
            log: Arc::clone(&self.log),
            eta: Arc::clone(&self.eta),
            cluster_bytes: cluster_bytes.max(1),
            range_bytes: range_bytes.max(1),
            image_mode,
            total_bytes,
            last_reading: Mutex::new(None),
            bad_bytes: AtomicU64::new(0),
            out_bytes: AtomicU64::new(0),
        }
    }

    fn note(&self, msg: &str) {
        if let Ok(mut t) = self.ticker.lock() {
            *t = msg.to_string();
        }
    }

    /// Copy the worker-visible state into the app for the next frame.
    fn sync(&self, app: &mut AppState) {
        if let Ok(g) = self.grid.lock() {
            app.grid = g.clone();
        }
        if let Ok(t) = self.ticker.lock() {
            app.ticker = t.clone();
        }
        if let Ok(l) = self.log.lock() {
            app.log = l.clone();
        }
        if let Ok(e) = self.eta.lock() {
            app.eta_secs = e.eta_secs();
            app.rate_bps = e.rate_bps();
        }
    }
}

struct UiSink {
    grid: Arc<Mutex<ClusterGrid>>,
    ticker: Arc<Mutex<String>>,
    log: Arc<Mutex<Vec<String>>>,
    eta: Arc<Mutex<EtaTracker>>,
    cluster_bytes: u64,
    range_bytes: u64,
    /// Imaging: `Reading` is a transient cursor that settles to `Allocated`.
    image_mode: bool,
    total_bytes: Option<u64>,
    last_reading: Mutex<Option<(u64, u64)>>,
    bad_bytes: AtomicU64,
    out_bytes: AtomicU64,
}

impl UiSink {
    fn set_ticker(&self, msg: String) {
        if let Ok(mut t) = self.ticker.lock() {
            *t = msg;
        }
    }

    /// Settle the final transient `Reading` cell after a run ends.
    fn finish(&self) {
        if !self.image_mode {
            return;
        }
        let prev = self.last_reading.lock().ok().and_then(|mut l| l.take());
        if let (Some((s, n)), Ok(mut g)) = (prev, self.grid.lock()) {
            g.replace_range(s, n, CellState::Reading, CellState::Allocated);
        }
    }
}

impl ProgressSink for UiSink {
    fn emit(&self, event: ProgressEvent) {
        let now = Instant::now();
        match &event {
            ProgressEvent::PhaseStart { name } => {
                self.set_ticker(format!("phase: {name}"));
            }
            ProgressEvent::ClusterRange {
                start,
                count,
                state,
            } => {
                let byte_start = start.saturating_mul(self.range_bytes);
                let byte_len = count.saturating_mul(self.range_bytes);
                let lcn = byte_start / self.cluster_bytes;
                let n = byte_len.div_ceil(self.cluster_bytes).max(1);
                if let Ok(mut g) = self.grid.lock() {
                    if self.image_mode {
                        let prev = self.last_reading.lock().ok().and_then(|mut l| l.take());
                        if let Some((ps, pn)) = prev {
                            g.replace_range(ps, pn, CellState::Reading, CellState::Allocated);
                        }
                        if *state == ClusterState::Reading {
                            if let Ok(mut l) = self.last_reading.lock() {
                                *l = Some((lcn, n));
                            }
                        }
                    }
                    g.paint_cluster_state(lcn, n, *state);
                }
                if !self.image_mode {
                    if self.total_bytes.is_some() {
                        if let Ok(mut e) = self.eta.lock() {
                            e.update(byte_start.saturating_add(byte_len), now);
                        }
                    }
                    self.set_ticker(format!("reading cluster {lcn} (+{n}) · {state}"));
                }
            }
            ProgressEvent::Bad { offset, len } => {
                let lcn = offset / self.cluster_bytes;
                let n = len.div_ceil(self.cluster_bytes).max(1);
                if let Ok(mut g) = self.grid.lock() {
                    g.paint_range(lcn, n, CellState::Bad);
                }
                self.set_ticker(format!("bad sector @{offset:#x}+{len}"));
            }
            ProgressEvent::FixWrite { desc, offset, len } => {
                if let Ok(mut g) = self.grid.lock() {
                    let lcn = offset / self.cluster_bytes;
                    g.paint_range(lcn, len.div_ceil(self.cluster_bytes).max(1), CellState::Writing);
                }
                self.set_ticker(format!("writing {desc} @{offset:#x}+{len}"));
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
                let total = self.out_bytes.fetch_add(*bytes, Ordering::Relaxed) + bytes;
                self.set_ticker(format!(
                    "recovered {path} ({bytes} B) · {} out",
                    format_size(total)
                ));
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
                let total = self.out_bytes.fetch_add(*bytes, Ordering::Relaxed) + bytes;
                self.set_ticker(format!(
                    "carved {path} ({bytes} B) · {} out",
                    format_size(total)
                ));
            }
            ProgressEvent::CheckFinding { severity, code } => {
                if let Ok(mut log) = self.log.lock() {
                    log.push(format!("{}: {code}", severity.label()));
                    trim_log(&mut log);
                }
            }
            ProgressEvent::Stats { label, value } => match *label {
                "image_copied" => {
                    if let Ok(mut e) = self.eta.lock() {
                        e.update(*value, now);
                    }
                    let bad = self.bad_bytes.load(Ordering::Relaxed);
                    let of = self
                        .total_bytes
                        .map(|t| format!(" / {}", format_size(t)))
                        .unwrap_or_default();
                    self.set_ticker(format!(
                        "imaging {}{of} · bad {}",
                        format_size(*value),
                        format_size(bad)
                    ));
                }
                "image_bad" => self.bad_bytes.store(*value, Ordering::Relaxed),
                "carve_resume_lcn" => self.set_ticker(format!(
                    "resuming carve at LCN {value} (not re-reading the scanned prefix)"
                )),
                _ => self.set_ticker(format!("{label}={value}")),
            },
        }
        if let Ok(mut log) = self.log.lock() {
            // Imaging emits several events per block; keep the log readable.
            let noisy = matches!(
                event,
                ProgressEvent::ClusterRange { .. } | ProgressEvent::Stats { .. }
            );
            if !(self.image_mode && noisy) {
                log.push(event.to_string());
                trim_log(&mut log);
            }
        }
    }
}

fn trim_log(log: &mut Vec<String>) {
    if log.len() > 200 {
        let drain = log.len() - 200;
        log.drain(0..drain);
    }
}

/// True when any error in the chain looks like `PermissionDenied` (EACCES).
///
/// Walks `Display` + `source()` rather than `downcast_ref` so this works on
/// borrowed `dyn Error` without a `'static` bound (NtfsError / anyhow chains).
fn error_is_permission_denied(err: &dyn std::error::Error) -> bool {
    let mut cur: Option<&dyn std::error::Error> = Some(err);
    while let Some(e) = cur {
        let msg = e.to_string();
        if msg.contains("Permission denied") || msg.contains("os error 13") {
            return true;
        }
        cur = e.source();
    }
    false
}

/// Classify the first `std::io::Error` in an error chain (including the top
/// error itself) with the shared classifier in [`crate::ioerr`]. Walks
/// `source()` so `NtfsError::Io` / anyhow chains classify like bare io errors.
fn classify_error_chain(err: &(dyn std::error::Error + 'static)) -> Option<crate::ioerr::IoClass> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return Some(crate::ioerr::classify_io_error(io));
        }
        cur = e.source();
    }
    None
}

/// Ticker/log text for a failed device open or I/O action.
///
/// Permission denied gets an explicit `sudo` hint — the most common first-run
/// TUI failure when probing real `/dev` partitions as a normal user. Non-NTFS
/// boots (exFAT/FAT) are called out so users don't chase NTFS repair on the
/// wrong filesystem. Raw io errors are classified via [`crate::ioerr`] so a
/// vanished drive (ENODEV/ENXIO/ENOMEDIUM) or a read-only target (EROFS) gets
/// an actionable message instead of a bare errno.
fn explain_device_error(
    action: &str,
    path: &Path,
    err: &(dyn std::error::Error + 'static),
) -> String {
    match classify_error_chain(err) {
        // EACCES/EPERM: keep the first-run sudo hint verbatim.
        Some(crate::ioerr::IoClass::Permission) => format!(
            "{action} failed: permission denied opening {} — re-run as root (e.g. sudo chkntfs tui {})",
            path.display(),
            path.display()
        ),
        // Classes with a clear cause: user-facing text + actionable hint.
        Some(class @ (crate::ioerr::IoClass::DeviceGone
        | crate::ioerr::IoClass::DestinationFull
        | crate::ioerr::IoClass::ReadOnly
        | crate::ioerr::IoClass::NotFound
        | crate::ioerr::IoClass::TimedOut)) => {
            let msg = class.user_message();
            let mut out = format!("{action} failed: {msg} on {}: {err}", path.display());
            if let Some(hint) = class.hint() {
                out.push_str(" — ");
                out.push_str(&hint);
            }
            out
        }
        // Generic / no io::Error in the chain: original wording (including
        // the Display-based permission fallback for exotic chains).
        Some(crate::ioerr::IoClass::Generic) | None => {
            if error_is_permission_denied(err) {
                format!(
                    "{action} failed: permission denied opening {} — re-run as root (e.g. sudo chkntfs tui {})",
                    path.display(),
                    path.display()
                )
            } else if error_is_non_ntfs(err) {
                format!("{action} failed: {} is not NTFS ({err})", path.display())
            } else {
                format!("{action} failed: {}: {err}", path.display())
            }
        }
    }
}

fn error_is_non_ntfs(err: &dyn std::error::Error) -> bool {
    let mut cur: Option<&dyn std::error::Error> = Some(err);
    while let Some(e) = cur {
        let msg = e.to_string();
        if msg.contains("not NTFS") || msg.contains("bad OEM") || msg.contains("OEM \"") {
            return true;
        }
        cur = e.source();
    }
    false
}

/// Keep the TUI alive: show the failure in ticker + log and clear busy.
fn surface_action_error(app: &mut AppState, msg: String) {
    app.ticker = msg.clone();
    app.log.push(msg);
    trim_log(&mut app.log);
    app.busy = false;
}

/// Entry point for `chkntfs tui`.
pub fn run(devices: Vec<PathBuf>) -> Result<()> {
    let drives = if devices.is_empty() {
        // Classified error text here too — a /dev scan denied by permissions
        // or a vanished device should explain itself, not dump a raw errno.
        crate::rescue::discover_ntfs_candidates().map_err(|e| {
            anyhow::anyhow!(explain_device_error(
                "device discovery",
                Path::new("/dev"),
                e.as_ref()
            ))
        })?
    } else {
        devices
    };
    if drives.is_empty() {
        bail!("no devices given and none discovered under /dev/sd* / /dev/nvme*");
    }

    let (total_clusters, dirty, cluster_bytes, hibernated) = probe_geometry(&drives[0]);
    let mut app = AppState::new(
        drives,
        ClusterGrid::new(total_clusters, 72, 12),
        dirty,
        cluster_bytes,
    );
    app.hibernated = hibernated;
    detect_image(&mut app);
    reload_overlay(&mut app);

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
        let rows = size.height.saturating_sub(10).max(4) as usize;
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
        // Tree browser: navigation keys are consumed here; Esc closes the
        // view (never quits the app) after first clearing an open detail.
        if app.tree_view {
            use crossterm::event::KeyCode;
            let last = app.tree.len().saturating_sub(1);
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    app.tree_cursor = app.tree_cursor.saturating_sub(1);
                    app.tree_detail = None;
                    continue;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    app.tree_cursor = (app.tree_cursor + 1).min(last);
                    app.tree_detail = None;
                    continue;
                }
                KeyCode::PageUp => {
                    app.tree_cursor = app.tree_cursor.saturating_sub(10);
                    app.tree_detail = None;
                    continue;
                }
                KeyCode::PageDown => {
                    app.tree_cursor = (app.tree_cursor + 10).min(last);
                    app.tree_detail = None;
                    continue;
                }
                KeyCode::Home => {
                    app.tree_cursor = 0;
                    app.tree_detail = None;
                    continue;
                }
                KeyCode::End => {
                    app.tree_cursor = last;
                    app.tree_detail = None;
                    continue;
                }
                KeyCode::Enter => {
                    toggle_tree_detail(app);
                    continue;
                }
                KeyCode::Esc => {
                    if app.tree_detail.is_some() {
                        app.tree_detail = None;
                    } else {
                        close_tree_view(app);
                    }
                    continue;
                }
                KeyCode::Char('v') | KeyCode::Char('q') => {
                    close_tree_view(app);
                    continue;
                }
                _ => {}
            }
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
            KeyAction::Image => run_image_ui(terminal, app)?,
            KeyAction::AutoRescue => run_auto_rescue_ui(terminal, app)?,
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
            KeyAction::ToggleHash => {
                app.toggles.hash = !app.toggles.hash;
            }
            KeyAction::ToggleDryRun => {
                app.toggles.dry_run = !app.toggles.dry_run;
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
                detect_image(app);
                reload_overlay(app);
                app.ticker = format!("output → {}", app.output.display());
            }
            KeyAction::ZoomGrid => {
                app.grid.cycle_zoom();
                reload_overlay(app);
                app.ticker = format!(
                    "zoom: {} clusters/cell",
                    app.grid.clusters_per_bucket
                );
            }
            KeyAction::ToggleLog => {
                app.log_expanded = !app.log_expanded;
            }
            KeyAction::ViewManifest => open_tree_view(app),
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

    let live = Live::new(app, None);
    let sink = live.sink(app.cluster_bytes, app.cluster_bytes, false, None);

    let vol = match NtfsVolume::open(&path) {
        Ok(v) => v,
        Err(e) => {
            surface_action_error(app, explain_device_error("check", &path, &e));
            return Ok(());
        }
    };
    let report = match run_check_with(&vol, &sink) {
        Ok(r) => r,
        Err(e) => {
            surface_action_error(app, explain_device_error("check", &path, &e));
            return Ok(());
        }
    };
    live.sync(app);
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
        hash: t.hash,
        include: None,
        max_size: None,
        deleted: false,
        deleted_partial: false,
        carve: false,
        fragmented: false,
        fragmented_budget: None,
        deleted_hints: false,
        mft_carve: false,
        auto_fallback: false, // v0.13 headless rescue only; TUI keeps explicit modes
        dry_run: t.dry_run,
        adaptive: Default::default(),
        // Resume same-mode runs; force-restart when the mode/toggles change
        // so switching D↔R↔M against one output dir does not error.
        resume: true,
        force_restart: false,
        map: None,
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

/// Run `work` on a scoped thread while the UI keeps redrawing (live grid,
/// ticker, ETA). `S` / `P` / `Esc` / `Q` request a cooperative stop; no
/// other key is acted on until the run ends.
fn run_live<T: Send>(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut AppState,
    live: &Live,
    work: impl FnOnce() -> T + Send,
) -> Result<T> {
    std::thread::scope(|scope| {
        let handle = scope.spawn(work);
        let stop = Arc::clone(&app.stop);
        let ui = (|| -> Result<()> {
            loop {
                live.sync(app);
                terminal.draw(|f| views::draw(f, app))?;
                if handle.is_finished() {
                    return Ok(());
                }
                if !event::poll(Duration::from_millis(100))? {
                    continue;
                }
                let Event::Key(key) = event::read()? else {
                    continue;
                };
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                use crossterm::event::KeyCode;
                match key.code {
                    KeyCode::Char('s' | 'p' | 'q') | KeyCode::Esc => {
                        let already = stop.swap(true, Ordering::Relaxed);
                        live.note(if already {
                            "already stopping — waiting for the current phase to reach its checkpoint"
                        } else {
                            "stopping — progress is saved; run again to resume"
                        });
                    }
                    _ => {}
                }
            }
        })();
        if ui.is_err() {
            stop.store(true, Ordering::Relaxed);
        }
        let out = handle
            .join()
            .map_err(|_| anyhow::anyhow!("worker thread panicked"));
        ui?;
        live.sync(app);
        out
    })
}

fn run_recover_ui(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut AppState,
    mode: RecoverMode,
) -> Result<()> {
    detect_image(app);
    let path = app.recover_source();
    let mut opts = recover_options_from_toggles(app, mode);
    if app.using_image() {
        opts.map = Some(app.output.join(MAP_FILE));
    }
    if let Ok(Some(prior)) = RecoverSession::load(&session_path(&opts.output)) {
        if prior.options_fingerprint != fingerprint(&opts) {
            opts.force_restart = true;
        }
    }
    let label = mode_label(mode);
    let src_note = if app.using_image() { "image" } else { "device" };

    app.busy = true;
    app.tree_view = false;
    app.stop.store(false, Ordering::Relaxed);
    app.eta_secs = None;
    app.rate_bps = None;
    reload_overlay(app);
    app.ticker = format!(
        "{label} on {src_note} {} → {} …",
        path.display(),
        opts.output.display()
    );
    terminal.draw(|f| views::draw(f, app))?;

    // Whole-device scans have a meaningful total; MFT-record walks do not.
    let device_bytes = app.grid.total_clusters.saturating_mul(app.cluster_bytes);
    let (range_bytes, total) = match mode {
        RecoverMode::Deleted => (app.cluster_bytes, None),
        RecoverMode::Carve => (app.cluster_bytes, Some(device_bytes)),
        RecoverMode::MftCarve => (512, Some(device_bytes)),
    };
    let live = Live::new(app, total);
    let sink = live.sink(app.cluster_bytes, range_bytes, false, total);

    let stop = Arc::clone(&app.stop);
    let result = run_live(terminal, app, &live, || {
        run_recover_disk_stopped(&path, &opts, &sink, Some(stop.as_ref()))
    })?;
    app.eta_secs = None;
    app.rate_bps = None;

    let manifest = opts.output.join(MANIFEST_FILE);
    match result {
        Ok(stats) => {
            app.last_manifest = Some(manifest.clone());
            app.ticker = format_recover_ticker(&stats, &manifest);
            if opts.dry_run {
                app.ticker.push_str(" (dry-run: nothing written)");
            }
            app.log.push(app.ticker.clone());
            trim_log(&mut app.log);
        }
        Err(e) => {
            surface_action_error(app, explain_device_error(label, &path, e.as_ref()));
            return Ok(());
        }
    }
    app.busy = false;
    Ok(())
}

/// `A`: one-shot auto-rescue (`probe → optional image → recover`) via
/// [`crate::rescue::run_rescue_on`]. Prefers a completed `disk.img` the same
/// way the CLI rescue path / D/R/M do. `S`/`P`/`Q` cooperatively stop the
/// image and recover phases (between blocks/records/cluster chunks); the
/// short probe phase runs to completion.
fn run_auto_rescue_ui(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut AppState,
) -> Result<()> {
    if app.drives.is_empty() {
        app.ticker = "auto-rescue: no drive selected".into();
        return Ok(());
    }
    detect_image(app);
    let device = app.drives[app.drive_idx].clone();
    let output = app.output.clone();
    let stop = std::sync::Arc::clone(&app.stop);

    app.busy = true;
    app.tree_view = false;
    app.stop.store(false, Ordering::Relaxed);
    app.eta_secs = None;
    app.rate_bps = None;
    app.ticker = format!(
        "auto-rescue: probe|image|recover on {} → {} …",
        device.display(),
        output.display()
    );
    terminal.draw(|f| views::draw(f, app))?;

    let live = Live::new(app, None);
    live.note("auto-rescue: starting probe …");
    let result = run_live(terminal, app, &live, || {
        crate::rescue::run_rescue_on(&device, output, Some(stop.as_ref()))
    })?;
    live.sync(app);
    app.eta_secs = None;
    app.rate_bps = None;

    match result {
        Ok(summary) => {
            detect_image(app);
            reload_overlay(app);
            app.last_manifest = Some(app.output.join(MANIFEST_FILE));
            let imaged = if summary.imaged { ", imaged" } else { "" };
            let msg = format!(
                "auto-rescue done — {:?}{imaged}; probe {} ms | image {} ms | recover {} ms → {}",
                summary.class,
                summary.probe_ms,
                summary.image_ms,
                summary.recover_ms,
                summary.recover_source.display()
            );
            app.ticker = msg.clone();
            app.log.push(msg);
            trim_log(&mut app.log);
        }
        Err(e) => {
            surface_action_error(app, explain_device_error("auto-rescue", &device, e.as_ref()));
            return Ok(());
        }
    }
    app.busy = false;
    Ok(())
}

/// `G`: image the selected drive into `output/disk.img` (+ `disk.map`),
/// resuming from the map when one exists. Stop/pause saves the map.
fn run_image_ui(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut AppState,
) -> Result<()> {
    let source = app.drives[app.drive_idx].clone();
    let dest = app.output.join(IMAGE_FILE);
    let map = app.output.join(MAP_FILE);
    if let Err(e) = std::fs::create_dir_all(&app.output) {
        surface_action_error(
            app,
            format!("image failed: create {}: {e}", app.output.display()),
        );
        return Ok(());
    }

    app.busy = true;
    app.tree_view = false;
    app.stop.store(false, Ordering::Relaxed);
    app.eta_secs = None;
    app.rate_bps = None;
    reload_overlay(app);
    app.ticker = format!("imaging {} → {} …", source.display(), dest.display());
    terminal.draw(|f| views::draw(f, app))?;

    let total = crate::disk::Disk::open_ro(&source).map(|d| d.size).ok();
    let iopts = ImageOptions {
        source: source.clone(),
        dest: dest.clone(),
        map,
        sector_size: IMAGE_SECTOR,
        block_size: IMAGE_BLOCK,
        adaptive: Default::default(),
    };
    let live = Live::new(app, total);
    let sink = live.sink(app.cluster_bytes, IMAGE_SECTOR, true, total);
    let stop = Arc::clone(&app.stop);

    let result = run_live(terminal, app, &live, || {
        crate::recover::image::run_image_with(&iopts, &sink, Some(stop.as_ref()))
    })?;
    sink.finish();
    live.sync(app);
    app.eta_secs = None;
    app.rate_bps = None;

    match result {
        Ok(st) => {
            reload_overlay(app);
            let msg = if st.stopped {
                format!(
                    "image paused — {} of {} copied, {} bad; map saved, press G to resume",
                    format_size(st.finished),
                    format_size(st.size),
                    format_size(st.bad)
                )
            } else {
                app.image_path = Some(dest.clone());
                format!(
                    "image done — {} copied, {} bad, {} untried → {} (D/R/M now read the image)",
                    format_size(st.finished),
                    format_size(st.bad),
                    format_size(st.nontried),
                    dest.display()
                )
            };
            app.ticker = msg.clone();
            app.log.push(msg);
            trim_log(&mut app.log);
        }
        Err(e) => {
            surface_action_error(app, explain_device_error("image", &source, e.as_ref()));
            return Ok(());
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

    let vol = match NtfsVolume::open(&path) {
        Ok(v) => v,
        Err(e) => {
            surface_action_error(app, explain_device_error("fix", &path, &e));
            return Ok(());
        }
    };
    let mut plan = match fix::plan_fixes(&vol, /* clear_dirty: */ true, /* force: */ false) {
        Ok(p) => p,
        Err(e) => {
            surface_action_error(app, explain_device_error("fix", &path, &e));
            return Ok(());
        }
    };
    if app.toggles.deep {
        if let Err(e) = fix::plan_deep_fixes(&vol, &mut plan, /* rescan_bad: */ false) {
            surface_action_error(app, explain_device_error("fix", &path, &e));
            return Ok(());
        }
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

    let live = Live::new(app, None);
    let sink = live.sink(app.cluster_bytes, app.cluster_bytes, false, None);

    let vol_rw = match NtfsVolume::open_rw(&path) {
        Ok(v) => v,
        Err(e) => {
            // Keep the plan so the user can retry after fixing permissions.
            app.pending_fix_plan = Some(plan);
            app.fix_pending_confirm = true;
            surface_action_error(app, explain_device_error("fix apply", &path, &e));
            return Ok(());
        }
    };
    let written = match fix::apply_plan_with(&vol_rw, &plan, &sink, Some(app.stop.as_ref())) {
        Ok(n) => n,
        Err(e) => {
            surface_action_error(app, explain_device_error("fix apply", &path, &e));
            return Ok(());
        }
    };
    live.sync(app);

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

fn close_tree_view(app: &mut AppState) {
    app.tree_view = false;
    app.tree_detail = None;
    app.ticker = "closed output browser".into();
}

fn toggle_tree_detail(app: &mut AppState) {
    if app.tree_detail.is_some() {
        app.tree_detail = None;
    } else {
        app.tree_detail = app.tree.get(app.tree_cursor).map(|e| e.detail());
    }
}

fn open_tree_view(app: &mut AppState) {
    if app.tree_view {
        close_tree_view(app);
        return;
    }
    let manifest = app
        .last_manifest
        .clone()
        .unwrap_or_else(|| app.output.join(MANIFEST_FILE));
    let manifest = manifest.is_file().then_some(manifest);
    app.tree = build_tree(&app.output, manifest.as_deref());
    if app.tree.is_empty() {
        app.ticker = format!(
            "nothing recovered under {} — run D/R/M first",
            app.output.display()
        );
        return;
    }
    app.tree_cursor = 0;
    app.tree_detail = None;
    app.tree_view = true;
    app.log_expanded = false;
    app.ticker = format!(
        "{} — {} file(s) · ↑↓ move · Enter detail · V/Esc close",
        app.output.display(),
        app.tree.len()
    );
}

/// Paint `disk.map` onto the grid: finished → allocated, bad → bad.
/// Nontried ranges stay free. Safe to call repeatedly (paint only raises).
fn apply_map_overlay(grid: &mut ClusterGrid, map: &MapFile, cluster_bytes: u64) {
    let cb = cluster_bytes.max(1);
    for r in map.ranges() {
        let state = match r.status {
            Status::Finished => CellState::Allocated,
            Status::Bad => CellState::Bad,
            Status::Nontried => continue,
        };
        grid.paint_range(r.offset / cb, r.len.div_ceil(cb).max(1), state);
    }
}

/// Reload the durable bad/finished overlay from `output/disk.map`.
fn reload_overlay(app: &mut AppState) {
    let map_path = app.output.join(MAP_FILE);
    if let Ok(Some(map)) = MapFile::load(&map_path) {
        apply_map_overlay(&mut app.grid, &map, app.cluster_bytes);
    }
}

/// Adopt `output/disk.img` as the recover source when it matches the
/// selected drive's size; otherwise fall back to the live device.
fn detect_image(app: &mut AppState) {
    let img = app.output.join(IMAGE_FILE);
    let drive = &app.drives[app.drive_idx];
    let matches = std::fs::metadata(&img).is_ok_and(|m| m.is_file())
        && image_matches_drive(&img, drive)
        // An interrupted image still has unread ranges: not a recover source.
        && matches!(MapFile::load(&app.output.join(MAP_FILE)), Ok(Some(m)) if m.bytes(Status::Nontried) == 0);
    app.image_path = matches.then_some(img);
}

fn image_matches_drive(img: &Path, drive: &Path) -> bool {
    let (Ok(a), Ok(b)) = (crate::disk::Disk::open_ro(img), crate::disk::Disk::open_ro(drive))
    else {
        return false;
    };
    a.size == b.size
}

fn reload_drive(app: &mut AppState) {
    let path = app.drives[app.drive_idx].clone();
    let (clusters, dirty, cluster_bytes, hibernated) = probe_geometry(&path);
    app.grid = ClusterGrid::new(clusters.max(1), app.grid.cols, app.grid.rows);
    app.dirty = dirty;
    app.hibernated = hibernated;
    app.cluster_bytes = cluster_bytes;
    app.eta_secs = None;
    app.rate_bps = None;
    detect_image(app);
    reload_overlay(app);
    app.ticker = format!("selected {}", path.display());
}

/// `(clusters, dirty, bytes_per_cluster, hibernated)`. A dying drive often has
/// an unreadable boot sector: fall back to raw size / 4 KiB so the grid (and
/// imaging) still work. Hibernation is best-effort (errors → not hibernated).
fn probe_geometry(path: &Path) -> (u64, bool, u64, bool) {
    if let Ok(vol) = NtfsVolume::open(path) {
        let dirty = volume_metadata(&vol)
            .ok()
            .map(|(_, info)| info.is_dirty())
            .unwrap_or(false);
        let hibernated = crate::hiber::detect_hibernation(&vol)
            .map(|s| s.is_hibernated())
            .unwrap_or(false);
        return (
            vol.boot.total_clusters().max(1),
            dirty,
            vol.bytes_per_cluster(),
            hibernated,
        );
    }
    match crate::disk::Disk::open_ro(path) {
        Ok(d) => ((d.size / 4096).max(1), false, 4096, false),
        Err(_) => (1, false, 4096, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::NtfsError;
    use crate::events::NullSink;

    fn test_app(cols: usize, rows: usize, clusters: u64) -> AppState {
        let mut app = AppState::new(
            vec![PathBuf::from("/dev/sdb")],
            ClusterGrid::new(clusters, cols, rows),
            false,
            4096,
        );
        app.output = PathBuf::from("/tmp/out");
        app.ticker = "idle".into();
        app
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("chkntfs_tui_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ui_sink_paints_grid() {
        let live = Live::from_parts(&ClusterGrid::new(1000, 20, 5), "", &[], None);
        let sink = live.sink(512, 512, false, None);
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
        let g = live.grid.lock().unwrap();
        assert!(g.cells().iter().any(|c| *c == CellState::Reading || *c == CellState::Writing));
        let _ = NullSink; // keep import warm in test profile
    }

    #[test]
    fn image_mode_settles_reading_and_keeps_bad() {
        // 100 clusters of 4096 B in a 10x1 grid: 10 clusters per cell.
        let live = Live::from_parts(&ClusterGrid::new(100, 10, 1), "", &[], Some(409_600));
        let sink = live.sink(4096, 512, true, Some(409_600));
        // Sector units: 8 sectors per cluster. First cell, then second cell.
        sink.emit(ProgressEvent::ClusterRange {
            start: 0,
            count: 8,
            state: ClusterState::Reading,
        });
        sink.emit(ProgressEvent::ClusterRange {
            start: 80, // cluster 10 → cell 1
            count: 8,
            state: ClusterState::Reading,
        });
        sink.emit(ProgressEvent::Bad {
            offset: 10 * 4096,
            len: 4096,
        });
        sink.emit(ProgressEvent::Stats {
            label: "image_copied",
            value: 4096,
        });
        {
            let g = live.grid.lock().unwrap();
            assert_eq!(g.cells()[0], CellState::Allocated, "previous read settled");
            assert_eq!(g.cells()[1], CellState::Bad);
        }
        assert!(live.ticker.lock().unwrap().contains("imaging 4.0K / 400K"));
        sink.finish();
        let g = live.grid.lock().unwrap();
        assert!(!g.cells().contains(&CellState::Reading));
    }

    #[test]
    fn scan_sink_feeds_eta() {
        let live = Live::from_parts(&ClusterGrid::new(1000, 10, 1), "", &[], Some(4_096_000));
        let sink = live.sink(4096, 4096, false, Some(4_096_000));
        sink.emit(ProgressEvent::ClusterRange {
            start: 0,
            count: 100,
            state: ClusterState::Reading,
        });
        let e = live.eta.lock().unwrap();
        // First sample only anchors the clock.
        assert_eq!(e.eta_secs(), None);
    }

    #[test]
    fn map_overlay_paints_bad_and_finished() {
        use crate::recover::image::MapFile;
        // 100 clusters × 4096 B, 10 cells of 10 clusters each.
        let mut grid = ClusterGrid::new(100, 10, 1);
        let mut map = MapFile::new(100 * 4096, 512);
        map.set(0, 20 * 4096, Status::Finished);
        map.set(50 * 4096, 4096, Status::Bad);
        apply_map_overlay(&mut grid, &map, 4096);
        let c = grid.cells();
        assert_eq!(c[0], CellState::Allocated);
        assert_eq!(c[1], CellState::Allocated);
        assert_eq!(c[2], CellState::Free);
        assert_eq!(c[5], CellState::Bad);
    }

    #[test]
    fn overlay_reloads_from_disk_map() {
        use crate::recover::image::MapFile;
        let d = scratch("overlay");
        let mut map = MapFile::new(100 * 4096, 512);
        map.set(0, 100 * 4096, Status::Finished);
        map.set(90 * 4096, 4096, Status::Bad);
        map.save(&d.join(MAP_FILE)).unwrap();

        let mut app = test_app(10, 1, 100);
        app.output = d.clone();
        reload_overlay(&mut app);
        assert_eq!(app.grid.cells()[0], CellState::Allocated);
        assert_eq!(app.grid.cells()[9], CellState::Bad);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn recover_source_prefers_existing_image() {
        let d = scratch("source");
        let mut app = test_app(10, 1, 100);
        assert_eq!(app.recover_source(), PathBuf::from("/dev/sdb"));
        assert!(!app.using_image());
        let img = d.join(IMAGE_FILE);
        app.image_path = Some(img.clone());
        assert_eq!(app.recover_source(), PathBuf::from("/dev/sdb")); // not created yet
        std::fs::write(&img, b"x").unwrap();
        assert_eq!(app.recover_source(), img);
        assert!(app.using_image());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tree_detail_toggles_with_enter() {
        let mut app = test_app(10, 1, 100);
        app.tree = vec![TreeEntry {
            path: "a.txt".into(),
            status: None,
            size: 3,
            on_disk: true,
            mft_record: None,
            sha256: None,
            unreadable: 0,
            reason: None,
        }];
        app.tree_view = true;
        toggle_tree_detail(&mut app);
        assert!(app.tree_detail.as_deref().unwrap().contains("a.txt"));
        toggle_tree_detail(&mut app);
        assert!(app.tree_detail.is_none());
        close_tree_view(&mut app);
        assert!(!app.tree_view);
    }

    #[test]
    fn snapshot_stable_shape() {
        let app = test_app(40, 8, 500);
        let snap = views::snapshot_80x24(&app);
        assert!(snap.lines().count() >= 8);
        assert!(snap.contains("[C]heck"));
        assert!(snap.contains("[A]uto-rescue"));
    }

    #[test]
    fn auto_rescue_key_dispatches() {
        // Pressing A maps to AutoRescue; the event loop schedules run_auto_rescue_ui.
        assert_eq!(
            map_key(crossterm::event::KeyCode::Char('a')),
            KeyAction::AutoRescue
        );
    }

    #[test]
    fn toggles_default_rescue_on() {
        let t = Toggles::default();
        assert!(t.rescue);
        assert!(t.frag);
        assert!(t.hints);
        assert!(!t.partial);
        assert!(!t.hash);
        assert!(!t.dry_run);
    }

    #[test]
    fn recover_options_map_toggles_per_mode() {
        let mut app = test_app(10, 4, 100);
        app.toggles = Toggles {
            rescue: true,
            deep: false,
            frag: true,
            hints: true,
            partial: true,
            hash: true,
            dry_run: true,
            budget: 4096,
        };

        let d = recover_options_from_toggles(&app, RecoverMode::Deleted);
        assert!(d.deleted);
        assert!(d.deleted_partial);
        assert!(d.deleted_hints);
        assert!(d.rescue);
        assert!(d.hash);
        assert!(d.dry_run);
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

        app.toggles.hash = false;
        app.toggles.dry_run = false;
        let off = recover_options_from_toggles(&app, RecoverMode::Deleted);
        assert!(!off.hash);
        assert!(!off.dry_run);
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

    #[test]
    fn permission_denied_is_detected_in_error_chain() {
        let io = std::io::Error::from_raw_os_error(13); // EACCES
        assert_eq!(io.kind(), std::io::ErrorKind::PermissionDenied);
        let nested = NtfsError::Io {
            offset: 0,
            source: io,
        };
        assert!(error_is_permission_denied(&nested));

        let other = NtfsError::Parse("not a permission issue".into());
        assert!(!error_is_permission_denied(&other));
    }

    #[test]
    fn explain_device_error_mentions_sudo_on_eacces() {
        let err = NtfsError::Io {
            offset: 0,
            source: std::io::Error::from_raw_os_error(13),
        };
        let msg = explain_device_error("check", Path::new("/dev/sda1"), &err);
        assert!(msg.contains("permission denied"), "{msg}");
        assert!(msg.contains("sudo chkntfs tui /dev/sda1"), "{msg}");
        assert!(msg.starts_with("check failed:"), "{msg}");
    }

    #[test]
    fn explain_device_error_keeps_generic_message_otherwise() {
        let err = NtfsError::Parse("boot destroyed".into());
        let msg = explain_device_error("check", Path::new("/tmp/x.img"), &err);
        assert!(msg.contains("boot destroyed"), "{msg}");
        assert!(!msg.contains("sudo"), "{msg}");
    }

    #[test]
    fn explain_device_error_calls_out_exfat() {
        let err = NtfsError::BadOem {
            found: *b"exFAT   ",
        };
        let msg = explain_device_error("check", Path::new("/dev/sda1"), &err);
        assert!(msg.contains("not NTFS"), "{msg}");
        assert!(msg.contains("exFAT"), "{msg}");
        assert!(msg.contains("/dev/sda1"), "{msg}");
    }

    #[test]
    fn surface_action_error_keeps_tui_alive_and_clears_busy() {
        let mut app = test_app(10, 4, 100);
        app.busy = true;
        surface_action_error(
            &mut app,
            explain_device_error(
                "check",
                Path::new("/dev/sda1"),
                &NtfsError::Io {
                    offset: 0,
                    source: std::io::Error::from_raw_os_error(13),
                },
            ),
        );
        assert!(!app.busy);
        assert!(app.ticker.contains("permission denied"));
        assert!(app.ticker.contains("sudo"));
        assert_eq!(app.log.len(), 1);
        assert_eq!(app.log[0], app.ticker);
    }

    #[test]
    fn open_ro_permission_denied_on_chmod_000_file() {
        // Mirrors the first-run TUI failure: open fails with EACCES before any
        // NTFS parse happens. Uses a regular file (block devices need root).
        let dir = scratch("eacces");
        let path = dir.join("locked.img");
        std::fs::write(&path, vec![0u8; 4096]).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        // On Unix, mode 0o000 denies even the owner.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let err = crate::disk::Disk::open_ro(&path).unwrap_err();
        assert!(
            error_is_permission_denied(&err),
            "expected EACCES, got {err}"
        );
        let msg = explain_device_error("check", &path, &err);
        assert!(msg.contains("permission denied"), "{msg}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn explain_device_error_maps_enxio_enodev_enomedium_to_device_gone() {
        // ENXIO (6) / ENODEV (19) / ENOMEDIUM (123): the drive vanished —
        // ENODEV even surfaces as ErrorKind::NotFound, which is why the raw
        // errno is classified before the kind.
        for errno in [6, 19, 123] {
            let err = NtfsError::Io {
                offset: 0,
                source: std::io::Error::from_raw_os_error(errno),
            };
            let msg = explain_device_error("image", Path::new("/dev/sdb"), &err);
            assert!(
                msg.contains("device disappeared"),
                "errno {errno}: {msg}"
            );
            assert!(msg.contains("unplugged"), "errno {errno}: {msg}");
            assert!(msg.contains("reconnect"), "errno {errno}: {msg}");
            assert!(!msg.contains("sudo"), "errno {errno}: {msg}");
        }
    }

    #[test]
    fn explain_device_error_maps_errofs_to_read_only() {
        let err = NtfsError::Io {
            offset: 0,
            source: std::io::Error::from_raw_os_error(30), // EROFS
        };
        let msg = explain_device_error("fix apply", Path::new("/dev/sdb"), &err);
        assert!(msg.contains("read-only"), "{msg}");
        assert!(!msg.contains("sudo"), "{msg}");
    }

    #[test]
    fn explain_device_error_maps_enospc_to_destination_full() {
        let err = NtfsError::Io {
            offset: 0,
            source: std::io::Error::from_raw_os_error(28), // ENOSPC
        };
        let msg = explain_device_error("image", Path::new("/mnt/out/disk.img"), &err);
        assert!(msg.contains("full"), "{msg}");
        assert!(!msg.contains("sudo"), "{msg}");
    }

    #[test]
    fn explain_device_error_keeps_sudo_hint_on_eperm() {
        // EPERM (1) is ErrorKind::PermissionDenied but its Display text is
        // "Operation not permitted", so the old string match missed it; the
        // classifier must still produce the sudo hint.
        let io = std::io::Error::from_raw_os_error(1);
        assert_eq!(io.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(!io.to_string().contains("Permission denied"));
        let err = NtfsError::Io { offset: 0, source: io };
        let msg = explain_device_error("check", Path::new("/dev/sda1"), &err);
        assert!(msg.contains("permission denied"), "{msg}");
        assert!(msg.contains("sudo chkntfs tui /dev/sda1"), "{msg}");
    }

    #[test]
    fn classified_io_errors_reach_error_window_and_app_survives() {
        // errno → substring the classified message must contain. Every case
        // goes through surface_action_error (the error surface that keeps the
        // TUI alive): busy must clear and the message must land in ticker +
        // log verbatim — no panic, no abort.
        let cases: &[(i32, &str)] = &[
            (19, "device disappeared"),            // ENODEV
            (6, "unplugged"),                      // ENXIO
            (30, "read-only"),                     // EROFS
            (1, "sudo chkntfs tui /dev/sdb"),      // EPERM
        ];
        for &(errno, needle) in cases {
            let mut app = test_app(10, 4, 100);
            app.busy = true;
            surface_action_error(
                &mut app,
                explain_device_error(
                    "check",
                    Path::new("/dev/sdb"),
                    &NtfsError::Io {
                        offset: 0,
                        source: std::io::Error::from_raw_os_error(errno),
                    },
                ),
            );
            assert!(!app.busy, "errno {errno}: TUI must stay usable");
            assert!(
                app.ticker.contains(needle),
                "errno {errno}: ticker was: {}",
                app.ticker
            );
            assert_eq!(app.log.len(), 1, "errno {errno}");
            assert_eq!(app.log[0], app.ticker, "errno {errno}");
        }
    }
}
