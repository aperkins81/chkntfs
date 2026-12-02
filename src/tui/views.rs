//! Static chrome inside one Win98-style window frame: header/status line,
//! cluster grid, divider, and a compact legend/actions/toggles/ticker status
//! area. No nested boxes — sections are separated by blank space or a single
//! thin divider.

use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph},
    Frame,
};

use super::eta::{format_eta, format_size};
use super::grid::{CellState, ClusterGrid};
use super::AppState;

pub fn draw(frame: &mut Frame, app: &AppState) {
    let area = frame.area();
    let drive = app
        .drives
        .get(app.drive_idx)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(no device)".into());
    // The one and only box: a Win98 double-line window frame titled with the
    // selected volume/device. Everything else renders inside `inner`.
    let outer = Block::default()
        .title(format!(" chkntfs — Disk Doctor — {drive} "))
        .borders(Borders::ALL)
        .border_type(BorderType::Double);
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header / status line
            Constraint::Min(4),   // cluster map (split when tree browser is open)
            Constraint::Length(1), // thin divider + cluster-map label
            Constraint::Length(6), // compact status area
        ])
        .split(inner);

    draw_header(frame, rows[0], app);

    // Main area: grid alone, or grid | vertical divider | tree browser.
    if app.tree_view {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(60),
                Constraint::Length(1),
                Constraint::Min(20),
            ])
            .split(rows[1]);
        draw_grid(frame, cols[0], &app.grid);
        draw_vdivider(frame, cols[1]);
        draw_tree_browser(frame, cols[2], app);
    } else {
        draw_grid(frame, rows[1], &app.grid);
    }

    draw_hdivider(frame, rows[2], &app.grid);

    let status = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // legend
            Constraint::Length(2), // actions / shortcuts
            Constraint::Length(2), // toggles
            Constraint::Length(1), // ticker
        ])
        .split(rows[3]);
    draw_legend(frame, status[0]);
    draw_actions(frame, status[1]);
    draw_toggles(frame, status[2], app);
    draw_ticker(frame, status[3], app);

    if app.log_expanded {
        // Floating log window: a popup, so it keeps its own retro frame.
        let log_area = Rect {
            x: inner.x + 1,
            y: inner.y + 1,
            width: inner.width.saturating_sub(2),
            height: inner.height.saturating_sub(2),
        };
        let lines: Vec<Line> = app
            .log
            .iter()
            .rev()
            .take(log_area.height.saturating_sub(2) as usize)
            .rev()
            .map(|s| Line::from(s.as_str()))
            .collect();
        let block = Block::default()
            .title(" Log (L to close) ")
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .style(Style::default().bg(Color::Black));
        frame.render_widget(Paragraph::new(lines).block(block), log_area);
    }
}

/// Scroll window keeping `cursor` visible: `(start, end)` into `len` rows.
pub fn tree_window(cursor: usize, len: usize, visible: usize) -> (usize, usize) {
    if visible == 0 || len == 0 {
        return (0, 0);
    }
    let max_start = len.saturating_sub(visible);
    let start = cursor.saturating_sub(visible / 2).min(max_start);
    (start, (start + visible).min(len))
}

/// Side pane next to the grid (no box of its own; a thin vertical divider
/// separates it). One bold header row, the browsable list, and — when a row
/// is expanded — a bottom detail row.
fn draw_tree_browser(frame: &mut Frame, area: Rect, app: &AppState) {
    if area.width < 3 || area.height < 2 {
        return;
    }
    let detail_rows = usize::from(app.tree_detail.is_some());
    let cursor = app.tree_cursor.min(app.tree.len().saturating_sub(1));
    // Header row plus the optional bottom detail row are not list rows.
    let visible = (area.height as usize).saturating_sub(1 + detail_rows);
    let (start, end) = tree_window(cursor, app.tree.len(), visible);
    let width = area.width as usize;
    let mut lines: Vec<Line> = Vec::with_capacity(area.height as usize);
    lines.push(Line::from(Span::styled(
        format!(
            " Recovered {}/{} ",
            if app.tree.is_empty() { 0 } else { cursor + 1 },
            app.tree.len()
        ),
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    )));
    for (i, e) in app.tree[start..end].iter().enumerate() {
        let mut text: String = e.line().chars().take(width.max(1)).collect();
        let selected = start + i == cursor;
        if selected {
            text = format!("{text:<width$}");
        }
        let fg = match e.status {
            Some(ref st) if st.is_terminal_success() => Color::Cyan,
            Some(_) => Color::Red,
            None => Color::Gray,
        };
        let style = if selected {
            Style::default().fg(Color::Black).bg(fg)
        } else {
            Style::default().fg(fg)
        };
        lines.push(Line::from(Span::styled(text, style)));
    }
    if let Some(d) = &app.tree_detail {
        lines.push(Line::from(Span::styled(
            d.chars().take(width.max(1)).collect::<String>(),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

/// Compact volume flags for the header (`DIRTY · HIBER · BAD:n`, or `clean`).
///
/// `bad_clusters` is optional: pass `Some` only when a cheap metadata read is
/// available; skip expensive `$BadClus` rescans.
pub(crate) fn format_status_flags(
    dirty: bool,
    hibernated: bool,
    bad_clusters: Option<u64>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if dirty {
        parts.push("DIRTY".into());
    }
    if hibernated {
        parts.push("HIBER".into());
    }
    if let Some(n) = bad_clusters {
        parts.push(format!("BAD:{n}"));
    }
    if parts.is_empty() {
        "clean".into()
    } else {
        parts.join(" · ")
    }
}

/// Header/status line directly under the frame title: drive N of M plus the
/// volume state and the drive-switch/quit hints.
fn draw_header(frame: &mut Frame, area: Rect, app: &AppState) {
    // Bad-cluster count needs $BadClus runlist parse; skip for now (not cheap
    // enough to block header paint / drive switch).
    let status = format_status_flags(app.dirty, app.hibernated, None);
    let src = if app.using_image() { "image" } else { "device" };
    let line = Line::from(vec![
        Span::styled(
            format!("drive {} of {}", app.drive_idx + 1, app.drives.len().max(1)),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(" · NTFS · {status} · src: {src}")),
        Span::raw("  [Tab] next  [B] prev  [Q] quit"),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn cell_style(state: CellState) -> Style {
    match state {
        CellState::Writing => Style::default().fg(Color::Yellow),
        CellState::Reading => Style::default().fg(Color::Cyan),
        CellState::Bad => Style::default().fg(Color::Red),
        CellState::Fixed => Style::default().fg(Color::Green),
        CellState::Recovered | CellState::Carved => Style::default().fg(Color::Magenta),
        _ => Style::default(),
    }
}

/// Cluster map filling its whole area (no box; the divider below carries the
/// old grid title as its label).
fn draw_grid(frame: &mut Frame, area: Rect, grid: &ClusterGrid) {
    let inner_w = area.width as usize;
    let inner_h = area.height as usize;
    let mut text: Vec<Line> = Vec::with_capacity(inner_h);
    for r in 0..inner_h {
        let src_r = if grid.rows == inner_h {
            r
        } else {
            r * grid.rows / inner_h.max(1)
        };
        let mut spans = Vec::with_capacity(inner_w);
        for c in 0..inner_w {
            let src_c = if grid.cols == inner_w {
                c
            } else {
                c * grid.cols / inner_w.max(1)
            };
            let idx = src_r.min(grid.rows.saturating_sub(1)) * grid.cols
                + src_c.min(grid.cols.saturating_sub(1));
            let state = grid.cells().get(idx).copied().unwrap_or(CellState::Free);
            spans.push(Span::styled(state.glyph().to_string(), cell_style(state)));
        }
        text.push(Line::from(spans));
    }
    frame.render_widget(Paragraph::new(text), area);
}

/// Thin horizontal divider between the grid and the status area; the
/// cluster-map scale label sits embedded in it, Win98 status-bar style.
fn draw_hdivider(frame: &mut Frame, area: Rect, grid: &ClusterGrid) {
    let label = format!(
        " cluster map · {} clusters/cell · [Z] zoom ",
        grid.clusters_per_bucket
    );
    let fill = area
        .width
        .saturating_sub(2 + label.chars().count() as u16);
    let line = Line::from(vec![
        Span::raw("──"),
        Span::styled(label, Style::default().fg(Color::Yellow)),
        Span::raw("─".repeat(fill as usize)),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

/// One-column vertical divider between the grid and the tree pane.
fn draw_vdivider(frame: &mut Frame, area: Rect) {
    let text: Vec<Line> = (0..area.height).map(|_| Line::from("│")).collect();
    frame.render_widget(Paragraph::new(text), area);
}

/// Single-line legend inside the status area (glyph colors match the grid).
fn draw_legend(frame: &mut Frame, area: Rect) {
    let spans = vec![
        Span::raw(format!(
            "{} allocated {} free ",
            CellState::Allocated.glyph(),
            CellState::Free.glyph()
        )),
        Span::styled(
            format!("{} reading ", CellState::Reading.glyph()),
            Style::default().fg(Color::Cyan),
        ),
        Span::styled(
            format!("{} writing ", CellState::Writing.glyph()),
            Style::default().fg(Color::Yellow),
        ),
        Span::raw(format!(
            "{} bad {} fixed ",
            CellState::Bad.glyph(),
            CellState::Fixed.glyph()
        )),
        Span::styled(
            format!(
                "{} recovered {} carved",
                CellState::Recovered.glyph(),
                CellState::Carved.glyph()
            ),
            Style::default().fg(Color::Magenta),
        ),
    ];
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_actions(frame: &mut Frame, area: Rect) {
    let lines = vec![
        Line::from("[C]heck  f[I]x --yes  [D] deleted  ca[R]ve  [M]ft-carve  [G] image"),
        Line::from("[A]uto-rescue  [S]top/[P]ause  [O]utput  [V]iew tree  [L]og  [Z]oom"),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_toggles(frame: &mut Frame, area: Rect, app: &AppState) {
    let on = |b: bool| if b { '1' } else { '0' };
    let t = &app.toggles;
    let lines = vec![
        Line::from(format!(
            " [1]rescue:{}  [2]deep:{}  [3]frag:{}  [4]hints:{}  [5]partial:{}  [6]budget:{}",
            on(t.rescue),
            on(t.deep),
            on(t.frag),
            on(t.hints),
            on(t.partial),
            t.budget,
        )),
        Line::from(format!(
            " [7]hash:{}  [8]dry:{}  out:{} ",
            on(t.hash),
            on(t.dry_run),
            app.output.display(),
        )),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

/// Ticker line: message plus `· 12M/s · ETA mm:ss` while a run reports one.
pub fn ticker_text(app: &AppState) -> String {
    let mut out = app.ticker.clone();
    if let Some(r) = app.rate_bps {
        out.push_str(&format!(" · {}/s", format_size(r as u64)));
    }
    if let Some(eta) = app.eta_secs {
        out.push_str(&format!(" · ETA {}", format_eta(eta)));
    }
    out
}

fn draw_ticker(frame: &mut Frame, area: Rect, app: &AppState) {
    let style = if app.busy {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::Green)
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(ticker_text(app), style))),
        area,
    );
}

/// 80×24 snapshot for tests (no terminal required).
#[cfg(test)]
pub fn snapshot_80x24(app: &AppState) -> String {
    let mut grid_lines = app.grid.render_lines();
    while grid_lines.len() < 10 {
        grid_lines.push(String::new());
    }
    let mut out = String::new();
    out.push_str("chkntfs — Disk Doctor\n");
    out.push_str(&format!(
        "drive {} / {}\n",
        app.drive_idx + 1,
        app.drives.len().max(1)
    ));
    for line in grid_lines.iter().take(10) {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!(
        "LEGEND {}{}{}{}\n",
        CellState::Allocated.glyph(),
        CellState::Free.glyph(),
        CellState::Reading.glyph(),
        CellState::Writing.glyph()
    ));
    out.push_str("[C]heck [I]fix [D]eleted [R]carve [M]ft [G]image [A]uto-rescue [Z]oom [S]top\n");
    out.push_str(&format!(
        "rescue:{} deep:{} frag:{} hash:{} dry:{}\n",
        app.toggles.rescue as u8,
        app.toggles.deep as u8,
        app.toggles.frag as u8,
        app.toggles.hash as u8,
        app.toggles.dry_run as u8
    ));
    out.push_str(&ticker_text(app));
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::tree::TreeEntry;
    use ratatui::{backend::TestBackend, Terminal};
    use std::path::PathBuf;

    fn test_app() -> AppState {
        let mut app = AppState::new(
            vec![PathBuf::from("/dev/sdb")],
            ClusterGrid::new(1000, 40, 8),
            true,
            4096,
        );
        app.output = PathBuf::from("/tmp/out");
        app.ticker = "idle".into();
        app.log = vec!["hello".into()];
        app
    }

    /// Render one 80×24 frame and return it as a char matrix.
    fn render_chars(app: &AppState) -> Vec<Vec<char>> {
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|f| draw(f, app)).unwrap();
        let buf = terminal.backend().buffer();
        let mut rows = Vec::new();
        for y in 0..24 {
            let mut row = Vec::new();
            for x in 0..80 {
                row.push(buf[(x, y)].symbol().chars().next().unwrap_or(' '));
            }
            rows.push(row);
        }
        rows
    }

    fn one_line(rows: &[Vec<char>], y: usize) -> String {
        rows[y].iter().collect()
    }

    #[test]
    fn base_console_has_exactly_one_outer_frame() {
        let mut app = test_app();
        app.grid.paint_range(0, 50, CellState::Allocated);
        let rows = render_chars(&app);
        // Win98 double-line frame on the whole console.
        assert_eq!(rows[0][0], '╔');
        assert_eq!(rows[23][0], '╚');
        assert_eq!(rows[0][79], '╗');
        assert_eq!(rows[23][79], '╝');
        // Drive name lives in the frame title.
        assert!(one_line(&rows, 0).contains("/dev/sdb"));
        // No nested single-line boxes anywhere in the base console.
        let flat: String = rows.iter().flatten().collect();
        assert!(!flat.contains('┌') && !flat.contains('└'));
        assert_eq!(flat.matches('╔').count(), 1);
        // Content inside the frame: header, grid glyphs, thin divider,
        // shortcuts, toggles, ticker.
        assert!(one_line(&rows, 1).contains("drive 1 of 1"));
        assert!(rows.iter().any(|r| r.contains(&'▓') && r.contains(&'░')));
        assert!(rows.iter().any(|r| {
            let s: String = r.iter().collect();
            s.contains("clusters/cell") && s.matches('─').count() >= 30
        }));
        assert!(one_line(&rows, 17).contains("allocated"));
        assert!(one_line(&rows, 18).contains("[C]heck"));
        // Full shortcut labels fit inside the frame at 80 columns (no clipping)
        // and the stop/pause binding is spelled out.
        assert!(one_line(&rows, 19).contains("[A]uto-rescue"));
        assert!(one_line(&rows, 19).contains("[S]top/[P]ause"));
        assert!(one_line(&rows, 19).contains("[Z]oom"));
        assert!(one_line(&rows, 20).contains("[1]rescue:"));
        assert!(one_line(&rows, 22).contains("idle"));
    }

    #[test]
    fn tree_browser_is_a_side_pane_with_one_divider() {
        let mut app = test_app();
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
        let rows = render_chars(&app);
        let flat: String = rows.iter().flatten().collect();
        // Side pane, not a popup: no second window frame.
        assert_eq!(flat.matches('╔').count(), 1);
        assert!(flat.contains("Recovered 1/1"));
        // Exactly one vertical divider column next to the pane.
        let divider_cols: Vec<usize> = (0..80)
            .filter(|&x| rows.iter().any(|r| r[x] == '│'))
            .collect();
        assert_eq!(divider_cols.len(), 1, "expected one vertical divider");
        // The tree pane is to the right of the divider.
        let x = divider_cols[0];
        assert!(x > 40);
        assert!(rows.iter().any(|r| r[x..].contains(&'a')));
    }

    #[test]
    fn log_popup_keeps_its_own_floating_frame() {
        let mut app = test_app();
        app.log_expanded = true;
        let rows = render_chars(&app);
        assert_eq!(rows[2][2], '╔'); // inset popup frame
        assert!(one_line(&rows, 2).contains("Log (L to close)"));
    }

    #[test]
    fn snapshot_contains_chrome() {
        let mut app = test_app();
        app.grid.paint_range(0, 50, CellState::Reading);
        let snap = snapshot_80x24(&app);
        assert!(snap.contains("Disk Doctor"));
        assert!(snap.contains("[C]heck"));
        assert!(snap.contains("[G]image"));
        assert!(snap.contains("[Z]oom"));
        assert!(snap.contains("hash:0 dry:0"));
        assert!(snap.contains("rescue:1") || snap.contains("rescue:0"));
        assert!(snap.contains("idle"));
        assert!(snap.contains(CellState::Reading.glyph()));
    }

    #[test]
    fn ticker_appends_rate_and_eta() {
        let mut app = test_app();
        assert_eq!(ticker_text(&app), "idle");
        app.rate_bps = Some(12.0 * 1024.0 * 1024.0);
        app.eta_secs = Some(125);
        assert_eq!(ticker_text(&app), "idle · 12M/s · ETA 02:05");
    }

    #[test]
    fn tree_window_follows_cursor() {
        assert_eq!(tree_window(0, 100, 10), (0, 10));
        assert_eq!(tree_window(50, 100, 10), (45, 55));
        assert_eq!(tree_window(99, 100, 10), (90, 100));
        assert_eq!(tree_window(2, 3, 10), (0, 3));
        assert_eq!(tree_window(0, 0, 10), (0, 0));
    }

    #[test]
    fn format_status_flags_compacts_known_bits() {
        assert_eq!(format_status_flags(false, false, None), "clean");
        assert_eq!(format_status_flags(true, false, None), "DIRTY");
        assert_eq!(format_status_flags(false, true, None), "HIBER");
        assert_eq!(
            format_status_flags(true, true, None),
            "DIRTY · HIBER"
        );
        assert_eq!(
            format_status_flags(true, true, Some(3)),
            "DIRTY · HIBER · BAD:3"
        );
        assert_eq!(format_status_flags(false, false, Some(0)), "BAD:0");
    }
}
