//! Static chrome: drive bar, legend, actions, toggles, ticker.

use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

use super::eta::{format_eta, format_size};
use super::grid::{CellState, ClusterGrid};
use super::AppState;

pub fn draw(frame: &mut Frame, app: &AppState) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),  // title + drive
            Constraint::Min(6),     // grid
            Constraint::Length(4),  // legend
            Constraint::Length(4),  // actions
            Constraint::Length(4),  // toggles
            Constraint::Length(2),  // ticker
        ])
        .split(area);

    draw_header(frame, chunks[0], app);
    draw_grid(frame, chunks[1], &app.grid);
    draw_legend(frame, chunks[2]);
    draw_actions(frame, chunks[3]);
    draw_toggles(frame, chunks[4], app);
    draw_ticker(frame, chunks[5], app);

    if app.tree_view {
        draw_tree_browser(frame, area, app);
    } else if app.log_expanded {
        let log_area = Rect {
            x: area.x + 2,
            y: area.y + 2,
            width: area.width.saturating_sub(4),
            height: area.height.saturating_sub(4),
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

fn draw_tree_browser(frame: &mut Frame, area: Rect, app: &AppState) {
    let pane = Rect {
        x: area.x + 1,
        y: area.y + 1,
        width: area.width.saturating_sub(2),
        height: area.height.saturating_sub(2),
    };
    // Reserve the last inner row for the detail line when one is open.
    let detail_rows = usize::from(app.tree_detail.is_some());
    let visible = (pane.height.saturating_sub(2) as usize).saturating_sub(detail_rows);
    let cursor = app.tree_cursor.min(app.tree.len().saturating_sub(1));
    let (start, end) = tree_window(cursor, app.tree.len(), visible);
    let width = pane.width.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = app.tree[start..end]
        .iter()
        .enumerate()
        .map(|(i, e)| {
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
            Line::from(Span::styled(text, style))
        })
        .collect();
    if let Some(d) = &app.tree_detail {
        lines.push(Line::from(Span::styled(
            d.chars().take(width.max(1)).collect::<String>(),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )));
    }
    let title = format!(
        " Recovered {}/{} · {} (↑↓ move · Enter detail · V/Esc close) ",
        if app.tree.is_empty() { 0 } else { cursor + 1 },
        app.tree.len(),
        app.output.display()
    );
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .style(Style::default().bg(Color::Black).fg(Color::Cyan));
    frame.render_widget(Paragraph::new(lines).block(block), pane);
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

fn draw_header(frame: &mut Frame, area: Rect, app: &AppState) {
    let drive = app
        .drives
        .get(app.drive_idx)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(no device)".into());
    let title = format!(
        " chkntfs — Disk Doctor   drive {} of {} ",
        app.drive_idx + 1,
        app.drives.len().max(1)
    );
    // Bad-cluster count needs $BadClus runlist parse; skip for now (not cheap
    // enough to block header paint / drive switch).
    let status = format_status_flags(app.dirty, app.hibernated, None);
    let src = if app.using_image() { "image" } else { "device" };
    let line = Line::from(vec![
        Span::styled(
            title,
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("  {drive} · NTFS · {status} · src: {src}")),
        Span::raw("  [Tab] next  [B] prev  [Q] quit"),
    ]);
    frame.render_widget(
        Paragraph::new(line).block(Block::default().borders(Borders::ALL)),
        area,
    );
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

fn draw_grid(frame: &mut Frame, area: Rect, grid: &ClusterGrid) {
    let inner_w = area.width.saturating_sub(2) as usize;
    let inner_h = area.height.saturating_sub(2) as usize;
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
    let title = format!(
        " cluster map · {} clusters/cell · [Z] zoom ",
        grid.clusters_per_bucket
    );
    frame.render_widget(
        Paragraph::new(text).block(Block::default().title(title).borders(Borders::ALL)),
        area,
    );
}

fn draw_legend(frame: &mut Frame, area: Rect) {
    let row1 = Line::from(vec![
        Span::raw(format!(" {} allocated   {} free        ", CellState::Allocated.glyph(), CellState::Free.glyph())),
        Span::styled(
            format!("{} reading now   ", CellState::Reading.glyph()),
            Style::default().fg(Color::Cyan),
        ),
        Span::styled(
            format!("{} writing/fixing ", CellState::Writing.glyph()),
            Style::default().fg(Color::Yellow),
        ),
    ]);
    let row2 = format!(
        " {} bad sector  {} fixed       {} recovered     {} carved hit ",
        CellState::Bad.glyph(),
        CellState::Fixed.glyph(),
        CellState::Recovered.glyph(),
        CellState::Carved.glyph(),
    );
    frame.render_widget(
        Paragraph::new(vec![row1, Line::from(row2)])
            .block(Block::default().title(" Legend ").borders(Borders::ALL)),
        area,
    );
}

fn draw_actions(frame: &mut Frame, area: Rect) {
    let lines = vec![
        Line::from("[C]heck  f[I]x --yes  [D] deleted  ca[R]ve  [M]ft-carve  [G] image  [A]uto-rescue"),
        Line::from("[S]/P] stop  [O]utput  [V]iew tree  [L]og  [Z]oom"),
    ];
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().title(" Actions ").borders(Borders::ALL)),
        area,
    );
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
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .title(" Toggles (1=on · 0=off) ")
                .borders(Borders::ALL),
        ),
        area,
    );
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
        Paragraph::new(Line::from(Span::styled(ticker_text(app), style)))
            .block(Block::default().borders(Borders::ALL)),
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
