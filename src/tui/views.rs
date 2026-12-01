//! Static chrome: drive bar, legend, actions, toggles, ticker.

use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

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
            Constraint::Length(3),  // toggles
            Constraint::Length(2),  // ticker
        ])
        .split(area);

    draw_header(frame, chunks[0], app);
    draw_grid(frame, chunks[1], &app.grid);
    draw_legend(frame, chunks[2]);
    draw_actions(frame, chunks[3]);
    draw_toggles(frame, chunks[4], app);
    draw_ticker(frame, chunks[5], app);

    if app.manifest_view {
        draw_manifest_pager(frame, area, app);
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

fn draw_manifest_pager(frame: &mut Frame, area: Rect, app: &AppState) {
    let pager_area = Rect {
        x: area.x + 1,
        y: area.y + 1,
        width: area.width.saturating_sub(2),
        height: area.height.saturating_sub(2),
    };
    let visible = pager_area.height.saturating_sub(2) as usize;
    let start = app.manifest_scroll.min(app.manifest_lines.len().saturating_sub(1));
    let end = (start + visible).min(app.manifest_lines.len());
    let lines: Vec<Line> = app.manifest_lines[start..end]
        .iter()
        .map(|s| {
            // Truncate long JSONL rows so the pager stays readable.
            let shown = if s.len() > 200 {
                format!("{}…", &s[..200])
            } else {
                s.clone()
            };
            Line::from(shown)
        })
        .collect();
    let title = format!(
        " Manifest {}/{} (V/Esc close · ↑↓ scroll) ",
        start.saturating_add(1).min(app.manifest_lines.len()),
        app.manifest_lines.len()
    );
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .style(Style::default().bg(Color::Black).fg(Color::Cyan));
    frame.render_widget(Paragraph::new(lines).block(block), pager_area);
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
    let status = if app.dirty {
        "DIRTY"
    } else {
        "clean"
    };
    let line = Line::from(vec![
        Span::styled(
            title,
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("  {drive} · NTFS · {status}")),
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
        " cluster map · {} clusters/cell · [G] zoom ",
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
        Line::from("[C]heck   f[I]x --yes   [D] recover deleted   ca[R]ve   [M]ft-carve"),
        Line::from("[S]top   [P]ause   [O]utput dir   [V]iew manifest   [L]og   [G]rid zoom"),
    ];
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().title(" Actions ").borders(Borders::ALL)),
        area,
    );
}

fn draw_toggles(frame: &mut Frame, area: Rect, app: &AppState) {
    let on = |b: bool| if b { '1' } else { '0' };
    let line = format!(
        " [1]rescue:{}  [2]deep:{}  [3]frag:{}  [4]hints:{}  [5]partial:{}  [6]budget:{}  out:{} ",
        on(app.toggles.rescue),
        on(app.toggles.deep),
        on(app.toggles.frag),
        on(app.toggles.hints),
        on(app.toggles.partial),
        app.toggles.budget,
        app.output.display(),
    );
    frame.render_widget(
        Paragraph::new(Line::from(line)).block(
            Block::default()
                .title(" Toggles (1=on · 0=off) ")
                .borders(Borders::ALL),
        ),
        area,
    );
}

fn draw_ticker(frame: &mut Frame, area: Rect, app: &AppState) {
    let style = if app.busy {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::Green)
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(app.ticker.clone(), style)))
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
    out.push_str("[C]heck [I]fix [D]eleted [R]carve [M]ft [S]top\n");
    out.push_str(&format!(
        "rescue:{} deep:{} frag:{}\n",
        app.toggles.rescue as u8, app.toggles.deep as u8, app.toggles.frag as u8
    ));
    out.push_str(&app.ticker);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::Toggles;
    use std::path::PathBuf;

    #[test]
    fn snapshot_contains_chrome() {
        let mut app = AppState {
            drives: vec![PathBuf::from("/dev/sdb")],
            drive_idx: 0,
            grid: ClusterGrid::new(1000, 40, 8),
            toggles: Toggles::default(),
            output: PathBuf::from("/tmp/out"),
            ticker: "idle".into(),
            busy: false,
            dirty: true,
            log: vec!["hello".into()],
            log_expanded: false,
            fix_pending_confirm: false,
            pending_fix_plan: None,
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            paused: false,
            last_manifest: None,
            manifest_view: false,
            manifest_lines: Vec::new(),
            manifest_scroll: 0,
        };
        app.grid.paint_range(0, 50, CellState::Reading);
        let snap = snapshot_80x24(&app);
        assert!(snap.contains("Disk Doctor"));
        assert!(snap.contains("[C]heck"));
        assert!(snap.contains("rescue:1") || snap.contains("rescue:0"));
        assert!(snap.contains("idle"));
        assert!(snap.contains(CellState::Reading.glyph()));
    }
}
