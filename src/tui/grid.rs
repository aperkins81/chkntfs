//! Cluster-map grid: bucket aggregation + Win98-style state precedence.

use crate::events::ClusterState;

/// Precedence for bucket display (highest wins).
/// writing > bad > reading > fixed > recovered > carved > allocated > free
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CellState {
    Free = 0,
    Allocated = 1,
    Carved = 2,
    Recovered = 3,
    Fixed = 4,
    Reading = 5,
    Bad = 6,
    Writing = 7,
}

impl CellState {
    pub fn glyph(self) -> char {
        match self {
            CellState::Free => '░',
            CellState::Allocated => '▓',
            CellState::Carved => '●',
            CellState::Recovered => '♥',
            CellState::Fixed => '▲',
            CellState::Reading => '▒',
            CellState::Bad => '◆',
            CellState::Writing => '█',
        }
    }
}

impl From<ClusterState> for CellState {
    fn from(s: ClusterState) -> Self {
        match s {
            ClusterState::Free => CellState::Free,
            ClusterState::Allocated => CellState::Allocated,
            ClusterState::Carved => CellState::Carved,
            ClusterState::Recovered => CellState::Recovered,
            ClusterState::Fixed => CellState::Fixed,
            ClusterState::Reading => CellState::Reading,
            ClusterState::Bad => CellState::Bad,
            ClusterState::Writing => CellState::Writing,
        }
    }
}

/// Auto-scaled cluster map: one cell covers `clusters_per_bucket` LCNs.
#[derive(Debug, Clone)]
pub struct ClusterGrid {
    pub total_clusters: u64,
    pub clusters_per_bucket: u64,
    pub cols: usize,
    pub rows: usize,
    cells: Vec<CellState>,
}

impl ClusterGrid {
    pub fn new(total_clusters: u64, cols: usize, rows: usize) -> Self {
        let cols = cols.max(1);
        let rows = rows.max(1);
        let n = cols * rows;
        let clusters_per_bucket = total_clusters
            .div_ceil(n as u64)
            .max(1);
        Self {
            total_clusters,
            clusters_per_bucket,
            cols,
            rows,
            cells: vec![CellState::Free; n],
        }
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let old = self.cells.clone();
        let old_cols = self.cols;
        let old_rows = self.rows;
        *self = Self::new(self.total_clusters, cols, rows);
        // Best-effort remap: copy overlapping region.
        for r in 0..old_rows.min(self.rows) {
            for c in 0..old_cols.min(self.cols) {
                self.cells[r * self.cols + c] = old[r * old_cols + c];
            }
        }
    }

    /// Cycle zoom: finer (halve bucket) ↔ coarser (double), clamped.
    pub fn cycle_zoom(&mut self) {
        let baseline = (self.total_clusters / (self.cols * self.rows) as u64).max(1);
        let next = if self.clusters_per_bucket <= 1 {
            baseline.max(2)
        } else if self.clusters_per_bucket > baseline {
            self.clusters_per_bucket.saturating_div(2).max(1)
        } else {
            self.clusters_per_bucket.saturating_mul(2)
        };
        self.clusters_per_bucket = next;
        self.cells.fill(CellState::Free);
    }

    fn bucket_for_lcn(&self, lcn: u64) -> Option<usize> {
        if self.total_clusters == 0 {
            return None;
        }
        let idx = (lcn / self.clusters_per_bucket) as usize;
        if idx < self.cells.len() {
            Some(idx)
        } else {
            Some(self.cells.len() - 1)
        }
    }

    pub fn paint_range(&mut self, start: u64, count: u64, state: CellState) {
        if count == 0 {
            return;
        }
        let end = start.saturating_add(count).saturating_sub(1);
        let Some(b0) = self.bucket_for_lcn(start) else {
            return;
        };
        let b1 = self.bucket_for_lcn(end).unwrap_or(b0);
        for i in b0..=b1 {
            if state > self.cells[i] {
                self.cells[i] = state;
            }
        }
    }

    /// Replace `from` with `to` across the buckets covering the range
    /// (used to settle a transient `Reading` cursor once the read is done).
    pub fn replace_range(&mut self, start: u64, count: u64, from: CellState, to: CellState) {
        if count == 0 {
            return;
        }
        let end = start.saturating_add(count).saturating_sub(1);
        let Some(b0) = self.bucket_for_lcn(start) else {
            return;
        };
        let b1 = self.bucket_for_lcn(end).unwrap_or(b0);
        for i in b0..=b1 {
            if self.cells[i] == from {
                self.cells[i] = to;
            }
        }
    }

    pub fn paint_cluster_state(&mut self, start: u64, count: u64, state: ClusterState) {
        self.paint_range(start, count, CellState::from(state));
    }

    pub fn cells(&self) -> &[CellState] {
        &self.cells
    }

    /// Plain glyph rows for headless snapshots / unit tests.
    #[cfg(test)]
    pub fn render_lines(&self) -> Vec<String> {
        let mut lines = Vec::with_capacity(self.rows);
        for r in 0..self.rows {
            let mut s = String::with_capacity(self.cols);
            for c in 0..self.cols {
                s.push(self.cells[r * self.cols + c].glyph());
            }
            lines.push(s);
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_writing_beats_bad() {
        assert!(CellState::Writing > CellState::Bad);
        assert!(CellState::Bad > CellState::Reading);
        assert!(CellState::Reading > CellState::Fixed);
        assert!(CellState::Fixed > CellState::Recovered);
        assert!(CellState::Recovered > CellState::Carved);
        assert!(CellState::Carved > CellState::Allocated);
        assert!(CellState::Allocated > CellState::Free);
    }

    #[test]
    fn paint_keeps_higher_precedence() {
        let mut g = ClusterGrid::new(100, 10, 1);
        g.paint_range(0, 10, CellState::Allocated);
        g.paint_range(0, 10, CellState::Reading);
        g.paint_range(0, 10, CellState::Free); // must not downgrade
        assert_eq!(g.cells()[0], CellState::Reading);
        g.paint_range(0, 10, CellState::Writing);
        assert_eq!(g.cells()[0], CellState::Writing);
    }

    #[test]
    fn buckets_cover_whole_volume() {
        let g = ClusterGrid::new(10_000, 40, 10);
        assert_eq!(g.cells().len(), 400);
        assert!(g.clusters_per_bucket >= 25);
        let lines = g.render_lines();
        assert_eq!(lines.len(), 10);
        assert_eq!(lines[0].chars().count(), 40);
    }

    #[test]
    fn glyphs_are_distinct() {
        let mut seen = std::collections::HashSet::new();
        for s in [
            CellState::Free,
            CellState::Allocated,
            CellState::Carved,
            CellState::Recovered,
            CellState::Fixed,
            CellState::Reading,
            CellState::Bad,
            CellState::Writing,
        ] {
            assert!(seen.insert(s.glyph()), "duplicate glyph for {:?}", s);
        }
    }
}
