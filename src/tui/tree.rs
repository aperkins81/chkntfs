//! Recovered-output tree: on-disk files merged with manifest status.

use std::collections::BTreeMap;
use std::path::Path;

use crate::recover::manifest::{ManifestEntry, RecoverStatus, MANIFEST_FILE};

use super::eta::format_size;
use super::grid::CellState;

/// Housekeeping files that live in the output dir but are not recovered data.
const RESERVED: [&str; 5] = [
    MANIFEST_FILE,
    "session.json",
    "disk.img",
    "disk.map",
    "disk.map.tmp",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    pub path: String,
    pub status: Option<RecoverStatus>,
    pub size: u64,
    pub on_disk: bool,
    pub mft_record: Option<u64>,
    pub sha256: Option<String>,
    pub unreadable: usize,
    pub reason: Option<String>,
}

pub fn status_label(status: Option<&RecoverStatus>) -> &'static str {
    match status {
        Some(RecoverStatus::Ok) => "ok",
        Some(RecoverStatus::Partial) => "partial",
        Some(RecoverStatus::Failed) => "failed",
        Some(RecoverStatus::Skipped) => "skipped",
        Some(RecoverStatus::Encrypted) => "encrypted",
        Some(RecoverStatus::Deleted) => "deleted",
        Some(RecoverStatus::Carved) => "carved",
        Some(RecoverStatus::CarvedFrag) => "carved-frag",
        Some(RecoverStatus::CarvedPartial) => "carved-partial",
        Some(RecoverStatus::MftCarved) => "mft-carved",
        None => "on-disk",
    }
}

/// Same glyph vocabulary as the cluster grid: ♥ recovered, ● carved,
/// ◆ problem (partial/failed/…), ░ unknown (file present, no manifest row).
pub fn status_glyph(status: Option<&RecoverStatus>) -> char {
    match status {
        Some(RecoverStatus::Ok | RecoverStatus::Deleted) => CellState::Recovered.glyph(),
        Some(
            RecoverStatus::Carved | RecoverStatus::CarvedFrag | RecoverStatus::MftCarved,
        ) => CellState::Carved.glyph(),
        Some(
            RecoverStatus::Partial
            | RecoverStatus::CarvedPartial
            | RecoverStatus::Failed
            | RecoverStatus::Skipped
            | RecoverStatus::Encrypted,
        ) => CellState::Bad.glyph(),
        None => CellState::Free.glyph(),
    }
}

impl TreeEntry {
    /// `♥ path/to/file  ok  12K`
    pub fn line(&self) -> String {
        format!(
            "{} {}  {}  {}",
            status_glyph(self.status.as_ref()),
            self.path,
            status_label(self.status.as_ref()),
            format_size(self.size)
        )
    }

    /// One-line detail shown on Enter.
    pub fn detail(&self) -> String {
        let mut parts = vec![
            self.path.clone(),
            status_label(self.status.as_ref()).to_string(),
            format!("{} B", self.size),
        ];
        if let Some(r) = self.mft_record {
            parts.push(format!("mft #{r}"));
        }
        if let Some(h) = &self.sha256 {
            parts.push(format!("sha256 {}…", &h[..h.len().min(12)]));
        }
        if self.unreadable > 0 {
            parts.push(format!("{} unreadable range(s)", self.unreadable));
        }
        if let Some(r) = &self.reason {
            parts.push(format!("reason: {r}"));
        }
        if !self.on_disk {
            parts.push("not on disk".into());
        }
        parts.join(" · ")
    }
}

fn walk(dir: &Path, rel: &str, out: &mut Vec<(String, u64)>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if rel.is_empty() && RESERVED.contains(&name.as_str()) {
            continue;
        }
        let rel_path = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        match e.file_type() {
            Ok(t) if t.is_dir() => walk(&e.path(), &rel_path, out),
            Ok(t) if t.is_file() => {
                out.push((rel_path, e.metadata().map(|m| m.len()).unwrap_or(0)));
            }
            _ => {}
        }
    }
}

fn entry_key(m: &ManifestEntry) -> String {
    match &m.stream {
        Some(s) => format!("{}:{s}", m.path),
        None => m.path.clone(),
    }
}

/// Walk `output` and merge manifest rows (when `manifest` is readable).
/// Manifest-only rows (failed / skipped files) are kept with
/// `on_disk == false`. Result is sorted by path.
pub fn build_tree(output: &Path, manifest: Option<&Path>) -> Vec<TreeEntry> {
    let mut map: BTreeMap<String, TreeEntry> = BTreeMap::new();

    if let Some(text) = manifest.and_then(|p| std::fs::read_to_string(p).ok()) {
        for line in text.lines() {
            let Ok(m) = serde_json::from_str::<ManifestEntry>(line) else {
                continue;
            };
            map.insert(
                entry_key(&m),
                TreeEntry {
                    path: entry_key(&m),
                    status: Some(m.status.clone()),
                    size: m.size,
                    on_disk: false,
                    mft_record: Some(m.mft_record),
                    sha256: m.sha256.clone(),
                    unreadable: m.unreadable.len(),
                    reason: m.reason.clone(),
                },
            );
        }
    }

    let mut files = Vec::new();
    walk(output, "", &mut files);
    for (rel, size) in files {
        match map.get_mut(&rel) {
            Some(e) => e.on_disk = true,
            None => {
                map.insert(
                    rel.clone(),
                    TreeEntry {
                        path: rel,
                        status: None,
                        size,
                        on_disk: true,
                        mft_record: None,
                        sha256: None,
                        unreadable: 0,
                        reason: None,
                    },
                );
            }
        }
    }
    map.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("chkntfs_tree_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn merges_disk_and_manifest() {
        let d = scratch("merge");
        std::fs::create_dir_all(d.join("docs")).unwrap();
        std::fs::write(d.join("docs/a.txt"), vec![0u8; 12 * 1024]).unwrap();
        std::fs::write(d.join("stray.bin"), b"xy").unwrap();
        std::fs::write(d.join("disk.img"), b"image").unwrap();
        std::fs::write(d.join("disk.map"), b"map").unwrap();
        let manifest = d.join(MANIFEST_FILE);
        std::fs::write(
            &manifest,
            concat!(
                r#"{"path":"docs/a.txt","mft_record":5,"size":12288,"status":"ok"}"#,
                "\n",
                r#"{"path":"gone.dat","mft_record":9,"size":10,"status":"failed","reason":"unreadable"}"#,
                "\nnot json\n",
            ),
        )
        .unwrap();

        let tree = build_tree(&d, Some(&manifest));
        let paths: Vec<_> = tree.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["docs/a.txt", "gone.dat", "stray.bin"]);

        assert_eq!(tree[0].line(), "♥ docs/a.txt  ok  12K");
        assert!(tree[0].on_disk);
        assert!(tree[1].line().starts_with("◆ gone.dat  failed"));
        assert!(!tree[1].on_disk);
        assert!(tree[1].detail().contains("reason: unreadable"));
        assert!(tree[1].detail().contains("not on disk"));
        assert_eq!(tree[2].status, None);
        assert!(tree[2].line().contains("on-disk"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_output_is_empty() {
        let tree = build_tree(Path::new("/nonexistent/chkntfs-tree"), None);
        assert!(tree.is_empty());
    }
}
