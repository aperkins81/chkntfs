//! JSONL recovery manifest and human-readable summary.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::extract::RecoverOptions;
use super::reader::UnreadableRange;

/// File name of the JSONL manifest inside `--output`.
pub const MANIFEST_FILE: &str = "recover-manifest.jsonl";

/// Resume key: `(path, stream, mft_record)`. The record number disambiguates
/// distinct files that reconstruct to the same path.
pub type CompletedKey = (String, Option<String>, u64);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RecoverStatus {
    Ok,
    Partial,
    Failed,
    Skipped,
    Encrypted,
    /// Successfully extracted from a free (deleted) MFT record.
    Deleted,
    /// File reconstructed by signature carving (no usable MFT).
    Carved,
    /// Reassembled from discontiguous clusters via block-scoring (v0.8.0).
    CarvedFrag,
    /// Fragmented chain that did not fully validate; emitted best-effort.
    CarvedPartial,
    /// File extracted via MFT carving (R5): reduced confidence — record
    /// numbering was recovered by reference and records may be stale.
    #[serde(rename = "mft-carved")] // snake_case would give "mft_carved"
    MftCarved,
}

impl RecoverStatus {
    /// Terminal success: the file's content was written and need not be
    /// retried on resume. Failed / Skipped / Encrypted may succeed later.
    pub fn is_terminal_success(&self) -> bool {
        matches!(
            self,
            RecoverStatus::Ok
                | RecoverStatus::Partial
                | RecoverStatus::Deleted
                | RecoverStatus::Carved
                | RecoverStatus::CarvedFrag
                | RecoverStatus::CarvedPartial
                | RecoverStatus::MftCarved
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub path: String,
    pub mft_record: u64,
    pub size: u64,
    pub status: RecoverStatus,
    /// Named `$DATA` stream name when this entry is an ADS (None = unnamed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<UnreadableRangeSer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnreadableRangeSer {
    pub offset: u64,
    pub len: u64,
}

impl From<&UnreadableRange> for UnreadableRangeSer {
    fn from(r: &UnreadableRange) -> Self {
        Self {
            offset: r.offset,
            len: r.len,
        }
    }
}

#[derive(Debug, Default)]
pub struct RecoverStats {
    pub extracted: u64,
    pub partial: u64,
    pub failed: u64,
    pub skipped: u64,
    pub encrypted: u64,
    pub deleted: u64,
    pub carved: u64,
    pub carved_frag: u64,
    pub carved_partial: u64,
    pub bytes_written: u64,
    pub unreadable_sectors: u64,
    /// Files extracted with status `mft-carved` (R5 MFT carving).
    pub mft_carved: u64,
    /// Carved records whose number was recovered by reference.
    pub mft_ref_matched: u64,
    /// Carved records emitted with synthetic `mft-<offset>/` ids.
    pub mft_synthetic: u64,
    /// Files skipped because a resumed session already recovered them.
    pub resumed_skipped: u64,
}

impl RecoverStats {
    pub fn note(&mut self, entry: &ManifestEntry, sector_size: u64) {
        match entry.status {
            RecoverStatus::Ok => {
                self.extracted += 1;
                self.bytes_written += entry.size;
            }
            RecoverStatus::Partial => {
                self.partial += 1;
                self.bytes_written += entry.size;
            }
            RecoverStatus::Failed => self.failed += 1,
            RecoverStatus::Skipped => self.skipped += 1,
            RecoverStatus::Encrypted => self.encrypted += 1,
            RecoverStatus::Deleted => {
                self.deleted += 1;
                self.bytes_written += entry.size;
            }
            RecoverStatus::Carved => {
                self.carved += 1;
                self.bytes_written += entry.size;
            }
            RecoverStatus::CarvedFrag => {
                self.carved_frag += 1;
                self.bytes_written += entry.size;
            }
            RecoverStatus::CarvedPartial => {
                self.carved_partial += 1;
                self.bytes_written += entry.size;
            }
            RecoverStatus::MftCarved => {
                self.mft_carved += 1;
                self.bytes_written += entry.size;
            }
        }
        for r in &entry.unreadable {
            self.unreadable_sectors += r.len.div_ceil(sector_size.max(1));
        }
    }
}

/// Collect keys of terminal-success entries from JSONL manifest text.
///
/// Unparseable lines (e.g. a torn final line after a crash) are ignored, as
/// are `--dry-run` entries, which never wrote any content.
pub fn completed_from_reader(r: impl BufRead) -> HashSet<CompletedKey> {
    let mut set = HashSet::new();
    for line in r.lines().map_while(Result::ok) {
        let Ok(e) = serde_json::from_str::<ManifestEntry>(&line) else {
            continue;
        };
        if !e.status.is_terminal_success() {
            continue;
        }
        if e.reason.as_deref().is_some_and(|r| r.starts_with("dry-run")) {
            continue;
        }
        set.insert((e.path, e.stream, e.mft_record));
    }
    set
}

/// Load the completed set from a manifest file (empty when absent).
pub fn load_completed(path: &Path) -> std::io::Result<HashSet<CompletedKey>> {
    match File::open(path) {
        Ok(f) => Ok(completed_from_reader(BufReader::new(f))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashSet::new()),
        Err(e) => Err(e),
    }
}

pub struct ManifestWriter {
    path: PathBuf,
    file: BufWriter<File>,
    pub stats: RecoverStats,
    sector_size: u64,
    /// Entries a prior (resumed) run already recovered; see [`Self::already_done`].
    completed: HashSet<CompletedKey>,
}

impl ManifestWriter {
    /// Fresh manifest: truncates any existing file.
    pub fn create(dir: &Path, sector_size: u64) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(MANIFEST_FILE);
        let file = BufWriter::new(File::create(&path)?);
        Ok(Self {
            path,
            file,
            stats: RecoverStats::default(),
            sector_size,
            completed: HashSet::new(),
        })
    }

    /// Open the manifest for a recover run. With resume on (and not
    /// `--force-restart` / `--dry-run`) an existing manifest is kept: its
    /// completed entries are indexed and new entries are appended.
    /// Otherwise behaves like [`Self::create`].
    pub fn for_run(dir: &Path, sector_size: u64, opts: &RecoverOptions) -> std::io::Result<Self> {
        if !opts.resume || opts.force_restart || opts.dry_run {
            return Self::create(dir, sector_size);
        }
        std::fs::create_dir_all(dir)?;
        let path = dir.join(MANIFEST_FILE);
        let completed = load_completed(&path)?;
        let mut raw = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&path)?;
        // A crash can leave a torn last line; start new entries on a fresh line.
        let len = raw.metadata()?.len();
        if len > 0 {
            raw.seek(SeekFrom::Start(len - 1))?;
            let mut last = [0u8; 1];
            raw.read_exact(&mut last)?;
            if last[0] != b'\n' {
                raw.write_all(b"\n")?;
            }
        }
        Ok(Self {
            path,
            file: BufWriter::new(raw),
            stats: RecoverStats::default(),
            sector_size,
            completed,
        })
    }

    /// True (and counted as `resumed_skipped`) when a prior run already
    /// recovered this file, so the caller must not re-extract it.
    pub fn already_done(&mut self, path: &str, stream: Option<&str>, mft_record: u64) -> bool {
        if self.completed.is_empty() {
            return false;
        }
        let key = (path.to_string(), stream.map(str::to_string), mft_record);
        if self.completed.contains(&key) {
            self.stats.resumed_skipped += 1;
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub fn completed_len(&self) -> usize {
        self.completed.len()
    }

    pub fn write_entry(&mut self, entry: &ManifestEntry) -> std::io::Result<()> {
        self.stats.note(entry, self.sector_size);
        serde_json::to_writer(&mut self.file, entry)?;
        self.file.write_all(b"\n")?;
        // Flush per entry: the manifest is the resume ledger, so it must
        // survive a crash/power-loss on a dying-drive run.
        self.file.flush()?;
        Ok(())
    }

    pub fn finish(mut self) -> std::io::Result<(PathBuf, RecoverStats)> {
        self.file.flush()?;
        Ok((self.path, self.stats))
    }
}

/// One recover-summary row. 14 fits the longest label ("bytes written")
/// plus one space.
fn stat_field(label: &str, value: impl std::fmt::Display) {
    println!("{label:<14}: {value}");
}

pub fn print_summary(stats: &RecoverStats, manifest_path: &Path) {
    println!("---");
    stat_field(
        "recovered",
        format!(
            "{} ok, {} deleted, {} carved, {} carved-frag, {} carved-partial, {} mft-carved, {} partial, {} failed, {} skipped, {} encrypted",
            stats.extracted,
            stats.deleted,
            stats.carved,
            stats.carved_frag,
            stats.carved_partial,
            stats.mft_carved,
            stats.partial,
            stats.failed,
            stats.skipped,
            stats.encrypted
        ),
    );
    if stats.mft_ref_matched > 0 || stats.mft_synthetic > 0 {
        stat_field(
            "mft-carve",
            format!(
                "{} records matched by reference (real numbers), {} synthetic ids",
                stats.mft_ref_matched, stats.mft_synthetic
            ),
        );
    }
    if stats.resumed_skipped > 0 {
        stat_field(
            "resumed",
            format!(
                "{} files already recovered in a prior run were skipped",
                stats.resumed_skipped
            ),
        );
    }
    stat_field(
        "bytes written",
        format!(
            "{} | unreadable sectors: {}",
            stats.bytes_written, stats.unreadable_sectors
        ),
    );
    stat_field("manifest", manifest_path.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_serializes() {
        let e = ManifestEntry {
            path: "a/b.txt".into(),
            mft_record: 42,
            size: 10,
            status: RecoverStatus::Partial,
            stream: None,
            sha256: None,
            unreadable: vec![UnreadableRangeSer {
                offset: 100,
                len: 512,
            }],
            reason: Some("bad sector".into()),
        };
        let s = serde_json::to_string(&e).unwrap();
        assert!(s.contains("\"partial\""));
        assert!(s.contains("unreadable"));
    }

    #[test]
    fn deleted_status_serializes() {
        let e = ManifestEntry {
            path: "deleted/docs/gone.txt".into(),
            mft_record: 99,
            size: 12,
            status: RecoverStatus::Deleted,
            stream: None,
            sha256: None,
            unreadable: vec![],
            reason: None,
        };
        let s = serde_json::to_string(&e).unwrap();
        assert!(s.contains("\"deleted\""));
        let mut stats = RecoverStats::default();
        stats.note(&e, 512);
        assert_eq!(stats.deleted, 1);
        assert_eq!(stats.bytes_written, 12);
    }

    #[test]
    fn mft_carved_status_serializes() {
        let e = ManifestEntry {
            path: "mft-1048576/orphan.txt".into(),
            mft_record: 1048576,
            size: 5,
            status: RecoverStatus::MftCarved,
            stream: None,
            sha256: None,
            unreadable: vec![],
            reason: Some("mft-carved: tree rebuilt from raw FILE records".into()),
        };
        let s = serde_json::to_string(&e).unwrap();
        assert!(s.contains("\"mft-carved\""));
        let mut stats = RecoverStats::default();
        stats.note(&e, 512);
        assert_eq!(stats.mft_carved, 1);
        assert_eq!(stats.bytes_written, 5);
    }

    #[test]
    fn carved_frag_statuses_serialize_and_count() {
        let frag = ManifestEntry {
            path: "carved/jpeg/00001.jpg".into(),
            mft_record: 0,
            size: 100,
            status: RecoverStatus::CarvedFrag,
            stream: None,
            sha256: None,
            unreadable: vec![],
            reason: Some("fragmented signature jpeg across 3 cluster(s)".into()),
        };
        let part = ManifestEntry {
            path: "carved/png/00002.png".into(),
            mft_record: 0,
            size: 50,
            status: RecoverStatus::CarvedPartial,
            stream: None,
            sha256: None,
            unreadable: vec![],
            reason: Some("budget exhausted".into()),
        };
        assert!(serde_json::to_string(&frag).unwrap().contains("\"carved-frag\""));
        assert!(serde_json::to_string(&part).unwrap().contains("\"carved-partial\""));
        let mut stats = RecoverStats::default();
        stats.note(&frag, 512);
        stats.note(&part, 512);
        assert_eq!(stats.carved_frag, 1);
        assert_eq!(stats.carved_partial, 1);
        assert_eq!(stats.carved, 0);
        assert_eq!(stats.bytes_written, 150);
    }

    fn entry_line(path: &str, status: &str, stream: Option<&str>, rec: u64, reason: Option<&str>) -> String {
        let mut v = serde_json::json!({"path": path, "mft_record": rec, "size": 1, "status": status});
        if let Some(s) = stream {
            v["stream"] = s.into();
        }
        if let Some(r) = reason {
            v["reason"] = r.into();
        }
        v.to_string()
    }

    #[test]
    fn completed_set_only_terminal_success() {
        let lines = [
            entry_line("a.txt", "ok", None, 20, None),
            entry_line("b.txt", "partial", None, 21, Some("bad sector")),
            entry_line("deleted/c.txt", "deleted", None, 22, None),
            entry_line("carved/jpeg/00001.jpg", "carved", None, 0, None),
            entry_line("carved/png/00001.png", "carved-frag", None, 0, None),
            entry_line("carved/png/00002.png", "carved-partial", None, 0, None),
            entry_line("m.txt", "mft-carved", None, 7, None),
            entry_line("f.txt", "failed", None, 30, None),
            entry_line("s.txt", "skipped", None, 31, None),
            entry_line("e.txt", "encrypted", None, 32, None),
            entry_line("d.txt", "ok", None, 33, Some("dry-run (not extracted)")),
            entry_line("a.txt", "ok", Some("ads"), 20, None),
            "{\"path\": \"torn".to_string(),
            String::new(),
        ]
        .join("\n");
        let set = completed_from_reader(lines.as_bytes());
        assert_eq!(set.len(), 8);
        assert!(set.contains(&("a.txt".into(), None, 20)));
        assert!(set.contains(&("a.txt".into(), Some("ads".into()), 20)));
        assert!(set.contains(&("carved/png/00002.png".into(), None, 0)));
        for gone in ["f.txt", "s.txt", "e.txt", "d.txt"] {
            assert!(!set.iter().any(|k| k.0 == gone), "{gone} must be retried");
        }
    }

    #[test]
    fn failed_then_ok_is_complete_and_roundtrips() {
        let e = ManifestEntry {
            path: "x".into(),
            mft_record: 5,
            size: 3,
            status: RecoverStatus::Failed,
            stream: None,
            sha256: None,
            unreadable: vec![UnreadableRangeSer { offset: 1, len: 2 }],
            reason: Some("boom".into()),
        };
        let back: ManifestEntry = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(back.status, RecoverStatus::Failed);
        assert_eq!(back.unreadable.len(), 1);
        let text = format!("{}\n{}\n", entry_line("x", "failed", None, 5, None), entry_line("x", "ok", None, 5, None));
        assert!(completed_from_reader(text.as_bytes()).contains(&("x".into(), None, 5)));
    }

    #[test]
    fn for_run_appends_skips_and_force_restart_truncates() {
        let dir = std::env::temp_dir().join(format!("chkntfs_manifest_resume_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Torn trailing line (no newline) from a "crash".
        let prior = format!("{}\n{}\n{{\"path\":\"torn", entry_line("a.txt", "ok", None, 20, None), entry_line("f.txt", "failed", None, 30, None));
        std::fs::write(dir.join(MANIFEST_FILE), &prior).unwrap();

        let mut opts = RecoverOptions {
            output: dir.clone(),
            rescue: false,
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
            auto_fallback: false,
            dry_run: false,
            adaptive: Default::default(),
            resume: true,
            force_restart: false,
            map: None,
        };
        let mut w = ManifestWriter::for_run(&dir, 512, &opts).unwrap();
        assert!(w.already_done("a.txt", None, 20));
        assert!(!w.already_done("a.txt", None, 21), "different record is a different file");
        assert!(!w.already_done("a.txt", Some("ads"), 20));
        assert!(!w.already_done("f.txt", None, 30), "failed entries are retried");
        assert_eq!(w.stats.resumed_skipped, 1);
        w.write_entry(&ManifestEntry {
            path: "f.txt".into(),
            mft_record: 30,
            size: 1,
            status: RecoverStatus::Ok,
            stream: None,
            sha256: None,
            unreadable: vec![],
            reason: None,
        })
        .unwrap();
        let (mpath, stats) = w.finish().unwrap();
        assert_eq!(stats.resumed_skipped, 1);
        let text = std::fs::read_to_string(&mpath).unwrap();
        assert!(text.starts_with(&prior), "prior lines preserved");
        let done = load_completed(&mpath).unwrap();
        assert!(done.contains(&("a.txt".into(), None, 20)));
        assert!(done.contains(&("f.txt".into(), None, 30)), "appended entry parsed after torn line");

        opts.force_restart = true;
        let mut w = ManifestWriter::for_run(&dir, 512, &opts).unwrap();
        assert!(!w.already_done("a.txt", None, 20));
        let (mpath, _) = w.finish().unwrap();
        assert_eq!(std::fs::read_to_string(&mpath).unwrap(), "");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
