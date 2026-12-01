//! JSONL recovery manifest and human-readable summary.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::reader::UnreadableRange;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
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
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestEntry {
    pub path: String,
    pub mft_record: u64,
    pub size: u64,
    pub status: RecoverStatus,
    /// Named `$DATA` stream name when this entry is an ADS (None = unnamed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<UnreadableRangeSer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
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
        }
        for r in &entry.unreadable {
            self.unreadable_sectors += r.len.div_ceil(sector_size.max(1));
        }
    }
}

pub struct ManifestWriter {
    path: PathBuf,
    file: BufWriter<File>,
    pub stats: RecoverStats,
    sector_size: u64,
}

impl ManifestWriter {
    pub fn create(dir: &Path, sector_size: u64) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("recover-manifest.jsonl");
        let file = BufWriter::new(File::create(&path)?);
        Ok(Self {
            path,
            file,
            stats: RecoverStats::default(),
            sector_size,
        })
    }

    pub fn write_entry(&mut self, entry: &ManifestEntry) -> std::io::Result<()> {
        self.stats.note(entry, self.sector_size);
        serde_json::to_writer(&mut self.file, entry)?;
        self.file.write_all(b"\n")?;
        Ok(())
    }

    pub fn finish(mut self) -> std::io::Result<(PathBuf, RecoverStats)> {
        self.file.flush()?;
        Ok((self.path, self.stats))
    }
}

pub fn print_summary(stats: &RecoverStats, manifest_path: &Path) {
    println!("---");
    println!(
        "recovered: {} ok, {} deleted, {} carved, {} carved-frag, {} carved-partial, {} partial, {} failed, {} skipped, {} encrypted",
        stats.extracted,
        stats.deleted,
        stats.carved,
        stats.carved_frag,
        stats.carved_partial,
        stats.partial,
        stats.failed,
        stats.skipped,
        stats.encrypted
    );
    println!(
        "bytes written: {} | unreadable sectors: {}",
        stats.bytes_written, stats.unreadable_sectors
    );
    println!("manifest: {}", manifest_path.display());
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
}
