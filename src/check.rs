//! Read-only consistency checking (the `check` subcommand).
//!
//! Everything here is best-effort: a parse failure in one record should be
//! reported as a finding, not abort the whole scan.

use crate::attr::{types, AttrData, Attribute};
use crate::error::Result;
use crate::mft::MftRecord;
use crate::runlist::Run;
use crate::volume::{volume_metadata, NtfsVolume, MFT_MFT, MFT_MFTMIRR, MFT_VOLUME};
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warn,
    Info,
    Ok,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Error => "ERROR",
            Severity::Warn => "WARNING",
            Severity::Info => "info",
            Severity::Ok => "ok",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    /// Stable machine-readable code, e.g. "mft.fixup-mismatch".
    pub code: String,
    pub message: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Stats {
    pub mft_records_total: u64,
    pub mft_records_in_use: u64,
    pub mft_records_free: u64,
    pub files: u64,
    pub directories: u64,
    pub clusters_total: u64,
    pub clusters_used: u64, // per $Bitmap
    pub clusters_referenced: u64, // per MFT runlist scan
}

#[derive(Debug, Default, Serialize)]
pub struct CheckReport {
    pub findings: Vec<Finding>,
    pub stats: Stats,
    /// True if any Error-severity finding exists.
    pub has_errors: bool,
}

impl CheckReport {
    fn push(&mut self, severity: Severity, code: &str, message: impl Into<String>) {
        if severity == Severity::Error {
            self.has_errors = true;
        }
        self.findings.push(Finding {
            severity,
            code: code.to_string(),
            message: message.into(),
        });
    }
}

pub fn run_check(vol: &NtfsVolume) -> Result<CheckReport> {
    let mut rep = CheckReport::default();
    check_boot(vol, &mut rep)?;
    check_volume_flags(vol, &mut rep)?;
    check_mft_mirror(vol, &mut rep)?;
    check_logfile(vol, &mut rep)?;
    check_mft_scan(vol, &mut rep)?;
    Ok(rep)
}

/// Boot sector sanity + primary/backup comparison.
fn check_boot(vol: &NtfsVolume, rep: &mut CheckReport) -> Result<()> {
    // Per the NTFS layout, the backup boot sector is the last sector of the
    // *device*. Some formatters (mkntfs) reserve the final sector so the
    // volume's total_sectors is one less than the device holds — check both
    // candidates.
    let bps = u64::from(vol.boot.bytes_per_sector);
    let candidates = [
        Some(vol.disk.size.saturating_sub(u64::from(vol.boot.bytes_per_sector))),
        Some(vol.boot.backup_boot_offset()),
    ];
    let mut backup_found: Option<u64> = None;
    let mut backup: Vec<u8> = vec![0u8; 512];
    for cand in candidates.into_iter().flatten() {
        if vol.disk.read_exact_at(&mut backup, cand).is_err() {
            continue;
        }
        if &backup[3..11] == b"NTFS    " {
            backup_found = Some(cand);
            break;
        }
    }
    match backup_found {
        Some(ofs) => {
            if backup == vol.boot.raw {
                rep.push(
                    Severity::Ok,
                    "boot.backup-matches",
                    format!("backup boot sector at byte {ofs} matches primary"),
                );
            } else {
                let diffs = backup
                    .iter()
                    .zip(vol.boot.raw.iter())
                    .filter(|(a, b)| a != b)
                    .count();
                rep.push(
                    Severity::Warn,
                    "boot.backup-differs",
                    format!("backup boot sector at byte {ofs} differs from primary in {diffs} bytes"),
                );
            }
        }
        None => {
            rep.push(
                Severity::Error,
                "boot.backup-missing",
                format!(
                    "no NTFS backup boot sector found at byte {} or {}",
                    vol.disk.size.saturating_sub(bps),
                    vol.boot.backup_boot_offset()
                ),
            );
        }
    }
    let b = &vol.boot;
    if b.mft_lcn >= b.total_clusters() {
        rep.push(Severity::Error, "boot.mft-lcn-oob", format!("$MFT LCN {} beyond volume", b.mft_lcn));
    }
    if b.mft_mirr_lcn >= b.total_clusters() {
        rep.push(Severity::Error, "boot.mftmirr-lcn-oob", format!("$MFTMirr LCN {} beyond volume", b.mft_mirr_lcn));
    }
    Ok(())
}

/// Dirty bit and friends.
fn check_volume_flags(vol: &NtfsVolume, rep: &mut CheckReport) -> Result<()> {
    let (label, info) = volume_metadata(vol)?;
    rep.push(
        Severity::Info,
        "volume.label",
        format!("volume label {label:?}, NTFS {}.{}", info.major, info.minor),
    );
    if info.is_dirty() {
        rep.push(
            Severity::Error,
            "volume.dirty",
            "volume is marked DIRTY: it was not cleanly unmounted (Windows fast startup, "
                .to_string()
                + "hibernation, or a crash). Linux NTFS drivers refuse to mount it read-write; "
                + "run `chkntfs fix` to clear the flag",
        );
    } else {
        rep.push(Severity::Ok, "volume.dirty", "volume dirty flag is clean");
    }
    if info.chkdsk_mount_pending() {
        rep.push(
            Severity::Warn,
            "volume.chkdsksched",
            "volume requests chkdsk to run at next mount (Windows autochk bit)",
        );
    }
    Ok(())
}

/// Compare $MFT and $MFTMirr for the records the mirror covers.
fn check_mft_mirror(vol: &NtfsVolume, rep: &mut CheckReport) -> Result<()> {
    let mirr_rec = match vol.read_record(MFT_MFTMIRR) {
        Ok(r) => r,
        Err(e) => {
            rep.push(Severity::Error, "mftmirr.unreadable", format!("$MFTMirr record unreadable: {e}"));
            return Ok(());
        }
    };
    let mirr_data = mirr_rec
        .find_attr(types::DATA)?
        .ok_or_else(|| crate::error::NtfsError::AttrNotFound {
            attr: types::DATA,
            wanted: "$MFTMirr $DATA",
            record: MFT_MFTMIRR,
        })?;
    let mirr_blob = vol.read_attr_data_all(&mirr_data)?;
    let rec_size = vol.mft_record_size() as usize;
    let mirrored_count = (mirr_blob.len() / rec_size) as u64;

    for n in 0..mirrored_count {
        let mft_raw = vol.read_record_raw(n)?;
        let mirr_raw = &mirr_blob[n as usize * rec_size..(n as usize + 1) * rec_size];
        if mft_raw != mirr_raw {
            rep.push(
                Severity::Warn,
                "mftmirr.out-of-sync",
                format!("$MFTMirr record {n} differs from $MFT (mirror holds a stale copy)"),
            );
        }
    }
    if rep
        .findings
        .iter()
        .all(|f| f.code != "mftmirr.out-of-sync")
    {
        rep.push(
            Severity::Ok,
            "mftmirr.sync",
            format!("{mirrored_count} mirrored records are in sync"),
        );
    }
    Ok(())
}

/// $LogFile basic sanity: size and page magic.
fn check_logfile(vol: &NtfsVolume, rep: &mut CheckReport) -> Result<()> {
    let rec = match vol.read_record(2) {
        Ok(r) => r,
        Err(e) => {
            rep.push(Severity::Error, "logfile.unreadable", format!("$LogFile record unreadable: {e}"));
            return Ok(());
        }
    };
    let data = match rec.find_attr(types::DATA)? {
        Some(d) => d,
        None => {
            rep.push(Severity::Error, "logfile.missing", "$LogFile has no $DATA attribute");
            return Ok(());
        }
    };
    let size = match &data.data {
        AttrData::NonResident { size, .. } => *size,
        AttrData::Resident(d) => d.len() as u64,
    };
    if size == 0 {
        rep.push(Severity::Error, "logfile.empty", "$LogFile is empty (expected >= 2 pages)");
        return Ok(());
    }
    let head = vol.read_attr_data(&data, 16)?;
    if head.starts_with(b"RCRD") || head.starts_with(b"RSTR") {
        rep.push(
            Severity::Ok,
            "logfile.magic",
            format!("$LogFile size {size} bytes, page magic valid"),
        );
    } else if head.iter().all(|&b| b == 0xFF) {
        rep.push(
            Severity::Ok,
            "logfile.cleared",
            format!("$LogFile size {size} bytes, cleared (all 0xFF, no transactions pending)"),
        );
    } else if head.iter().all(|&b| b == 0x00) {
        rep.push(
            Severity::Ok,
            "logfile.cleared",
            format!("$LogFile size {size} bytes, zeroed (no transactions pending)"),
        );
    } else {
        rep.push(
            Severity::Warn,
            "logfile.magic",
            format!("$LogFile size {size} bytes, first page magic unrecognized ({head:?})"),
        );
    }
    Ok(())
}

/// Full MFT walk: record health, base-record links, cluster usage.
fn check_mft_scan(vol: &NtfsVolume, rep: &mut CheckReport) -> Result<()> {
    let total = vol.mft_record_count();
    rep.stats.mft_records_total = total;
    let mut used_ranges: Vec<Run> = Vec::new();
    let mut extension_refs: Vec<u64> = Vec::new();

    for n in 0..total {
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(crate::error::NtfsError::FixupMismatch { sector, stored, expected, .. }) => {
                rep.push(
                    Severity::Error,
                    "mft.fixup-mismatch",
                    format!("record {n}: fixup mismatch in sector {sector} (stored {stored:#06x}, expected {expected:#06x})"),
                );
                continue;
            }
            Err(crate::error::NtfsError::BadRecordMagic { found }) => {
                if found == [0; 4] {
                    // zero-filled slot: only an error if the MFT bitmap claims use
                    continue;
                }
                rep.push(
                    Severity::Error,
                    "mft.bad-magic",
                    format!("record {n}: bad magic {found:?}"),
                );
                continue;
            }
            Err(crate::error::NtfsError::RecordOutOfRange { .. }) => break,
            Err(e) => {
                rep.push(Severity::Warn, "mft.parse", format!("record {n}: {e}"));
                continue;
            }
        };
        if rec.is_baad {
            rep.push(
                Severity::Error,
                "mft.baad",
                format!("record {n} has BAAD magic (incompletely written); contents unrecoverable"),
            );
            continue;
        }
        if !rec.is_in_use() {
            rep.stats.mft_records_free += 1;
            continue;
        }
        rep.stats.mft_records_in_use += 1;
        if rec.is_directory() {
            rep.stats.directories += 1;
        } else {
            rep.stats.files += 1;
        }
        if rec.base_record_number() != 0 {
            extension_refs.push(rec.base_record_number());
        }

        // Collect cluster usage from all non-resident attributes.
        for attr in rec.attributes() {
            let attr = match attr {
                Ok(a) => a,
                Err(e) => {
                    rep.push(Severity::Error, "mft.attr-parse", format!("record {n}: {e}"));
                    continue;
                }
            };
            if let AttrData::NonResident { runlist, .. } = &attr.data {
                if std::env::var_os("CHKNTFS_DEBUG").is_some() {
                    eprintln!("DEBUG record {n} attr {} name={:?} runs={runlist:?}", attr.type_name(), attr.name);
                }
                for run in runlist {
                    if let Some(lcn) = run.lcn {
                        if lcn + run.length > vol.boot.total_clusters() {
                            rep.push(
                                Severity::Error,
                                "cluster.range-oob",
                                format!(
                                    "record {n} attribute {} references clusters {lcn}..{} beyond volume end",
                                    attr.type_name(),
                                    lcn + run.length
                                ),
                            );
                        } else {
                            used_ranges.push(*run);
                        }
                    }
                }
            }
        }
    }

    // Validate extension-record back links.
    for base_ref in &extension_refs {
        match vol.read_record(*base_ref) {
            Ok(base) if base.is_in_use() => {}
            Ok(_) => rep.push(
                Severity::Error,
                "mft.orphan-extension",
                format!("extension record refers to base record {base_ref}, which is not in use"),
            ),
            Err(_) => rep.push(
                Severity::Error,
                "mft.orphan-extension",
                format!("extension record refers to unreadable base record {base_ref}"),
            ),
        }
    }

    check_cluster_accounting(vol, rep, &used_ranges)?;
    Ok(())
}

/// Compare $Bitmap allocation against clusters actually referenced by files.
fn check_cluster_accounting(
    vol: &NtfsVolume,
    rep: &mut CheckReport,
    used_ranges: &[Run],
) -> Result<()> {
    let total_clusters = vol.boot.total_clusters();
    rep.stats.clusters_total = total_clusters;

    // Read $Bitmap content.
    let bitmap_rec = match vol.read_record(6) {
        Ok(r) => r,
        Err(e) => {
            rep.push(Severity::Error, "bitmap.unreadable", format!("$Bitmap record unreadable: {e}"));
            return Ok(());
        }
    };
    let bitmap_attr = match bitmap_rec.find_attr(types::BITMAP)? {
        Some(a) => a,
        None => bitmap_rec
            .find_attr(types::DATA)?
            .ok_or(crate::error::NtfsError::AttrNotFound {
                attr: types::DATA,
                wanted: "$Bitmap $BITMAP",
                record: 6,
            })?,
    };
    let bitmap = vol.read_attr_data_all(&bitmap_attr)?;
    if std::env::var_os("CHKNTFS_DEBUG").is_some() {
        eprintln!("DEBUG bitmap attr type={:#x} name={:?} len={} first16={:?}",
            bitmap_attr.type_id, bitmap_attr.name, bitmap.len(), &bitmap[..16.min(bitmap.len())]);
        eprintln!("DEBUG bitmap[4096..4128]={:?}", &bitmap[4096..4128]);
        eprintln!("DEBUG bitmap[5120..5128]={:?}", &bitmap[5120..5128]);
    }

    let get_bit = |bitmap: &[u8], cluster: u64| -> bool {
        let byte = (cluster / 8) as usize;
        let bit = (cluster % 8) as u32;
        byte < bitmap.len() && bitmap[byte] & (1 << bit) != 0
    };

    let mut allocated = 0u64;
    for cluster in 0..total_clusters {
        if get_bit(&bitmap, cluster) {
            allocated += 1;
        }
    }
    rep.stats.clusters_used = allocated;

    // Build referenced-set (bitset) avoiding O(n^2).
    let mut ref_bits = vec![0u64; (total_clusters as usize / 64) + 1];
    let mut referenced = 0u64;
    let mut double_refs: Vec<String> = Vec::new();
    for run in used_ranges {
        for c in run.lcn.unwrap_or(0)..run.lcn.unwrap_or(0) + run.length {
            let idx = (c / 64) as usize;
            let bit = 1u64 << (c % 64);
            if ref_bits[idx] & bit != 0 {
                if double_refs.len() < 8 {
                    double_refs.push(format!("cluster {c} referenced more than once"));
                }
            } else {
                ref_bits[idx] |= bit;
                referenced += 1;
            }
        }
    }
    rep.stats.clusters_referenced = referenced;
    for msg in double_refs {
        rep.push(Severity::Warn, "cluster.double-referenced", msg);
    }

    // Referenced but not allocated (dangerous), allocated but unreferenced (leak).
    let mut unreferenced_allocated = 0u64;
    let mut unallocated_referenced = 0u64;
    let mut examples_a: Vec<u64> = Vec::new();
    let mut examples_b: Vec<u64> = Vec::new();
    for cluster in 0..total_clusters {
        let allocated_bit = get_bit(&bitmap, cluster);
        let referenced_bit = {
            let idx = (cluster / 64) as usize;
            ref_bits[idx] & (1u64 << (cluster % 64)) != 0
        };
        if referenced_bit && !allocated_bit {
            unallocated_referenced += 1;
            if examples_b.len() < 8 {
                examples_b.push(cluster);
            }
        } else if !referenced_bit && allocated_bit {
            unreferenced_allocated += 1;
            if examples_a.len() < 8 {
                examples_a.push(cluster);
            }
        }
    }

    if unallocated_referenced > 0 {
        rep.push(
            Severity::Error,
            "cluster.crosslinked",
            format!(
                "{unallocated_referenced} clusters are referenced by files but NOT marked allocated in $Bitmap (e.g. {:?})",
                examples_b
            ),
        );
    }
    if unreferenced_allocated > 0 {
        rep.push(
            Severity::Warn,
            "cluster.leaked",
            format!(
                "{unreferenced_allocated} clusters are marked allocated in $Bitmap but referenced by no file (e.g. {:?})",
                examples_a
            ),
        );
    }
    if unallocated_referenced == 0 && unreferenced_allocated == 0 {
        rep.push(
            Severity::Ok,
            "cluster.consistent",
            format!("{referenced} used clusters match $Bitmap exactly"),
        );
    }

    // Sanity: $MFT record flags vs $MFT's own $BITMAP attribute.
    let mft_rec = vol.read_record(MFT_MFT)?;
    if let Some(mbm) = mft_rec.find_attr(types::BITMAP)? {
        let mft_bm = vol.read_attr_data_all(&mbm)?;
        let mut in_use_mismatch = 0u64;
        for n in 0..vol.mft_record_count() {
            let flagged = {
                let byte = (n / 8) as usize;
                let bit = (n % 8) as u32;
                byte < mft_bm.len() && mft_bm[byte] & (1 << bit) != 0
            };
            let actually = vol
                .read_record(n)
                .map(|r| r.is_in_use())
                .unwrap_or(false);
            if flagged != actually {
                in_use_mismatch += 1;
            }
        }
        if in_use_mismatch > 0 {
            rep.push(
                Severity::Warn,
                "mft.bitmap-mismatch",
                format!("{in_use_mismatch} MFT records disagree with $MFT's $BITMAP allocation state"),
            );
        } else {
            rep.push(Severity::Ok, "mft.bitmap-consistent", "MFT $BITMAP matches record in-use flags");
        }
    }

    let _ = MFT_VOLUME; // record numbers used in messages elsewhere
    Ok(())
}

/// Helper used by fix mode later: set of clusters referenced by in-use records.
pub fn referenced_clusters(vol: &NtfsVolume) -> Result<HashSet<u64>> {
    let mut set = HashSet::new();
    for n in 0..vol.mft_record_count() {
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if !rec.is_in_use() {
            continue;
        }
        for attr in rec.attributes().flatten() {
            if let AttrData::NonResident { runlist, .. } = &attr.data {
                for run in runlist {
                    if let Some(lcn) = run.lcn {
                        for c in lcn..lcn + run.length {
                            set.insert(c);
                        }
                    }
                }
            }
        }
    }
    Ok(set)
}

/// Helper: find an unnamed attribute of a type in a record, with error string.
pub fn attr_of<'a>(rec: &'a MftRecord, type_id: u32) -> Option<Attribute<'a>> {
    rec.attributes().flatten().find(|a| a.type_id == type_id && a.name.is_empty())
}
