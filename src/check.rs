//! Read-only consistency checking (the `check` subcommand).
//!
//! Everything here is best-effort: a parse failure in one record should be
//! reported as a finding, not abort the whole scan.

use crate::attr::{types, AttrData};
use crate::error::Result;
use crate::events::{ClusterState, NullSink, ProgressEvent, ProgressSink};
use crate::runlist::Run;
use crate::volume::{volume_metadata, NtfsVolume, MFT_MFT, MFT_MFTMIRR, MFT_VOLUME};
use serde::Serialize;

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
    run_check_with(vol, &NullSink)
}

/// Same as [`run_check`], emitting progress through `sink` for TUI / tests.
pub fn run_check_with(vol: &NtfsVolume, sink: &dyn ProgressSink) -> Result<CheckReport> {
    let mut rep = CheckReport::default();
    let mut seen = 0usize;

    sink.emit(ProgressEvent::PhaseStart { name: "boot" });
    check_boot(vol, &mut rep)?;
    emit_new_findings(&rep, &mut seen, sink);

    sink.emit(ProgressEvent::PhaseStart { name: "volume-flags" });
    check_volume_flags(vol, &mut rep)?;
    if let Some(h) = crate::health::probe(std::path::Path::new(&vol.disk.path)) {
        match h.overall {
            crate::health::Overall::Caution | crate::health::Overall::Bad => {
                rep.push(
                    Severity::Warn,
                    "device.health",
                    format!(
                        "SMART overall {} (reallocated={:?} pending={:?})",
                        h.overall.as_str(),
                        h.reallocated,
                        h.pending
                    ),
                );
            }
            _ => {}
        }
    }
    emit_new_findings(&rep, &mut seen, sink);

    sink.emit(ProgressEvent::PhaseStart { name: "mft-mirror" });
    check_mft_mirror(vol, &mut rep)?;
    emit_new_findings(&rep, &mut seen, sink);

    sink.emit(ProgressEvent::PhaseStart { name: "logfile" });
    check_logfile(vol, &mut rep)?;
    emit_new_findings(&rep, &mut seen, sink);

    sink.emit(ProgressEvent::PhaseStart { name: "mft-scan" });
    check_mft_scan(vol, &mut rep, sink)?;
    emit_new_findings(&rep, &mut seen, sink);

    sink.emit(ProgressEvent::PhaseStart { name: "deep" });
    check_deep(vol, &mut rep, sink)?;
    emit_new_findings(&rep, &mut seen, sink);

    sink.emit(ProgressEvent::Stats {
        label: "mft_records_total",
        value: rep.stats.mft_records_total,
    });
    Ok(rep)
}

fn emit_new_findings(rep: &CheckReport, seen: &mut usize, sink: &dyn ProgressSink) {
    for f in rep.findings.iter().skip(*seen) {
        sink.emit(ProgressEvent::CheckFinding {
            severity: f.severity,
            code: f.code.clone(),
        });
    }
    *seen = rep.findings.len();
}

/// Boot sector sanity + primary/backup comparison + spec hardening
/// (reserved fields must be zero; the 32-bit checksum at 0x52 must make the
/// sum of all 512-byte words equal zero — spec: bootsect.c).
fn check_boot(vol: &NtfsVolume, rep: &mut CheckReport) -> Result<()> {
    // Reserved-field validation (layout.h NTFS_BOOT_SECTOR).
    let raw = &vol.boot.raw;
    let le16 = |o: usize| u16::from_le_bytes(raw[o..o + 2].try_into().unwrap());
    let le32 = |o: usize| u32::from_le_bytes(raw[o..o + 4].try_into().unwrap());
    let mut reserved_issues = Vec::new();
    if le16(0x0E) != 0 {
        reserved_issues.push(format!("reserved sectors {:#06x} != 0", le16(0x0E)));
    }
    if raw[0x10..0x15].iter().any(|&x| x != 0) {
        reserved_issues.push("bytes 0x10..0x15 not zero".into());
    }
    if le16(0x16) != 0 {
        reserved_issues.push(format!("unused u16 at 0x16 is {:#06x}", le16(0x16)));
    }
    if le32(0x20) != 0 {
        reserved_issues.push(format!("unused u32 at 0x20 is {:#010x}", le32(0x20)));
    }
    if reserved_issues.is_empty() {
        rep.push(Severity::Ok, "boot.reserved", "boot sector reserved fields are clean");
    } else {
        rep.push(
            Severity::Warn,
            "boot.reserved",
            format!("boot sector reserved fields violate spec: {}", reserved_issues.join("; ")),
        );
    }

    // Checksum: sum of all 128 u32 words must be 0 (checksum included),
    // computed modulo 2^32 — wraparound is the mechanism, not an error.
    let sum: u32 = raw
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .fold(0u32, u32::wrapping_add);
    if sum == 0 {
        rep.push(Severity::Ok, "boot.checksum", "boot sector checksum valid");
    } else {
        // Linux does not validate this checksum (libntfs bootsect.c) and
        // mkntfs never writes one; Windows chkdsk does validate it.
        rep.push(
            Severity::Warn,
            "boot.checksum",
            format!(
                "boot sector checksum invalid (word sum {sum:#010x}); \
                 common on mkntfs-formatted volumes, Windows chkdsk verifies this field"
            ),
        );
    }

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
    // Hibernation / Fast Startup: warn before anyone clears dirty from Linux.
    match crate::hiber::detect_hibernation(vol) {
        Ok(st) if st.is_hibernated() => {
            rep.push(
                Severity::Warn,
                "volume.hibernated",
                format!(
                    "Windows hibernation/Fast Startup detected (hiberfil.sys, {st:?}): \
                     fully shut down Windows (`powercfg /h off`) before clearing the dirty \
                     flag from Linux — `chkntfs fix` refuses dirty-clear here unless --force"
                ),
            );
        }
        Ok(_) => {}
        Err(e) => {
            rep.push(
                Severity::Info,
                "volume.hibernated",
                format!("hibernation probe skipped: {e}"),
            );
        }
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
        .ok_or(crate::error::NtfsError::AttrNotFound {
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

/// $LogFile classification via real restart-page parsing (spec: logfile.h).
fn check_logfile(vol: &NtfsVolume, rep: &mut CheckReport) -> Result<()> {
    match crate::logfile::inspect(vol) {
        Ok(info) => match info.state {
            crate::logfile::JournalState::Cleared => rep.push(
                Severity::Ok,
                "logfile.cleared",
                format!("$LogFile size {} bytes: {}", info.size, info.details),
            ),
            crate::logfile::JournalState::Clean => rep.push(
                Severity::Ok,
                "logfile.clean",
                format!(
                    "$LogFile size {} bytes, restart v{}.{}, {} log clients: no pending transactions",
                    info.size, info.version.0, info.version.1, info.log_clients
                ),
            ),
            crate::logfile::JournalState::HasPendingRecords => rep.push(
                Severity::Error,
                "logfile.pending",
                format!(
                    "$LogFile size {} bytes holds restart state with {} log client(s): \
                     transactions may be pending; full replay needs Windows chkdsk",
                    info.size, info.log_clients
                ),
            ),
            crate::logfile::JournalState::Unrecognized => rep.push(
                Severity::Warn,
                "logfile.unrecognized",
                format!("$LogFile size {} bytes: {}", info.size, info.details),
            ),
        },
        Err(e) => {
            rep.push(Severity::Error, "logfile.unreadable", format!("$LogFile unreadable: {e}"));
        }
    }
    Ok(())
}

/// Full MFT walk: record health, base-record links, cluster usage.
fn check_mft_scan(
    vol: &NtfsVolume,
    rep: &mut CheckReport,
    sink: &dyn ProgressSink,
) -> Result<()> {
    let total = vol.mft_record_count();
    rep.stats.mft_records_total = total;
    let mut used_ranges: Vec<Run> = Vec::new();
    let mut extension_refs: Vec<u64> = Vec::new();

    for n in 0..total {
        if n.is_multiple_of(256) {
            sink.emit(ProgressEvent::ClusterRange {
                start: n,
                count: 256.min(total.saturating_sub(n)),
                state: ClusterState::Reading,
            });
        }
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

    check_cluster_accounting(vol, rep, &used_ranges, sink)?;
    Ok(())
}

/// Compare $Bitmap allocation against clusters actually referenced by files.
fn check_cluster_accounting(
    vol: &NtfsVolume,
    rep: &mut CheckReport,
    used_ranges: &[Run],
    sink: &dyn ProgressSink,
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
        if cluster.is_multiple_of(4096) {
            sink.emit(ProgressEvent::ClusterRange {
                start: cluster,
                count: 4096.min(total_clusters.saturating_sub(cluster)),
                state: ClusterState::Reading,
            });
        }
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

/// Phase A+B deep checks: $UpCase, $AttrDef conformance, parent-reference
/// validation (orphans), directory index tree walks, and cross-checks.
fn check_deep(
    vol: &NtfsVolume,
    rep: &mut CheckReport,
    sink: &dyn ProgressSink,
) -> Result<()> {
    sink.emit(ProgressEvent::PhaseStart { name: "deep-upcase" });
    // A1: $UpCase
    let upcase = match crate::upcase::UpCase::load(vol) {
        Ok(u) => u,
        Err(e) => {
            rep.push(Severity::Error, "upcase.unreadable", format!("$UpCase unreadable: {e}"));
            return Ok(());
        }
    };
    rep.push(
        Severity::Ok,
        "upcase.loaded",
        format!("$UpCase collation table loaded ({} code units)", upcase.table.len()),
    );

    // A2: $AttrDef
    let defs = match crate::attrdef::load(vol) {
        Ok(d) => d,
        Err(e) => {
            rep.push(Severity::Error, "attrdef.unreadable", format!("$AttrDef unreadable: {e}"));
            Vec::new()
        }
    };
    if !defs.is_empty() {
        rep.push(
            Severity::Ok,
            "attrdef.loaded",
            format!("$AttrDef loaded ({} definitions)", defs.len()),
        );
    }

    // Pass 1: collect record info + attribute conformance. Records are keyed
    // by their BASE MFT record; extension records ($ATTRIBUTE_LIST fragments)
    // merge into the base so directory analysis sees the whole file.
    #[derive(Debug, Default)]
    struct RecInfo {
        is_dir: bool,
        in_use: bool,
        sequence: u16,
        link_count: u16,
        names: Vec<crate::filename::FileNameAttr>,
    }
    let total = vol.mft_record_count();
    let mut recs: std::collections::HashMap<u64, RecInfo> =
        std::collections::HashMap::new();
    // extent record -> base record, for translating references.
    let mut base_of: std::collections::HashMap<u64, u64> =
        std::collections::HashMap::new();
    // number of verified index entries (in parent directories) pointing at
    // each record — collected separately to keep `recs` immutable while
    // walking directory indexes.
    let mut back_refs: std::collections::HashMap<u64, usize> =
        std::collections::HashMap::new();
    let mut attrdef_issues = 0usize;

    for n in 0..total {
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if !rec.is_in_use() {
            continue;
        }
        let base = if rec.base_record_number() != 0 && rec.base_record_number() < total {
            rec.base_record_number()
        } else {
            n
        };
        if base != n {
            base_of.insert(n, base);
        }
        let entry = recs.entry(base).or_default();
        entry.in_use = true;
        if rec.is_directory() {
            entry.is_dir = true;
        }
        if n == base {
            entry.sequence = rec.sequence_number();
            entry.link_count = u16::from_le_bytes(rec.raw[18..20].try_into().unwrap());
        }
        let mut has_si = false;
        let mut fname_raws: Vec<Vec<u8>> = Vec::new();
        for attr in rec.attributes() {
            let attr = match attr {
                Ok(a) => a,
                Err(_) => continue,
            };
            if !defs.is_empty() {
                if let Some(msg) = crate::attrdef::conformance_issue(&defs, &attr) {
                    if attrdef_issues < 8 {
                        rep.push(
                            Severity::Error,
                            "attrdef.violation",
                            format!("record {n}: {msg}"),
                        );
                    }
                    attrdef_issues += 1;
                }
            }
            if attr.type_id == types::FILE_NAME && !attr.non_resident {
                let data = match rec.resident_data(&attr) {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                fname_raws.push(data.to_vec());
                match crate::filename::FileNameAttr::parse(data) {
                    Ok(fname) => entry.names.push(fname),
                    Err(e) => rep.push(
                        Severity::Error,
                        "filename.unparseable",
                        format!("record {n}: $FILE_NAME unreadable: {e}"),
                    ),
                }
            }
            if attr.type_id == types::STANDARD_INFORMATION && !attr.non_resident {
                has_si = true;
            }
        }
        // $STANDARD_INFORMATION presence + timestamp sanity (base records only).
        if n == base {
            if !has_si {
                rep.push(
                    Severity::Error,
                    "stdinfo.missing",
                    format!("record {n} has no $STANDARD_INFORMATION attribute"),
                );
            } else if let Ok(Some(si)) = crate::stdinfo::StandardInfo::of_record(&rec) {
                for raw in &fname_raws {
                    if let Some(msg) = si.timestamp_issue(raw) {
                        rep.push(
                            Severity::Warn,
                            "stdinfo.times",
                            format!("record {n}: {msg}"),
                        );
                        break;
                    }
                }
            }
        }
    }
    if attrdef_issues > 8 {
        rep.push(
            Severity::Error,
            "attrdef.violation",
            format!("...and {} more $AttrDef violations", attrdef_issues - 8),
        );
    }

    // B1: parent-reference validation (orphan candidates). References to
    // extension records are translated to their base record first.
    let mut orphan_candidates = 0usize;
    for (n, info) in &recs {
        for fname in &info.names {
            let parent_key =
                base_of.get(&fname.parent_record).copied().unwrap_or(fname.parent_record);
            match recs.get(&parent_key) {
                None => {
                    if fname.parent_record >= total {
                        rep.push(
                            Severity::Error,
                            "filename.parent-oob",
                            format!(
                                "record {n} ({:?}) references parent {} outside the MFT",
                                fname.name, fname.parent_record
                            ),
                        );
                    } else {
                        rep.push(
                            Severity::Error,
                            "filename.parent-free",
                            format!(
                                "record {n} ({:?}) references parent {}, which is not in use — orphan",
                                fname.name, fname.parent_record
                            ),
                        );
                    }
                    orphan_candidates += 1;
                }
                Some(parent) if !parent.in_use => {
                    rep.push(
                        Severity::Error,
                        "filename.parent-free",
                        format!(
                            "record {n} ({:?}) references parent {}, which is not in use — orphan",
                            fname.name, fname.parent_record
                        ),
                    );
                    orphan_candidates += 1;
                }
                Some(parent) if !parent.is_dir => {
                    rep.push(
                        Severity::Error,
                        "filename.parent-notdir",
                        format!(
                            "record {n} ({:?}) references parent {}, which is not a directory",
                            fname.name, fname.parent_record
                        ),
                    );
                }
                Some(parent) => {
                    if fname.parent_sequence != 0 && fname.parent_sequence != parent.sequence {
                        rep.push(
                            Severity::Warn,
                            "filename.parent-stale",
                            format!(
                                "record {n} ({:?}) parent ref sequence {} != parent {} sequence {}",
                                fname.name, fname.parent_sequence, fname.parent_record, parent.sequence
                            ),
                        );
                    }
                }
            }
        }
    }
    if orphan_candidates == 0 {
        rep.push(Severity::Ok, "filename.parents", "all $FILE_NAME parent references resolve to live directories");
    }

    // Windows-illegal names (ArchWiki / ntfs-3g windows_names): warn only.
    let mut win_illegal = 0usize;
    for (n, info) in &recs {
        for fname in &info.names {
            if fname.is_dos_only() {
                continue;
            }
            // Skip NTFS system metafile names ($MFT, …).
            if fname.name.starts_with('$') {
                continue;
            }
            if let Some(issue) = crate::winnames::windows_name_issue(&fname.name_units) {
                if win_illegal < 32 {
                    rep.push(
                        Severity::Warn,
                        "filename.windows-illegal",
                        format!(
                            "record {n} ({:?}): {} — Windows cannot open this name (windows_names)",
                            fname.name,
                            issue.describe()
                        ),
                    );
                }
                win_illegal += 1;
            }
        }
    }
    if win_illegal > 32 {
        rep.push(
            Severity::Warn,
            "filename.windows-illegal",
            format!("...and {} more Windows-illegal names", win_illegal - 32),
        );
    }

    // B2/B3: walk every directory's index, cross-check against FILE_NAMEs.
    let mut index_entries_checked = 0usize;
    let mut cross_errors = 0usize;
    for (n, info) in &recs {
        if !info.is_dir {
            continue;
        }
        // n is the base record; gather extension records via $ATTRIBUTE_LIST.
        let base_rec = match vol.read_record(*n) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let mut records = vec![base_rec];
        for num in crate::index::file_record_numbers(vol, &records[0]) {
            if num != *n {
                if let Ok(r) = vol.read_record(num) {
                    records.push(r);
                }
            }
        }
        let mut findings: Vec<String> = Vec::new();
        let entries = crate::index::walk_directory_index(vol, &records, &upcase, &mut findings);
        for f in findings {
            // Windows sometimes leaves a remnant $INDEX_ALLOCATION behind on
            // small indexes; drivers tolerate it, so keep that as a warning.
            let sev = if f.contains("marked small") {
                Severity::Warn
            } else {
                Severity::Error
            };
            rep.push(sev, "index.structure", format!("record {n}: {f}"));
        }

        // Every entry must point back at a live record with a matching name.
        for de in &entries {
            index_entries_checked += 1;
            let target_key = base_of.get(&de.record).copied().unwrap_or(de.record);
            match recs.get(&target_key) {
                None => {
                    rep.push(
                        Severity::Error,
                        "index.dangling",
                        format!(
                            "directory {n} entry {:?} points at record {} not in the MFT",
                            de.fname.name, de.record
                        ),
                    );
                    cross_errors += 1;
                }
                Some(target) if !target.in_use => {
                    rep.push(
                        Severity::Error,
                        "index.dangling",
                        format!(
                            "directory {n} entry {:?} points at free record {}",
                            de.fname.name, de.record
                        ),
                    );
                    cross_errors += 1;
                }
                Some(target) => {
                    if de.sequence != 0 && de.sequence != target.sequence {
                        rep.push(
                            Severity::Warn,
                            "index.stale-ref",
                            format!(
                                "directory {n} entry {:?} sequence {} != record {} sequence {}",
                                de.fname.name, de.sequence, de.record, target.sequence
                            ),
                        );
                    }
                    let has_match = target.names.iter().any(|f| {
                        let claimed_parent =
                            base_of.get(&f.parent_record).copied().unwrap_or(f.parent_record);
                        claimed_parent == *n && f.name_units == de.fname.name_units
                    });
                    if !has_match {
                        rep.push(
                            Severity::Error,
                            "index.no-backref",
                            format!(
                                "directory {n} entry {:?}: record {} has no $FILE_NAME pointing back at {n}",
                                de.fname.name, de.record
                            ),
                        );
                        cross_errors += 1;
                    } else {
                        *back_refs.entry(target_key).or_insert(0) += 1;
                    }
                }
            }
        }

        // Reverse direction: every FILE_NAME claiming this parent must be
        // present in the index (this is the classic orphan detection).
        for (m, minfo) in &recs {
            for fname in &minfo.names {
                let claimed_parent =
                    base_of.get(&fname.parent_record).copied().unwrap_or(fname.parent_record);
                if claimed_parent == *n {
                    let present = entries
                        .iter()
                        .any(|de| base_of.get(&de.record).copied().unwrap_or(de.record) == *m
                            && de.fname.name_units == fname.name_units);
                    if !present {
                        rep.push(
                            Severity::Error,
                            "index.missing-entry",
                            format!(
                                "record {m} ({:?}) claims parent {n} but is absent from {n}'s index — orphan",
                                fname.name
                            ),
                        );
                        cross_errors += 1;
                    }
                }
            }
        }
    }
    if cross_errors == 0 {
        rep.push(
            Severity::Ok,
            "index.consistent",
            format!("{index_entries_checked} directory entries cross-checked, no orphans"),
        );
    }

    // Link counts: record link_count vs number of $FILE_NAME attributes.
    // Directories may count their own "." entry on some implementations,
    // so allow off-by-one there.
    let mut link_mismatches = 0usize;
    for (n, info) in &recs {
        let expected = info.names.len() as i32;
        let tol = if info.is_dir { 1 } else { 0 };
        if (info.link_count as i32 - expected).abs() > tol {
            if link_mismatches < 8 {
                rep.push(
                    Severity::Warn,
                    "linkcount.mismatch",
                    format!(
                        "record {n}: link count {} but {} $FILE_NAME attribute(s)",
                        info.link_count, expected
                    ),
                );
            }
            link_mismatches += 1;
        }
    }
    if link_mismatches > 8 {
        rep.push(
            Severity::Warn,
            "linkcount.mismatch",
            format!("...and {} more link count mismatches", link_mismatches - 8),
        );
    }
    if link_mismatches == 0 {
        rep.push(Severity::Ok, "linkcount.consistent", "all link counts match $FILE_NAME counts");
    }

    check_view_indexes(vol, rep)?;
    check_compressed_data(vol, rep)?;
    Ok(())
}

/// Tier 3: verify compressed file data — every compression unit of every
/// compressed attribute must classify (sparse / stored / compressed) and,
/// when compressed, decompress cleanly. Bounded to the first 64 units per
/// file so a check stays fast on huge archives.
fn check_compressed_data(vol: &NtfsVolume, rep: &mut CheckReport) -> Result<()> {
    let total = vol.mft_record_count();
    let mut checked = 0usize;
    let mut errors = 0usize;
    let max_units_per_file = 64usize;
    for n in 0..total {
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if !rec.is_in_use() {
            continue;
        }
        for attr in rec.attributes() {
            let Ok(a) = attr else { continue };
            let crate::attr::AttrData::NonResident {
                runlist,
                initialized,
                compression_unit,
                ..
            } = &a.data
            else {
                continue;
            };
            if *compression_unit == 0 {
                continue; // not a compressed stream
            }
            let unit_bytes = crate::compress::unit_size_bytes(vol.bytes_per_cluster(), *compression_unit) as usize;
            if unit_bytes == 0 {
                continue;
            }
            let unit_clusters = (unit_bytes as u64 / vol.bytes_per_cluster()).max(1);
            let init_bytes = *initialized;
            if init_bytes == 0 {
                continue;
            }
            let mut unit_vcn = 0u64;
            let mut units_done = 0usize;
            while unit_vcn * vol.bytes_per_cluster() < init_bytes
                && units_done < max_units_per_file
            {
                let out_start = unit_vcn * vol.bytes_per_cluster();
                let expected = unit_bytes.min((init_bytes - out_start) as usize);
                match crate::compress::verify_unit(
                    vol,
                    runlist,
                    unit_vcn,
                    unit_clusters,
                    unit_bytes,
                    expected,
                ) {
                    Ok(()) => {}
                    Err(e) => {
                        if errors < 8 {
                            rep.push(
                                Severity::Error,
                                "compress.bad-unit",
                                format!(
                                    "record {n} attribute {} unit at VCN {unit_vcn}: {e}",
                                    a.type_name()
                                ),
                            );
                        }
                        errors += 1;
                    }
                }
                checked += 1;
                unit_vcn += unit_clusters;
                units_done += 1;
            }
        }
    }
    if errors == 0 && checked > 0 {
        rep.push(
            Severity::Ok,
            "compress.consistent",
            format!("{checked} compression unit(s) decoded successfully"),
        );
    } else if checked == 0 {
        // No compressed streams on this volume: nothing to say.
    }
    Ok(())
}

/// Tier 2: validate named view indexes ($Secure $SDH/$SII, $ObjId $O,
/// $Quota $O/$Q, $Reparse $R) with their per-index collation rules, and
/// cross-check their entries against the records they describe.
fn check_view_indexes(vol: &NtfsVolume, rep: &mut CheckReport) -> Result<()> {
    let total = vol.mft_record_count();
    // Locate metadata holders by $FILE_NAME (records 9, and $Extend children).
    let mut secure: Option<u64> = None;
    let mut named: Vec<(u64, String)> = Vec::new();
    for n in 0..total {
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if !rec.is_in_use() {
            continue;
        }
        for attr in rec.attributes() {
            let Ok(a) = attr else { continue };
            if a.type_id != types::FILE_NAME || a.non_resident {
                continue;
            }
            let Ok(d) = rec.resident_data(&a) else { continue };
            let Ok(fname) = crate::filename::FileNameAttr::parse(d) else { continue };
            match fname.name.as_str() {
                "$Secure" => secure = Some(n),
                "$ObjId" | "$Quota" | "$Reparse" | "$UsnJrnl" => named.push((n, fname.name.clone())),
                _ => {}
            }
            break;
        }
    }

    // Collect per-record facts for cross-checks: SI security_id, object ids,
    // reparse tags. Since v0.9.0 also per-owner quota usage (owner_id from
    // $STANDARD_INFORMATION at +48, summed $DATA sizes attributed to the
    // owning base record — the walk input for $Q reaccounting).
    let mut sec_ids: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut object_ids: std::collections::HashMap<u64, Vec<u8>> = std::collections::HashMap::new();
    let mut reparse_tags: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    let mut owner_of: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    let mut data_sizes: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    for n in 0..total {
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if !rec.is_in_use() {
            continue;
        }
        let base = if rec.base_record_number() != 0 && rec.base_record_number() < total {
            rec.base_record_number()
        } else {
            n
        };
        for attr in rec.attributes() {
            let Ok(a) = attr else { continue };
            match a.type_id {
                types::STANDARD_INFORMATION => {
                    if a.non_resident {
                        continue;
                    }
                    let Ok(d) = rec.resident_data(&a) else { continue };
                    if d.len() >= 56 {
                        sec_ids.insert(u32::from_le_bytes(d[52..56].try_into().unwrap()));
                    }
                    // owner_id only lives in the base record's SI.
                    if d.len() >= 52 && n == base {
                        owner_of.insert(n, u32::from_le_bytes(d[48..52].try_into().unwrap()));
                    }
                }
                types::OBJECT_ID => {
                    if a.non_resident {
                        continue;
                    }
                    let Ok(d) = rec.resident_data(&a) else { continue };
                    if d.len() >= 16 {
                        object_ids.insert(n, d[..16].to_vec());
                    }
                }
                types::REPARSE_POINT => {
                    if a.non_resident {
                        continue;
                    }
                    let Ok(d) = rec.resident_data(&a) else { continue };
                    if d.len() >= 4 {
                        reparse_tags.insert(n, u32::from_le_bytes(d[..4].try_into().unwrap()));
                    }
                }
                types::DATA => {
                    let size = match &a.data {
                        AttrData::Resident(d) => d.len() as u64,
                        AttrData::NonResident { size, .. } => *size,
                    };
                    *data_sizes.entry(base).or_insert(0) += size;
                }
                _ => {}
            }
        }
    }
    let mut owner_usage: std::collections::HashMap<u32, u64> =
        std::collections::HashMap::new();
    for (rec, size) in &data_sizes {
        if let Some(&owner) = owner_of.get(rec) {
            if owner != 0 {
                *owner_usage.entry(owner).or_insert(0) += size;
            }
        }
    }

    // $Secure: $SDH (SECURITY_HASH=18) and $SII (ULONG=16).
    if let Some(rec_num) = secure {
        let rec = vol.read_record(rec_num)?;
        let mut records = vec![rec];
        for num in crate::index::file_record_numbers(vol, &records[0]) {
            if num != rec_num && num < total {
                if let Ok(r) = vol.read_record(num) {
                    records.push(r);
                }
            }
        }
        for (name, rule) in [("$SDH", 18u32), ("$SII", 16u32)] {
            let mut findings = Vec::new();
            let entries = crate::viewindex::walk_named_index(vol, &records, name, rule, &mut findings)?;
            for f in findings {
                rep.push(Severity::Error, "viewindex.structure", format!("$Secure {name}: {f}"));
            }
            if entries.is_empty() {
                rep.push(
                    Severity::Info,
                    "viewindex.empty",
                    format!("$Secure {name} index is empty"),
                );
            } else {
                rep.push(
                    Severity::Ok,
                    "viewindex.valid",
                    format!("$Secure {name} index: {} entries, ordering valid", entries.len()),
                );
            }
        }
        // Cross-check: every file's SI security_id must appear in $SII.
        let mut findings = Vec::new();
        let sii = crate::viewindex::walk_named_index(vol, &records, "$SII", 16, &mut findings)?;
        let sii_ids: std::collections::HashSet<u32> = sii
            .iter()
            .filter_map(|e| e.key.get(..4).map(|s| u32::from_le_bytes(s.try_into().unwrap())))
            .collect();
        let mut missing = 0usize;
        for &sid in &sec_ids {
            if sid != 0 && !sii_ids.contains(&sid) {
                if missing < 8 {
                    rep.push(
                        Severity::Error,
                        "secure.missing-id",
                        format!("security_id {sid} used by files but absent from $Secure $SII"),
                    );
                }
                missing += 1;
            }
        }
        if missing == 0 && !sii_ids.is_empty() {
            rep.push(
                Severity::Ok,
                "secure.consistent",
                format!("all {} file security_ids resolve in $SII", sec_ids.len()),
            );
        }
        // v0.9.0: $SDS stream scan — entry hash/offset/second-copy
        // consistency vs $SII, orphan descriptors.
        check_secure_sds(vol, rep, &records, &sec_ids)?;
    }

    // $Extend children: walk their named indexes and cross-check.
    for (rec_num, name) in &named {
        let rec = vol.read_record(*rec_num)?;
        let mut records = vec![rec];
        for num in crate::index::file_record_numbers(vol, &records[0]) {
            if num != *rec_num && num < total {
                if let Ok(r) = vol.read_record(num) {
                    records.push(r);
                }
            }
        }
        let indexes: &[(&str, u32)] = match name.as_str() {
            "$ObjId" => &[("$O", 19u32)],
            // $Q keys are owner ids (COLLATION_NTOFS_ULONG); $O keys are
            // SIDs (COLLATION_NTOFS_SID = 17, per layout.h).
            "$Quota" => &[("$Q", 16u32), ("$O", 17u32)],
            "$Reparse" => &[("$R", 19u32)],
            _ => continue,
        };
        let mut q_ids: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for &(idx_name, rule) in indexes {
            let mut findings = Vec::new();
            let entries =
                crate::viewindex::walk_named_index(vol, &records, idx_name, rule, &mut findings)?;
            for f in findings {
                rep.push(
                    Severity::Error,
                    "viewindex.structure",
                    format!("{name} {idx_name}: {f}"),
                );
            }
            if entries.is_empty() {
                rep.push(
                    Severity::Info,
                    "viewindex.empty",
                    format!("{name} {idx_name} index is empty"),
                );
                continue;
            }
            rep.push(
                Severity::Ok,
                "viewindex.valid",
                format!("{name} {idx_name} index: {} entries, ordering valid", entries.len()),
            );
            // Cross-checks.
            let mut bad = 0usize;
            for e in &entries {
                match (name.as_str(), idx_name) {
                    ("$ObjId", "$O") => {
                        // Prefer GUID key match against collected object ids.
                        for (recn, oid) in &object_ids {
                            if e.key.len() >= oid.len() && &e.key[..oid.len()] == oid.as_slice() {
                                let _ = recn;
                                break;
                            }
                        }
                        // Dangling: GUID not owned by any in-use record.
                        if !object_ids.values().any(|oid| {
                            e.key.len() >= oid.len() && &e.key[..oid.len()] == oid.as_slice()
                        }) {
                            rep.push(
                                Severity::Warn,
                                "objid.dangling",
                                "$ObjId $O entry GUID not present on any in-use record",
                            );
                            bad += 1;
                        }
                    }
                    ("$Reparse", "$R") => {
                        // key: tag u32 + file MFT ref (u64) -> compare tag
                        if e.key.len() >= 12 {
                            let tag = u32::from_le_bytes(e.key[..4].try_into().unwrap());
                            let target = u64::from_le_bytes(e.key[4..12].try_into().unwrap())
                                & 0x0000_FFFF_FFFF_FFFF;
                            if !reparse_tags.contains_key(&target) {
                                rep.push(
                                    Severity::Warn,
                                    "reparse.dangling",
                                    format!(
                                        "$Reparse entry for record {target} has no live $REPARSE_POINT"
                                    ),
                                );
                                bad += 1;
                            } else if reparse_tags.get(&target) != Some(&tag) {
                                rep.push(
                                    Severity::Error,
                                    "reparse.mismatch",
                                    format!("$Reparse entry tag {tag:#010x} does not match record {target}'s $REPARSE_POINT"),
                                );
                                bad += 1;
                            }
                        }
                    }
                    ("$Quota", "$Q") => {
                        // v0.9.0 usage accounting: bytes_used must match the
                        // per-owner byte totals recomputed from the MFT walk.
                        let owner = match crate::sds::quota_owner_id(&e.key) {
                            Some(o) => o,
                            None => continue,
                        };
                        q_ids.insert(owner);
                        if owner == 0 || owner == crate::sds::QUOTA_DEFAULTS_ID {
                            continue; // invalid + defaults entries carry settings
                        }
                        let Some(claimed) = crate::sds::quota_bytes_used(&e.key, &e.data)
                        else {
                            continue; // not a reaccountable version-2 entry
                        };
                        let actual = owner_usage.get(&owner).copied().unwrap_or(0);
                        if claimed != actual {
                            if bad < 8 {
                                rep.push(
                                    Severity::Error,
                                    "quota.usage-mismatch",
                                    format!(
                                        "$Quota $Q owner {owner}: bytes_used {claimed} != actual usage {actual} (from the MFT walk)"
                                    ),
                                );
                            }
                            bad += 1;
                        }
                    }
                    ("$Quota", "$O") => {
                        // Dangling SID ↔ owner_id map entry: the owner_id
                        // resolves to no $Q entry.
                        if let Some(owner) = crate::sds::quota_o_owner(&e.key, &e.data) {
                            if owner != 0 && !q_ids.contains(&owner) {
                                if bad < 8 {
                                    rep.push(
                                        Severity::Warn,
                                        "quota.dangling-o",
                                        format!(
                                            "$Quota $O entry maps a SID to owner {owner}, which has no $Q entry"
                                        ),
                                    );
                                }
                                bad += 1;
                            }
                        }
                    }
                    _ => {}
                }
            }
            if bad == 0 {
                rep.push(
                    Severity::Ok,
                    "viewindex.crosscheck",
                    format!("{name} {idx_name}: entries cross-checked against records"),
                );
            }
        }
    }

    // $UsnJrnl: reporting only — $DATA named $J. USN_RECORD_V2 starts with
    // length u32 + major/minor u16s; a healthy journal's first record has a
    // plausible version (2.x) and nonzero length.
    for (rec_num, name) in &named {
        if name != "$UsnJrnl" {
            continue;
        }
        let rec = match vol.read_record(*rec_num) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let j = match rec.find_attrs(types::DATA).ok().and_then(|v| v.into_iter().find(|a| a.name == "$J")) {
            Some(a) => a,
            None => {
                rep.push(Severity::Info, "usn.absent", "change journal ($UsnJrnl:$J) not present");
                continue;
            }
        };
        let size = match &j.data {
            crate::attr::AttrData::NonResident { size, .. } => *size,
            crate::attr::AttrData::Resident(d) => d.len() as u64,
        };
        if size == 0 {
            rep.push(Severity::Ok, "usn.empty", "change journal exists but is empty");
            continue;
        }
        let head = match vol.read_attr_data(&j, 64) {
            Ok(h) => h,
            Err(_) => continue,
        };
        if crate::recover::usn::first_record_looks_valid(&head) {
            let start = if head.len() >= 16 && head[..8].iter().all(|&b| b == 0) {
                8
            } else {
                0
            };
            let major = u16::from_le_bytes(head[start + 4..start + 6].try_into().unwrap());
            let minor = u16::from_le_bytes(head[start + 6..start + 8].try_into().unwrap());
            let len = u32::from_le_bytes(head[start..start + 4].try_into().unwrap());
            rep.push(
                Severity::Ok,
                "usn.valid",
                format!("change journal: {size} bytes, first record v{major}.{minor} (length {len})"),
            );
        } else {
            rep.push(
                Severity::Warn,
                "usn.unrecognized",
                format!("change journal {size} bytes, first record looks odd"),
            );
        }
    }

    // Extended attributes: $EA_INFORMATION.packed_ea_size must equal the
    // total size of the $EA attribute's entries (spec: EA_ATTR chains).
    let mut ea_issues = 0usize;
    for n in 0..total {
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if !rec.is_in_use() {
            continue;
        }
        let ea_info = rec
            .find_attrs(types::EA_INFORMATION)
            .ok()
            .and_then(|v| v.into_iter().find(|a| a.name.is_empty()));
        let ea = rec
            .find_attrs(types::EA)
            .ok()
            .and_then(|v| v.into_iter().find(|a| a.name.is_empty()));
        match (ea_info, ea) {
            (Some(_), None) | (None, Some(_)) => {
                if ea_issues < 4 {
                    rep.push(
                        Severity::Error,
                        "ea.inconsistent",
                        format!("record {n}: $EA_INFORMATION and $EA must both be present"),
                    );
                }
                ea_issues += 1;
            }
            (Some(info), Some(ea)) => {
                let ea_raw = match rec.resident_data(&ea) {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                let claimed = match rec.resident_data(&info) {
                    Ok(d) if d.len() >= 2 => u16::from_le_bytes(d[..2].try_into().unwrap()),
                    _ => continue,
                };
                // Walk the EA chain with libntfs-3g semantics (ea.c
                // ntfs_ea_inconsistent): entries advance by a 4-aligned
                // next_entry_offset to the exact end of the buffer; the name
                // is NUL-terminated; packed size sums 5 + name + value.
                let mut pos = 0usize;
                let mut total = 0u32;
                let mut chain_ok = true;
                while pos < ea_raw.len() {
                    if pos + 8 > ea_raw.len() {
                        chain_ok = false;
                        break;
                    }
                    let next = u32::from_le_bytes(ea_raw[pos..pos + 4].try_into().unwrap()) as usize;
                    let name_len = ea_raw[pos + 5] as usize;
                    let value_len =
                        u16::from_le_bytes(ea_raw[pos + 6..pos + 8].try_into().unwrap()) as usize;
                    let nextoffs = pos + next;
                    let content_end = pos + 8 + name_len + 1 + value_len;
                    let ok = next > 0
                        && nextoffs <= ea_raw.len()
                        && nextoffs.is_multiple_of(4)
                        && name_len > 0
                        && content_end <= nextoffs
                        && content_end + 3 >= nextoffs
                        && ea_raw.get(pos + 8 + name_len) == Some(&0);
                    if !ok {
                        chain_ok = false;
                        break;
                    }
                    total += 5 + name_len as u32 + value_len as u32;
                    pos = nextoffs;
                }
                if !chain_ok || claimed != total as u16 {
                    if ea_issues < 4 {
                        rep.push(
                            Severity::Error,
                            "ea.size-mismatch",
                            format!(
                                "record {n}: $EA chain {} but $EA_INFORMATION packed size is {claimed}",
                                if chain_ok { format!("packs to {total}") } else { "is malformed".into() }
                            ),
                        );
                    }
                    ea_issues += 1;
                }
            }
            (None, None) => {}
        }
    }
    if ea_issues == 0 {
        rep.push(Severity::Ok, "ea.consistent", "extended attribute records consistent");
    }

    Ok(())
}

/// v0.9.0: `$SDS` deep checks — scan the descriptor stream for structural
/// damage (hash / offset / length / second copy), flag orphan descriptors,
/// and cross-check every `$SII` entry's data against the stream
/// (`fix --deep` sds-rebuild repairs all of these).
fn check_secure_sds(
    vol: &NtfsVolume,
    rep: &mut CheckReport,
    records: &[crate::mft::MftRecord],
    sec_ids: &std::collections::HashSet<u32>,
) -> Result<()> {
    // $SDS is the named $DATA stream of $Secure.
    let Some(sds_attr) = records.iter().find_map(|r| {
        r.find_attrs(types::DATA)
            .ok()
            .and_then(|v| v.into_iter().find(|a| a.name == "$SDS"))
    }) else {
        return Ok(()); // no $SDS stream: nothing to check
    };
    let stream = match vol.read_attr_data_all(&sds_attr) {
        Ok(s) => s,
        Err(e) => {
            rep.push(
                Severity::Error,
                "secure.sds-unreadable",
                format!("$SDS stream unreadable: {e}"),
            );
            return Ok(());
        }
    };
    if stream.is_empty() {
        rep.push(Severity::Info, "secure.sds-empty", "$SDS stream is empty");
        return Ok(());
    }
    let scan = crate::sds::scan_sds_stream(&stream);
    for problem in &scan.problems {
        let code = match problem {
            crate::sds::SdsProblem::HashMismatch { .. } => "secure.sds-hash",
            crate::sds::SdsProblem::OffsetFieldBad { .. } => "secure.sds-offset",
            crate::sds::SdsProblem::LengthBad { .. } => "secure.sds-length",
            crate::sds::SdsProblem::CopyMismatch { .. } => "secure.sds-copy",
            crate::sds::SdsProblem::DescriptorUnusable { .. } => "secure.sds-unusable",
        };
        rep.push(Severity::Error, code, problem.describe());
    }
    if scan.problems.is_empty() {
        rep.push(
            Severity::Ok,
            "secure.sds-consistent",
            format!(
                "$SDS: {} descriptor(s), hashes, offsets and second copies valid",
                scan.entries.len()
            ),
        );
    }
    // Orphan descriptors: referenced by no file. Windows never deletes
    // $Secure entries, so this is a warning — but sds-rebuild drops them.
    let orphans: Vec<u32> = scan
        .entries
        .iter()
        .map(|(_, e)| e.security_id)
        .filter(|id| !sec_ids.contains(id))
        .collect();
    if !orphans.is_empty() {
        rep.push(
            Severity::Warn,
            "secure.sds-orphan",
            format!(
                "{} $SDS descriptor(s) referenced by no file (ids {:?})",
                orphans.len(),
                &orphans[..orphans.len().min(8)]
            ),
        );
    }
    // $SII data cross-check: every entry's offset/length/hash must land on
    // exactly the matching descriptor in $SDS.
    let mut findings = Vec::new();
    let sii = crate::viewindex::walk_named_index(vol, records, "$SII", 16, &mut findings)?;
    let summaries: Vec<crate::sds::SiiSummary> = sii
        .iter()
        .filter_map(|e| crate::sds::parse_sii_entry(&e.key, &e.data))
        .collect();
    let mismatches = crate::sds::crosscheck_sii(&summaries, &scan);
    let mut m = 0usize;
    for msg in mismatches {
        if m < 8 {
            rep.push(Severity::Error, "secure.sii-mismatch", msg);
        }
        m += 1;
    }
    if m > 8 {
        rep.push(
            Severity::Error,
            "secure.sii-mismatch",
            format!("...and {} more $SII ↔ $SDS data mismatches", m - 8),
        );
    }
    Ok(())
}

