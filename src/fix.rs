//! Fix engine: plans and applies repairs.
//!
//! Semantics are grounded in ntfs-3g's ntfsfix.c (upstream `edge` branch) and
//! cross-checked by REA decompilation of the installed ntfsfix binary
//! (docs/rea-findings.md):
//!
//! - `ntfsfix -d` clears VOLUME_IS_DIRTY (0x0001) in $Volume's
//!   $VOLUME_INFORMATION flags — nothing else.
//! - plain `ntfsfix` *sets* the dirty flag (to schedule chkdsk in Windows),
//!   syncs $MFTMirr from $MFT for all records the mirror can hold, resets
//!   $LogFile, and rewrites the boot sector from the backup if needed.
//!
//! chkntfs's fix does the safe subset: clear dirty (opt-in), sync $MFTMirr,
//! reset $LogFile only when it holds data, restore the boot sector from the
//! backup when the primary is damaged. Every write is byte-planned first and
//! shown to the user before anything touches the disk.

use crate::attr::types;
use crate::check::{run_check, CheckReport, Severity};
use crate::disk::Disk;
use crate::error::Result;
use crate::volume::{volume_metadata, NtfsVolume, VolumeInfo, MFT_MFTMIRR, MFT_VOLUME};

/// One byte-precise write, with before/after for display and verification.
#[derive(Debug, Clone)]
pub struct PlannedWrite {
    pub offset: u64,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
    /// For copies whose source may change during the fix (e.g. sync-mftmirr
    /// copying $MFT records that clear-dirty also edits), read the bytes
    /// live from this disk offset at apply time instead of using `new`.
    pub live_source: Option<u64>,
}

impl PlannedWrite {
    pub fn size(&self) -> u64 {
        self.new.len() as u64
    }
}

#[derive(Debug, Clone)]
pub struct FixAction {
    pub code: String,
    pub description: String,
    pub writes: Vec<PlannedWrite>,
}

#[derive(Debug, Default)]
pub struct FixPlan {
    pub actions: Vec<FixAction>,
}

impl FixPlan {
    pub fn total_bytes(&self) -> u64 {
        self.actions
            .iter()
            .flat_map(|a| a.writes.iter())
            .map(|w| w.size())
            .sum()
    }
    pub fn is_empty(&self) -> bool {
        self.actions.iter().all(|a| a.writes.is_empty())
    }
}

/// Build the fix plan from a read-only volume scan. Never writes.
pub fn plan_fixes(vol: &NtfsVolume, clear_dirty: bool) -> Result<FixPlan> {
    let mut plan = FixPlan::default();

    if clear_dirty {
        plan_clear_dirty(vol, &mut plan)?;
    }
    plan_sync_mftmirr(vol, &mut plan)?;
    plan_reset_logfile(vol, &mut plan)?;
    plan_restore_boot(vol, &mut plan)?;
    Ok(plan)
}

/// Clear VOLUME_IS_DIRTY (bit 0x0001) in $Volume's $VOLUME_INFORMATION.
/// The flags live at content offset +10 (after 8 reserved bytes + major/minor),
/// which is sector body (not a fixup tail), so a raw in-place 2-byte write is
/// safe and does not disturb the update sequence array.
fn plan_clear_dirty(vol: &NtfsVolume, plan: &mut FixPlan) -> Result<()> {
    let (label, info) = volume_metadata(vol)?;
    let _ = label;
    if !info.is_dirty() {
        return Ok(()); // nothing to do
    }
    // Locate the flags byte offset inside record 3's raw bytes.
    let rec_raw = vol.read_record_raw(MFT_VOLUME)?;
    let rec = crate::mft::MftRecord::parse(rec_raw.clone(), vol.boot.bytes_per_sector, MFT_VOLUME)?;
    let attr = rec
        .find_attr(types::VOLUME_INFORMATION)?
        .ok_or(crate::error::NtfsError::AttrNotFound {
            attr: types::VOLUME_INFORMATION,
            wanted: "$VOLUME_INFORMATION",
            record: MFT_VOLUME,
        })?;
    if attr.non_resident {
        // libntfs's ntfs_volume_write_flags() refuses non-resident
        // $VOLUME_INFORMATION (volume.c); mirror that refusal here.
        return Err(crate::error::NtfsError::Parse(
            "$VOLUME_INFORMATION must be resident; refusing to patch flags".into(),
        ));
    }
    let content_ofs = u16::from_le_bytes(
        rec.raw[attr.offset + 20..attr.offset + 22].try_into().unwrap(),
    ) as usize;
    let flags_ofs = attr.offset + content_ofs + 10;
    let rec_offset = vol.record_offset(MFT_VOLUME)?;

    let old_flags = u16::from_le_bytes(rec.raw[flags_ofs..flags_ofs + 2].try_into().unwrap());
    let new_flags = old_flags & !VolumeInfo::DIRTY;
    if old_flags == new_flags {
        return Ok(());
    }
    plan.actions.push(FixAction {
        code: "clear-dirty".into(),
        description: format!(
            "clear the volume dirty flag in $Volume $VOLUME_INFORMATION (flags {old_flags:#06x} -> {new_flags:#06x})"
        ),
        writes: vec![PlannedWrite {
            offset: rec_offset + flags_ofs as u64,
            old: old_flags.to_le_bytes().to_vec(),
            new: new_flags.to_le_bytes().to_vec(),
            live_source: None,
        }],
    });
    Ok(())
}

/// Sync $MFTMirr from $MFT for every record the mirror can hold
/// (ntfsfix/Windows chkdsk mirror fully, not just the first 4 records).
/// Already-planned writes (e.g. clear-dirty touching record 3) are overlaid
/// onto the comparison so the plan catches divergence the fix itself will
/// create.
fn plan_sync_mftmirr(vol: &NtfsVolume, plan: &mut FixPlan) -> Result<()> {
    let mirr_rec = match vol.read_record(MFT_MFTMIRR) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    let mirr_data = match mirr_rec.find_attr(types::DATA)? {
        Some(d) => d,
        None => return Ok(()),
    };
    let mirr_blob_current = vol.read_attr_data_all(&mirr_data)?;
    let rec_size = vol.mft_record_size() as usize;
    let mirrored_count = (mirr_blob_current.len() / rec_size) as u64;
    let mirr_start = match &mirr_data.data {
        crate::attr::AttrData::NonResident { runlist, .. } => match runlist.first() {
            Some(run) => match run.lcn {
                Some(lcn) => lcn * vol.bytes_per_cluster(),
                None => return Ok(()),
            },
            None => return Ok(()),
        },
        _ => return Ok(()),
    };

    let mut writes = Vec::new();
    for n in 0..mirrored_count {
        let mut mft_raw = vol.read_record_raw(n)?;
        // Overlay writes already planned for this record's byte range.
        let rec_off = vol.record_offset(n)?;
        let rec_end = rec_off + rec_size as u64;
        for action in &plan.actions {
            for w in &action.writes {
                if w.offset >= rec_off && w.offset + w.new.len() as u64 <= rec_end {
                    let start = (w.offset - rec_off) as usize;
                    mft_raw[start..start + w.new.len()].copy_from_slice(&w.new);
                }
            }
        }
        let cur = &mirr_blob_current[n as usize * rec_size..(n as usize + 1) * rec_size];
        if mft_raw != cur {
            let mft_offset = vol.record_offset(n)?;
            writes.push(PlannedWrite {
                offset: mirr_start + n * rec_size as u64,
                old: cur.to_vec(),
                new: mft_raw.clone(),
                live_source: Some(mft_offset),
            });
        }
    }
    if !writes.is_empty() {
        plan.actions.push(FixAction {
            code: "sync-mftmirr".into(),
            description: format!(
                "copy {} out-of-sync MFT record(s) from $MFT into $MFTMirr (LCN region at byte {mirr_start})",
                writes.len()
            ),
            writes,
        });
    }
    Ok(())
}

/// Reset $LogFile when it holds unrecognized/non-empty data. An empty log is
/// all 0xFF (as produced by mkntfs and by libntfs's logfile reset), so only
/// rewrite pages that are not 0xFF yet — full-file rewrite of a 64MB journal
/// is unnecessary when only the head differs.
fn plan_reset_logfile(vol: &NtfsVolume, plan: &mut FixPlan) -> Result<()> {
    let rec = match vol.read_record(2) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    let data = match rec.find_attr(types::DATA)? {
        Some(d) => d,
        None => return Ok(()),
    };
    let blob = vol.read_attr_data_all(&data)?;
    if blob.is_empty() || blob.iter().all(|&b| b == 0xFF) {
        return Ok(()); // already empty
    }
    // Find the run region to rewrite (first run only keeps it bounded).
    let (start_lcn, run_len) = match &data.data {
        crate::attr::AttrData::NonResident { runlist, .. } => match runlist.first() {
            Some(run) => match run.lcn {
                Some(lcn) => (lcn, run.length),
                None => return Ok(()),
            },
            None => return Ok(()),
        },
        _ => return Ok(()),
    };
    let cluster = vol.bytes_per_cluster();
    let region = (run_len as usize * cluster as usize).min(blob.len());
    if blob[..region].iter().all(|&b| b == 0xFF) {
        return Ok(()); // first run already empty; leave the tail alone
    }
    let offset = start_lcn * cluster;
    plan.actions.push(FixAction {
        code: "reset-logfile".into(),
        description: format!(
            "reset $LogFile first region ({region} bytes at byte {offset}) to empty (0xFF)"
        ),
        writes: vec![PlannedWrite {
            offset,
            old: blob[..region].to_vec(),
            new: vec![0xFF; region],
            live_source: None,
        }],
    });
    Ok(())
}

/// If the primary boot sector is damaged but the backup is intact, copy the
/// backup over the primary (like ntfsfix's boot sector fix, minus the
/// sector-count adjustments which are Windows-specific resize concerns).
fn plan_restore_boot(vol: &NtfsVolume, plan: &mut FixPlan) -> Result<()> {
    // We could only get here if the primary parsed (NtfsVolume::open would
    // have failed otherwise), so this currently only fires via the
    // `repair-boot` path on volumes whose primary is damaged. For a parsed
    // volume, check the backup's signature for the reverse case:
    // primary fine, backup damaged -> offer restore from primary.
    let backup_ofs = vol.disk.size.saturating_sub(512);
    let mut backup = vec![0u8; 512];
    if vol.disk.read_exact_at(&mut backup, backup_ofs).is_err() {
        return Ok(());
    }
    if &backup[3..11] == b"NTFS    " {
        return Ok(()); // backup fine
    }
    plan.actions.push(FixAction {
        code: "restore-backup-boot".into(),
        description: format!(
            "backup boot sector at byte {backup_ofs} is damaged; rewrite it from the primary boot sector"
        ),
        writes: vec![PlannedWrite {
            offset: backup_ofs,
            old: backup,
            new: vol.boot.raw.clone(),
            live_source: None,
        }],
    });
    Ok(())
}

/// Separate entry point for volumes whose *primary* boot sector is damaged:
/// the volume can't even be opened normally, so try the backup directly.
pub fn repair_boot_from_backup(path: &std::path::Path, dry_run: bool) -> Result<bool> {
    let disk = Disk::open_ro(path)?;
    let mut primary = vec![0u8; 512];
    disk.read_exact_at(&mut primary, 0)?;
    if &primary[3..11] == b"NTFS    " && primary[510..512] == [0x55, 0xAA] {
        return Ok(false); // primary is fine; nothing to do
    }
    let backup_ofs = disk.size.saturating_sub(512);
    let mut backup = vec![0u8; 512];
    disk.read_exact_at(&mut backup, backup_ofs)?;
    if &backup[3..11] != b"NTFS    " {
        return Err(crate::error::NtfsError::Parse(
            "neither the primary nor the backup boot sector is a valid NTFS boot sector".into(),
        ));
    }
    println!("primary boot sector is damaged; backup at byte {backup_ofs} is valid");
    if dry_run {
        println!("dry-run: would copy backup -> primary (512 bytes)");
        return Ok(true);
    }
    let rw = Disk::open_rw(path)?;
    rw.write_all_at(&backup, 0)?;
    println!("boot sector restored from backup");
    Ok(true)
}

/// Print the plan, ask for confirmation unless `yes`.
pub fn print_plan(plan: &FixPlan, clear_dirty: bool) {
    if plan.is_empty() {
        println!("volume needs no repairs");
        return;
    }
    println!("planned repairs{}:", if clear_dirty { " (including dirty-flag clear)" } else { "" });
    for action in &plan.actions {
        println!(
            "  [{}] {} ({} write(s), {} bytes)",
            action.code,
            action.description,
            action.writes.len(),
            action
                .writes
                .iter()
                .map(|w| w.size())
                .sum::<u64>()
        );
    }
    println!("total: {} bytes across {} action(s)", plan.total_bytes(), plan.actions.len());
}

/// Apply the plan. Returns number of bytes written.
pub fn apply_plan(vol_rw: &NtfsVolume, plan: &FixPlan) -> Result<u64> {
    let mut written = 0u64;
    for action in &plan.actions {
        for w in &action.writes {
            let bytes: Vec<u8> = match w.live_source {
                Some(src) => {
                    let mut buf = vec![0u8; w.new.len()];
                    vol_rw.disk.read_exact_at(&mut buf, src)?;
                    buf
                }
                None => w.new.clone(),
            };
            println!(
                "  writing {} bytes at offset {:#x} [{}]",
                w.size(),
                w.offset,
                action.code
            );
            vol_rw.disk.write_all_at(&bytes, w.offset)?;
            written += w.size();
        }
    }
    Ok(written)
}

/// Post-fix verification: re-run the checker, summarize.
pub fn verify(vol: &NtfsVolume) -> Result<CheckReport> {
    let report = run_check(vol)?;
    let errors: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .collect();
    if errors.is_empty() {
        println!("post-fix check: no errors remaining");
    } else {
        for e in errors {
            println!("post-fix check still reports: [{}] {}", e.code, e.message);
        }
    }
    Ok(report)
}
