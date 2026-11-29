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

// ---------------------------------------------------------------------------
// Phase C: deep repairs (`fix --deep`)
// ---------------------------------------------------------------------------

/// Child file name claiming a directory as parent, with the disk location of
/// its $FILE_NAME content (for repairs) and the raw key bytes.
#[derive(Debug, Clone)]
struct ChildName {
    /// Base MFT record number of the child.
    record: u64,
    /// Sequence number of the child's base record.
    sequence: u16,
    /// Raw $FILE_NAME content bytes (the exact index-entry key).
    key: Vec<u8>,
    fname: crate::filename::FileNameAttr,
    /// Absolute disk offset of this $FILE_NAME content.
    content_offset: u64,
}

struct VolumeScan {
    /// claimed children per directory base record
    children: std::collections::HashMap<u64, Vec<ChildName>>,
    /// record -> (sequence, is_dir, is_in_use) for base records
    records: std::collections::HashMap<u64, (u16, bool, bool)>,
    /// extension record -> base record
    base_of: std::collections::HashMap<u64, u64>,
}

fn scan_children(vol: &NtfsVolume) -> Result<VolumeScan> {
    let mut scan = VolumeScan {
        children: std::collections::HashMap::new(),
        records: std::collections::HashMap::new(),
        base_of: std::collections::HashMap::new(),
    };
    let total = vol.mft_record_count();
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
            scan.base_of.insert(n, base);
        }
        let rec_off = vol.record_offset(n)?;
        let entry = scan.records.entry(base).or_insert((0, false, true));
        if n == base {
            entry.0 = rec.sequence_number();
            if rec.is_directory() {
                entry.1 = true;
            }
        }
        if rec.is_directory() {
            scan.records.get_mut(&base).unwrap().1 = true;
        }
        for attr in rec.attributes() {
            let attr = match attr {
                Ok(a) => a,
                Err(_) => continue,
            };
            if attr.type_id == types::FILE_NAME && !attr.non_resident {
                let data = match rec.resident_data(&attr) {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                if let Ok(fname) = crate::filename::FileNameAttr::parse(data) {
                    let content_ofs = u16::from_le_bytes(
                        rec.raw[attr.offset + 20..attr.offset + 22].try_into().unwrap(),
                    ) as usize;
                    scan.children
                        .entry(fname.parent_record)
                        .or_default()
                        .push(ChildName {
                            record: base,
                            sequence: scan
                                .records
                                .get(&base)
                                .map(|(s, _, _)| *s)
                                .unwrap_or(0),
                            key: data.to_vec(),
                            fname,
                            content_offset: rec_off + (attr.offset + content_ofs) as u64,
                        });
                }
            }
        }
    }
    Ok(scan)
}

/// Reconstruct index blocks whose content was lost (bad INDX magic) while
/// their cluster stays allocated and referenced by the tree: gather the
/// children that claim this directory but are absent from every readable
/// node, and write them into the lost block as a sorted leaf.
fn deep_lost_index_blocks(
    vol: &NtfsVolume,
    plan: &mut FixPlan,
    scan: &VolumeScan,
    upcase: &crate::upcase::UpCase,
) -> Result<()> {
    let total = vol.mft_record_count();
    let mut repaired = 0usize;
    for (dir, children) in &scan.children {
        let (_, is_dir, in_use) = match scan.records.get(dir) {
            Some(v) if v.1 && v.2 => *v,
            _ => continue,
        };
        // Directories only.
        if !is_dir {
            continue;
        }
        let base_rec = vol.read_record(*dir)?;
        let mut records = vec![base_rec];
        for num in crate::index::file_record_numbers(vol, &records[0]) {
            if num != *dir && num < total {
                if let Ok(r) = vol.read_record(num) {
                    records.push(r);
                }
            }
        }
        let (root_attr, alloc_attr) = match crate::index::i30_of(&records) {
            Ok(Some(p)) => p,
            _ => continue,
        };
        let root_data = match records
            .iter()
            .find_map(|r| r.resident_data(&root_attr).ok())
        {
            Some(d) => d,
            None => continue,
        };
        let mut root = match crate::index::IndexRoot::parse(root_data) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if root.flags() & crate::index::IH_LARGE == 0 {
            continue;
        }
        let alloc = match &alloc_attr {
            Some(a) => a,
            None => continue,
        };
        let block_size = root.index_block_size as usize;
        let bitmap_bits: std::collections::HashSet<u64> = records
            .iter()
            .find_map(|rec| {
                rec.find_attrs(types::BITMAP)
                    .ok()
                    .and_then(|v| v.into_iter().find(|a| a.name == "$I30"))
                    .and_then(|a| vol.read_attr_data_all(&a).ok())
            })
            .map(|blob| {
                let mut bits = std::collections::HashSet::new();
                for (i, byte) in blob.iter().enumerate() {
                    for b in 0..8 {
                        if byte & (1 << b) != 0 {
                            bits.insert(i as u64 * 8 + b);
                        }
                    }
                }
                bits
            })
            .unwrap_or_default();

        let content_ofs = u16::from_le_bytes(
            root_attr.record.raw[root_attr.offset + 20..root_attr.offset + 22]
                .try_into()
                .unwrap(),
        ) as usize;
        root.disk_offset =
            vol.record_offset(root_attr.record.number)? + (root_attr.offset + content_ofs) as u64;

        // Walk reachable nodes, collecting present entries and lost VCNs.
        let mut present_names: Vec<Vec<u16>> = Vec::new();
        let mut present_refs: std::collections::HashSet<(u64, Vec<u16>)> = std::collections::HashSet::new();
        let mut lost: Vec<(u64, u64)> = Vec::new(); // (vcn, disk offset)
        let mut queue: Vec<u64> = Vec::new();
        for entry in root.entries() {
            if let Ok(e) = entry {
                if let Some(v) = e.child_vcn() {
                    queue.push(v);
                }
                if !e.is_end() {
                    if let Ok(f) = e.file_name() {
                        present_names.push(f.name_units.clone());
                        present_refs.insert((e.record_number(), f.name_units.clone()));
                    }
                }
            }
        }
        let mut visited = std::collections::HashSet::new();
        while let Some(vcn) = queue.pop() {
            if !visited.insert(vcn) {
                continue;
            }
            match crate::index::read_index_block(vol, alloc, vcn, block_size) {
                Ok((block, off)) => {
                    let view = crate::index::IndexBlockView::new(&block, off);
                    for entry in view.entries() {
                        if let Ok(e) = entry {
                            if let Some(v) = e.child_vcn() {
                                queue.push(v);
                            }
                            if !e.is_end() {
                                if let Ok(f) = e.file_name() {
                                    present_names.push(f.name_units.clone());
                                    present_refs.insert((e.record_number(), f.name_units.clone()));
                                }
                            }
                        }
                    }
                }
                Err(_) => {
                    // Lost block: only reconstructable if the bitmap claims
                    // it and it is reachable (it was queued as a child).
                    if bitmap_bits.contains(&vcn) {
                        // compute its disk offset via the allocation runlist
                        if let crate::attr::AttrData::NonResident { runlist, .. } = &alloc.data {
                            if let Some((Some(lcn), run_off)) =
                                crate::runlist::vcn_to_lcn(runlist, vcn)
                            {
                                lost.push((vcn, (lcn + run_off) * vol.bytes_per_cluster()));
                            }
                        }
                    }
                }
            }
        }

        for (vcn, disk_off) in lost {
            // Children missing from every readable node.
            let missing: Vec<&ChildName> = children
                .iter()
                .filter(|c| {
                    !present_refs.contains(&(c.record, c.fname.name_units.clone()))
                        && !present_names.contains(&c.fname.name_units)
                })
                .collect();
            if missing.is_empty() {
                continue;
            }
            let mut sorted: Vec<&ChildName> = missing;
            sorted.sort_by(|a, b| upcase.collate_names(&a.fname.name_units, &b.fname.name_units));
            let entries: Vec<(u64, Vec<u8>)> = sorted
                .iter()
                .map(|c| (c.record | ((c.sequence as u64) << 48), c.key.clone()))
                .collect();
            let usn = 0x0001u16;
            match crate::index::build_leaf_indx_block(
                vcn,
                block_size,
                vol.boot.bytes_per_sector,
                &entries,
                usn,
            ) {
                Ok(new_block) => {
                    let mut old = vec![0u8; block_size];
                    vol.disk.read_exact_at(&mut old, disk_off)?;
                    plan.actions.push(FixAction {
                        code: "rebuild-index-block".into(),
                        description: format!(
                            "reconstruct lost index block VCN {vcn} of directory {dir} with {} orphaned entr{}",
                            entries.len(),
                            if entries.len() == 1 { "y" } else { "ies" }
                        ),
                        writes: vec![PlannedWrite {
                            offset: disk_off,
                            old,
                            new: new_block,
                            live_source: None,
                        }],
                    });
                    repaired += 1;
                }
                Err(e) => {
                    println!(
                        "note: directory {dir} lost block VCN {vcn} cannot be reconstructed: {e}"
                    );
                }
            }
        }
    }
    let _ = repaired;
    Ok(())
}

/// Complete half-finished renames: a child whose $FILE_NAME points at an
/// invalid parent, while exactly one live index entry with the same name
/// exists in a valid directory — sync both directions
/// (entry ref -> child record; $FILE_NAME parent -> that directory).
fn deep_orphan_entry_sync(vol: &NtfsVolume, plan: &mut FixPlan, scan: &VolumeScan) -> Result<()> {
    let total = vol.mft_record_count();
    let upcase = crate::upcase::UpCase::load(vol)?;

    // Gather every live index entry, keyed by name.
    let mut entries_by_name: std::collections::HashMap<Vec<u16>, Vec<crate::index::DirEntry>> =
        std::collections::HashMap::new();
    for (dir, (_, is_dir, in_use)) in &scan.records {
        if !*is_dir || !*in_use {
            continue;
        }
        let base_rec = vol.read_record(*dir)?;
        let mut records = vec![base_rec];
        for num in crate::index::file_record_numbers(vol, &records[0]) {
            if num != *dir && num < total {
                if let Ok(r) = vol.read_record(num) {
                    records.push(r);
                }
            }
        }
        let mut noop: Vec<String> = Vec::new();
        for de in crate::index::walk_directory_index(vol, &records, &upcase, &mut noop) {
            entries_by_name
                .entry(de.fname.name_units.clone())
                .or_default()
                .push(de);
        }
    }

    for children in scan.children.values() {
        for child in children {
            let parent_key = scan
                .base_of
                .get(&child.fname.parent_record)
                .copied()
                .unwrap_or(child.fname.parent_record);
            let parent_ok = child.fname.parent_record < total
                && scan
                    .records
                    .get(&parent_key)
                    .map(|(_, is_dir, in_use)| *is_dir && *in_use)
                    .unwrap_or(false);
            if parent_ok {
                continue; // not an orphan by parent
            }
            // Live entries with the same name in a valid directory.
            let candidates: Vec<&crate::index::DirEntry> = entries_by_name
                .get(&child.fname.name_units)
                .map(|v| {
                    v.iter()
                        .filter(|de| {
                            de.dir != child.fname.parent_record
                                && scan
                                    .records
                                    .get(&de.dir)
                                    .map(|(_, is_dir, in_use)| *is_dir && *in_use)
                                    .unwrap_or(false)
                        })
                        .collect()
                })
                .unwrap_or_default();
            if candidates.len() != 1 {
                continue; // ambiguous or absent: needs found.000 (not implemented)
            }
            let entry = candidates[0];
            let holder_dir = entry.dir;
            let holder_seq = scan.records.get(&holder_dir).map(|(s, _, _)| *s).unwrap_or(0);
            let child_ref = child.record | ((child.sequence as u64) << 48);
            let parent_ref = holder_dir | ((holder_seq as u64) << 48);
            let mut writes = vec![
                PlannedWrite {
                    offset: entry.disk_offset,
                    old: entry.mft_ref_bytes(),
                    new: child_ref.to_le_bytes().to_vec(),
                    live_source: None,
                },
                PlannedWrite {
                    offset: child.content_offset,
                    old: child.fname.parent_ref.to_le_bytes().to_vec(),
                    new: parent_ref.to_le_bytes().to_vec(),
                    live_source: None,
                },
            ];
            writes.retain(|w| w.old != w.new);
            if writes.is_empty() {
                continue;
            }
            plan.actions.push(FixAction {
                code: "sync-rename".into(),
                description: format!(
                    "complete interrupted rename of {:?}: index entry -> record {}, $FILE_NAME parent -> directory {holder_dir}",
                    child.fname.name, child.record
                ),
                writes,
            });
        }
    }
    Ok(())
}

/// Repair link counts (MFT record +0x12, body bytes) where they disagree
/// with the number of $FILE_NAME attributes beyond tolerance.
fn deep_link_counts(vol: &NtfsVolume, plan: &mut FixPlan, scan: &VolumeScan) -> Result<()> {
    let mut name_counts: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for children in scan.children.values() {
        for c in children {
            *name_counts.entry(c.record).or_insert(0) += 1;
        }
    }
    for (record, (_, is_dir, in_use)) in &scan.records {
        if !in_use {
            continue;
        }
        let expected = name_counts.get(record).copied().unwrap_or(0) as u16;
        let rec = vol.read_record(*record)?;
        let actual = u16::from_le_bytes(rec.raw[18..20].try_into().unwrap());
        let tol = if *is_dir { 1 } else { 0 };
        if (actual as i32 - expected as i32).abs() > tol {
            plan.actions.push(FixAction {
                code: "repair-link-count".into(),
                description: format!(
                    "record {record}: link count {actual} -> {expected} (matches $FILE_NAME count)"
                ),
                writes: vec![PlannedWrite {
                    offset: vol.record_offset(*record)? + 18,
                    old: actual.to_le_bytes().to_vec(),
                    new: expected.to_le_bytes().to_vec(),
                    live_source: None,
                }],
            });
        }
    }
    Ok(())
}

/// Plan deep repairs (Phase C). Requires the volume to open read-only.
pub fn plan_deep_fixes(vol: &NtfsVolume, plan: &mut FixPlan) -> Result<()> {
    let upcase = crate::upcase::UpCase::load(vol)?;
    let scan = scan_children(vol)?;
    deep_lost_index_blocks(vol, plan, &scan, &upcase)?;
    deep_orphan_entry_sync(vol, plan, &scan)?;
    deep_link_counts(vol, plan, &scan)?;
    Ok(())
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
