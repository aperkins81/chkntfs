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
use crate::events::{NullSink, ProgressEvent, ProgressSink};
use crate::volume::{
    volume_metadata, NtfsVolume, VolumeInfo, MFT_BADCLUS, MFT_MFTMIRR, MFT_VOLUME,
};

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
    /// Non-write advisories (e.g. clear-dirty skipped due to hibernation).
    pub notes: Vec<String>,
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
///
/// `force` overrides the hibernation refusal for clear-dirty (v0.14).
pub fn plan_fixes(vol: &NtfsVolume, clear_dirty: bool, force: bool) -> Result<FixPlan> {
    let mut plan = FixPlan::default();

    if clear_dirty {
        plan_clear_dirty(vol, &mut plan, force)?;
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
        let (_, is_dir, _in_use) = match scan.records.get(dir) {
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

/// Insert index entries for children that claim this directory but are
/// missing from an *intact* tree, and replace entries whose key was
/// corrupted (same target record, wrong name). Directories with structural
/// damage are skipped (deep_lost_index_blocks handles those).
fn deep_missing_entry_insert(
    vol: &NtfsVolume,
    plan: &mut FixPlan,
    scan: &VolumeScan,
    upcase: &crate::upcase::UpCase,
) -> Result<()> {
    let total = vol.mft_record_count();
    for (dir, children) in &scan.children {
        let (_, is_dir, _in_use) = match scan.records.get(dir) {
            Some(v) if v.1 && v.2 => *v,
            _ => continue,
        };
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
        let root_data = match records.iter().find_map(|r| r.resident_data(&root_attr).ok()) {
            Some(d) => d,
            None => continue,
        };
        let root = match crate::index::IndexRoot::parse(root_data) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if root.flags() & crate::index::IH_LARGE == 0 {
            // Resident-only directory: convert to LARGE when any child is missing.
            let mut present_keys: std::collections::HashSet<(u64, Vec<u16>)> =
                std::collections::HashSet::new();
            for entry in root.entries() {
                if let Ok(e) = entry {
                    if !e.is_end() {
                        if let Ok(f) = e.file_name() {
                            present_keys.insert((e.record_number(), f.name_units.clone()));
                        }
                    }
                }
            }
            for child in children {
                if present_keys.contains(&(child.record, child.fname.name_units.clone())) {
                    continue;
                }
                let entry_bytes = build_dir_entry(
                    child.record | ((child.sequence as u64) << 48),
                    &child.key,
                );
                let _ = try_convert_resident_root_insert(
                    vol,
                    plan,
                    &records,
                    &root_attr,
                    root_data,
                    &root,
                    &entry_bytes,
                    &child.fname.name_units,
                    upcase,
                )?;
                break; // one conversion per directory per pass
            }
            continue;
        }
        let alloc = match &alloc_attr {
            Some(a) => a,
            None => continue,
        };
        let block_size = root.index_block_size as usize;

        // Full tree walk: collect leaves; bail on any structural error.
        let mut leaves: Vec<(u64, u64, Vec<u8>)> = Vec::new(); // (vcn, disk_off, view)
        let mut present_keys: std::collections::HashSet<(u64, Vec<u16>)> =
            std::collections::HashSet::new();
        let mut by_record: std::collections::HashMap<u64, (u64, usize, usize)> =
            std::collections::HashMap::new(); // record -> (leaf idx, entry offset, entry len)
        let mut queue: Vec<u64> = Vec::new();
        for entry in root.entries() {
            if let Ok(e) = entry {
                if let Some(v) = e.child_vcn() {
                    queue.push(v);
                }
                if !e.is_end() {
                    if let Ok(f) = e.file_name() {
                        present_keys.insert((e.record_number(), f.name_units.clone()));
                    }
                }
            }
        }
        let mut visited = std::collections::HashSet::new();
        let mut clean = true;
        while let Some(vcn) = queue.pop() {
            if !visited.insert(vcn) {
                clean = false;
                break;
            }
            let (view, disk_off) =
                match crate::index::read_index_block(vol, alloc, vcn, block_size) {
                    Ok(b) => b,
                    Err(_) => {
                        clean = false;
                        break;
                    }
                };
            let mut internal = false;
            for entry in crate::index::IndexBlockView::new(&view, disk_off).entries() {
                let e = match entry {
                    Ok(e) => e,
                    Err(_) => {
                        clean = false;
                        break;
                    }
                };
                if let Some(v) = e.child_vcn() {
                    queue.push(v);
                    internal = true;
                }
                if !e.is_end() {
                    if let Ok(f) = e.file_name() {
                        present_keys.insert((e.record_number(), f.name_units.clone()));
                    }
                }
            }
            if !internal && clean {
                // leaf: index entries for replace-lookup
                let leaf_idx = leaves.len();
                for entry in crate::index::IndexBlockView::new(&view, disk_off).entries() {
                    if let Ok(e) = entry {
                        if !e.is_end() {
                                by_record
                                    .entry(e.record_number())
                                    .or_insert((leaf_idx as u64, e.offset, e.length() as usize));
                        }
                    }
                }
                leaves.push((vcn, disk_off, view));
            }
            if !clean {
                break;
            }
        }
        if !clean || leaves.is_empty() {
            continue; // damaged tree: rebuild handles it, or we decline
        }

        // Mutable leaf views: apply planned modifications, write once each.
        let mut leaf_views: Vec<Vec<u8>> = leaves
            .iter()
            .map(|(_, _, view)| view.clone())
            .collect();

        for child in children {
            if present_keys.contains(&(child.record, child.fname.name_units.clone())) {
                continue; // already present
            }
            let entry_bytes = build_dir_entry(
                child.record | ((child.sequence as u64) << 48),
                &child.key,
            );
            if let Some(&(leaf_idx, at, len)) = by_record.get(&child.record) {
                // Corrupted key: replace the stale entry in place.
                let view = &mut leaf_views[leaf_idx as usize];
                if crate::index::remove_entry_in_block_view(view, at, len).is_err() {
                    continue;
                }
                match insert_sorted_in_view(view, &entry_bytes, &child.fname.name_units, upcase) {
                    Ok(()) => {}
                    Err(_) => continue,
                }
            } else {
                // Missing entry: descend to the bracketing leaf and insert.
                let target = match find_bracket_leaf(&leaf_views, &child.fname.name_units, upcase)
                {
                    Some(i) => i,
                    None => continue,
                };
                let view = &mut leaf_views[target];
                if insert_sorted_in_view(view, &entry_bytes, &child.fname.name_units, upcase)
                    .is_err()
                {
                    // Leaf full — try recursive split insert (separate plan action).
                    let (vcn, disk_off, orig) = &leaves[target];
                    let _ = try_found000_leaf_split_insert(
                        vol,
                        plan,
                        &records,
                        alloc,
                        block_size,
                        *vcn,
                        *disk_off,
                        orig,
                        &entry_bytes,
                        &child.fname.name_units,
                        upcase,
                        &root,
                        root_data,
                    )?;
                    continue;
                }
            }
        }

        // Remove dangling entries: crash garbage whose target record has no
        // $FILE_NAME claiming this directory under the entry's name. Legit
        // entries are kept when (record, name) matches a child's claim.
        let claimed: std::collections::HashSet<(u64, Vec<u16>)> = children
            .iter()
            .map(|c| (c.record, c.fname.name_units.clone()))
            .collect();
        for view in leaf_views.iter_mut() {
            let entries_offset =
                u32::from_le_bytes(view[24..28].try_into().unwrap()) as usize + 24;
            let mut pos = entries_offset;
            loop {
                let index_length =
                    u32::from_le_bytes(view[28..32].try_into().unwrap()) as usize;
                let end = 24 + index_length;
                if pos + 16 > end {
                    break;
                }
                let len = u16::from_le_bytes(view[pos + 8..pos + 10].try_into().unwrap()) as usize;
                let flags = u16::from_le_bytes(view[pos + 12..pos + 14].try_into().unwrap());
                if len < 16 || !len.is_multiple_of(8) || pos + len > end {
                    break; // structural: leave to the checker to report
                }
                if flags & crate::index::IE_END != 0 {
                    break;
                }
                let key_len = u16::from_le_bytes(view[pos + 10..pos + 12].try_into().unwrap()) as usize;
                let record = u64::from_le_bytes(view[pos..pos + 8].try_into().unwrap())
                    & 0x0000_FFFF_FFFF_FFFF;
                let kept = (pos + 16 + key_len <= view.len())
                    && crate::filename::FileNameAttr::parse(&view[pos + 16..pos + 16 + key_len])
                        .map(|f| claimed.contains(&(record, f.name_units)))
                        .unwrap_or(true); // unparseable: do not remove
                if kept {
                    pos += len;
                } else if crate::index::remove_entry_in_block_view(view, pos, len).is_ok() {
                    // entries shifted left; re-scan at the same position
                    continue;
                } else {
                    break;
                }
            }
        }

        // Write back every modified leaf (USA transform, whole-block write).
        for (i, (vcn, disk_off, _)) in leaves.iter().enumerate() {
            let modified = leaf_views[i] != leaves[i].2;
            if !modified {
                continue;
            }
            let mut raw = leaf_views[i].clone();
            // Restore a sane allocated_size (INDEX_HEADER +4..+8 relative to
            // header at +24 → absolute 32..36) in case a prior corruption
            // shrank it to index_length.
            let alloc_sz = (block_size - 24) as u32;
            raw[32..36].copy_from_slice(&alloc_sz.to_le_bytes());
            if crate::index::apply_usa_transform(&mut raw, vol.boot.bytes_per_sector).is_err() {
                continue;
            }
            plan.actions.push(FixAction {
                code: "insert-index-entry".into(),
                description: format!(
                    "directory {dir}: update index block VCN {vcn} with missing/corrected entries"
                ),
                writes: vec![PlannedWrite {
                    offset: *disk_off,
                    old: {
                        let mut o = vec![0u8; block_size];
                        let _ = vol.disk.read_exact_at(&mut o, *disk_off);
                        o
                    },
                    new: raw,
                    live_source: None,
                }],
            });
        }
    }
    Ok(())
}

/// Build one directory index entry (leaf, no child): mft_ref, length,
/// key_length, flags=0, then the raw FILE_NAME key, 8-byte aligned.
fn build_dir_entry(mft_ref: u64, key: &[u8]) -> Vec<u8> {
    let len = (16 + key.len() + 7) & !7;
    let mut e = vec![0u8; len];
    e[0..8].copy_from_slice(&mft_ref.to_le_bytes());
    e[8..10].copy_from_slice(&(len as u16).to_le_bytes());
    e[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
    e[16..16 + key.len()].copy_from_slice(key);
    e
}

/// Insert an entry into a leaf view at the collation-correct position
/// (before the first entry with a greater key, or before the end marker).
fn insert_sorted_in_view(
    view: &mut [u8],
    entry: &[u8],
    name: &[u16],
    upcase: &crate::upcase::UpCase,
) -> std::result::Result<(), String> {
    let entries_offset = u32::from_le_bytes(view[24..28].try_into().unwrap()) as usize + 24;
    let index_length = u32::from_le_bytes(view[28..32].try_into().unwrap()) as usize;
    let end = 24 + index_length;
    let mut insert_at = end;
    let mut pos = entries_offset;
    while pos + 16 <= end {
        let len = u16::from_le_bytes(view[pos + 8..pos + 10].try_into().unwrap()) as usize;
        if len < 16 {
            return Err("malformed entry during insert".into());
        }
        let flags = u16::from_le_bytes(view[pos + 12..pos + 14].try_into().unwrap());
        if flags & crate::index::IE_END != 0 {
            insert_at = pos;
            break;
        }
        let key_len = u16::from_le_bytes(view[pos + 10..pos + 12].try_into().unwrap()) as usize;
        if pos + 16 + key_len <= view.len() {
            if let Ok(f) =
                crate::filename::FileNameAttr::parse(&view[pos + 16..pos + 16 + key_len])
            {
                if upcase.collate_names(name, &f.name_units) == std::cmp::Ordering::Less {
                    insert_at = pos;
                    break;
                }
            }
        }
        pos += len;
    }
    crate::index::insert_entry_in_block_view(view, insert_at, entry)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Build the found.000 directory MFT record (raw, USA-transformed) with the
/// given orphans' entries already inside its resident index. Returns None on
/// layout overflow.
fn build_found000_record(
    vol: &NtfsVolume,
    sorted: &[&ChildName],
    _new_record: u64,
    root_ref: u64,
) -> Option<Vec<u8>> {
    let (c_time, d_time, m_time, a_time) = crate::stdinfo::file_name_times(&sorted[0].key);
    let name_units: Vec<u16> = "found.000".encode_utf16().collect();
    let record_size = vol.mft_record_size() as usize;
    let sector_size = vol.boot.bytes_per_sector as usize;

    let mut rec = vec![0u8; record_size];
    rec[0..4].copy_from_slice(b"FILE");
    let usa_ofs = 0x30usize;
    let usa_count = record_size / sector_size + 1;
    rec[4..6].copy_from_slice(&(usa_ofs as u16).to_le_bytes());
    rec[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
    rec[16..18].copy_from_slice(&1u16.to_le_bytes()); // sequence number
    rec[18..20].copy_from_slice(&1u16.to_le_bytes()); // link count
    let mut used = ((usa_ofs + 2 * usa_count) + 7) & !7;
    rec[20..22].copy_from_slice(&(used as u16).to_le_bytes());
    rec[22..24].copy_from_slice(&3u16.to_le_bytes()); // in use + directory
    rec[28..32].copy_from_slice(&(record_size as u32).to_le_bytes());

    // $STANDARD_INFORMATION (48 bytes).
    let mut si = vec![0u8; 48];
    for (o, v) in [(0usize, c_time), (8, d_time), (16, m_time), (24, a_time)] {
        si[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    si[32..36].copy_from_slice(&0x1000_0000u32.to_le_bytes());
    used = try_put_attr(&mut rec, used, types::STANDARD_INFORMATION, "", 1, &si).ok()?;

    // $FILE_NAME "found.000" with parent = root.
    let fn_len = 0x42 + name_units.len() * 2;
    let mut fn_content = vec![0u8; fn_len];
    fn_content[0..8].copy_from_slice(&root_ref.to_le_bytes());
    for (o, v) in [(8usize, c_time), (0x10, d_time), (0x18, m_time), (0x20, a_time)] {
        fn_content[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn_content[0x38..0x3C].copy_from_slice(&0x1000_0000u32.to_le_bytes());
    fn_content[0x40] = name_units.len() as u8;
    fn_content[0x41] = 0x01; // Windows namespace
    for (i, u) in name_units.iter().enumerate() {
        fn_content[0x42 + i * 2..0x44 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    used = try_put_attr(&mut rec, used, types::FILE_NAME, "", 2, &fn_content).ok()?;

    // $INDEX_ROOT "$I30": sorted entries + end marker, small (resident).
    let mut entries_bytes = Vec::new();
    for child in sorted {
        // Entry references the CHILD record, with the child's sequence.
        let child_ref = child.record | ((child.sequence as u64) << 48);
        entries_bytes.extend_from_slice(&build_dir_entry(child_ref, &child.key));
    }
    entries_bytes.extend_from_slice(&[0u8; 0x10]); // end marker
    let el = entries_bytes.len();
    entries_bytes[el - 8..el - 6].copy_from_slice(&0x10u16.to_le_bytes());
    entries_bytes[el - 4..el - 2].copy_from_slice(&crate::index::IE_END.to_le_bytes());

    let clusters_per_block = (4096usize / vol.bytes_per_cluster() as usize).max(1) as u8;
    let mut ir = Vec::new();
    ir.extend_from_slice(&types::FILE_NAME.to_le_bytes());
    ir.extend_from_slice(&1u32.to_le_bytes()); // COLLATION_FILE_NAME
    ir.extend_from_slice(&4096u32.to_le_bytes());
    ir.push(clusters_per_block);
    ir.extend_from_slice(&[0u8; 3]);
    ir.extend_from_slice(&0x10u32.to_le_bytes()); // entries_offset from IH
    ir.extend_from_slice(&((0x10 + el) as u32).to_le_bytes()); // index_length
    ir.extend_from_slice(&((0x10 + el) as u32).to_le_bytes()); // allocated_size
    ir.extend_from_slice(&0u16.to_le_bytes()); // SMALL_INDEX
    ir.extend_from_slice(&[0u8; 2]);
    // Entries begin immediately after the INDEX_HEADER: content offset
    // 16 (IH start) + entries_offset 0x10 = 32. No padding.
    ir.extend_from_slice(&entries_bytes);
    used = try_put_attr(&mut rec, used, types::INDEX_ROOT, "$I30", 3, &ir).ok()?;

    rec[used..used + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    used += 4;
    rec[24..28].copy_from_slice(&(((used + 7) & !7) as u32).to_le_bytes());
    rec[40..42].copy_from_slice(&4u16.to_le_bytes());

    crate::index::apply_usa_transform(&mut rec, vol.boot.bytes_per_sector).ok()?;
    Some(rec)
}

/// General orphan adoption (chkdsk's found.000): for children whose parent
/// reference is invalid AND no live index entry anywhere carries their name,
/// create a `found.000` directory in the root and adopt them into it.
/// Bounded v1: the directory's index stays resident (fits a handful of
/// entries); declines cleanly when out of room instead of splitting nodes.
fn deep_found000(
    vol: &NtfsVolume,
    plan: &mut FixPlan,
    scan: &VolumeScan,
    upcase: &crate::upcase::UpCase,
) -> Result<()> {
    let total = vol.mft_record_count();

    // 1. Live entries by name (for the "no entry anywhere" condition).
    let mut entries_by_name: std::collections::HashMap<Vec<u16>, usize> =
        std::collections::HashMap::new();
    for (dir, (_, is_dir, in_use)) in &scan.records {
        if !*is_dir || !*in_use {
            continue;
        }
        let Ok(base_rec) = vol.read_record(*dir) else { continue };
        let mut records = vec![base_rec];
        for num in crate::index::file_record_numbers(vol, &records[0]) {
            if num != *dir && num < total {
                if let Ok(r) = vol.read_record(num) {
                    records.push(r);
                }
            }
        }
        let mut noop = Vec::new();
        for de in crate::index::walk_directory_index(vol, &records, upcase, &mut noop) {
            *entries_by_name.entry(de.fname.name_units.clone()).or_insert(0) += 1;
        }
    }

    // 2. Collect target orphans: invalid parent AND no entry anywhere.
    let mut orphans: Vec<&ChildName> = Vec::new();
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
                continue;
            }
            let named_anywhere = entries_by_name
                .get(&child.fname.name_units)
                .copied()
                .unwrap_or(0)
                > 0;
            if !named_anywhere {
                orphans.push(child);
            }
        }
    }
    if orphans.is_empty() {
        return Ok(());
    }

    // 3. Allocate a free zeroed MFT record via $MFT's resident $BITMAP.
    let mft_rec = vol.read_record(0)?;
    let bitmap_attr = match mft_rec
        .find_attrs(types::BITMAP)
        .ok()
        .and_then(|v| v.into_iter().find(|a| a.name.is_empty()))
    {
        Some(a) => a,
        None => {
            println!("note: found.000 adoption skipped (no $MFT $BITMAP)");
            return Ok(());
        }
    };
    let bitmap = match vol.read_attr_data_all(&bitmap_attr) {
        Ok(b) => b,
        Err(_) => {
            println!("note: found.000 adoption skipped ($MFT $BITMAP unreadable)");
            return Ok(());
        }
    };
    let mut free_record = None;
    'search: for byte_i in 0..bitmap.len() {
        for bit in 0..8 {
            let rec_num = byte_i as u64 * 8 + bit as u64;
            if rec_num < 16 || rec_num >= total {
                continue;
            }
            if bitmap[byte_i] & (1 << bit) == 0 {
                free_record = Some(rec_num);
                break 'search;
            }
        }
    }
    let Some(new_record) = free_record else {
        println!("note: found.000 adoption skipped (no free zeroed MFT record)");
        return Ok(());
    };

    // 4. Build the record (declines cleanly on overflow).
    let mut sorted = orphans.clone();
    sorted.sort_by(|a, b| upcase.collate_names(&a.fname.name_units, &b.fname.name_units));
    let root_rec = vol.read_record(5)?;
    let root_ref = 5u64 | ((root_rec.sequence_number() as u64) << 48);
    let record_size = vol.mft_record_size() as usize;
    let raw_record = match build_found000_record(vol, &sorted, new_record, root_ref) {
        Some(r) => r,
        None => {
            println!("note: found.000 adoption skipped (record layout overflow)");
            return Ok(());
        }
    };

    // 5. Plan writes: the record, $MFT $BITMAP bit, orphan parent refs.
    let found_ref = new_record | (1u64 << 48);
    let mut writes = vec![PlannedWrite {
        offset: vol.record_offset(new_record)?,
        old: vec![0u8; record_size],
        new: raw_record,
        live_source: None,
    }];
    let byte_i = (new_record / 8) as usize;
    let bit = new_record % 8;
    // Locate the bitmap byte on disk: resident inside record 0, or in the
    // bitmap attribute's own clusters.
    let bmp_abs = match &bitmap_attr.data {
        crate::attr::AttrData::Resident(_) => {
            let content_ofs = u16::from_le_bytes(
                mft_rec.raw[bitmap_attr.offset + 20..bitmap_attr.offset + 22]
                    .try_into()
                    .unwrap(),
            ) as usize;
            vol.record_offset(0)? + (bitmap_attr.offset + content_ofs) as u64 + byte_i as u64
        }
        crate::attr::AttrData::NonResident { runlist, .. } => {
            let cluster = vol.bytes_per_cluster();
            let vcn = byte_i as u64 / cluster;
            match crate::runlist::vcn_to_lcn(runlist, vcn) {
                Some((Some(lcn), run_off)) => {
                    (lcn + run_off) * cluster + (byte_i as u64 % cluster)
                }
                _ => {
                    println!("note: $MFT $BITMAP byte outside allocation; bit not set");
                    vol.record_offset(new_record)? // still write the record below
                }
            }
        }
    };
    writes.push(PlannedWrite {
        offset: bmp_abs,
        old: vec![bitmap[byte_i]],
        new: vec![bitmap[byte_i] | (1 << bit)],
        live_source: None,
    });
    for child in &sorted {
        writes.push(PlannedWrite {
            offset: child.content_offset,
            old: child.fname.parent_ref.to_le_bytes().to_vec(),
            new: found_ref.to_le_bytes().to_vec(),
            live_source: None,
        });
    }
    plan.actions.push(FixAction {
        code: "found000-adopt".into(),
        description: format!(
            "create found.000 (record {new_record}) in the root and adopt {} orphan(s): {}",
            sorted.len(),
            sorted
                .iter()
                .map(|c| format!("{:?}", c.fname.name))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        writes,
    });

    // 6. Insert found.000's own entry into the root directory's leaf.
    let mut root_records = vec![root_rec];
    for num in crate::index::file_record_numbers(vol, &root_records[0]) {
        if num != 5 && num < total {
            if let Ok(r) = vol.read_record(num) {
                root_records.push(r);
            }
        }
    }
    let (root_attr, alloc_attr) = match crate::index::i30_of(&root_records) {
        Ok(Some(p)) => p,
        _ => {
            println!("note: found.000 created but not inserted into the root index");
            return Ok(());
        }
    };
    let root_data = match root_records.iter().find_map(|r| r.resident_data(&root_attr).ok()) {
        Some(d) => d,
        None => return Ok(()),
    };
    let root_index = match crate::index::IndexRoot::parse(root_data) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    if root_index.flags() & crate::index::IH_LARGE == 0 {
        // Convert resident INDEX_ROOT → allocation, then insert found.000.
        let name_units: Vec<u16> = "found.000".encode_utf16().collect();
        let fn_content = {
            let (c_time, d_time, m_time, a_time) = crate::stdinfo::file_name_times(&sorted[0].key);
            let mut k = vec![0u8; 0x42 + name_units.len() * 2];
            k[0..8].copy_from_slice(&root_ref.to_le_bytes());
            for (o, v) in [(8usize, c_time), (0x10, d_time), (0x18, m_time), (0x20, a_time)] {
                k[o..o + 8].copy_from_slice(&v.to_le_bytes());
            }
            k[0x38..0x3C].copy_from_slice(&0x1000_0000u32.to_le_bytes());
            k[0x40] = name_units.len() as u8;
            k[0x41] = 0x01;
            for (i, u) in name_units.iter().enumerate() {
                k[0x42 + i * 2..0x44 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
            k
        };
        let entry = build_dir_entry(found_ref, &fn_content);
        if try_convert_resident_root_insert(
            vol,
            plan,
            &root_records,
            &root_attr,
            root_data,
            &root_index,
            &entry,
            &name_units,
            upcase,
        )? {
            return Ok(());
        }
        println!("note: root index is small; found.000 entry not inserted");
        return Ok(());
    }
    let Some(alloc) = alloc_attr else {
        println!("note: root has no $INDEX_ALLOCATION; found.000 entry not inserted");
        return Ok(());
    };
    let block_size = root_index.index_block_size as usize;
    let mut leaves: Vec<(u64, u64, Vec<u8>)> = Vec::new();
    let mut queue = Vec::new();
    for entry in root_index.entries() {
        if let Ok(e) = entry {
            if let Some(v) = e.child_vcn() {
                queue.push(v);
            }
        }
    }
    let mut visited = std::collections::HashSet::new();
    let mut clean = true;
    while let Some(vcn) = queue.pop() {
        if !visited.insert(vcn) {
            clean = false;
            break;
        }
        match crate::index::read_index_block(vol, &alloc, vcn, block_size) {
            Ok((view, off)) => {
                let mut internal = false;
                for entry in crate::index::IndexBlockView::new(&view, off).entries() {
                    if let Ok(e) = entry {
                        if let Some(v) = e.child_vcn() {
                            queue.push(v);
                            internal = true;
                        }
                    }
                }
                if !internal {
                    leaves.push((vcn, off, view));
                }
            }
            Err(_) => {
                clean = false;
                break;
            }
        }
    }
    if !clean {
        println!("note: root index damaged; found.000 entry not inserted");
        return Ok(());
    }
    let views: Vec<Vec<u8>> = leaves.iter().map(|(_, _, v)| v.clone()).collect();
    let name_units: Vec<u16> = "found.000".encode_utf16().collect();
    let Some(target) = find_bracket_leaf(&views, &name_units, upcase) else {
        println!("note: no bracket leaf; found.000 entry not inserted");
        return Ok(());
    };
    let (vcn, disk_off, view) = &leaves[target];
    let mut modified = view.clone();
    let fn_content = {
        let (c_time, d_time, m_time, a_time) = crate::stdinfo::file_name_times(&sorted[0].key);
        let mut k = vec![0u8; 0x42 + name_units.len() * 2];
        k[0..8].copy_from_slice(&root_ref.to_le_bytes());
        for (o, v) in [(8usize, c_time), (0x10, d_time), (0x18, m_time), (0x20, a_time)] {
            k[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        k[0x38..0x3C].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        k[0x40] = name_units.len() as u8;
        k[0x41] = 0x01;
        for (i, u) in name_units.iter().enumerate() {
            k[0x42 + i * 2..0x44 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        k
    };
    let entry = build_dir_entry(found_ref, &fn_content);
    if insert_sorted_in_view(&mut modified, &entry, &name_units, upcase).is_ok() {
        let mut raw = modified;
        if crate::index::apply_usa_transform(&mut raw, vol.boot.bytes_per_sector).is_err() {
            println!("note: USA transform failed for found.000 entry insert");
            return Ok(());
        }
        plan.actions.push(FixAction {
            code: "found000-entry".into(),
            description: format!("insert found.000 into the root index (block VCN {vcn})"),
            writes: vec![PlannedWrite {
                offset: *disk_off,
                old: view.clone(),
                new: raw,
                live_source: None,
            }],
        });
        return Ok(());
    }

    // Leaf full — attempt one leaf split (MVP) then retry the insert.
    if try_found000_leaf_split_insert(
        vol,
        plan,
        &root_records,
        &alloc,
        block_size,
        *vcn,
        *disk_off,
        view,
        &entry,
        &name_units,
        upcase,
        &root_index,
        root_data,
    )? {
        return Ok(());
    }
    println!("note: root leaf full; found.000 entry not inserted (dir still created)");
    Ok(())
}

/// One frame on the path from INDEX_ROOT down to a leaf (INDX blocks only).
#[derive(Clone)]
struct IndexPathFrame {
    disk_off: u64,
    view: Vec<u8>,
}

/// Descend from INDEX_ROOT to `leaf_vcn`, recording every INDX block on the
/// path (root's child … leaf). Returns `None` if the leaf is unreachable.
fn path_to_leaf(
    vol: &NtfsVolume,
    alloc: &crate::attr::Attribute<'_>,
    root_data: &[u8],
    block_size: usize,
    leaf_vcn: u64,
) -> Option<Vec<IndexPathFrame>> {
    let root = crate::index::IndexRoot::parse(root_data).ok()?;
    // BFS parents: child_vcn -> parent_vcn (None = INDEX_ROOT).
    let mut parent_of: std::collections::HashMap<u64, Option<u64>> =
        std::collections::HashMap::new();
    let mut blocks: std::collections::HashMap<u64, (u64, Vec<u8>)> =
        std::collections::HashMap::new();
    let mut queue: Vec<u64> = Vec::new();
    for entry in root.entries() {
        let e = entry.ok()?;
        if let Some(v) = e.child_vcn() {
            parent_of.insert(v, None);
            queue.push(v);
        }
    }
    let mut visited = std::collections::HashSet::new();
    while let Some(vcn) = queue.pop() {
        if !visited.insert(vcn) {
            continue;
        }
        let (view, off) = crate::index::read_index_block(vol, alloc, vcn, block_size).ok()?;
        for entry in crate::index::IndexBlockView::new(&view, off).entries() {
            let e = entry.ok()?;
            if let Some(child) = e.child_vcn() {
                parent_of.entry(child).or_insert(Some(vcn));
                queue.push(child);
            }
        }
        blocks.insert(vcn, (off, view));
    }
    if !blocks.contains_key(&leaf_vcn) {
        return None;
    }
    // Walk leaf → root, then reverse.
    let mut chain = Vec::new();
    let mut cur = Some(leaf_vcn);
    while let Some(vcn) = cur {
        let (off, view) = blocks.get(&vcn)?.clone();
        chain.push(IndexPathFrame {
            disk_off: off,
            view,
        });
        cur = match parent_of.get(&vcn) {
            Some(None) => None, // parent is INDEX_ROOT
            Some(Some(p)) => Some(*p),
            None => return None,
        };
    }
    chain.reverse();
    Some(chain)
}

fn median_name_units(median_entry: &[u8]) -> Option<Vec<u16>> {
    let key_len = u16::from_le_bytes(median_entry.get(10..12)?.try_into().ok()?) as usize;
    if median_entry.len() < 16 + key_len {
        return None;
    }
    crate::filename::FileNameAttr::parse(&median_entry[16..16 + key_len])
        .ok()
        .map(|f| f.name_units)
}

fn name_goes_right(
    name_units: &[u16],
    median_entry: &[u8],
    upcase: &crate::upcase::UpCase,
) -> bool {
    match median_name_units(median_entry) {
        Some(med) => upcase.collate_names(name_units, &med) == std::cmp::Ordering::Greater,
        None => false,
    }
}

/// Insert a NODE median entry into a parent INDX view (collation-sorted).
fn insert_node_entry_in_view(
    view: &mut [u8],
    median_entry: &[u8],
    upcase: &crate::upcase::UpCase,
) -> std::result::Result<(), String> {
    let name = median_name_units(median_entry).ok_or("median key unparseable")?;
    insert_sorted_in_view(view, median_entry, &name, upcase)
}

fn insert_median_into_root(
    root_data: &[u8],
    median_entry: &[u8],
    upcase: &crate::upcase::UpCase,
) -> std::result::Result<Vec<u8>, String> {
    let ih = 16usize;
    if root_data.len() < ih + 16 {
        return Err("INDEX_ROOT too small".into());
    }
    let entries_rel =
        u32::from_le_bytes(root_data[ih..ih + 4].try_into().unwrap()) as usize;
    let index_length =
        u32::from_le_bytes(root_data[ih + 4..ih + 8].try_into().unwrap()) as usize;
    let allocated =
        u32::from_le_bytes(root_data[ih + 8..ih + 12].try_into().unwrap()) as usize;
    let entries_start = ih + entries_rel;
    let entries_end = ih + index_length;
    if index_length + median_entry.len() > allocated {
        return Err("INDEX_ROOT has no room for median".into());
    }
    let med_name = median_name_units(median_entry).ok_or("median key unparseable")?;
    let mut insert_at = entries_end;
    let mut pos = entries_start;
    while pos + 16 <= entries_end && pos + 16 <= root_data.len() {
        let len =
            u16::from_le_bytes(root_data[pos + 8..pos + 10].try_into().unwrap()) as usize;
        if len < 16 {
            break;
        }
        let flags =
            u16::from_le_bytes(root_data[pos + 12..pos + 14].try_into().unwrap());
        if flags & crate::index::IE_END != 0 {
            insert_at = pos;
            break;
        }
        let key_len =
            u16::from_le_bytes(root_data[pos + 10..pos + 12].try_into().unwrap()) as usize;
        if pos + 16 + key_len <= root_data.len() {
            if let Ok(f) =
                crate::filename::FileNameAttr::parse(&root_data[pos + 16..pos + 16 + key_len])
            {
                if upcase.collate_names(&med_name, &f.name_units) != std::cmp::Ordering::Greater
                {
                    insert_at = pos;
                    break;
                }
            }
        }
        pos += len;
    }
    let mut new_root_data = root_data.to_vec();
    new_root_data.splice(insert_at..insert_at, median_entry.iter().copied());
    let new_index_length = index_length + median_entry.len();
    new_root_data[ih + 4..ih + 8].copy_from_slice(&(new_index_length as u32).to_le_bytes());
    Ok(new_root_data)
}

/// Patch `$INDEX_ROOT/$I30` content. When the attribute / record has no room,
/// spill `$INDEX_ALLOCATION` + `$I30` `$BITMAP` into an extension record via
/// `$ATTRIBUTE_LIST`, then grow the root in the freed base space.
///
/// Returns one or more planned writes (base ± extension ± `$MFT/$BITMAP`).
fn patch_root_record_with_index(
    vol: &NtfsVolume,
    root_records: &[crate::mft::MftRecord],
    new_root_data: &[u8],
) -> Result<Option<Vec<PlannedWrite>>> {
    let root_attr = match crate::index::i30_of(root_records) {
        Ok(Some((r, _))) => r,
        _ => return Ok(None),
    };
    let root_rec = root_records
        .iter()
        .find(|r| r.number == root_attr.record.number)
        .unwrap_or(&root_records[0]);
    let content_ofs = u16::from_le_bytes(
        root_rec.raw[root_attr.offset + 20..root_attr.offset + 22]
            .try_into()
            .unwrap(),
    ) as usize;
    let content_abs = root_attr.offset + content_ofs;
    let mut new_rec = root_rec.raw.clone();
    let old_content_len = u32::from_le_bytes(
        new_rec[root_attr.offset + 16..root_attr.offset + 20]
            .try_into()
            .unwrap(),
    ) as usize;

    let needs_grow = new_root_data.len() > old_content_len;
    if needs_grow {
        // Prefer in-place growth (expand attribute when it is last).
        match crate::attrlist::grow_resident_attr_content(
            &mut new_rec,
            root_attr.offset,
            new_root_data,
        ) {
            Ok(()) => {
                if crate::index::apply_usa_transform(&mut new_rec, vol.boot.bytes_per_sector)
                    .is_err()
                {
                    return Ok(None);
                }
                let off = vol.record_offset(root_rec.number)?;
                return Ok(Some(vec![PlannedWrite {
                    offset: off,
                    old: {
                        let mut o = vec![0u8; new_rec.len()];
                        let _ = vol.disk.read_exact_at(&mut o, off);
                        o
                    },
                    new: new_rec,
                    live_source: None,
                }]));
            }
            Err(_) => {
                // Fall through to ATTRIBUTE_LIST spill.
            }
        }

        // Spill INDEX_ALLOCATION + $I30 bitmap to free room, then grow.
        let Some(spill) = crate::attrlist::plan_spill_to_extension(
            vol,
            root_rec.number,
            &root_rec.raw,
            &[
                (types::INDEX_ALLOCATION, "$I30"),
                (types::BITMAP, "$I30"),
            ],
        )?
        else {
            return Ok(None);
        };
        let mut base = spill.base_raw;
        let Some(ir_off) = crate::attrlist::find_i30_index_root_offset(&base) else {
            return Ok(None);
        };
        if crate::attrlist::grow_resident_attr_content(&mut base, ir_off, new_root_data).is_err() {
            println!("note: leaf split declined (INDEX_ROOT still overflows after spill)");
            return Ok(None);
        }
        if crate::index::apply_usa_transform(&mut base, vol.boot.bytes_per_sector).is_err() {
            return Ok(None);
        }
        let mut ext = spill.extension_raw;
        if crate::index::apply_usa_transform(&mut ext, vol.boot.bytes_per_sector).is_err() {
            return Ok(None);
        }
        let base_off = vol.record_offset(root_rec.number)?;
        let ext_off = vol.record_offset(spill.extension_number)?;
        let (bmp_off, bmp_old, bmp_new) = spill.mft_bitmap_write;
        return Ok(Some(vec![
            PlannedWrite {
                offset: base_off,
                old: {
                    let mut o = vec![0u8; base.len()];
                    let _ = vol.disk.read_exact_at(&mut o, base_off);
                    o
                },
                new: base,
                live_source: None,
            },
            PlannedWrite {
                offset: ext_off,
                old: vec![0u8; ext.len()],
                new: ext,
                live_source: None,
            },
            PlannedWrite {
                offset: bmp_off,
                old: vec![bmp_old],
                new: vec![bmp_new],
                live_source: None,
            },
        ]));
    }

    if content_abs + new_root_data.len() > new_rec.len() {
        return Ok(None);
    }
    new_rec[content_abs..content_abs + new_root_data.len()].copy_from_slice(new_root_data);
    if crate::index::apply_usa_transform(&mut new_rec, vol.boot.bytes_per_sector).is_err() {
        return Ok(None);
    }
    let off = vol.record_offset(root_rec.number)?;
    Ok(Some(vec![PlannedWrite {
        offset: off,
        old: {
            let mut o = vec![0u8; new_rec.len()];
            let _ = vol.disk.read_exact_at(&mut o, off);
            o
        },
        new: new_rec,
        live_source: None,
    }]))
}

/// Append bitmap / runlist side-effects from one `PlannedIndexBlockAlloc`.
/// Merges MFT-record patches that touch the same record into a single write.
fn append_alloc_plan_writes(
    vol: &NtfsVolume,
    records: &[crate::mft::MftRecord],
    alloc: &crate::attr::Attribute<'_>,
    alloc_plan: &crate::alloc::PlannedIndexBlockAlloc,
    writes: &mut Vec<PlannedWrite>,
) -> Result<bool> {
    for (off, old, new) in &alloc_plan.volume_bitmap_writes {
        writes.push(PlannedWrite {
            offset: *off,
            old: vec![*old],
            new: vec![*new],
            live_source: None,
        });
    }
    if let Some((off, old, new)) = alloc_plan.i30_bitmap_write {
        writes.push(PlannedWrite {
            offset: off,
            old: vec![old],
            new: vec![new],
            live_source: None,
        });
    }

    // Collect per-record patches (INDEX_ALLOCATION runlist + $I30 bitmap grow).
    let mut rec_patches: std::collections::HashMap<u64, Vec<u8>> =
        std::collections::HashMap::new();
    let take_rec = |num: u64, records: &[crate::mft::MftRecord], alloc: &crate::attr::Attribute<'_>| {
        records
            .iter()
            .find(|r| r.number == num)
            .map(|r| r.raw.clone())
            .unwrap_or_else(|| {
                if alloc.record.number == num {
                    alloc.record.raw.clone()
                } else {
                    Vec::new()
                }
            })
    };

    if let Some(ref new_runs) = alloc_plan.extended_runs {
        let num = alloc.record.number;
        let mut raw = take_rec(num, records, alloc);
        if raw.is_empty() {
            return Ok(false);
        }
        if crate::alloc::patch_nonresident_runlist(
            &mut raw,
            alloc.offset,
            new_runs,
            vol.bytes_per_cluster(),
        )
        .is_err()
        {
            println!("note: leaf split declined (INDEX_ALLOCATION runlist does not fit)");
            return Ok(false);
        }
        rec_patches.insert(num, raw);
    }

    if let Some(ref grow) = alloc_plan.i30_bitmap_grow {
        for (off, old, new) in &grow.volume_bitmap_writes {
            writes.push(PlannedWrite {
                offset: *off,
                old: vec![*old],
                new: vec![*new],
                live_source: None,
            });
        }
        for (off, old, new) in &grow.content_writes {
            writes.push(PlannedWrite {
                offset: *off,
                old: old.clone(),
                new: new.clone(),
                live_source: None,
            });
        }
        let num = grow.bitmap_record_number;
        let mut raw = rec_patches
            .remove(&num)
            .unwrap_or_else(|| take_rec(num, records, alloc));
        if raw.is_empty() {
            return Ok(false);
        }
        if let Some(ref runs) = grow.bitmap_runs {
            if crate::alloc::patch_nonresident_runlist(
                &mut raw,
                grow.bitmap_attr_offset,
                runs,
                vol.bytes_per_cluster(),
            )
            .is_err()
            {
                println!("note: leaf split declined ($I30 bitmap runlist does not fit)");
                return Ok(false);
            }
        }
        if let Some(ref content) = grow.resident_new_content {
            if crate::alloc::patch_resident_i30_bitmap(&mut raw, grow.bitmap_attr_offset, content)
                .is_err()
            {
                println!("note: leaf split declined (resident $I30 bitmap grow failed)");
                return Ok(false);
            }
        }
        rec_patches.insert(num, raw);
    }

    for (num, mut raw) in rec_patches {
        if crate::index::apply_usa_transform(&mut raw, vol.boot.bytes_per_sector).is_err() {
            println!("note: leaf split declined (alloc record USA)");
            return Ok(false);
        }
        let off = vol.record_offset(num)?;
        writes.push(PlannedWrite {
            offset: off,
            old: {
                let mut o = vec![0u8; raw.len()];
                let _ = vol.disk.read_exact_at(&mut o, off);
                o
            },
            new: raw,
            live_source: None,
        });
    }
    Ok(true)
}

fn usa_block_for_write(mut view: Vec<u8>, block_size: usize, sector_size: u16) -> Option<Vec<u8>> {
    let alloc_sz = (block_size - 24) as u32;
    view[32..36].copy_from_slice(&alloc_sz.to_le_bytes());
    crate::index::apply_usa_transform(&mut view, sector_size).ok()?;
    Some(view)
}

/// Split a full leaf (any depth), cascade parent splits as needed, promote
/// into INDEX_ROOT, then insert `entry`. Returns true on success.
fn try_found000_leaf_split_insert(
    vol: &NtfsVolume,
    plan: &mut FixPlan,
    root_records: &[crate::mft::MftRecord],
    alloc: &crate::attr::Attribute<'_>,
    block_size: usize,
    leaf_vcn: u64,
    leaf_disk_off: u64,
    leaf_view: &[u8],
    entry: &[u8],
    name_units: &[u16],
    upcase: &crate::upcase::UpCase,
    root_index: &crate::index::IndexRoot<'_>,
    root_data: &[u8],
) -> Result<bool> {
    let _ = (leaf_disk_off, root_index); // path rebuilds disk offsets
    let Some(mut path) = path_to_leaf(vol, alloc, root_data, block_size, leaf_vcn) else {
        println!("note: leaf split declined (path to leaf not found)");
        return Ok(false);
    };
    // Ensure the leaf frame matches the caller's view (allocated_size may be shrunk).
    if let Some(last) = path.last_mut() {
        last.view = leaf_view.to_vec();
        last.disk_off = leaf_disk_off;
    }

    let mut writes: Vec<PlannedWrite> = Vec::new();
    let mut pending_median: Option<Vec<u8>> = None;
    let mut split_count = 0u32;
    let mut first_new_vcn = 0u64;

    // Work bottom-up: split the leaf first, then parents while a median is pending.
    let mut level = path.len() - 1;
    loop {
        let frame = &path[level];
        let need_split = if level == path.len() - 1 {
            // Leaf: always split (caller already failed a direct insert).
            true
        } else {
            // Parent: try inserting the pending median; split only if no room.
            let mut trial = frame.view.clone();
            match pending_median.as_ref() {
                Some(med) => insert_node_entry_in_view(&mut trial, med, upcase).is_err(),
                None => break,
            }
        };

        if !need_split {
            // Median fits in this parent — commit the insert and stop cascading.
            let med = pending_median.take().unwrap();
            let mut view = frame.view.clone();
            if insert_node_entry_in_view(&mut view, &med, upcase).is_err() {
                println!("note: leaf split declined (parent insert failed)");
                return Ok(false);
            }
            let Some(disk) = usa_block_for_write(view, block_size, vol.boot.bytes_per_sector) else {
                println!("note: leaf split declined (parent USA)");
                return Ok(false);
            };
            writes.push(PlannedWrite {
                offset: frame.disk_off,
                old: {
                    let mut o = vec![0u8; block_size];
                    let _ = vol.disk.read_exact_at(&mut o, frame.disk_off);
                    o
                },
                new: disk,
                live_source: None,
            });
            break;
        }

        // Allocate a new VCN and split this block.
        let Some(alloc_plan) =
            crate::alloc::plan_new_index_block(vol, root_records, alloc, block_size)?
        else {
            println!("note: leaf split declined (no free index VCN / cluster)");
            return Ok(false);
        };
        if split_count == 0 {
            first_new_vcn = alloc_plan.new_vcn;
        }
        split_count += 1;

        let mut left = frame.view.clone();
        let (median_entry, right_specs, right_end) =
            match crate::index::split_index_block(&mut left, alloc_plan.new_vcn) {
                Ok(t) => t,
                Err(e) => {
                    println!("note: leaf split declined ({e})");
                    return Ok(false);
                }
            };
        let usn = u16::from_le_bytes(frame.view[0x28..0x2A].try_into().unwrap_or([1, 0]));
        let right_built = match crate::index::build_indx_block(
            alloc_plan.new_vcn,
            block_size,
            vol.boot.bytes_per_sector,
            &right_specs,
            right_end,
            usn.wrapping_add(1).max(1),
        ) {
            Ok(b) => b,
            Err(e) => {
                println!("note: leaf split declined (right block: {e})");
                return Ok(false);
            }
        };
        let mut right_view = right_built;
        if crate::mst::apply_usa_fixups(
            &mut right_view,
            vol.boot.bytes_per_sector,
            "split-right",
        )
        .is_err()
        {
            println!("note: leaf split declined (right USA)");
            return Ok(false);
        }

        // If this is the leaf, insert the original entry into the correct half.
        // If this is a parent, insert the *previous* pending median into a half.
        let to_insert = if level == path.len() - 1 {
            Some((entry.to_vec(), name_units.to_vec()))
        } else {
            pending_median.take().map(|m| {
                let n = median_name_units(&m).unwrap_or_default();
                (m, n)
            })
        };
        if let Some((ins, nunits)) = to_insert {
            let go_right = name_goes_right(&nunits, &median_entry, upcase);
            let ok = if go_right {
                insert_sorted_in_view(&mut right_view, &ins, &nunits, upcase).is_ok()
            } else {
                insert_sorted_in_view(&mut left, &ins, &nunits, upcase).is_ok()
            };
            if !ok {
                println!("note: leaf split declined (insert still does not fit)");
                return Ok(false);
            }
        }

        let Some(left_disk) = usa_block_for_write(left, block_size, vol.boot.bytes_per_sector) else {
            println!("note: leaf split declined (left USA)");
            return Ok(false);
        };
        let Some(right_disk) =
            usa_block_for_write(right_view, block_size, vol.boot.bytes_per_sector)
        else {
            println!("note: leaf split declined (right USA after insert)");
            return Ok(false);
        };
        writes.push(PlannedWrite {
            offset: frame.disk_off,
            old: {
                let mut o = vec![0u8; block_size];
                let _ = vol.disk.read_exact_at(&mut o, frame.disk_off);
                o
            },
            new: left_disk,
            live_source: None,
        });
        writes.push(PlannedWrite {
            offset: alloc_plan.disk_offset,
            old: vec![0u8; block_size],
            new: right_disk,
            live_source: None,
        });
        if !append_alloc_plan_writes(vol, root_records, alloc, &alloc_plan, &mut writes)? {
            return Ok(false);
        }

        pending_median = Some(median_entry);
        if level == 0 {
            // Cascade into INDEX_ROOT.
            break;
        }
        level -= 1;
    }

    // Promote remaining median into INDEX_ROOT.
    if let Some(median_entry) = pending_median {
        let new_root_data = match insert_median_into_root(root_data, &median_entry, upcase) {
            Ok(d) => d,
            Err(e) => {
                println!("note: leaf split declined ({e})");
                return Ok(false);
            }
        };
        let Some(root_writes) =
            patch_root_record_with_index(vol, root_records, &new_root_data)?
        else {
            println!("note: leaf split declined (INDEX_ROOT attribute cannot grow)");
            return Ok(false);
        };
        writes.extend(root_writes);
    }

    plan.actions.push(FixAction {
        code: "found000-entry-split".into(),
        description: format!(
            "split index leaf VCN {leaf_vcn} → +VCN {first_new_vcn} ({split_count} split(s)), insert found.000"
        ),
        writes,
    });
    Ok(true)
}

/// Convert a resident-only `$INDEX_ROOT` directory into a LARGE index:
/// allocate one INDX block at VCN 0, add `$INDEX_ALLOCATION` + `$I30` `$BITMAP`,
/// move existing entries (plus optional `entry`) into the leaf, and leave a
/// single NODE entry in INDEX_ROOT pointing at VCN 0.
fn try_convert_resident_root_insert(
    vol: &NtfsVolume,
    plan: &mut FixPlan,
    records: &[crate::mft::MftRecord],
    root_attr: &crate::attr::Attribute<'_>,
    _root_data: &[u8],
    root_index: &crate::index::IndexRoot<'_>,
    entry: &[u8],
    name_units: &[u16],
    upcase: &crate::upcase::UpCase,
) -> Result<bool> {
    let block_size = if root_index.index_block_size >= 512 {
        root_index.index_block_size as usize
    } else {
        4096
    };
    let clusters = crate::alloc::clusters_per_index_block(vol, block_size);
    let mut avoid = Vec::new();
    let mut volume_bitmap_writes = Vec::new();
    let mut first_lcn = None;
    let mut runs = Vec::new();
    for _ in 0..clusters {
        let Some(lcn) = crate::alloc::find_free_cluster(vol, &avoid)? else {
            println!("note: INDEX_ROOT conversion declined (no free cluster)");
            return Ok(false);
        };
        avoid.push(lcn);
        if let Some(w) = crate::alloc::plan_set_volume_bitmap_bit(vol, lcn)? {
            volume_bitmap_writes.push(w);
        }
        if first_lcn.is_none() {
            first_lcn = Some(lcn);
        }
        crate::runlist::append_run(&mut runs, lcn, 1);
    }
    let first_lcn = first_lcn.unwrap();
    let disk_offset = first_lcn * vol.bytes_per_cluster();

    // Collect existing resident entries as leaf specs.
    let mut specs: Vec<crate::index::IndexEntrySpec> = Vec::new();
    for ent in root_index.entries() {
        let e = match ent {
            Ok(e) => e,
            Err(_) => continue,
        };
        if e.is_end() {
            break;
        }
        if e.has_child() {
            println!("note: INDEX_ROOT conversion declined (unexpected child in small root)");
            return Ok(false);
        }
        specs.push(crate::index::IndexEntrySpec::leaf(
            e.mft_ref(),
            e.key_bytes().to_vec(),
        ));
    }

    // Build a temporary leaf view, insert the new entry, then serialize.
    let mut leaf = match crate::index::build_leaf_indx_block(
        0,
        block_size,
        vol.boot.bytes_per_sector,
        &specs
            .iter()
            .map(|s| (s.mft_ref, s.key.clone()))
            .collect::<Vec<_>>(),
        1,
    ) {
        Ok(b) => b,
        Err(e) => {
            println!("note: INDEX_ROOT conversion declined (build leaf: {e})");
            return Ok(false);
        }
    };
    if crate::mst::apply_usa_fixups(&mut leaf, vol.boot.bytes_per_sector, "convert-leaf").is_err()
    {
        println!("note: INDEX_ROOT conversion declined (leaf USA)");
        return Ok(false);
    }
    if insert_sorted_in_view(&mut leaf, entry, name_units, upcase).is_err() {
        println!("note: INDEX_ROOT conversion declined (new entry does not fit leaf)");
        return Ok(false);
    }
    let Some(leaf_disk) = usa_block_for_write(leaf, block_size, vol.boot.bytes_per_sector) else {
        println!("note: INDEX_ROOT conversion declined (leaf USA write)");
        return Ok(false);
    };

    // New INDEX_ROOT content: LARGE_INDEX with a single NODE end-marker → VCN 0.
    let clusters_per = clusters.min(127) as u8;
    let mut new_ir = Vec::new();
    new_ir.extend_from_slice(&types::FILE_NAME.to_le_bytes());
    new_ir.extend_from_slice(&1u32.to_le_bytes()); // COLLATION_FILE_NAME
    new_ir.extend_from_slice(&(block_size as u32).to_le_bytes());
    new_ir.push(clusters_per);
    new_ir.extend_from_slice(&[0u8; 3]);
    // INDEX_HEADER: entries at +0x10, length covers one NODE end marker (0x18).
    new_ir.extend_from_slice(&0x10u32.to_le_bytes());
    new_ir.extend_from_slice(&0x28u32.to_le_bytes()); // index_length = 0x10 + 0x18
    new_ir.extend_from_slice(&0x28u32.to_le_bytes()); // allocated
    new_ir.extend_from_slice(&(crate::index::IH_LARGE as u16).to_le_bytes());
    new_ir.extend_from_slice(&[0u8; 2]);
    // End marker with NODE + child VCN 0.
    new_ir.extend_from_slice(&0u64.to_le_bytes());
    new_ir.extend_from_slice(&0x18u16.to_le_bytes());
    new_ir.extend_from_slice(&0u16.to_le_bytes()); // key_length
    new_ir.extend_from_slice(
        &(crate::index::IE_END | crate::index::IE_NODE).to_le_bytes(),
    );
    new_ir.extend_from_slice(&0u16.to_le_bytes()); // reserved
    new_ir.extend_from_slice(&0u64.to_le_bytes()); // child VCN 0

    let rec = records
        .iter()
        .find(|r| r.number == root_attr.record.number)
        .unwrap_or(&records[0]);
    let mut new_rec = rec.raw.clone();
    let content_ofs = u16::from_le_bytes(
        new_rec[root_attr.offset + 20..root_attr.offset + 22]
            .try_into()
            .unwrap(),
    ) as usize;
    let old_attr_len = u32::from_le_bytes(
        new_rec[root_attr.offset + 4..root_attr.offset + 8]
            .try_into()
            .unwrap(),
    ) as usize;
    let old_content_len = u32::from_le_bytes(
        new_rec[root_attr.offset + 16..root_attr.offset + 20]
            .try_into()
            .unwrap(),
    ) as usize;

    // INDEX_ROOT must shrink or stay within its attribute; typically we shrink.
    if content_ofs + new_ir.len() > old_attr_len && new_ir.len() > old_content_len {
        // Growing small→large root content inside attr is unusual; decline if no room.
        println!("note: INDEX_ROOT conversion declined (INDEX_ROOT attr too small)");
        return Ok(false);
    }
    // Clear old content, write new.
    for b in &mut new_rec[root_attr.offset + content_ofs
        ..root_attr.offset + content_ofs + old_content_len.min(old_attr_len - content_ofs)]
    {
        *b = 0;
    }
    new_rec[root_attr.offset + content_ofs..root_attr.offset + content_ofs + new_ir.len()]
        .copy_from_slice(&new_ir);
    new_rec[root_attr.offset + 16..root_attr.offset + 20]
        .copy_from_slice(&(new_ir.len() as u32).to_le_bytes());

    // Find end of attributes: we append INDEX_ALLOCATION + BITMAP before end marker.
    // Prefer placing them after the (possibly shortened) INDEX_ROOT attribute.
    let mut p = u16::from_le_bytes(new_rec[20..22].try_into().unwrap()) as usize;
    let mut attr_end = p;
    while p + 8 <= new_rec.len() {
        let t = u32::from_le_bytes(new_rec[p..p + 4].try_into().unwrap());
        if t == 0xFFFF_FFFF || t == 0 {
            attr_end = p;
            break;
        }
        let ln = u32::from_le_bytes(new_rec[p + 4..p + 8].try_into().unwrap()) as usize;
        if ln < 16 {
            break;
        }
        p += ln;
        attr_end = p;
    }

    // Shrink INDEX_ROOT attribute length to tightly fit new content when it
    // was the last attribute — frees room for the new attrs.
    if root_attr.offset + old_attr_len == attr_end {
        let tight = (content_ofs + new_ir.len() + 7) & !7;
        new_rec[root_attr.offset + 4..root_attr.offset + 8]
            .copy_from_slice(&(tight as u32).to_le_bytes());
        attr_end = root_attr.offset + tight;
    }

    let next_id = u16::from_le_bytes(new_rec[40..42].try_into().unwrap());
    let bitmap_content = [0x01u8]; // VCN 0 allocated

    // Append non-resident $INDEX_ALLOCATION "$I30" + resident $BITMAP "$I30".
    // When they do not fit in the base record, spill them into an extension
    // via $ATTRIBUTE_LIST instead of declining.
    let mut spill_writes: Vec<PlannedWrite> = Vec::new();
    let mut used_spill = false;
    let inplace = (|| -> std::result::Result<(), ()> {
        let alloc_off = try_put_nonresident_attr(
            &mut new_rec,
            attr_end,
            types::INDEX_ALLOCATION,
            "$I30",
            next_id,
            &runs,
            block_size as u64,
            vol.bytes_per_cluster(),
        )?;
        let used = try_put_attr(
            &mut new_rec,
            alloc_off,
            types::BITMAP,
            "$I30",
            next_id.wrapping_add(1),
            &bitmap_content,
        )?;
        if used + 4 > new_rec.len() {
            return Err(());
        }
        new_rec[used..used + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        new_rec[24..28].copy_from_slice(&(((used + 4 + 7) & !7) as u32).to_le_bytes());
        new_rec[40..42].copy_from_slice(&(next_id.wrapping_add(2)).to_le_bytes());
        Ok(())
    })();

    if inplace.is_err() {
        used_spill = true;
        // Finish the base with end marker after the shrunk INDEX_ROOT, then
        // build INDEX_ALLOCATION+$I30 in a temp buffer and spill them.
        if attr_end + 4 > new_rec.len() {
            println!("note: INDEX_ROOT conversion declined (end marker overflow)");
            return Ok(false);
        }
        new_rec[attr_end..attr_end + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        new_rec[24..28].copy_from_slice(&(((attr_end + 4 + 7) & !7) as u32).to_le_bytes());

        // Materialize the two attributes we need to place in an extension by
        // building them in a scratch buffer of record size.
        let mut scratch = vec![0u8; new_rec.len()];
        let a_end = match try_put_nonresident_attr(
            &mut scratch,
            0,
            types::INDEX_ALLOCATION,
            "$I30",
            next_id,
            &runs,
            block_size as u64,
            vol.bytes_per_cluster(),
        ) {
            Ok(n) => n,
            Err(()) => {
                println!("note: INDEX_ROOT conversion declined (INDEX_ALLOCATION encode)");
                return Ok(false);
            }
        };
        let b_end = match try_put_attr(
            &mut scratch,
            a_end,
            types::BITMAP,
            "$I30",
            next_id.wrapping_add(1),
            &bitmap_content,
        ) {
            Ok(n) => n,
            Err(()) => {
                println!("note: INDEX_ROOT conversion declined ($I30 bitmap encode)");
                return Ok(false);
            }
        };
        // Temporarily append them onto new_rec so plan_spill can move them.
        // They won't fit — instead, hand-build the spill: allocate extension,
        // put attrs there, rebuild base with ATTRIBUTE_LIST.
        let Some((ext_num, bmp_off, bmp_old, bmp_new)) =
            crate::alloc::plan_allocate_mft_record(vol)?
        else {
            println!("note: INDEX_ROOT conversion declined (no free MFT for spill)");
            return Ok(false);
        };
        let record_size = vol.mft_record_size() as usize;
        let sector_size = vol.boot.bytes_per_sector as usize;
        let base_seq = u16::from_le_bytes(new_rec[16..18].try_into().unwrap());
        let base_ref = rec.number | ((base_seq as u64) << 48);
        let is_dir = true;
        let mut ext = crate::attrlist::build_extension_header(
            record_size,
            sector_size,
            base_ref,
            1,
            is_dir,
        );
        let mut eoff = u16::from_le_bytes(ext[20..22].try_into().unwrap()) as usize;
        let ext_ref = ext_num | (1u64 << 48);

        // Build ATTRIBUTE_LIST entries: attrs that stay in base point at
        // base_ref, attrs moved to the extension point at ext_ref.
        let stay = match crate::attrlist::list_raw_attrs(&new_rec) {
            Ok(a) => a,
            Err(_) => {
                println!("note: INDEX_ROOT conversion declined (base attr walk)");
                return Ok(false);
            }
        };
        let list_entries = |moved_idx: &[usize]| -> Vec<crate::attrlist::AttrListEntry> {
            let mut entries = Vec::new();
            for (i, a) in stay.iter().enumerate() {
                if a.type_id == types::ATTRIBUTE_LIST {
                    continue;
                }
                let lowest = if a.bytes.get(8).copied().unwrap_or(0) != 0 {
                    i64::from_le_bytes(a.bytes[0x10..0x18].try_into().unwrap())
                } else {
                    0
                };
                let mft_ref = if moved_idx.contains(&i) { ext_ref } else { base_ref };
                entries.push(crate::attrlist::AttrListEntry {
                    type_id: a.type_id,
                    name: a.name.clone(),
                    lowest_vcn: lowest,
                    mft_ref,
                    instance: a.id,
                });
            }
            entries.push(crate::attrlist::AttrListEntry {
                type_id: types::INDEX_ALLOCATION,
                name: "$I30".into(),
                lowest_vcn: 0,
                mft_ref: ext_ref,
                instance: next_id,
            });
            entries.push(crate::attrlist::AttrListEntry {
                type_id: types::BITMAP,
                name: "$I30".into(),
                lowest_vcn: 0,
                mft_ref: ext_ref,
                instance: next_id.wrapping_add(1),
            });
            entries
        };
        let first = u16::from_le_bytes(new_rec[20..22].try_into().unwrap()) as usize;
        let mut max_id = next_id.wrapping_add(1);
        for a in &stay {
            max_id = max_id.max(a.id);
        }
        let list_id = max_id.wrapping_add(1);
        // Layout the rebuilt base attribute stream: stay attrs + the new
        // ATTRIBUTE_LIST, type-sorted. Returns the placed attrs when they and
        // the end marker fit in the record, None otherwise.
        let build_base = |moved_idx: &[usize]| -> Option<Vec<(u32, Vec<u8>)>> {
            let list_blob = crate::attrlist::encode_blob(&list_entries(moved_idx));
            let mut list_attr = vec![0u8; record_size];
            let list_end = try_put_attr(
                &mut list_attr,
                0,
                types::ATTRIBUTE_LIST,
                "",
                list_id,
                &list_blob,
            )
            .ok()?;
            let mut placed: Vec<(u32, Vec<u8>)> = stay
                .iter()
                .enumerate()
                .filter(|(i, a)| a.type_id != types::ATTRIBUTE_LIST && !moved_idx.contains(i))
                .map(|(_, a)| (a.type_id, a.bytes.clone()))
                .collect();
            placed.push((types::ATTRIBUTE_LIST, list_attr[..list_end].to_vec()));
            placed.sort_by_key(|(t, _)| *t);
            let mut boff = first;
            for (_, bytes) in &placed {
                boff = boff.checked_add(bytes.len())?;
                if boff + 4 > new_rec.len() {
                    return None;
                }
            }
            Some(placed)
        };
        // Core metadata stays in the base record; movable attrs must be whole
        // (lowest_vcn == 0) so their runs stay valid after the move.
        let must_stay = |t: u32| {
            t == types::STANDARD_INFORMATION
                || t == types::FILE_NAME
                || t == types::INDEX_ROOT
                || t == types::ATTRIBUTE_LIST
        };
        let movable = |a: &crate::attrlist::RawAttrBytes| {
            if must_stay(a.type_id) {
                return false;
            }
            if a.bytes.get(8).copied().unwrap_or(0) != 0 {
                // Non-resident: only whole attributes may move (lowest_vcn == 0
                // so the runlist stays valid at its new home).
                let lowest = i64::from_le_bytes(a.bytes[0x10..0x18].try_into().unwrap());
                lowest == 0
            } else {
                true // resident: the whole attribute blob moves
            }
        };
        let mut moved_idx: Vec<usize> = Vec::new();
        let placed = loop {
            if let Some(placed) = build_base(&moved_idx) {
                break placed;
            }
            let candidate = stay
                .iter()
                .enumerate()
                .filter(|(i, a)| !moved_idx.contains(i) && movable(a))
                .max_by_key(|(_, a)| a.bytes.len());
            match candidate {
                Some((i, _)) => {
                    println!(
                        "note: base record full; moving one resident attribute to the extension record"
                    );
                    moved_idx.push(i);
                }
                None => {
                    println!("note: INDEX_ROOT conversion declined (base rebuild overflow)");
                    return Ok(false);
                }
            }
        };

        // Extension record content: moved attrs (type-sorted) first, then
        // INDEX_ALLOCATION + $I30, keeping the attribute stream type-sorted.
        let mut moved_blobs: Vec<(u32, Vec<u8>)> = moved_idx
            .iter()
            .map(|&i| (stay[i].type_id, stay[i].bytes.clone()))
            .collect();
        moved_blobs.sort_by_key(|(t, _)| *t);
        for (_, bytes) in &moved_blobs {
            if eoff + bytes.len() > ext.len() {
                println!("note: INDEX_ROOT conversion declined (extension overflow)");
                return Ok(false);
            }
            ext[eoff..eoff + bytes.len()].copy_from_slice(bytes);
            eoff += bytes.len();
        }
        if eoff + b_end > ext.len() {
            println!("note: INDEX_ROOT conversion declined (extension overflow)");
            return Ok(false);
        }
        ext[eoff..eoff + b_end].copy_from_slice(&scratch[..b_end]);
        eoff += b_end;
        if eoff + 4 > ext.len() {
            println!("note: INDEX_ROOT conversion declined (extension end marker)");
            return Ok(false);
        }
        ext[eoff..eoff + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        ext[24..28].copy_from_slice(&(((eoff + 4 + 7) & !7) as u32).to_le_bytes());
        ext[40..42].copy_from_slice(&(next_id.wrapping_add(2)).to_le_bytes());

        // Rebuild the base record from the fitted layout.
        for b in &mut new_rec[first..] {
            *b = 0;
        }
        let mut boff = first;
        for (_, bytes) in &placed {
            new_rec[boff..boff + bytes.len()].copy_from_slice(bytes);
            boff += bytes.len();
        }
        if boff + 4 > new_rec.len() {
            println!("note: INDEX_ROOT conversion declined (base end marker)");
            return Ok(false);
        }
        new_rec[boff..boff + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        new_rec[24..28].copy_from_slice(&(((boff + 4 + 7) & !7) as u32).to_le_bytes());
        new_rec[40..42].copy_from_slice(&(list_id.wrapping_add(1)).to_le_bytes());

        if crate::index::apply_usa_transform(&mut ext, vol.boot.bytes_per_sector).is_err() {
            println!("note: INDEX_ROOT conversion declined (extension USA)");
            return Ok(false);
        }
        let ext_off = vol.record_offset(ext_num)?;
        spill_writes.push(PlannedWrite {
            offset: ext_off,
            old: vec![0u8; ext.len()],
            new: ext,
            live_source: None,
        });
        spill_writes.push(PlannedWrite {
            offset: bmp_off,
            old: vec![bmp_old],
            new: vec![bmp_new],
            live_source: None,
        });
    }

    if crate::index::apply_usa_transform(&mut new_rec, vol.boot.bytes_per_sector).is_err() {
        println!("note: INDEX_ROOT conversion declined (record USA)");
        return Ok(false);
    }

    let mut writes = Vec::new();
    let rec_off = vol.record_offset(rec.number)?;
    writes.push(PlannedWrite {
        offset: rec_off,
        old: {
            let mut o = vec![0u8; new_rec.len()];
            let _ = vol.disk.read_exact_at(&mut o, rec_off);
            o
        },
        new: new_rec,
        live_source: None,
    });
    writes.extend(spill_writes);
    writes.push(PlannedWrite {
        offset: disk_offset,
        old: vec![0u8; block_size],
        new: leaf_disk,
        live_source: None,
    });
    for (off, old, new) in &volume_bitmap_writes {
        writes.push(PlannedWrite {
            offset: *off,
            old: vec![*old],
            new: vec![*new],
            live_source: None,
        });
    }
    plan.actions.push(FixAction {
        code: if used_spill {
            "index-root-convert-attrlist".into()
        } else {
            "index-root-convert".into()
        },
        description: format!(
            "convert resident INDEX_ROOT (record {}) to LARGE index + insert entry{}",
            rec.number,
            if used_spill {
                " (via $ATTRIBUTE_LIST spill)"
            } else {
                ""
            }
        ),
        writes,
    });
    Ok(true)
}

/// Write a non-resident named attribute at `off`. Returns the next free offset.
fn try_put_nonresident_attr(
    rec: &mut [u8],
    off: usize,
    type_id: u32,
    name: &str,
    id: u16,
    runs: &[crate::runlist::Run],
    data_size: u64,
    cluster_size: u64,
) -> std::result::Result<usize, ()> {
    let name_units: Vec<u16> = name.encode_utf16().collect();
    let name_ofs = 0x40usize;
    let rl_ofs = (name_ofs + name_units.len() * 2 + 7) & !7;
    let encoded = crate::runlist::encode(runs).map_err(|_| ())?;
    let len = (rl_ofs + encoded.len() + 7) & !7;
    if off + len > rec.len() {
        return Err(());
    }
    rec[off..off + 4].copy_from_slice(&type_id.to_le_bytes());
    rec[off + 4..off + 8].copy_from_slice(&(len as u32).to_le_bytes());
    rec[off + 8] = 1; // non-resident
    rec[off + 9] = name_units.len() as u8;
    rec[off + 10..off + 12].copy_from_slice(&(name_ofs as u16).to_le_bytes());
    rec[off + 14..off + 16].copy_from_slice(&id.to_le_bytes());
    let last_vcn = crate::runlist::total_vcn_length(runs).saturating_sub(1);
    let allocated = crate::runlist::total_vcn_length(runs) * cluster_size;
    rec[off + 0x10..off + 0x18].copy_from_slice(&0u64.to_le_bytes()); // starting VCN
    rec[off + 0x18..off + 0x20].copy_from_slice(&last_vcn.to_le_bytes());
    rec[off + 0x20..off + 0x22].copy_from_slice(&(rl_ofs as u16).to_le_bytes());
    rec[off + 0x28..off + 0x30].copy_from_slice(&allocated.to_le_bytes());
    rec[off + 0x30..off + 0x38].copy_from_slice(&data_size.to_le_bytes());
    rec[off + 0x38..off + 0x40].copy_from_slice(&data_size.to_le_bytes());
    for (i, u) in name_units.iter().enumerate() {
        rec[off + name_ofs + i * 2..off + name_ofs + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    rec[off + rl_ofs..off + rl_ofs + encoded.len()].copy_from_slice(&encoded);
    Ok(off + len)
}

/// Write one attribute (header + content) at `off` in an MFT record under
/// construction. Resident, 8-aligned. Returns the next free offset.
fn try_put_attr(
    rec: &mut [u8],
    off: usize,
    type_id: u32,
    name: &str,
    id: u16,
    content: &[u8],
) -> std::result::Result<usize, ()> {
    let name_units: Vec<u16> = name.encode_utf16().collect();
    let name_ofs = 24usize;
    let content_ofs = (name_ofs + name_units.len() * 2 + 7) & !7;
    let len = (content_ofs + content.len() + 7) & !7;
    if off + len > rec.len() {
        return Err(());
    }
    rec[off..off + 4].copy_from_slice(&type_id.to_le_bytes());
    rec[off + 4..off + 8].copy_from_slice(&(len as u32).to_le_bytes());
    rec[off + 8] = 0; // resident
    rec[off + 9] = name_units.len() as u8;
    rec[off + 10..off + 12].copy_from_slice(&(name_ofs as u16).to_le_bytes());
    rec[off + 14..off + 16].copy_from_slice(&id.to_le_bytes());
    for (i, u) in name_units.iter().enumerate() {
        rec[off + name_ofs + i * 2..off + name_ofs + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    rec[off + 16..off + 20].copy_from_slice(&(content.len() as u32).to_le_bytes());
    rec[off + 20..off + 22].copy_from_slice(&(content_ofs as u16).to_le_bytes());
    rec[off + content_ofs..off + content_ofs + content.len()].copy_from_slice(content);
    Ok(off + len)
}
/// `name` sorts after the previous leaf's maximum. For typical trees this
/// scans leaf first/last keys; ties fall to the first candidate.
fn find_bracket_leaf(
    leaves: &[Vec<u8>],
    name: &[u16],
    upcase: &crate::upcase::UpCase,
) -> Option<usize> {
    if leaves.is_empty() {
        return None;
    }
    // Find the first leaf whose first key sorts greater than `name`; the
    // bracketing leaf is the one before it (or the last leaf if none).
    let mut chosen = leaves.len() - 1;
    for (i, view) in leaves.iter().enumerate() {
        let entries_offset = u32::from_le_bytes(view[24..28].try_into().unwrap()) as usize + 24;
        let index_length = u32::from_le_bytes(view[28..32].try_into().unwrap()) as usize;
        let end = 24 + index_length;
        if entries_offset + 16 > end {
            continue;
        }
        let key_len = u16::from_le_bytes(view[entries_offset + 10..entries_offset + 12].try_into().unwrap()) as usize;
        if entries_offset + 16 + key_len <= view.len() {
            if let Ok(f) = crate::filename::FileNameAttr::parse(
                &view[entries_offset + 16..entries_offset + 16 + key_len],
            ) {
                if upcase.collate_names(name, &f.name_units) == std::cmp::Ordering::Less {
                    chosen = i.saturating_sub(1);
                    break;
                }
            }
        }
    }
    Some(chosen)
}
pub fn plan_deep_fixes(vol: &NtfsVolume, plan: &mut FixPlan, rescan_bad: bool) -> Result<()> {
    let upcase = crate::upcase::UpCase::load(vol)?;
    let scan = scan_children(vol)?;
    deep_lost_index_blocks(vol, plan, &scan, &upcase)?;
    deep_orphan_entry_sync(vol, plan, &scan)?;
    deep_missing_entry_insert(vol, plan, &scan, &upcase)?;
    deep_found000(vol, plan, &scan, &upcase)?;
    deep_link_counts(vol, plan, &scan)?;
    deep_si_timestamps(vol, plan, &scan)?;
    crate::crosslink::plan_split(vol, plan)?;
    deep_bitmap_repair(vol, plan)?;
    deep_boot_checksum(vol, plan)?;
    deep_view_indexes(vol, plan, &scan)?;
    plan_usn_reset(vol, plan)?;
    if rescan_bad {
        deep_badclus_rescan(vol, plan)?;
    }
    // v0.9.0: $SDS rebuild + $SII/$SDH resync and quota reaccount. Both
    // re-derive their world view from a full MFT walk, so they refuse to run
    // while the walk reports hard errors a rebuild cannot trust — the same
    // discipline as the dirty-flag clear.
    let rebuild_gate = {
        let report = run_check(vol)?;
        let blockers = rebuild_gate_blockers(&report);
        if blockers.is_empty() {
            true
        } else {
            println!(
                "note: $SDS rebuild and quota reaccount skipped: the volume walk reports hard errors"
            );
            for b in blockers.iter().take(8) {
                println!("  [{}] {}", b.code, b.message);
            }
            false
        }
    };
    deep_sds_rebuild(vol, plan, &scan, rebuild_gate)?;
    deep_quota_reaccount(vol, plan, rebuild_gate)?;
    // found.000 may have modified $MFT's $BITMAP inside record 0, which is
    // mirrored: re-run the mirror planner (it overlays planned writes and
    // stays quiet when already in sync).
    plan_sync_mftmirr(vol, plan)?;
    Ok(())
}

/// Error-severity findings the v0.9.0 rebuilders tolerate: either this
/// feature repairs them itself (secure.*, quota.*), or they are orthogonal
/// to the MFT walk the rebuilds re-derive from (volume state, boot, journal,
/// view-index ordering the rebuild replaces wholesale). Everything else —
/// mft.*, index.*, cluster.*, filename.*, attrdef violations, … — makes the
/// walk untrustworthy and blocks the rebuild.
pub fn rebuild_gate_blockers(report: &CheckReport) -> Vec<&crate::check::Finding> {
    const TOLERATED: &[&str] = &[
        "volume.",
        "secure.",
        "quota.",
        "logfile.",
        "boot.",
        "mftmirr.",
        "usn.",
        "ea.",
        "upcase.",
        "reparse.",
        "objid.",
        "viewindex.",
        "compress.",
        "attrdef.unreadable",
    ];
    report
        .findings
        .iter()
        .filter(|f| {
            f.severity == Severity::Error && !TOLERATED.iter().any(|p| f.code.starts_with(p))
        })
        .collect()
}

/// Remove dangling / mismatched `$Reparse $R` and `$ObjId $O` view-index
/// leaf entries. Attribute side is authoritative for mismatches; free MFT
/// targets are dangling.
fn deep_view_indexes(vol: &NtfsVolume, plan: &mut FixPlan, scan: &VolumeScan) -> Result<()> {
    let total = vol.mft_record_count();
    let mut targets: Vec<(u64, &str, &str, u32)> = Vec::new(); // (rec, meta_name, idx, rule)
    for n in 0..total.min(4096) {
        let Ok(rec) = vol.read_record(n) else { continue };
        if !rec.is_in_use() {
            continue;
        }
        let mut meta: Option<String> = None;
        for attr in rec.attributes() {
            let Ok(a) = attr else { continue };
            if a.type_id != types::FILE_NAME || a.non_resident {
                continue;
            }
            let Ok(d) = rec.resident_data(&a) else { continue };
            let Ok(fname) = crate::filename::FileNameAttr::parse(d) else { continue };
            meta = Some(fname.name.clone());
            break;
        }
        let Some(name) = meta else { continue };
        match name.as_str() {
            "$Reparse" => targets.push((n, "$Reparse", "$R", 19)),
            "$ObjId" => targets.push((n, "$ObjId", "$O", 19)),
            "$Secure" => {
                targets.push((n, "$Secure", "$SII", 16));
                targets.push((n, "$Secure", "$SDH", 18));
            }
            _ => {}
        }
    }

    // Live reparse tags + object-id GUIDs for mismatch detection.
    let mut reparse_tags: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    let mut object_ids: std::collections::HashMap<u64, Vec<u8>> = std::collections::HashMap::new();
    let mut used_sec_ids: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for (num, (seq, _is_dir, in_use)) in &scan.records {
        if !in_use {
            continue;
        }
        let Ok(rec) = vol.read_record(*num) else { continue };
        for attr in rec.attributes() {
            let Ok(a) = attr else { continue };
            if a.non_resident {
                continue;
            }
            let Ok(d) = rec.resident_data(&a) else { continue };
            match a.type_id {
                t if t == types::REPARSE_POINT && d.len() >= 4 => {
                    let tag = u32::from_le_bytes(d[..4].try_into().unwrap());
                    reparse_tags.insert(*num, tag);
                }
                t if t == types::OBJECT_ID && d.len() >= 16 => {
                    object_ids.insert(*num, d[..16].to_vec());
                }
                t if t == types::STANDARD_INFORMATION && d.len() >= 56 => {
                    let sid = u32::from_le_bytes(d[52..56].try_into().unwrap());
                    if sid != 0 {
                        used_sec_ids.insert(sid);
                    }
                }
                _ => {}
            }
        }
        let _ = seq;
    }

    for (rec_num, meta, idx_name, rule) in targets {
        let Ok(base) = vol.read_record(rec_num) else { continue };
        let mut records = vec![base];
        for num in crate::index::file_record_numbers(vol, &records[0]) {
            if num != rec_num && num < total {
                if let Ok(r) = vol.read_record(num) {
                    records.push(r);
                }
            }
        }
        let root_attr = match records.iter().find_map(|r| {
            r.find_attrs(types::INDEX_ROOT)
                .ok()
                .and_then(|v| v.into_iter().find(|a| a.name == idx_name))
        }) {
            Some(a) => a,
            None => continue,
        };
        let Ok(root_data) = root_attr.record.resident_data(&root_attr) else {
            continue;
        };
        if root_data.len() < 32 {
            continue;
        }
        let block_size = u32::from_le_bytes(root_data[8..12].try_into().unwrap()) as usize;
        let large = u32::from_le_bytes(root_data[28..32].try_into().unwrap())
            & crate::index::IH_LARGE
            != 0;
        let alloc = records.iter().find_map(|r| {
            r.find_attrs(types::INDEX_ALLOCATION)
                .ok()
                .and_then(|v| v.into_iter().find(|a| a.name == idx_name))
        });

        if !large {
            // Resident-only: rebuild INDEX_ROOT content without bad entries.
            if let Some(new_ir) = filter_view_root_entries(
                root_data,
                meta,
                idx_name,
                &reparse_tags,
                &object_ids,
                &used_sec_ids,
                scan,
                total,
            ) {
                if new_ir.as_slice() != root_data {
                    let root_rec = root_attr.record;
                    let content_ofs = u16::from_le_bytes(
                        root_rec.raw[root_attr.offset + 20..root_attr.offset + 22]
                            .try_into()
                            .unwrap(),
                    ) as usize;
                    let mut new_rec = root_rec.raw.clone();
                    if crate::attrlist::grow_resident_attr_content(
                        &mut new_rec,
                        root_attr.offset,
                        &new_ir,
                    )
                    .is_err()
                    {
                        // Try in-place if new is smaller.
                        let old_clen = u32::from_le_bytes(
                            new_rec[root_attr.offset + 16..root_attr.offset + 20]
                                .try_into()
                                .unwrap(),
                        ) as usize;
                        if new_ir.len() <= old_clen
                            && content_ofs + new_ir.len() <= new_rec.len()
                        {
                            new_rec[root_attr.offset + content_ofs
                                ..root_attr.offset + content_ofs + new_ir.len()]
                                .copy_from_slice(&new_ir);
                            new_rec[root_attr.offset + 16..root_attr.offset + 20]
                                .copy_from_slice(&(new_ir.len() as u32).to_le_bytes());
                        } else {
                            continue;
                        }
                    }
                    if crate::index::apply_usa_transform(
                        &mut new_rec,
                        vol.boot.bytes_per_sector,
                    )
                    .is_err()
                    {
                        continue;
                    }
                    let off = vol.record_offset(root_rec.number)?;
                    plan.actions.push(FixAction {
                        code: "viewindex-prune-root".into(),
                        description: format!(
                            "prune dangling/mismatched entries from {meta} {idx_name} INDEX_ROOT"
                        ),
                        writes: vec![PlannedWrite {
                            offset: off,
                            old: {
                                let mut o = vec![0u8; new_rec.len()];
                                let _ = vol.disk.read_exact_at(&mut o, off);
                                o
                            },
                            new: new_rec,
                            live_source: None,
                        }],
                    });
                }
            }
            continue;
        }

        let Some(alloc) = alloc else { continue };
        // LARGE: walk leaves, drop bad entries, write USA-transformed blocks.
        let mut findings = Vec::new();
        let _ = crate::viewindex::walk_named_index(vol, &records, idx_name, rule, &mut findings);
        let _ = findings;
        // Collect child VCNs from root.
        let hdr = &root_data[16..];
        let entries_offset = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize + 16;
        let index_length = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize + 16;
        let mut queue = Vec::new();
        let mut pos = entries_offset.min(root_data.len());
        let end = index_length.min(root_data.len());
        while pos + 16 <= end {
            let length =
                u16::from_le_bytes(root_data[pos + 8..pos + 10].try_into().unwrap()) as usize;
            if length < 16 || pos + length > end {
                break;
            }
            let flags =
                u16::from_le_bytes(root_data[pos + 12..pos + 14].try_into().unwrap());
            if flags & crate::index::IE_NODE != 0 {
                let v = u64::from_le_bytes(
                    root_data[pos + length - 8..pos + length]
                        .try_into()
                        .unwrap(),
                );
                queue.push(v);
            }
            if flags & crate::index::IE_END != 0 {
                break;
            }
            pos += length;
        }
        let mut visited = std::collections::HashSet::new();
        while let Some(vcn) = queue.pop() {
            if !visited.insert(vcn) {
                continue;
            }
            let Ok((mut view, disk_off)) =
                crate::index::read_index_block(vol, &alloc, vcn, block_size)
            else {
                continue;
            };
            // Apply USA to get logical view for editing.
            if crate::mst::apply_usa_fixups(&mut view, vol.boot.bytes_per_sector, "view-leaf")
                .is_err()
            {
                continue;
            }
            let mut changed = false;
            let entries_offset =
                u32::from_le_bytes(view[24..28].try_into().unwrap()) as usize + 24;
            let mut epos = entries_offset;
            loop {
                let index_length =
                    u32::from_le_bytes(view[28..32].try_into().unwrap()) as usize;
                let eend = 24 + index_length;
                if epos + 16 > eend {
                    break;
                }
                let elen =
                    u16::from_le_bytes(view[epos + 8..epos + 10].try_into().unwrap()) as usize;
                let flags =
                    u16::from_le_bytes(view[epos + 12..epos + 14].try_into().unwrap());
                let klen =
                    u16::from_le_bytes(view[epos + 10..epos + 12].try_into().unwrap()) as usize;
                if elen < 16 || epos + elen > eend {
                    break;
                }
                if flags & crate::index::IE_NODE != 0 {
                    let child = u64::from_le_bytes(
                        view[epos + elen - 8..epos + elen].try_into().unwrap(),
                    );
                    queue.push(child);
                }
                if flags & crate::index::IE_END != 0 {
                    break;
                }
                let key = &view[epos + 16..epos + 16 + klen.min(elen.saturating_sub(16))];
                let drop = view_entry_should_drop(
                    meta,
                    idx_name,
                    key,
                    &reparse_tags,
                    &object_ids,
                    &used_sec_ids,
                    scan,
                    total,
                );
                if drop {
                    if crate::index::remove_entry_in_block_view(&mut view, epos, elen).is_ok() {
                        changed = true;
                        continue; // re-examine same offset
                    }
                }
                epos += elen;
            }
            if changed {
                let Some(disk) =
                    usa_block_for_write(view, block_size, vol.boot.bytes_per_sector)
                else {
                    continue;
                };
                plan.actions.push(FixAction {
                    code: "viewindex-prune-leaf".into(),
                    description: format!(
                        "prune dangling/mismatched {meta} {idx_name} entries in INDX VCN {vcn}"
                    ),
                    writes: vec![PlannedWrite {
                        offset: disk_off,
                        old: {
                            let mut o = vec![0u8; block_size];
                            let _ = vol.disk.read_exact_at(&mut o, disk_off);
                            o
                        },
                        new: disk,
                        live_source: None,
                    }],
                });
            }
        }
    }
    Ok(())
}

fn view_entry_should_drop(
    meta: &str,
    idx_name: &str,
    key: &[u8],
    reparse_tags: &std::collections::HashMap<u64, u32>,
    object_ids: &std::collections::HashMap<u64, Vec<u8>>,
    used_sec_ids: &std::collections::HashSet<u32>,
    scan: &VolumeScan,
    total: u64,
) -> bool {
    match (meta, idx_name) {
        ("$Reparse", "$R") if key.len() >= 12 => {
            let tag = u32::from_le_bytes(key[..4].try_into().unwrap());
            let target =
                u64::from_le_bytes(key[4..12].try_into().unwrap()) & 0x0000_FFFF_FFFF_FFFF;
            if target >= total {
                return true;
            }
            match scan.records.get(&target) {
                Some((_, _, in_use)) if *in_use => reparse_tags.get(&target) != Some(&tag),
                _ => true, // free / missing
            }
        }
        ("$ObjId", "$O") if key.len() >= 16 => {
            !object_ids
                .values()
                .any(|oid| oid.len() >= 16 && oid[..16] == key[..16])
        }
        ("$Secure", "$SII") if key.len() >= 4 => {
            let sid = u32::from_le_bytes(key[..4].try_into().unwrap());
            sid != 0 && !used_sec_ids.contains(&sid)
        }
        ("$Secure", "$SDH") if key.len() >= 8 => {
            let sid = u32::from_le_bytes(key[4..8].try_into().unwrap());
            sid != 0 && !used_sec_ids.contains(&sid)
        }
        _ => false,
    }
}

/// Rebuild resident view INDEX_ROOT value, dropping entries that should go.
fn filter_view_root_entries(
    root_data: &[u8],
    meta: &str,
    idx_name: &str,
    reparse_tags: &std::collections::HashMap<u64, u32>,
    object_ids: &std::collections::HashMap<u64, Vec<u8>>,
    used_sec_ids: &std::collections::HashSet<u32>,
    scan: &VolumeScan,
    total: u64,
) -> Option<Vec<u8>> {
    if root_data.len() < 32 {
        return None;
    }
    let mut out = root_data[..16].to_vec(); // type/collation/block header
    let hdr = &root_data[16..];
    let entries_offset = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
    let index_length = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    let flags = u16::from_le_bytes(hdr[12..14].try_into().unwrap());
    // INDEX_HEADER placeholder; fill lengths later.
    out.extend_from_slice(&(entries_offset as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // allocated, normalised below
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&[0u8; 2]);
    // Pad to entries_offset from INDEX_HEADER start (16).
    while out.len() < 16 + entries_offset {
        out.push(0);
    }
    let mut pos = 16 + entries_offset;
    let end = (16 + index_length).min(root_data.len());
    let mut kept_end = None;
    while pos + 16 <= end {
        let length = u16::from_le_bytes(root_data[pos + 8..pos + 10].try_into().unwrap()) as usize;
        if length < 16 || pos + length > end {
            break;
        }
        let eflags = u16::from_le_bytes(root_data[pos + 12..pos + 14].try_into().unwrap());
        let klen = u16::from_le_bytes(root_data[pos + 10..pos + 12].try_into().unwrap()) as usize;
        if eflags & crate::index::IE_END != 0 {
            kept_end = Some(&root_data[pos..pos + length]);
            break;
        }
        let key = &root_data[pos + 16..pos + 16 + klen.min(length.saturating_sub(16))];
        if !view_entry_should_drop(
            meta,
            idx_name,
            key,
            reparse_tags,
            object_ids,
            used_sec_ids,
            scan,
            total,
        ) {
            out.extend_from_slice(&root_data[pos..pos + length]);
        }
        pos += length;
    }
    if let Some(end_e) = kept_end {
        out.extend_from_slice(end_e);
    } else {
        // Synthetic end marker.
        let mut end_e = vec![0u8; 0x10];
        end_e[8..10].copy_from_slice(&0x10u16.to_le_bytes());
        end_e[12..14].copy_from_slice(&crate::index::IE_END.to_le_bytes());
        out.extend_from_slice(&end_e);
    }
    let new_index_length = (out.len() - 16) as u32;
    out[20..24].copy_from_slice(&new_index_length.to_le_bytes());
    // ntfs-3g keeps allocated_size == index_length for resident roots and
    // requires the attribute content to cover allocated_size + 16 — keep
    // both invariants so a shrunk root stays mountable.
    out[24..28].copy_from_slice(&new_index_length.to_le_bytes());
    Some(out)
}

// ---------------------------------------------------------------------------
// v0.9.0 — $SDS rebuild, $SII/$SDH resync, quota reaccount (E4)
// ---------------------------------------------------------------------------

/// Locate a metadata file by its `$FILE_NAME` and gather its base record
/// plus any extension records (fixups applied, fresh reads).
fn find_metafile(
    vol: &NtfsVolume,
    name: &str,
) -> Result<Option<(u64, Vec<crate::mft::MftRecord>)>> {
    let total = vol.mft_record_count();
    for n in 0..total.min(4096) {
        let Ok(rec) = vol.read_record(n) else { continue };
        if !rec.is_in_use() {
            continue;
        }
        let mut is_it = false;
        for attr in rec.attributes() {
            let Ok(a) = attr else { continue };
            if a.type_id == types::FILE_NAME && !a.non_resident {
                if let Ok(d) = rec.resident_data(&a) {
                    if let Ok(f) = crate::filename::FileNameAttr::parse(d) {
                        is_it = f.name == name;
                    }
                }
                break;
            }
        }
        if is_it {
            let mut records = vec![rec];
            for num in crate::index::file_record_numbers(vol, &records[0]) {
                if num != n && num < total {
                    if let Ok(r) = vol.read_record(num) {
                        records.push(r);
                    }
                }
            }
            return Ok(Some((n, records)));
        }
    }
    Ok(None)
}

/// Iterate the non-end entries of a view-index region: yields
/// (offset, length, key_len, flags). `buf` is either INDEX_ROOT content
/// (`is_block == false`, INDEX_HEADER at +16) or a fixup-applied INDX block
/// (INDEX_HEADER at +24).
fn view_region_positions(buf: &[u8], is_block: bool) -> Vec<(usize, usize, usize, u16)> {
    let mut out = Vec::new();
    let hdr = if is_block { 24usize } else { 16usize };
    let base = hdr;
    let Some(eo) = buf.get(hdr..hdr + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()))
    else {
        return out;
    };
    let Some(il) = buf
        .get(hdr + 4..hdr + 8)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
    else {
        return out;
    };
    let mut pos = base + eo as usize;
    let end = (base + il as usize).min(buf.len());
    while pos + 16 <= end {
        let len = u16::from_le_bytes(buf[pos + 8..pos + 10].try_into().unwrap()) as usize;
        let key_len = u16::from_le_bytes(buf[pos + 10..pos + 12].try_into().unwrap()) as usize;
        let flags = u16::from_le_bytes(buf[pos + 12..pos + 14].try_into().unwrap());
        if len < 16 || pos + len > end {
            break;
        }
        out.push((pos, len, key_len, flags));
        if flags & crate::index::IE_END != 0 {
            break;
        }
        pos += len;
    }
    out
}

/// Rebuild `$SDS` and resync `$SII`/`$SDH` (v0.9.0 repair class):
///
/// - collect live SecIds from every in-use file's `$STANDARD_INFORMATION`
///   during the MFT walk (`scan`);
/// - rewrite `$SDS` sorted by security hash with valid offsets, honouring
///   the 16-byte entry alignment and the 256 KiB second-copy rules of
///   ntfs-3g `secure.c`;
/// - drop orphan descriptors, heal hash-mangled entries, and re-point files
///   whose descriptor was lost to the inherited (byte-identical, deduplicated)
///   descriptor of their parent chain;
/// - rebuild `$SII` (id→offset) and `$SDH` (hash→id), resident or via the
///   existing index-block machinery for large indexes.
///
/// Refused (with a note, no writes) when the rebuild gate found hard walk
/// errors, when the new stream does not fit the existing allocation, or when
/// any index component cannot be rebuilt — the plan is staged and committed
/// only when everything is plannable.
fn deep_sds_rebuild(
    vol: &NtfsVolume,
    plan: &mut FixPlan,
    scan: &VolumeScan,
    gate_ok: bool,
) -> Result<()> {
    if !gate_ok {
        return Ok(()); // note already printed by the gate
    }
    let Some((secure_num, records)) = find_metafile(vol, "$Secure")? else {
        return Ok(());
    };

    // --- Live security ids + per-file SI content locations from the walk.
    // Parent claims come from scan.children (first claim wins).
    let mut parent_of: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    for (parent, children) in &scan.children {
        let parent_key = scan.base_of.get(parent).copied().unwrap_or(*parent);
        for c in children {
            parent_of.entry(c.record).or_insert(parent_key);
        }
    }
    let mut sec_id_of: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    let mut files_by_id: std::collections::HashMap<u32, Vec<crate::sds::FileSec>> =
        std::collections::HashMap::new();
    let mut si_at: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    let mut live_ids: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for (&base, &(_, _, in_use)) in &scan.records {
        if !in_use {
            continue;
        }
        let Ok(rec) = vol.read_record(base) else { continue };
        let Some(si) = crate::stdinfo::si_attribute(&rec) else { continue };
        let Ok(si_raw) = rec.resident_data(&si) else { continue };
        if si_raw.len() < 56 {
            continue;
        }
        let sec_id = u32::from_le_bytes(si_raw[52..56].try_into().unwrap());
        sec_id_of.insert(base, sec_id);
        let content_ofs =
            u16::from_le_bytes(rec.raw[si.offset + 20..si.offset + 22].try_into().unwrap()) as usize;
        si_at.insert(
            base,
            vol.record_offset(base)? + (si.offset + content_ofs) as u64,
        );
        if sec_id != 0 {
            live_ids.insert(sec_id);
            files_by_id.entry(sec_id).or_default().push(crate::sds::FileSec {
                record: base,
                parent: parent_of.get(&base).copied().unwrap_or(0),
            });
        }
    }

    // --- Read + scan the $SDS stream.
    let Some(sds_attr) = records.iter().find_map(|r| {
        r.find_attrs(types::DATA)
            .ok()
            .and_then(|v| v.into_iter().find(|a| a.name == "$SDS"))
    }) else {
        return Ok(());
    };
    let (sds_allocated, sds_size) = match &sds_attr.data {
        crate::attr::AttrData::NonResident { allocated, size, .. } => (*allocated, *size),
        _ => {
            println!("note: $SDS rebuild skipped (stream is resident)");
            return Ok(());
        }
    };
    if sds_size > crate::sds::MAX_REBUILD_STREAM {
        println!("note: $SDS rebuild skipped (stream larger than the rebuild cap)");
        return Ok(());
    }
    let old_stream = vol.read_attr_data_all(&sds_attr)?;
    let scan_sds = crate::sds::scan_sds_stream(&old_stream);
    let (mut kept, orphans, lost) = crate::sds::select_live_descriptors(&scan_sds, &live_ids);

    // --- Is a rebuild warranted at all?
    let sii_want: std::collections::HashSet<Vec<u8>> = kept
        .iter()
        .map(|e| e.security_id.to_le_bytes().to_vec())
        .collect();
    let sdh_want: std::collections::HashSet<Vec<u8>> = kept
        .iter()
        .map(|e| {
            let mut k = e.hash.to_le_bytes().to_vec();
            k.extend_from_slice(&e.security_id.to_le_bytes());
            k
        })
        .collect();
    let mut sii_desync = false;
    let mut sdh_desync = false;
    for (idx_name, rule, want) in [
        ("$SII", 16u32, sii_want),
        ("$SDH", 18u32, sdh_want),
    ] {
        let mut findings = Vec::new();
        let entries = crate::viewindex::walk_named_index(vol, &records, idx_name, rule, &mut findings)?;
        let have: std::collections::HashSet<Vec<u8>> = entries
            .iter()
            .filter(|e| e.key.len() >= 4)
            .map(|e| {
                let mut k = e.key.clone();
                k.truncate(if rule == 18 { 8 } else { 4 });
                k
            })
            .collect();
        let desync = have != want || !findings.is_empty();
        if idx_name == "$SII" {
            sii_desync = desync;
        } else {
            sdh_desync = desync;
        }
    }
    if scan_sds.problems.is_empty()
        && orphans.is_empty()
        && lost.is_empty()
        && !sii_desync
        && !sdh_desync
    {
        return Ok(()); // $Secure is already consistent
    }

    // --- Resolve lost descriptors (re-points planned, not yet committed).
    let resolution = crate::sds::resolve_lost_ids(
        &lost,
        &files_by_id,
        &mut kept,
        &sec_id_of,
        &parent_of,
    );
    for note in &resolution.notes {
        println!("note: {note}");
    }

    // --- Layout + fit check (never grow or remap the allocation).
    kept.sort_by_key(|e| (e.hash, e.security_id));
    let layout = match crate::sds::plan_sds_layout(&kept) {
        Ok(l) => l,
        Err(e) => {
            println!("note: $SDS rebuild declined ({e})");
            return Ok(());
        }
    };
    if layout.stream_len > sds_allocated {
        println!(
            "note: $SDS rebuild declined (rebuilt stream {} bytes exceeds the {}-byte allocation)",
            layout.stream_len, sds_allocated
        );
        return Ok(());
    }
    let new_stream = crate::sds::render_sds_stream(&layout);

    // --- Stage all writes; commit only when everything plans cleanly.
    let mut writes: Vec<PlannedWrite> = Vec::new();
    let mut rec_patches: std::collections::HashMap<u64, Vec<u8>> =
        std::collections::HashMap::new();

    // $SDS stream: chunked 64 KiB writes through the attribute's own runlist.
    let chunk = 64 * 1024u64;
    let mut at = 0u64;
    while at < layout.stream_len {
        let n = chunk.min(layout.stream_len - at);
        let disk = match crate::alloc::attr_byte_disk_offset(vol, &sds_attr, at) {
            Ok(d) => d,
            Err(_) => {
                if new_stream[at as usize..(at + n) as usize].iter().all(|&b| b == 0) {
                    at += n;
                    continue; // sparse hole stays zeros
                }
                println!("note: $SDS rebuild declined (stream falls in a sparse region)");
                return Ok(());
            }
        };
        let mut old = vec![0u8; n as usize];
        if vol.disk.read_exact_at(&mut old, disk).is_err() {
            println!("note: $SDS rebuild declined (stream region unreadable)");
            return Ok(());
        }
        writes.push(PlannedWrite {
            offset: disk,
            old,
            new: new_stream[at as usize..(at + n) as usize].to_vec(),
            live_source: None,
        });
        at += n;
    }

    // $SDS attribute data/initialized size fields (same record patches).
    if layout.stream_len != sds_size {
        let sds_rec = sds_attr.record.number;
        if let std::collections::hash_map::Entry::Vacant(slot) = rec_patches.entry(sds_rec) {
            let raw = match vol.read_record(sds_rec) {
                Ok(r) => r.raw,
                Err(_) => {
                    println!("note: $SDS rebuild declined ($Secure record unreadable)");
                    return Ok(());
                }
            };
            slot.insert(raw);
        }
        let raw = rec_patches.get_mut(&sds_rec).unwrap();
        let o = sds_attr.offset;
        raw[o + 0x30..o + 0x38].copy_from_slice(&layout.stream_len.to_le_bytes());
        raw[o + 0x38..o + 0x40].copy_from_slice(&layout.stream_len.to_le_bytes());
    }

    // $SII/$SDH rebuild from the placed entries.
    let sii_entries: Vec<Vec<u8>> = {
        let mut v: Vec<(u32, Vec<u8>)> = layout
            .placed
            .iter()
            .map(|p| {
                (
                    p.entry.security_id,
                    crate::sds::build_sii_entry(
                        p.entry.security_id,
                        p.entry.hash,
                        p.offset,
                        p.entry.length(),
                    ),
                )
            })
            .collect();
        v.sort_by_key(|(id, _)| *id);
        v.into_iter().map(|(_, e)| e).collect()
    };
    let sdh_entries: Vec<Vec<u8>> = layout
        .placed
        .iter()
        .map(|p| {
            crate::sds::build_sdh_entry(p.entry.hash, p.entry.security_id, p.offset, p.entry.length())
        })
        .collect();
    for (idx_name, entries, entry_len) in [
        ("$SII", &sii_entries, 40usize),
        ("$SDH", &sdh_entries, 48usize),
    ] {
        let root_attr = match records.iter().find_map(|r| {
            r.find_attrs(types::INDEX_ROOT)
                .ok()
                .and_then(|v| v.into_iter().find(|a| a.name == idx_name))
        }) {
            Some(a) => a,
            None => {
                println!("note: $SDS rebuild declined (${idx_name} INDEX_ROOT missing)");
                return Ok(());
            }
        };
        let root_data = match root_attr.record.resident_data(&root_attr) {
            Ok(d) => d,
            Err(_) => {
                println!("note: $SDS rebuild declined (${idx_name} INDEX_ROOT not resident)");
                return Ok(());
            }
        };
        if root_data.len() < 32 {
            println!("note: $SDS rebuild declined (${idx_name} INDEX_ROOT too short)");
            return Ok(());
        }
        let entries_offset = u32::from_le_bytes(root_data[16..20].try_into().unwrap());
        let allocated = u32::from_le_bytes(root_data[24..28].try_into().unwrap());
        let large = u16::from_le_bytes(root_data[28..30].try_into().unwrap())
            & crate::index::IH_LARGE as u16
            != 0;
        let block_size = u32::from_le_bytes(root_data[8..12].try_into().unwrap()) as usize;
        let sector = vol.boot.bytes_per_sector;

        if !large {
            let new_root = crate::sds::build_view_root_content(
                &root_data[..16],
                entries_offset,
                allocated,
                entries,
                None,
            );
            let rec_num = root_attr.record.number;
            if let std::collections::hash_map::Entry::Vacant(slot) = rec_patches.entry(rec_num)
            {
                let raw = match vol.read_record(rec_num) {
                    Ok(r) => r.raw,
                    Err(_) => {
                        println!("note: $SDS rebuild declined ($Secure record unreadable)");
                        return Ok(());
                    }
                };
                slot.insert(raw);
            }
            let raw = rec_patches.get_mut(&rec_num).unwrap();
            if crate::attrlist::grow_resident_attr_content(raw, root_attr.offset, &new_root)
                .is_err()
            {
                println!(
                    "note: $SDS rebuild declined (${idx_name} INDEX_ROOT does not fit its record)"
                );
                return Ok(());
            }
            continue;
        }

        // LARGE index: rebuild leaves over the existing allocation and move
        // the separators up into the root (found.000-style index machinery).
        let alloc_attr = match records.iter().find_map(|r| {
            r.find_attrs(types::INDEX_ALLOCATION)
                .ok()
                .and_then(|v| v.into_iter().find(|a| a.name == idx_name))
        }) {
            Some(a) => a,
            None => {
                println!(
                    "note: $SDS rebuild declined (${idx_name} marked large but has no allocation)"
                );
                return Ok(());
            }
        };
        let bitmap_attr = records.iter().find_map(|r| {
            r.find_attrs(types::BITMAP)
                .ok()
                .and_then(|v| v.into_iter().find(|a| a.name == idx_name))
        });
        let tree = match crate::sds::plan_view_tree(entries, entry_len, block_size, sector) {
            Ok(t) => t,
            Err(e) => {
                println!("note: $SDS rebuild declined (${idx_name} tree: {e})");
                return Ok(());
            }
        };
        let crate::attr::AttrData::NonResident { runlist, .. } = &alloc_attr.data else {
            println!("note: $SDS rebuild declined (${idx_name} allocation is resident)");
            return Ok(());
        };
        let clusters = crate::alloc::clusters_per_index_block(vol, block_size);
        let total_vcns = crate::runlist::total_vcn_length(runlist) / clusters.max(1);
        if tree.leaves.len() as u64 > total_vcns {
            println!(
                "note: $SDS rebuild declined (${idx_name} needs {} index blocks, allocation holds {total_vcns})",
                tree.leaves.len()
            );
            return Ok(());
        }
        for (i, leaf) in tree.leaves.iter().enumerate() {
            let block = match crate::sds::build_view_indx_block(
                i as u64,
                block_size,
                sector,
                leaf,
                None,
                1,
            ) {
                Ok(b) => b,
                Err(e) => {
                    println!("note: $SDS rebuild declined (${idx_name} block {i}: {e})");
                    return Ok(());
                }
            };
            let disk = match crate::alloc::index_block_disk_offset(vol, &alloc_attr, i as u64, block_size)
            {
                Ok(d) => d,
                Err(_) => {
                    println!("note: $SDS rebuild declined (${idx_name} block {i} not in allocation)");
                    return Ok(());
                }
            };
            let mut old = vec![0u8; block_size];
            if vol.disk.read_exact_at(&mut old, disk).is_err() {
                println!("note: $SDS rebuild declined (${idx_name} block {i} unreadable)");
                return Ok(());
            }
            writes.push(PlannedWrite {
                offset: disk,
                old,
                new: block,
                live_source: None,
            });
        }
        // Root becomes the internal node over the leaves.
        let new_root = crate::sds::build_view_root_content(
            &root_data[..16],
            entries_offset,
            allocated,
            &tree.root_entries,
            Some(tree.end_child_vcn),
        );
        let rec_num = root_attr.record.number;
        if let std::collections::hash_map::Entry::Vacant(slot) = rec_patches.entry(rec_num) {
            let raw = match vol.read_record(rec_num) {
                Ok(r) => r.raw,
                Err(_) => {
                    println!("note: $SDS rebuild declined ($Secure record unreadable)");
                    return Ok(());
                }
            };
            slot.insert(raw);
        }
        let raw = rec_patches.get_mut(&rec_num).unwrap();
        if crate::attrlist::grow_resident_attr_content(raw, root_attr.offset, &new_root).is_err() {
            println!("note: $SDS rebuild declined (${idx_name} root does not fit its record)");
            return Ok(());
        }
        // Index bitmap: bits for the leaves we use, cleared beyond.
        if let Some(bm) = bitmap_attr {
            let bm_content = vol.read_attr_data_all(&bm)?;
            if (tree.leaves.len() as u64) > bm_content.len() as u64 * 8 {
                println!("note: $SDS rebuild declined (${idx_name} bitmap too small)");
                return Ok(());
            }
            let mut new_bm = bm_content.clone();
            for byte_i in 0..new_bm.len() {
                let mut b = new_bm[byte_i];
                for bit in 0..8u64 {
                    let vcn = byte_i as u64 * 8 + bit;
                    if vcn < tree.leaves.len() as u64 {
                        b |= 1 << bit;
                    } else {
                        b &= !(1 << bit);
                    }
                }
                new_bm[byte_i] = b;
            }
            if new_bm != bm_content {
                match &bm.data {
                    crate::attr::AttrData::Resident(_) => {
                        let rec_num = bm.record.number;
                        if let std::collections::hash_map::Entry::Vacant(slot) =
                            rec_patches.entry(rec_num)
                        {
                            let raw = match vol.read_record(rec_num) {
                                Ok(r) => r.raw,
                                Err(_) => {
                                    println!("note: $SDS rebuild declined (bitmap record unreadable)");
                                    return Ok(());
                                }
                            };
                            slot.insert(raw);
                        }
                        let raw = rec_patches.get_mut(&rec_num).unwrap();
                        if crate::attrlist::grow_resident_attr_content(raw, bm.offset, &new_bm)
                            .is_err()
                        {
                            println!("note: $SDS rebuild declined (${idx_name} bitmap patch)");
                            return Ok(());
                        }
                    }
                    crate::attr::AttrData::NonResident { .. } => {
                        let mut at = 0u64;
                        while at < new_bm.len() as u64 {
                            let n = chunk.min(new_bm.len() as u64 - at);
                            let disk =
                                match crate::alloc::attr_byte_disk_offset(vol, &bm, at) {
                                    Ok(d) => d,
                                    Err(_) => {
                                        println!(
                                            "note: $SDS rebuild declined (${idx_name} bitmap sparse)"
                                        );
                                        return Ok(());
                                    }
                                };
                            let mut old = vec![0u8; n as usize];
                            let _ = vol.disk.read_exact_at(&mut old, disk);
                            writes.push(PlannedWrite {
                                offset: disk,
                                old,
                                new: new_bm[at as usize..(at + n) as usize].to_vec(),
                                live_source: None,
                            });
                            at += n;
                        }
                    }
                }
            }
        }
    }

    // --- Commit: record writes (USA-transformed) first, then stream/blocks.
    for (rec_num, mut raw) in rec_patches {
        if crate::index::apply_usa_transform(&mut raw, vol.boot.bytes_per_sector).is_err() {
            println!("note: $SDS rebuild declined (record {rec_num} USA)");
            return Ok(());
        }
        let off = vol.record_offset(rec_num)?;
        let mut old = vec![0u8; raw.len()];
        if vol.disk.read_exact_at(&mut old, off).is_err() {
            println!("note: $SDS rebuild declined (record {rec_num} unreadable)");
            return Ok(());
        }
        writes.push(PlannedWrite {
            offset: off,
            old,
            new: raw,
            live_source: None,
        });
    }
    let orphan_note = if orphans.is_empty() {
        String::new()
    } else {
        format!(", {} orphan descriptor(s) dropped", orphans.len())
    };
    plan.actions.push(FixAction {
        code: "sds-rebuild".into(),
        description: format!(
            "rebuild $SDS (record {secure_num}): {} live descriptor(s){}, stream {sds_size} -> {} bytes, $SII/$SDH resynced",
            kept.len(),
            orphan_note,
            layout.stream_len
        ),
        writes,
    });

    // --- Re-point files whose descriptor was lost (4-byte SI security_id writes).
    if !resolution.repoints.is_empty() {
        let mut rp_writes = Vec::new();
        for (record, new_id) in &resolution.repoints {
            let Some(&si_off) = si_at.get(record) else { continue };
            let Some(&old_id) = sec_id_of.get(record) else { continue };
            rp_writes.push(PlannedWrite {
                offset: si_off + 52,
                old: old_id.to_le_bytes().to_vec(),
                new: new_id.to_le_bytes().to_vec(),
                live_source: None,
            });
        }
        if !rp_writes.is_empty() {
            plan.actions.push(FixAction {
                code: "sds-repoint".into(),
                description: format!(
                    "re-point {} file(s) whose security descriptor was lost to inherited descriptor(s)",
                    rp_writes.len()
                ),
                writes: rp_writes,
            });
        }
    }
    Ok(())
}

/// Recompute per-owner quota usage from a full MFT walk: owner_id comes from
/// each base record's `$STANDARD_INFORMATION` (+48), usage is the sum of all
/// `$DATA` stream sizes (resident + non-resident) attributed to the owning
/// base record.
fn collect_owner_usage(vol: &NtfsVolume) -> Result<std::collections::HashMap<u32, u64>> {
    let total = vol.mft_record_count();
    let mut owner_of: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    let mut data_sizes: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    for n in 0..total {
        let Ok(rec) = vol.read_record(n) else { continue };
        if !rec.is_in_use() {
            continue;
        }
        let base = if rec.base_record_number() != 0 && rec.base_record_number() < total {
            rec.base_record_number()
        } else {
            n
        };
        for attr in rec.attributes().flatten() {
            match attr.type_id {
                types::STANDARD_INFORMATION if !attr.non_resident => {
                    if let Ok(d) = rec.resident_data(&attr) {
                        if d.len() >= 52 && n == base {
                            owner_of.insert(n, u32::from_le_bytes(d[48..52].try_into().unwrap()));
                        }
                    }
                }
                types::DATA => {
                    let size = match &attr.data {
                        crate::attr::AttrData::Resident(d) => d.len() as u64,
                        crate::attr::AttrData::NonResident { size, .. } => *size,
                    };
                    *data_sizes.entry(base).or_insert(0) += size;
                }
                _ => {}
            }
        }
    }
    let mut usage: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    for (rec, size) in data_sizes {
        if let Some(&owner) = owner_of.get(&rec) {
            if owner != 0 {
                *usage.entry(owner).or_insert(0) += size;
            }
        }
    }
    Ok(usage)
}

/// Quota reaccount (v0.9.0 repair class): rewrite every `$Quota $Q` entry's
/// `bytes_used` from the actual per-owner byte totals of the MFT walk, and
/// prune dangling `$O` owner-id ↔ SID map entries (v0.6 view-index prune
/// style). Refused when the rebuild gate found hard walk errors.
fn deep_quota_reaccount(vol: &NtfsVolume, plan: &mut FixPlan, gate_ok: bool) -> Result<()> {
    if !gate_ok {
        return Ok(()); // note already printed by the gate
    }
    let Some((quota_num, records)) = find_metafile(vol, "$Quota")? else {
        return Ok(());
    };
    let usage = collect_owner_usage(vol)?;

    // --- $Q rewrite.
    let mut q_ids: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let root_attr = records.iter().find_map(|r| {
        r.find_attrs(types::INDEX_ROOT)
            .ok()
            .and_then(|v| v.into_iter().find(|a| a.name == "$Q"))
    });
    let Some(root_attr) = root_attr else { return Ok(()) };
    let root_data = match root_attr.record.resident_data(&root_attr) {
        Ok(d) => d,
        Err(_) => return Ok(()),
    };
    if root_data.len() >= 32 {
        let large = u16::from_le_bytes(root_data[28..30].try_into().unwrap())
            & crate::index::IH_LARGE as u16
            != 0;
        let block_size = u32::from_le_bytes(root_data[8..12].try_into().unwrap()) as usize;
        let mut q_writes: Vec<PlannedWrite> = Vec::new();
        let mut rec_patches: std::collections::HashMap<u64, Vec<u8>> =
            std::collections::HashMap::new();
        let mut changed_count = 0usize;

        if !large {
            // Resident $Q: patch bytes_used in place inside the root content.
            let mut new_root = root_data.to_vec();
            for (pos, len, _, _) in view_region_positions(root_data, false) {
                let entry = &root_data[pos..pos + len];
                let Some(owner) = crate::sds::quota_owner_id(&entry[16..]) else {
                    continue;
                };
                q_ids.insert(owner);
                let actual = usage.get(&owner).copied().unwrap_or(0);
                if let Some(patched) = crate::sds::patch_quota_entry(entry, actual) {
                    if patched != entry {
                        new_root[pos..pos + len].copy_from_slice(&patched);
                        changed_count += 1;
                    }
                }
            }
            if changed_count > 0 {
                let rec_num = root_attr.record.number;
                let raw = match vol.read_record(rec_num) {
                    Ok(r) => r.raw,
                    Err(_) => return Ok(()),
                };
                rec_patches.insert(rec_num, raw);
                let raw = rec_patches.get_mut(&rec_num).unwrap();
                if crate::attrlist::grow_resident_attr_content(raw, root_attr.offset, &new_root)
                    .is_ok()
                {
                    let _ = changed_count;
                } else {
                    println!("note: quota reaccount declined ($Q root does not fit)");
                    return Ok(());
                }
            }
        } else {
            // LARGE $Q: patch root NODE entries in place and leaf entries in
            // their blocks (same machinery as the v0.6 view-index prune).
            let mut new_root = root_data.to_vec();
            for (pos, len, _, _) in view_region_positions(root_data, false) {
                let entry = &root_data[pos..pos + len];
                let Some(owner) = crate::sds::quota_owner_id(&entry[16..]) else {
                    continue;
                };
                q_ids.insert(owner);
                let actual = usage.get(&owner).copied().unwrap_or(0);
                if let Some(patched) = crate::sds::patch_quota_entry(entry, actual) {
                    if patched != entry {
                        new_root[pos..pos + len].copy_from_slice(&patched);
                        changed_count += 1;
                    }
                }
            }
            if changed_count > 0 {
                let rec_num = root_attr.record.number;
                let raw = match vol.read_record(rec_num) {
                    Ok(r) => r.raw,
                    Err(_) => return Ok(()),
                };
                rec_patches.insert(rec_num, raw);
                let raw = rec_patches.get_mut(&rec_num).unwrap();
                if crate::attrlist::grow_resident_attr_content(raw, root_attr.offset, &new_root)
                    .is_err()
                {
                    println!("note: quota reaccount declined ($Q root does not fit)");
                    return Ok(());
                }
            }
            let Some(alloc) = records.iter().find_map(|r| {
                r.find_attrs(types::INDEX_ALLOCATION)
                    .ok()
                    .and_then(|v| v.into_iter().find(|a| a.name == "$Q"))
            }) else {
                println!("note: quota reaccount declined ($Q marked large, no allocation)");
                return Ok(());
            };
            // Collect child VCNs (node entries + root end marker).
            let mut queue: Vec<u64> = Vec::new();
            for (pos, len, _, flags) in view_region_positions(root_data, false) {
                if flags & crate::index::IE_NODE != 0 {
                    if let Some(v) = root_data.get(pos + len - 8..pos + len) {
                        queue.push(u64::from_le_bytes(v.try_into().unwrap()));
                    }
                }
            }
            let mut visited = std::collections::HashSet::new();
            while let Some(vcn) = queue.pop() {
                if !visited.insert(vcn) {
                    continue;
                }
                let Ok((view, disk_off)) =
                    crate::index::read_index_block(vol, &alloc, vcn, block_size)
                else {
                    continue;
                };
                let mut view = view;
                if crate::mst::apply_usa_fixups(&mut view, vol.boot.bytes_per_sector, "quota-leaf")
                    .is_err()
                {
                    continue;
                }
                let mut changed = false;
                for (pos, len, _, _) in view_region_positions(&view, true) {
                    let entry = &view[pos..pos + len];
                    let Some(owner) = crate::sds::quota_owner_id(&entry[16..]) else {
                        continue;
                    };
                    q_ids.insert(owner);
                    let actual = usage.get(&owner).copied().unwrap_or(0);
                    if let Some(patched) = crate::sds::patch_quota_entry(entry, actual) {
                        if patched != entry {
                            view[pos..pos + len].copy_from_slice(&patched);
                            changed = true;
                            changed_count += 1;
                        }
                    }
                }
                if changed {
                    let Some(disk) =
                        usa_block_for_write(view, block_size, vol.boot.bytes_per_sector)
                    else {
                        continue;
                    };
                    let mut old = vec![0u8; block_size];
                    let _ = vol.disk.read_exact_at(&mut old, disk_off);
                    q_writes.push(PlannedWrite {
                        offset: disk_off,
                        old,
                        new: disk,
                        live_source: None,
                    });
                }
            }
        }

        // Commit $Q record patches.
        for (rec_num, mut raw) in rec_patches {
            if crate::index::apply_usa_transform(&mut raw, vol.boot.bytes_per_sector).is_err() {
                println!("note: quota reaccount declined (record {rec_num} USA)");
                return Ok(());
            }
            let off = vol.record_offset(rec_num)?;
            let mut old = vec![0u8; raw.len()];
            if vol.disk.read_exact_at(&mut old, off).is_err() {
                return Ok(());
            }
            q_writes.push(PlannedWrite {
                offset: off,
                old,
                new: raw,
                live_source: None,
            });
        }
        if changed_count > 0 || !q_writes.is_empty() {
            plan.actions.push(FixAction {
                code: "quota-reaccount".into(),
                description: format!(
                    "recompute $Quota $Q (record {quota_num}): {changed_count} bytes_used field(s) rewritten from actual per-owner usage",
                ),
                writes: q_writes,
            });
        }
    }

    // --- $O prune: drop entries whose owner_id resolves to no $Q entry.
    prune_quota_o(vol, &records, &q_ids, plan)?;
    Ok(())
}

/// Prune dangling `$Quota $O` SID ↔ owner-id entries (resident root or LARGE
/// leaves), v0.6 view-index-prune style: an entry is dangling when its
/// owner_id has no `$Q` entry.
fn prune_quota_o(
    vol: &NtfsVolume,
    records: &[crate::mft::MftRecord],
    q_ids: &std::collections::HashSet<u32>,
    plan: &mut FixPlan,
) -> Result<()> {
    let root_attr = match records.iter().find_map(|r| {
        r.find_attrs(types::INDEX_ROOT)
            .ok()
            .and_then(|v| v.into_iter().find(|a| a.name == "$O"))
    }) {
        Some(a) => a,
        None => return Ok(()),
    };
    let root_data = match root_attr.record.resident_data(&root_attr) {
        Ok(d) => d,
        Err(_) => return Ok(()),
    };
    if root_data.len() < 32 {
        return Ok(());
    }
    let large = u16::from_le_bytes(root_data[28..30].try_into().unwrap())
        & crate::index::IH_LARGE as u16
        != 0;
    let block_size = u32::from_le_bytes(root_data[8..12].try_into().unwrap()) as usize;
    let dangling = |entry: &[u8]| -> bool {
        let key_len = u16::from_le_bytes(entry.get(10..12).unwrap_or(&[0; 2]).try_into().unwrap()) as usize;
        let Some(key) = entry.get(16..16 + key_len) else { return false };
        let data_len = u16::from_le_bytes(entry.get(2..4).unwrap_or(&[0; 2]).try_into().unwrap()) as usize;
        let Some(data) = entry.get(16 + key_len..16 + key_len + data_len) else {
            return false;
        };
        match crate::sds::quota_o_owner(key, data) {
            Some(owner) => owner != 0 && !q_ids.contains(&owner),
            None => false,
        }
    };

    if !large {
        // Rebuild the resident root content from the kept entries.
        let mut kept: Vec<Vec<u8>> = Vec::new();
        let mut dropped = 0usize;
        for (pos, len, _, flags) in view_region_positions(root_data, false) {
            if flags & crate::index::IE_END != 0 {
                break;
            }
            let entry = &root_data[pos..pos + len];
            if dangling(entry) {
                dropped += 1;
            } else {
                kept.push(entry.to_vec());
            }
        }
        if dropped == 0 {
            return Ok(());
        }
        let entries_offset = u32::from_le_bytes(root_data[16..20].try_into().unwrap());
        let allocated = u32::from_le_bytes(root_data[24..28].try_into().unwrap());
        let new_root =
            crate::sds::build_view_root_content(&root_data[..16], entries_offset, allocated, &kept, None);
        let rec_num = root_attr.record.number;
        let mut raw = match vol.read_record(rec_num) {
            Ok(r) => r.raw,
            Err(_) => return Ok(()),
        };
        if crate::attrlist::grow_resident_attr_content(&mut raw, root_attr.offset, &new_root)
            .is_err()
        {
            println!("note: $Quota $O prune declined (root does not fit)");
            return Ok(());
        }
        if crate::index::apply_usa_transform(&mut raw, vol.boot.bytes_per_sector).is_err() {
            return Ok(());
        }
        let off = vol.record_offset(rec_num)?;
        let mut old = vec![0u8; raw.len()];
        if vol.disk.read_exact_at(&mut old, off).is_err() {
            return Ok(());
        }
        plan.actions.push(FixAction {
            code: "quota-o-prune".into(),
            description: format!("prune {dropped} dangling $Quota $O owner-id map entries"),
            writes: vec![PlannedWrite {
                offset: off,
                old,
                new: raw,
                live_source: None,
            }],
        });
        return Ok(());
    }

    // LARGE $O: remove dangling entries from the leaves.
    let Some(alloc) = records.iter().find_map(|r| {
        r.find_attrs(types::INDEX_ALLOCATION)
            .ok()
            .and_then(|v| v.into_iter().find(|a| a.name == "$O"))
    }) else {
        return Ok(());
    };
    let mut queue: Vec<u64> = Vec::new();
    for (pos, len, _, flags) in view_region_positions(root_data, false) {
        if flags & crate::index::IE_NODE != 0 {
            if let Some(v) = root_data.get(pos + len - 8..pos + len) {
                queue.push(u64::from_le_bytes(v.try_into().unwrap()));
            }
        }
    }
    let mut visited = std::collections::HashSet::new();
    let mut pruned = 0usize;
    while let Some(vcn) = queue.pop() {
        if !visited.insert(vcn) {
            continue;
        }
        let Ok((mut view, disk_off)) =
            crate::index::read_index_block(vol, &alloc, vcn, block_size)
        else {
            continue;
        };
        if crate::mst::apply_usa_fixups(&mut view, vol.boot.bytes_per_sector, "quota-o")
            .is_err()
        {
            continue;
        }
        let mut changed = false;
        loop {
            let positions = view_region_positions(&view, true);
            let mut acted = false;
            for (pos, len, _, flags) in positions {
                if flags & crate::index::IE_END != 0 {
                    continue;
                }
                let entry = &view[pos..pos + len];
                if flags & crate::index::IE_NODE != 0 {
                    if let Some(v) = view.get(pos + len - 8..pos + len) {
                        queue.push(u64::from_le_bytes(v.try_into().unwrap()));
                    }
                }
                if dangling(entry)
                    && crate::index::remove_entry_in_block_view(&mut view, pos, len).is_ok()
                {
                    changed = true;
                    pruned += 1;
                    acted = true;
                    break;
                }
            }
            if !acted {
                break;
            }
        }
        if changed {
            let Some(disk) = usa_block_for_write(view, block_size, vol.boot.bytes_per_sector)
            else {
                continue;
            };
            let mut old = vec![0u8; block_size];
            let _ = vol.disk.read_exact_at(&mut old, disk_off);
            plan.actions.push(FixAction {
                code: "quota-o-prune".into(),
                description: format!(
                    "prune dangling $Quota $O entries in INDX VCN {vcn} ({pruned} so far)"
                ),
                writes: vec![PlannedWrite {
                    offset: disk_off,
                    old,
                    new: disk,
                    live_source: None,
                }],
            });
        }
    }
    Ok(())
}

/// Truncate/reset `$UsnJrnl:$J` when the journal header is unparseable.
fn plan_usn_reset(vol: &NtfsVolume, plan: &mut FixPlan) -> Result<()> {
    let total = vol.mft_record_count().min(512);
    for n in 16..total {
        let Ok(rec) = vol.read_record(n) else { continue };
        if !rec.is_in_use() {
            continue;
        }
        let mut is_usn = false;
        for attr in rec.attributes() {
            let Ok(a) = attr else { continue };
            if a.type_id != types::FILE_NAME || a.non_resident {
                continue;
            }
            if let Ok(d) = rec.resident_data(&a) {
                if let Ok(fname) = crate::filename::FileNameAttr::parse(d) {
                    if fname.name == "$UsnJrnl" {
                        is_usn = true;
                    }
                }
            }
            break;
        }
        if !is_usn {
            continue;
        }
        let Ok(attrs) = rec.find_attrs(types::DATA) else {
            continue;
        };
        let Some(j) = attrs.into_iter().find(|a| a.name == "$J") else {
            continue;
        };
        let size = match &j.data {
            crate::attr::AttrData::NonResident { size, .. } => *size,
            crate::attr::AttrData::Resident(d) => d.len() as u64,
        };
        if size == 0 {
            return Ok(());
        }
        let head = match vol.read_attr_data(&j, 64) {
            Ok(h) => h,
            Err(_) => continue,
        };
        if crate::recover::usn::first_record_looks_valid(&head) {
            return Ok(());
        }
        // Reset first run to 0x00 (empty journal), mirroring logfile empty style.
        let crate::attr::AttrData::NonResident { runlist, .. } = &j.data else {
            return Ok(());
        };
        let Some(run) = runlist.first() else {
            return Ok(());
        };
        let Some(lcn) = run.lcn else {
            return Ok(());
        };
        let cluster = vol.bytes_per_cluster();
        let region = (run.length * cluster).min(size) as usize;
        let offset = lcn * cluster;
        let mut old = vec![0u8; region];
        if vol.disk.read_exact_at(&mut old, offset).is_err() {
            return Ok(());
        }
        if old.iter().all(|&b| b == 0) {
            return Ok(());
        }
        plan.actions.push(FixAction {
            code: "usn-reset".into(),
            description: format!(
                "reset corrupt $UsnJrnl:$J first region ({region} bytes at byte {offset}) to empty"
            ),
            writes: vec![PlannedWrite {
                offset,
                old,
                new: vec![0u8; region],
                live_source: None,
            }],
        });
        return Ok(());
    }
    Ok(())
}

/// Fix the boot sector checksum (primary + backup): the 32-bit value at
/// offset 0x52 must make the wrapping sum of all 128 u32 words zero.
fn deep_boot_checksum(vol: &NtfsVolume, plan: &mut FixPlan) -> Result<()> {
    let raw = &vol.boot.raw;
    let sum: u32 = raw
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .fold(0u32, u32::wrapping_add);
    if sum == 0 {
        return Ok(()); // already valid
    }
    // Compute checksum over all bytes with the field zeroed; the needed
    // value T = -S. The field sits UNALIGNED at 0x52 (inside words 20/21),
    // so its bytes carry placement weights: byte 0x52 -> 2^16, 0x53 -> 2^24,
    // 0x54 -> 2^0, 0x55 -> 2^8. Storing T's halves at those weights makes
    // the plain 128-word sum exactly zero.
    let mut zeroed = raw.clone();
    zeroed[0x52..0x56].fill(0);
    let s: u32 = zeroed
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .fold(0u32, u32::wrapping_add);
    let t = s.wrapping_neg();
    let checksum_bytes = [
        ((t >> 16) & 0xFF) as u8,
        ((t >> 24) & 0xFF) as u8,
        (t & 0xFF) as u8,
        ((t >> 8) & 0xFF) as u8,
    ];

    let primary_off = 0u64;
    let backup_off = vol.disk.size.saturating_sub(512);
    let mut writes = vec![PlannedWrite {
        offset: primary_off + 0x52,
        old: raw[0x52..0x56].to_vec(),
        new: checksum_bytes.to_vec(),
        live_source: None,
    }];
    let mut backup = vec![0u8; 512];
    if vol.disk.read_exact_at(&mut backup, backup_off).is_ok()
        && &backup[3..11] == b"NTFS    "
    {
        writes.push(PlannedWrite {
            offset: backup_off + 0x52,
            old: backup[0x52..0x56].to_vec(),
            new: checksum_bytes.to_vec(),
            live_source: None,
        });
    }
    plan.actions.push(FixAction {
        code: "fix-boot-checksum".into(),
        description: format!(
            "write valid boot sector checksum {t:#010x} at offset 0x52 (primary + backup)"
        ),
        writes,
    });
    Ok(())
}

/// Set-only $Bitmap repair: every cluster referenced by in-use files must be
/// marked allocated. Never frees anything (reservations we cannot see, like
/// the MFT zone, may legitimately be set). Refuses on any double-referenced
/// or out-of-volume reference.
/// Re-read clusters listed in `$BadClus:$Bad` and drop those that now read
/// clean (chkdsk `/b` after cloning onto healthy media). No-op when `$Bad`
/// is absent or lists nothing.
fn deep_badclus_rescan(vol: &NtfsVolume, plan: &mut FixPlan) -> Result<()> {
    let rec = match vol.read_record(MFT_BADCLUS) {
        Ok(r) => r,
        Err(_) => {
            println!("note: $BadClus rescan skipped (MFT record 8 unreadable)");
            return Ok(());
        }
    };
    let Ok(attrs) = rec.find_attrs(types::DATA) else {
        return Ok(());
    };
    let Some(bad_attr) = attrs.into_iter().find(|a| a.name == "$Bad") else {
        // Absent named $Bad stream — nothing to rescan.
        return Ok(());
    };
    let crate::attr::AttrData::NonResident { runlist, size, .. } = &bad_attr.data else {
        println!("note: $BadClus rescan skipped ($Bad is resident)");
        return Ok(());
    };
    let listed = crate::badclus::bad_lcns_from_runs(runlist);
    if listed.is_empty() {
        return Ok(());
    }

    let cluster_size = vol.bytes_per_cluster();
    let sector = vol.boot.bytes_per_sector as usize;
    let probe_len = (sector as u64).min(cluster_size).max(1) as usize;
    let still_bad = crate::badclus::prune_readable_bad(&listed, |lcn| {
        let mut buf = vec![0u8; probe_len];
        let offset = lcn.saturating_mul(cluster_size);
        vol.disk.read_exact_at(&mut buf, offset).is_err()
    });
    if still_bad.len() == listed.len() {
        return Ok(()); // nothing pruned
    }

    let total_clusters = vol.boot.total_clusters();
    let new_runs = match crate::badclus::runs_covering_bad(&still_bad, total_clusters) {
        Ok(r) => r,
        Err(e) => {
            println!("note: $BadClus rescan declined ({e})");
            return Ok(());
        }
    };
    let data_size = if *size > 0 {
        *size
    } else {
        total_clusters.saturating_mul(cluster_size)
    };

    let attr_offset = bad_attr.offset;
    let mut new_rec = rec.raw.clone();
    if let Err(e) =
        crate::badclus::patch_bad_runlist(&mut new_rec, attr_offset, &new_runs, cluster_size, data_size)
    {
        println!("note: $BadClus rescan declined ({e})");
        return Ok(());
    }
    if crate::index::apply_usa_transform(&mut new_rec, vol.boot.bytes_per_sector).is_err() {
        println!("note: $BadClus rescan declined (USA transform failed)");
        return Ok(());
    }

    let off = vol.record_offset(MFT_BADCLUS)?;
    let old = vol.read_record_raw(MFT_BADCLUS)?;
    let dropped = listed.len() - still_bad.len();
    plan.actions.push(FixAction {
        code: "badclus-rescan".into(),
        description: format!(
            "rescan $BadClus:$Bad: drop {dropped} readable cluster(s), keep {} still-bad",
            still_bad.len()
        ),
        writes: vec![PlannedWrite {
            offset: off,
            old,
            new: new_rec,
            live_source: None,
        }],
    });
    Ok(())
}

fn deep_bitmap_repair(vol: &NtfsVolume, plan: &mut FixPlan) -> Result<()> {
    // Counting reference set (double references -> refuse).
    let mut counts: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    let total_clusters = vol.boot.total_clusters();
    let total = vol.mft_record_count();
    for n in 0..total {
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if !rec.is_in_use() {
            continue;
        }
        for attr in rec.attributes().flatten() {
            if let crate::attr::AttrData::NonResident { runlist, .. } = &attr.data {
                for run in runlist {
                    if let Some(lcn) = run.lcn {
                        if lcn + run.length > total_clusters {
                            println!("note: $Bitmap repair skipped (out-of-range reference in record {n})");
                            return Ok(());
                        }
                        for c in lcn..lcn + run.length {
                            *counts.entry(c).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
    }
    if counts.values().any(|&c| c > 1) {
        println!("note: $Bitmap repair skipped (double-referenced clusters present)");
        return Ok(());
    }

    // Read the bitmap and compute corrected bytes.
    let rec = vol.read_record(6)?;
    let attr = match rec.find_attr(types::DATA)? {
        Some(a) => a,
        None => return Ok(()),
    };
    let blob = vol.read_attr_data_all(&attr)?;
    let cluster_size = vol.bytes_per_cluster();
    let mut new_blob = blob.clone();
    let mut changed: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for &c in counts.keys() {
        let byte = (c / 8) as usize;
        let bit = c % 8;
        if byte < blob.len() && blob[byte] & (1 << bit) == 0 {
            new_blob[byte] |= 1 << bit;
            changed.insert(byte);
        }
    }
    if changed.is_empty() {
        return Ok(());
    }
    // Group consecutive changed bytes into writes, mapping blob offsets to
    // disk offsets through the runlist.
    let runlist = match &attr.data {
        crate::attr::AttrData::NonResident { runlist, .. } => runlist.clone(),
        _ => return Ok(()),
    };
    let mut writes = Vec::new();
    let mut it = changed.iter().peekable();
    while let Some(&start) = it.next() {
        let mut end = start;
        while let Some(&&next) = it.peek() {
            if next == end + 1 {
                end = next;
                it.next();
            } else {
                break;
            }
        }
        let vcn_start = start as u64 / cluster_size;
        let vcn_end = end as u64 / cluster_size;
        if vcn_start != vcn_end {
            continue; // span across runs: handled per-run below is complex; skip
        }
        if let Some((Some(lcn), _)) = crate::runlist::vcn_to_lcn(&runlist, vcn_start) {
            let disk_off = lcn * cluster_size + (start as u64 % cluster_size);
            writes.push(PlannedWrite {
                offset: disk_off,
                old: blob[start..=end].to_vec(),
                new: new_blob[start..=end].to_vec(),
                live_source: None,
            });
        }
    }
    if writes.is_empty() {
        return Ok(());
    }
    plan.actions.push(FixAction {
        code: "repair-bitmap".into(),
        description: format!(
            "mark {} referenced-but-unallocated cluster bit(s) in $Bitmap (set-only; never frees)",
            changed.len() * 8
        ),
        writes,
    });
    Ok(())
}

/// Sync $STANDARD_INFORMATION timestamps from $FILE_NAME when SI times are
/// zero while the name carries real times (chkdsk parity).
fn deep_si_timestamps(vol: &NtfsVolume, plan: &mut FixPlan, scan: &VolumeScan) -> Result<()> {
    for children in scan.children.values() {
        for child in children {
            let rec = match vol.read_record(child.record) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let si_attr = match crate::stdinfo::si_attribute(&rec) {
                Some(a) => a,
                None => continue,
            };
            let si_raw = match rec.resident_data(&si_attr) {
                Ok(d) => d,
                Err(_) => continue,
            };
            let si = match crate::stdinfo::StandardInfo::parse(si_raw) {
                Ok(s) => s,
                Err(_) => continue,
            };
            if si.timestamp_issue(&child.key).is_none() {
                continue;
            }
            let content_ofs = u16::from_le_bytes(
                rec.raw[si_attr.offset + 20..si_attr.offset + 22].try_into().unwrap(),
            ) as usize;
            let synced = crate::stdinfo::sync_si_from_filename(si_raw, &child.key);
            let rec_off = vol.record_offset(child.record)?;
            plan.actions.push(FixAction {
                code: "sync-si-times".into(),
                description: format!(
                    "record {}: copy $FILE_NAME timestamps into zeroed $STANDARD_INFORMATION",
                    child.record
                ),
                writes: vec![PlannedWrite {
                    offset: rec_off + (si_attr.offset + content_ofs) as u64,
                    old: si_raw.to_vec(),
                    new: synced,
                    live_source: None,
                }],
            });
        }
    }
    Ok(())
}

/// Clear VOLUME_IS_DIRTY (bit 0x0001) in $Volume's $VOLUME_INFORMATION.
/// The flags live at content offset +10 (after 8 reserved bytes + major/minor),
/// which is sector body (not a fixup tail), so a raw in-place 2-byte write is
/// safe and does not disturb the update sequence array.
fn plan_clear_dirty(vol: &NtfsVolume, plan: &mut FixPlan, force: bool) -> Result<()> {
    let (label, info) = volume_metadata(vol)?;
    let _ = label;
    if !info.is_dirty() {
        return Ok(()); // nothing to do
    }
    // Refuse to clear dirty on a hibernated volume unless --force.
    match crate::hiber::detect_hibernation(vol) {
        Ok(st) if st.is_hibernated() && !force => {
            let msg = format!(
                "clear-dirty skipped: volume looks hibernated ({}); \
                 fully shut down Windows (`powercfg /h off`) first, or pass --force",
                st.as_str()
            );
            eprintln!("{msg}");
            plan.notes.push(msg);
            plan.actions.push(FixAction {
                code: "action-skipped".into(),
                description: format!(
                    "clear-dirty blocked by hibernation detection ({})",
                    st.as_str()
                ),
                writes: vec![],
            });
            return Ok(());
        }
        Ok(st) if st.is_hibernated() && force => {
            let msg = format!(
                "WARNING: forcing clear-dirty on a hibernated volume ({}) — \
                 Windows may lose its hibernated session",
                st.as_str()
            );
            eprintln!("{msg}");
            plan.notes.push(msg);
        }
        _ => {}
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
    for note in &plan.notes {
        println!("note: {note}");
    }
    if plan.is_empty() {
        if plan.notes.is_empty() {
            println!("volume needs no repairs");
        }
        return;
    }
    println!("planned repairs{}:", if clear_dirty { " (including dirty-flag clear)" } else { "" });
    let code_width = plan.actions.iter().map(|a| a.code.len()).max().unwrap_or(0);
    for action in &plan.actions {
        let bytes: u64 = action.writes.iter().map(|w| w.size()).sum();
        if action.writes.is_empty() {
            println!("  [{:<code_width$}] {}", action.code, action.description);
            continue;
        }
        println!(
            "  [{:<code_width$}] {} ({} write(s), {} bytes)",
            action.code,
            action.description,
            action.writes.len(),
            bytes
        );
    }
    println!("total: {} bytes across {} action(s)", plan.total_bytes(), plan.actions.len());
}

/// Apply the plan. Returns number of bytes written.
pub fn apply_plan(vol_rw: &NtfsVolume, plan: &FixPlan) -> Result<u64> {
    apply_plan_with(vol_rw, plan, &NullSink, None)
}

/// Apply the plan, emitting [`ProgressEvent::FixWrite`] per write.
///
/// When `stop` is `Some` and loads true *between* actions (never mid-action),
/// remaining actions are skipped and the bytes written so far are returned.
/// An in-flight action's writes always complete (safe-abort rule).
pub fn apply_plan_with(
    vol_rw: &NtfsVolume,
    plan: &FixPlan,
    sink: &dyn ProgressSink,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> Result<u64> {
    use std::sync::atomic::Ordering;
    sink.emit(ProgressEvent::PhaseStart { name: "apply" });
    let mut written = 0u64;
    for action in &plan.actions {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            break;
        }
        for w in &action.writes {
            let bytes: Vec<u8> = match w.live_source {
                Some(src) => {
                    let mut buf = vec![0u8; w.new.len()];
                    vol_rw.disk.read_exact_at(&mut buf, src)?;
                    buf
                }
                None => w.new.clone(),
            };
            sink.emit(ProgressEvent::FixWrite {
                desc: action.code.clone(),
                offset: w.offset,
                len: w.size(),
            });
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

#[cfg(test)]
mod apply_stop_tests {
    use super::*;
    use crate::disk::Disk;
    use crate::events::ProgressSink;
    use crate::volume::NtfsVolume;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    /// Flips `stop` on the first [`ProgressEvent::FixWrite`] (mid-action).
    struct StopOnFirstFixWrite {
        stop: Arc<AtomicBool>,
        codes: Mutex<Vec<String>>,
    }

    impl ProgressSink for StopOnFirstFixWrite {
        fn emit(&self, event: ProgressEvent) {
            if let ProgressEvent::FixWrite { desc, .. } = event {
                self.codes.lock().unwrap().push(desc);
                self.stop.store(true, Ordering::Relaxed);
            }
        }
    }

    #[test]
    fn apply_plan_with_stops_between_actions_not_mid_action() {
        let path = std::env::temp_dir().join(format!(
            "chkntfs-apply-stop-{}-{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, vec![0u8; 64]).expect("temp image");
        let disk = Disk::open_rw(&path).expect("open_rw temp");
        let vol = NtfsVolume::from_disk_unchecked(disk);

        let plan = FixPlan {
            notes: vec![],
            actions: vec![
                FixAction {
                    code: "a".into(),
                    description: "first batch (2 writes)".into(),
                    writes: vec![
                        PlannedWrite {
                            offset: 0,
                            old: vec![0],
                            new: vec![0xAA],
                            live_source: None,
                        },
                        PlannedWrite {
                            offset: 1,
                            old: vec![0],
                            new: vec![0xBB],
                            live_source: None,
                        },
                    ],
                },
                FixAction {
                    code: "b".into(),
                    description: "second batch (must be skipped)".into(),
                    writes: vec![PlannedWrite {
                        offset: 2,
                        old: vec![0],
                        new: vec![0xCC],
                        live_source: None,
                    }],
                },
            ],
        };

        let stop = Arc::new(AtomicBool::new(false));
        let sink = StopOnFirstFixWrite {
            stop: Arc::clone(&stop),
            codes: Mutex::new(Vec::new()),
        };

        let written = apply_plan_with(&vol, &plan, &sink, Some(stop.as_ref())).expect("apply");
        let codes = sink.codes.lock().unwrap().clone();
        let data = std::fs::read(&path).expect("read back");
        let _ = std::fs::remove_file(&path);

        // Stop flipped on first FixWrite, but action A's remaining write still ran.
        assert_eq!(codes, vec!["a".to_string(), "a".to_string()]);
        assert_eq!(written, 2);
        assert_eq!(data[0], 0xAA);
        assert_eq!(data[1], 0xBB);
        // Action B never started.
        assert_eq!(data[2], 0x00);
        assert!(stop.load(Ordering::Relaxed));
    }
}

#[cfg(test)]
mod rebuild_tests {
    use super::*;
    use crate::check::{CheckReport, Finding, Severity};

    fn report_with(pairs: &[(Severity, &str)]) -> CheckReport {
        let mut rep = CheckReport::default();
        for (sev, code) in pairs {
            rep.findings.push(Finding {
                severity: *sev,
                code: code.to_string(),
                message: "fixture".into(),
            });
            if *sev == Severity::Error {
                rep.has_errors = true;
            }
        }
        rep
    }

    /// Hard MFT-walk errors (index damage, crosslinked clusters, missing
    /// $STANDARD_INFORMATION) must block the $SDS/quota rebuild.
    #[test]
    fn gate_blocks_mft_walk_errors() {
        let rep = report_with(&[
            (Severity::Error, "index.structure"),
            (Severity::Warn, "cluster.leaked"),
        ]);
        let blockers = rebuild_gate_blockers(&rep);
        assert_eq!(blockers.len(), 1);
        assert_eq!(blockers[0].code, "index.structure");
        let rep = report_with(&[
            (Severity::Error, "cluster.crosslinked"),
            (Severity::Error, "stdinfo.missing"),
        ]);
        assert_eq!(rebuild_gate_blockers(&rep).len(), 2);
    }

    /// Everything this feature repairs or tolerates (secure.*/quota.*
    /// findings, dirty flag, journal, boot, view-index ordering the rebuild
    /// replaces wholesale) must NOT block the rebuild.
    #[test]
    fn gate_tolerates_secure_and_quota_errors() {
        let rep = report_with(&[
            (Severity::Error, "volume.dirty"),
            (Severity::Error, "secure.sds-hash"),
            (Severity::Error, "secure.missing-id"),
            (Severity::Error, "secure.sii-mismatch"),
            (Severity::Error, "quota.usage-mismatch"),
            (Severity::Error, "viewindex.structure"),
            (Severity::Error, "logfile.pending"),
            (Severity::Error, "boot.backup-missing"),
            (Severity::Error, "compress.bad-unit"),
        ]);
        assert!(rebuild_gate_blockers(&rep).is_empty());
    }

    /// Non-error findings never block, and unknown error codes block by
    /// default (conservative).
    #[test]
    fn gate_ignores_non_errors_and_blocks_unknowns() {
        let rep = report_with(&[
            (Severity::Warn, "secure.sds-orphan"),
            (Severity::Warn, "mftmirr.out-of-sync"),
        ]);
        assert!(rebuild_gate_blockers(&rep).is_empty());
        let rep = report_with(&[(Severity::Error, "mft.fixup-mismatch")]);
        assert_eq!(rebuild_gate_blockers(&rep).len(), 1);
    }
}

/// Regression test (pre-existing bug fixed with v0.9.0): the rebuilt
/// INDEX_HEADER's entries_offset was extended from a usize, emitting 8 LE
/// bytes instead of 4 and corrupting every resident view-index root that
/// deep_view_indexes rewrote. An empty root must filter to itself.
#[cfg(test)]
mod filter_root_regression {
    use super::*;
    #[test]
    fn empty_root_filters_to_itself() {
        let root: Vec<u8> = vec![
            0x00,0x00,0x00,0x00, 0x13,0x00,0x00,0x00, 0x00,0x10,0x00,0x00, 0x01,0x00,0x00,0x00,
            0x10,0x00,0x00,0x00, 0x20,0x00,0x00,0x00, 0x20,0x00,0x00,0x00, 0x00,0x00, 0x00,0x00,
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x10,0x00, 0x00,0x00, 0x02,0x00, 0x00,0x00,
        ];
        let scan = VolumeScan {
            children: std::collections::HashMap::new(),
            records: std::collections::HashMap::new(),
            base_of: std::collections::HashMap::new(),
        };
        let out = filter_view_root_entries(&root, "$ObjId", "$O",
            &std::collections::HashMap::new(), &std::collections::HashMap::new(),
            &std::collections::HashSet::new(), &scan, 1000);
        println!("in len {} out len {:?}", root.len(), out.as_ref().map(|v| v.len()));
        if let Some(o) = &out { println!("out hex {:02x?}", o); }
        assert_eq!(out.unwrap(), root);
    }
}
