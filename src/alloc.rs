//! Cluster and index-block allocation helpers for deep repairs.
//!
//! Planners only: callers package returned offsets into `FixPlan` writes.

use crate::attr::{types, AttrData, Attribute};
use crate::error::{NtfsError, Result};
use crate::mft::MftRecord;
use crate::runlist::{self, Run};
use crate::volume::{NtfsVolume, MFT_BITMAP};

/// Absolute disk offset of byte `byte_i` inside a non-resident attribute.
pub fn attr_byte_disk_offset(vol: &NtfsVolume, attr: &Attribute<'_>, byte_i: u64) -> Result<u64> {
    let AttrData::NonResident { runlist, .. } = &attr.data else {
        return Err(NtfsError::Parse("attribute is resident".into()));
    };
    let cluster = vol.bytes_per_cluster();
    let vcn = byte_i / cluster;
    let within = byte_i % cluster;
    let (lcn, run_off) = runlist::vcn_to_lcn(runlist, vcn).ok_or(NtfsError::Parse(format!(
        "byte {byte_i} outside attribute runlist"
    )))?;
    let lcn = lcn.ok_or(NtfsError::Parse("byte falls in sparse attribute region".into()))?;
    Ok(lcn * cluster + run_off * cluster + within)
}

/// First clear volume `$Bitmap` bit, skipping LCNs in `avoid`.
pub fn find_free_cluster(vol: &NtfsVolume, avoid: &[u64]) -> Result<Option<u64>> {
    let rec = vol.read_record(MFT_BITMAP)?;
    let attr = rec.find_attr(types::DATA)?.ok_or(NtfsError::AttrNotFound {
        attr: types::DATA,
        wanted: "$Bitmap $DATA",
        record: MFT_BITMAP,
    })?;
    let blob = vol.read_attr_data_all(&attr)?;
    let total = vol.boot.total_clusters();
    for lcn in 1..total {
        if avoid.contains(&lcn) {
            continue;
        }
        let byte = (lcn / 8) as usize;
        let bit = (lcn % 8) as u8;
        if byte >= blob.len() {
            break;
        }
        if blob[byte] & (1 << bit) == 0 {
            return Ok(Some(lcn));
        }
    }
    Ok(None)
}

/// Plan setting one volume `$Bitmap` bit. Returns `(disk_off, old_byte, new_byte)`.
pub fn plan_set_volume_bitmap_bit(
    vol: &NtfsVolume,
    lcn: u64,
) -> Result<Option<(u64, u8, u8)>> {
    let rec = vol.read_record(MFT_BITMAP)?;
    let attr = rec.find_attr(types::DATA)?.ok_or(NtfsError::AttrNotFound {
        attr: types::DATA,
        wanted: "$Bitmap $DATA",
        record: MFT_BITMAP,
    })?;
    let blob = vol.read_attr_data_all(&attr)?;
    let byte = (lcn / 8) as usize;
    let bit = (lcn % 8) as u8;
    if byte >= blob.len() {
        return Ok(None);
    }
    let old = blob[byte];
    if old & (1 << bit) != 0 {
        return Ok(None);
    }
    let new = old | (1 << bit);
    let disk_off = attr_byte_disk_offset(vol, &attr, byte as u64)?;
    Ok(Some((disk_off, old, new)))
}

pub fn find_i30_bitmap<'a>(records: &'a [MftRecord]) -> Option<Attribute<'a>> {
    for rec in records {
        if let Ok(attrs) = rec.find_attrs(types::BITMAP) {
            for a in attrs {
                if a.name == "$I30" {
                    return Some(a);
                }
            }
        }
    }
    None
}

/// First clear bit in an `$I30` bitmap. `None` if every bit in range is set.
pub fn find_free_index_vcn(bitmap: &[u8], max_vcn: u64) -> Option<(u64, usize, u8)> {
    let limit = max_vcn.min((bitmap.len() as u64) * 8);
    for vcn in 0..limit {
        let byte = (vcn / 8) as usize;
        let bit = (vcn % 8) as u8;
        if bitmap[byte] & (1 << bit) == 0 {
            return Some((vcn, byte, bit));
        }
    }
    None
}

pub fn read_i30_bitmap(vol: &NtfsVolume, records: &[MftRecord]) -> Result<Option<Vec<u8>>> {
    let Some(attr) = find_i30_bitmap(records) else {
        return Ok(None);
    };
    Ok(Some(vol.read_attr_data_all(&attr)?))
}

pub fn i30_bitmap_byte_disk_offset(
    vol: &NtfsVolume,
    records: &[MftRecord],
    byte_i: usize,
) -> Result<Option<u64>> {
    let Some(attr) = find_i30_bitmap(records) else {
        return Ok(None);
    };
    match &attr.data {
        AttrData::Resident(_) => {
            let content_ofs = u16::from_le_bytes(
                attr.record.raw[attr.offset + 20..attr.offset + 22]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let rec_off = vol.record_offset(attr.record.number)?;
            Ok(Some(
                rec_off + (attr.offset + content_ofs + byte_i) as u64,
            ))
        }
        AttrData::NonResident { .. } => {
            Ok(Some(attr_byte_disk_offset(vol, &attr, byte_i as u64)?))
        }
    }
}

pub fn clusters_per_index_block(vol: &NtfsVolume, block_size: usize) -> u64 {
    let c = vol.bytes_per_cluster() as usize;
    block_size.div_ceil(c).max(1) as u64
}

pub fn index_block_disk_offset(
    vol: &NtfsVolume,
    alloc: &Attribute<'_>,
    vcn: u64,
    block_size: usize,
) -> Result<u64> {
    let AttrData::NonResident { runlist, .. } = &alloc.data else {
        return Err(NtfsError::Parse("$INDEX_ALLOCATION is resident".into()));
    };
    let cluster = vol.bytes_per_cluster();
    let clusters = clusters_per_index_block(vol, block_size);
    let start_vcn = vcn * clusters;
    let (lcn, run_off) = runlist::vcn_to_lcn(runlist, start_vcn).ok_or(NtfsError::Parse(
        format!("index VCN {vcn} not in $INDEX_ALLOCATION"),
    ))?;
    let lcn = lcn.ok_or(NtfsError::Parse(format!("index VCN {vcn} is sparse")))?;
    Ok(lcn * cluster + run_off * cluster)
}

/// Plan for growing a directory's `$I30` bitmap so a new index VCN bit fits.
#[derive(Debug)]
pub struct PlannedI30BitmapGrow {
    /// Absolute disk writes for bitmap content (`offset`, old bytes, new bytes).
    pub content_writes: Vec<(u64, Vec<u8>, Vec<u8>)>,
    /// Volume `$Bitmap` bits set for newly allocated bitmap clusters.
    pub volume_bitmap_writes: Vec<(u64, u8, u8)>,
    /// Non-resident `$I30` bitmap: new runlist to patch into the attribute.
    pub bitmap_runs: Option<Vec<Run>>,
    pub bitmap_record_number: u64,
    pub bitmap_attr_offset: usize,
    /// Resident grow: full new bitmap content (caller patches the MFT record).
    pub resident_new_content: Option<Vec<u8>>,
}

#[derive(Debug)]
pub struct PlannedIndexBlockAlloc {
    pub new_vcn: u64,
    #[allow(dead_code)] // filled by planner; apply path uses disk_offset
    pub first_lcn: u64,
    #[allow(dead_code)] // filled by planner; apply path uses disk_offset
    pub clusters: u64,
    pub disk_offset: u64,
    pub volume_bitmap_writes: Vec<(u64, u8, u8)>,
    pub i30_bitmap_write: Option<(u64, u8, u8)>,
    /// New runlist when allocation was extended; `None` if VCN already mapped.
    pub extended_runs: Option<Vec<Run>>,
    /// When the `$I30` bitmap itself must grow to hold the new VCN bit.
    pub i30_bitmap_grow: Option<PlannedI30BitmapGrow>,
}

/// Grow `$I30` bitmap so bit `new_vcn` exists, with that bit set.
///
/// Resident: expands content inside the attribute / record free space when
/// possible. Non-resident: allocates a new cluster and extends the runlist.
fn plan_grow_i30_bitmap(
    vol: &NtfsVolume,
    records: &[MftRecord],
    new_vcn: u64,
    avoid: &mut Vec<u64>,
) -> Result<Option<PlannedI30BitmapGrow>> {
    let Some(attr) = find_i30_bitmap(records) else {
        return Ok(None);
    };
    let old = vol.read_attr_data_all(&attr)?;
    let byte_i = (new_vcn / 8) as usize;
    let bit = (new_vcn % 8) as u8;
    let needed_len = byte_i + 1;
    if needed_len <= old.len() {
        // Should have been handled by the non-grow path.
        return Ok(None);
    }
    let mut new_content = vec![0u8; needed_len];
    new_content[..old.len()].copy_from_slice(&old);
    new_content[byte_i] |= 1 << bit;

    match &attr.data {
        AttrData::Resident(_) => {
            let content_ofs = u16::from_le_bytes(
                attr.record.raw[attr.offset + 20..attr.offset + 22]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let attr_len = u32::from_le_bytes(
                attr.record.raw[attr.offset + 4..attr.offset + 8]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let room_in_attr = attr_len.saturating_sub(content_ofs);
            if needed_len <= room_in_attr {
                // Content grows inside existing attribute padding.
                let rec_off = vol.record_offset(attr.record.number)?;
                let disk = rec_off + (attr.offset + content_ofs) as u64;
                let mut old_bytes = vec![0u8; needed_len];
                old_bytes[..old.len()].copy_from_slice(&old);
                return Ok(Some(PlannedI30BitmapGrow {
                    content_writes: vec![(disk, old_bytes, new_content.clone())],
                    volume_bitmap_writes: vec![],
                    bitmap_runs: None,
                    bitmap_record_number: attr.record.number,
                    bitmap_attr_offset: attr.offset,
                    resident_new_content: Some(new_content),
                }));
            }
            // Try expanding the attribute into free space before the end marker
            // when this attribute is last (common for small directories).
            let new_attr_len = (content_ofs + needed_len + 7) & !7;
            let next = attr.offset + attr_len;
            if next + 4 > attr.record.raw.len() {
                return Ok(None);
            }
            let next_type = u32::from_le_bytes(
                attr.record.raw[next..next + 4].try_into().unwrap(),
            );
            if next_type != 0xFFFF_FFFF {
                return Ok(None); // not last attribute — decline
            }
            let end_needed = attr.offset + new_attr_len + 4; // + end marker
            if end_needed > attr.record.raw.len() {
                return Ok(None);
            }
            // Caller rewrites the whole attribute via resident_new_content +
            // attr length patch; no separate content_writes (record USA).
            Ok(Some(PlannedI30BitmapGrow {
                content_writes: vec![],
                volume_bitmap_writes: vec![],
                bitmap_runs: None,
                bitmap_record_number: attr.record.number,
                bitmap_attr_offset: attr.offset,
                resident_new_content: Some(new_content),
            }))
        }
        AttrData::NonResident { runlist, .. } => {
            let cluster = vol.bytes_per_cluster() as usize;
            let old_alloc_clusters = runlist::total_vcn_length(runlist);
            let new_clusters = needed_len.div_ceil(cluster) as u64;
            let mut volume_bitmap_writes = Vec::new();
            let mut runs = runlist.clone();
            let mut content_writes = Vec::new();

            if new_clusters > old_alloc_clusters {
                for _ in 0..(new_clusters - old_alloc_clusters) {
                    let Some(lcn) = find_free_cluster(vol, avoid)? else {
                        return Ok(None);
                    };
                    avoid.push(lcn);
                    if let Some(w) = plan_set_volume_bitmap_bit(vol, lcn)? {
                        volume_bitmap_writes.push(w);
                    }
                    runlist::append_run(&mut runs, lcn, 1);
                    // New cluster starts zeroed on disk; write zeros for safety.
                    let disk = lcn * vol.bytes_per_cluster();
                    content_writes.push((disk, vec![0u8; cluster], vec![0u8; cluster]));
                }
            }

            // Overlay the grown bitmap onto the attribute's address space.
            // Write only the tail that changed (from old.len() onward), plus
            // the byte that receives the new VCN bit when it falls in old range
            // (it doesn't — byte_i >= old.len()).
            for bi in old.len()..needed_len {
                let disk = attr_byte_disk_offset(vol, &attr, bi as u64).or_else(|_| {
                    // Byte falls in the newly appended region: map via new runs.
                    let vcn = (bi as u64) / vol.bytes_per_cluster();
                    let within = (bi as u64) % vol.bytes_per_cluster();
                    let (lcn, run_off) = runlist::vcn_to_lcn(&runs, vcn).ok_or(
                        NtfsError::Parse("grown bitmap byte outside new runlist".into()),
                    )?;
                    let lcn = lcn.ok_or(NtfsError::Parse(
                        "grown bitmap byte in sparse region".into(),
                    ))?;
                    Ok(lcn * vol.bytes_per_cluster() + run_off * vol.bytes_per_cluster() + within)
                })?;
                // If we already planned a whole-cluster zero write, patch that
                // buffer instead of adding a conflicting single-byte write.
                let mut merged = false;
                for (off, _old, new) in &mut content_writes {
                    if disk >= *off && disk < *off + new.len() as u64 {
                        new[(disk - *off) as usize] = new_content[bi];
                        merged = true;
                        break;
                    }
                }
                if !merged {
                    content_writes.push((disk, vec![0u8], vec![new_content[bi]]));
                }
            }

            Ok(Some(PlannedI30BitmapGrow {
                content_writes,
                volume_bitmap_writes,
                bitmap_runs: Some(runs),
                bitmap_record_number: attr.record.number,
                bitmap_attr_offset: attr.offset,
                resident_new_content: None,
            }))
        }
    }
}

/// Allocate one new index-block VCN for a large directory.
///
/// Prefers a clear bit inside the already-mapped VCN range. Otherwise extends
/// the allocation by `clusters_per_index_block` free volume clusters. When the
/// next VCN bit falls past the end of `$I30` bitmap, plans a bitmap grow.
pub fn plan_new_index_block(
    vol: &NtfsVolume,
    records: &[MftRecord],
    alloc: &Attribute<'_>,
    block_size: usize,
) -> Result<Option<PlannedIndexBlockAlloc>> {
    let AttrData::NonResident { runlist, .. } = &alloc.data else {
        return Ok(None);
    };
    let clusters = clusters_per_index_block(vol, block_size);
    let bitmap = match read_i30_bitmap(vol, records)? {
        Some(b) => b,
        None => return Ok(None),
    };
    let covered_vcns = runlist::total_vcn_length(runlist) / clusters.max(1);
    if covered_vcns == 0 {
        return Ok(None);
    }

    // Prefer a hole inside the mapped range.
    if let Some((new_vcn, byte_i, bit)) = find_free_index_vcn(&bitmap, covered_vcns) {
        let disk_offset = index_block_disk_offset(vol, alloc, new_vcn, block_size)?;
        let first_lcn = disk_offset / vol.bytes_per_cluster();
        let old_b = bitmap[byte_i];
        let new_b = old_b | (1 << bit);
        let i30_bitmap_write =
            i30_bitmap_byte_disk_offset(vol, records, byte_i)?.map(|off| (off, old_b, new_b));
        return Ok(Some(PlannedIndexBlockAlloc {
            new_vcn,
            first_lcn,
            clusters,
            disk_offset,
            volume_bitmap_writes: vec![],
            i30_bitmap_write,
            extended_runs: None,
            i30_bitmap_grow: None,
        }));
    }

    // Extend allocation: next VCN is covered_vcns.
    let new_vcn = covered_vcns;
    let byte_i = (new_vcn / 8) as usize;
    let bit = (new_vcn % 8) as u8;

    let mut avoid = Vec::new();
    let mut volume_bitmap_writes = Vec::new();
    let mut runs = runlist.clone();
    let mut first_lcn = None;
    for _ in 0..clusters {
        let Some(lcn) = find_free_cluster(vol, &avoid)? else {
            return Ok(None);
        };
        avoid.push(lcn);
        if let Some(w) = plan_set_volume_bitmap_bit(vol, lcn)? {
            volume_bitmap_writes.push(w);
        }
        if first_lcn.is_none() {
            first_lcn = Some(lcn);
        }
        runlist::append_run(&mut runs, lcn, 1);
    }
    let first_lcn = first_lcn.unwrap();

    let (i30_bitmap_write, i30_bitmap_grow) = if byte_i < bitmap.len() {
        if bitmap[byte_i] & (1 << bit) != 0 {
            return Ok(None);
        }
        let old_b = bitmap[byte_i];
        let new_b = old_b | (1 << bit);
        let w = i30_bitmap_byte_disk_offset(vol, records, byte_i)?.map(|off| (off, old_b, new_b));
        (w, None)
    } else {
        // Grow `$I30` bitmap so the new VCN bit exists (volume bits stay in grow).
        match plan_grow_i30_bitmap(vol, records, new_vcn, &mut avoid)? {
            Some(grow) => (None, Some(grow)),
            None => return Ok(None),
        }
    };

    Ok(Some(PlannedIndexBlockAlloc {
        new_vcn,
        first_lcn,
        clusters,
        disk_offset: first_lcn * vol.bytes_per_cluster(),
        volume_bitmap_writes,
        i30_bitmap_write,
        extended_runs: Some(runs),
        i30_bitmap_grow,
    }))
}

/// Find a free MFT record (`>= 16`) and plan setting its `$MFT/$BITMAP` bit.
/// Returns `(record_number, bitmap_disk_offset, old_byte, new_byte)`.
pub fn plan_allocate_mft_record(vol: &NtfsVolume) -> Result<Option<(u64, u64, u8, u8)>> {
    let mft_rec = vol.read_record(0)?;
    let bitmap_attr = match mft_rec
        .find_attrs(types::BITMAP)?
        .into_iter()
        .find(|a| a.name.is_empty())
    {
        Some(a) => a,
        None => return Ok(None),
    };
    let bitmap = vol.read_attr_data_all(&bitmap_attr)?;
    let total = vol.mft_record_count();
    let mut free_record = None;
    let mut byte_i = 0usize;
    let mut bit = 0u8;
    'search: for bi in 0..bitmap.len() {
        for b in 0..8u8 {
            let rec_num = bi as u64 * 8 + b as u64;
            if rec_num < 16 || rec_num >= total {
                continue;
            }
            if bitmap[bi] & (1 << b) == 0 {
                free_record = Some(rec_num);
                byte_i = bi;
                bit = b;
                break 'search;
            }
        }
    }
    let Some(rec_num) = free_record else {
        return Ok(None);
    };
    let old = bitmap[byte_i];
    let new = old | (1 << bit);
    let bmp_abs = match &bitmap_attr.data {
        AttrData::Resident(_) => {
            let content_ofs = u16::from_le_bytes(
                mft_rec.raw[bitmap_attr.offset + 20..bitmap_attr.offset + 22]
                    .try_into()
                    .unwrap(),
            ) as usize;
            vol.record_offset(0)? + (bitmap_attr.offset + content_ofs) as u64 + byte_i as u64
        }
        AttrData::NonResident { .. } => {
            attr_byte_disk_offset(vol, &bitmap_attr, byte_i as u64)?
        }
    };
    Ok(Some((rec_num, bmp_abs, old, new)))
}

/// Patch a resident `$I30` bitmap attribute in an MFT record buffer to hold
/// `new_content`, growing the attribute length when it is the last attribute
/// before the end marker. Also updates the record's used size.
pub fn patch_resident_i30_bitmap(
    record_raw: &mut [u8],
    attr_offset: usize,
    new_content: &[u8],
) -> Result<()> {
    if attr_offset + 22 > record_raw.len() || record_raw[attr_offset + 8] != 0 {
        return Err(NtfsError::Parse("not a resident $I30 bitmap".into()));
    }
    let content_ofs = u16::from_le_bytes(
        record_raw[attr_offset + 20..attr_offset + 22]
            .try_into()
            .unwrap(),
    ) as usize;
    let old_attr_len = u32::from_le_bytes(
        record_raw[attr_offset + 4..attr_offset + 8]
            .try_into()
            .unwrap(),
    ) as usize;
    let new_attr_len = (content_ofs + new_content.len() + 7) & !7;
    if new_attr_len > old_attr_len {
        let next = attr_offset + old_attr_len;
        if next + 4 > record_raw.len() {
            return Err(NtfsError::Parse("resident bitmap grow: no end marker room".into()));
        }
        let next_type =
            u32::from_le_bytes(record_raw[next..next + 4].try_into().unwrap());
        if next_type != 0xFFFF_FFFF {
            return Err(NtfsError::Parse(
                "resident bitmap grow: attribute is not last".into(),
            ));
        }
        if attr_offset + new_attr_len + 4 > record_raw.len() {
            return Err(NtfsError::Parse(
                "resident bitmap grow: overflows MFT record".into(),
            ));
        }
        // Shift end marker out; clear newly claimed attribute bytes first.
        for b in &mut record_raw[attr_offset + old_attr_len..attr_offset + new_attr_len] {
            *b = 0;
        }
        record_raw[attr_offset + new_attr_len..attr_offset + new_attr_len + 4]
            .copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        record_raw[attr_offset + 4..attr_offset + 8]
            .copy_from_slice(&(new_attr_len as u32).to_le_bytes());
        let used = attr_offset + new_attr_len + 4;
        record_raw[24..28].copy_from_slice(&(((used + 7) & !7) as u32).to_le_bytes());
    } else if content_ofs + new_content.len() > old_attr_len {
        return Err(NtfsError::Parse(
            "resident bitmap grow: content exceeds attribute".into(),
        ));
    }
    record_raw[attr_offset + 16..attr_offset + 20]
        .copy_from_slice(&(new_content.len() as u32).to_le_bytes());
    if attr_offset + content_ofs + new_content.len() > record_raw.len() {
        return Err(NtfsError::Parse(
            "resident bitmap grow: content write overflows record".into(),
        ));
    }
    record_raw[attr_offset + content_ofs..attr_offset + content_ofs + new_content.len()]
        .copy_from_slice(new_content);
    Ok(())
}

/// Patch a non-resident attribute's runlist in an MFT record buffer if the
/// encoded form fits in the existing attribute length. Also updates
/// allocated/data/initialized sizes to `total_vcn * cluster`.
pub fn patch_nonresident_runlist(
    record_raw: &mut [u8],
    attr_offset: usize,
    new_runs: &[Run],
    cluster_size: u64,
) -> Result<()> {
    if attr_offset + 0x40 > record_raw.len() || record_raw[attr_offset + 8] == 0 {
        return Err(NtfsError::Parse("not a non-resident attribute".into()));
    }
    let attr_len =
        u32::from_le_bytes(record_raw[attr_offset + 4..attr_offset + 8].try_into().unwrap())
            as usize;
    let rl_ofs =
        u16::from_le_bytes(record_raw[attr_offset + 0x20..attr_offset + 0x22].try_into().unwrap())
            as usize;
    if rl_ofs < 0x40 || rl_ofs >= attr_len {
        return Err(NtfsError::Parse("bad runlist offset".into()));
    }
    let encoded = runlist::encode(new_runs)?;
    let room = attr_len - rl_ofs;
    if encoded.len() > room {
        return Err(NtfsError::Parse(format!(
            "encoded runlist ({} bytes) does not fit in attribute room ({room})",
            encoded.len()
        )));
    }
    let start = attr_offset + rl_ofs;
    record_raw[start..start + encoded.len()].copy_from_slice(&encoded);
    // Zero any leftover previous runlist bytes.
    for b in &mut record_raw[start + encoded.len()..attr_offset + attr_len] {
        *b = 0;
    }
    let total_bytes = runlist::total_vcn_length(new_runs) * cluster_size;
    let last_vcn = runlist::total_vcn_length(new_runs).saturating_sub(1);
    record_raw[attr_offset + 0x18..attr_offset + 0x20]
        .copy_from_slice(&last_vcn.to_le_bytes());
    record_raw[attr_offset + 0x28..attr_offset + 0x30]
        .copy_from_slice(&total_bytes.to_le_bytes()); // allocated
    record_raw[attr_offset + 0x30..attr_offset + 0x38]
        .copy_from_slice(&total_bytes.to_le_bytes()); // data size
    record_raw[attr_offset + 0x38..attr_offset + 0x40]
        .copy_from_slice(&total_bytes.to_le_bytes()); // initialized
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_vcn_finds_clear_bit() {
        let bm = vec![0b0000_0101u8];
        assert_eq!(find_free_index_vcn(&bm, 8), Some((1, 0, 1)));
    }

    #[test]
    fn free_vcn_none_when_full() {
        let bm = vec![0xFFu8];
        assert_eq!(find_free_index_vcn(&bm, 8), None);
    }

    #[test]
    fn resident_bitmap_patch_grows_last_attr() {
        // Minimal fake MFT record: USA + one resident $BITMAP "$I30" + end.
        let mut rec = vec![0u8; 256];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&0x30u16.to_le_bytes()); // usa_ofs
        rec[6..8].copy_from_slice(&2u16.to_le_bytes());
        rec[20..22].copy_from_slice(&0x38u16.to_le_bytes()); // first attr
        let attr_off = 0x38usize;
        // Resident attr: type BITMAP, len 0x28, name "I30", content 1 byte at +0x20.
        rec[attr_off..attr_off + 4].copy_from_slice(&0xB0u32.to_le_bytes());
        rec[attr_off + 4..attr_off + 8].copy_from_slice(&0x28u32.to_le_bytes());
        rec[attr_off + 8] = 0;
        rec[attr_off + 9] = 3; // name len
        rec[attr_off + 10..attr_off + 12].copy_from_slice(&0x18u16.to_le_bytes());
        rec[attr_off + 16..attr_off + 20].copy_from_slice(&1u32.to_le_bytes());
        rec[attr_off + 20..attr_off + 22].copy_from_slice(&0x20u16.to_le_bytes());
        // name I30 at +0x18
        for (i, u) in [b'I' as u16, b'3' as u16, b'0' as u16].iter().enumerate() {
            rec[attr_off + 0x18 + i * 2..attr_off + 0x1A + i * 2]
                .copy_from_slice(&u.to_le_bytes());
        }
        rec[attr_off + 0x20] = 0x01; // bit 0 set
        rec[attr_off + 0x28..attr_off + 0x2C].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        let new_content = vec![0x01u8, 0x01u8]; // grow to 2 bytes
        patch_resident_i30_bitmap(&mut rec, attr_off, &new_content).unwrap();
        let new_len = u32::from_le_bytes(rec[attr_off + 4..attr_off + 8].try_into().unwrap());
        assert!(new_len >= 0x28);
        let clen = u32::from_le_bytes(rec[attr_off + 16..attr_off + 20].try_into().unwrap());
        assert_eq!(clen, 2);
        let coff = u16::from_le_bytes(rec[attr_off + 20..attr_off + 22].try_into().unwrap()) as usize;
        assert_eq!(&rec[attr_off + coff..attr_off + coff + 2], &[0x01, 0x01]);
    }
}
