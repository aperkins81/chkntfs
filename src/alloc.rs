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
    ((block_size + c - 1) / c).max(1) as u64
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

#[derive(Debug)]
pub struct PlannedIndexBlockAlloc {
    pub new_vcn: u64,
    #[allow(dead_code)] // useful when debugging allocation plans
    pub first_lcn: u64,
    #[allow(dead_code)] // useful when debugging allocation plans
    pub clusters: u64,
    pub disk_offset: u64,
    pub volume_bitmap_writes: Vec<(u64, u8, u8)>,
    pub i30_bitmap_write: Option<(u64, u8, u8)>,
    /// New runlist when allocation was extended; `None` if VCN already mapped.
    pub extended_runs: Option<Vec<Run>>,
}

/// Allocate one new index-block VCN for a large directory.
///
/// Prefers a clear bit inside the already-mapped VCN range. Otherwise extends
/// the allocation by `clusters_per_index_block` free volume clusters when the
/// next VCN index bit is free inside the existing `$I30` bitmap (no bitmap grow).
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
        }));
    }

    // Extend: need next VCN bit free in bitmap (bit must exist in current bytes).
    let new_vcn = covered_vcns;
    let byte_i = (new_vcn / 8) as usize;
    let bit = (new_vcn % 8) as u8;
    if byte_i >= bitmap.len() {
        return Ok(None); // would grow $I30 bitmap
    }
    if bitmap[byte_i] & (1 << bit) != 0 {
        return Ok(None);
    }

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
    let old_b = bitmap[byte_i];
    let new_b = old_b | (1 << bit);
    let i30_bitmap_write =
        i30_bitmap_byte_disk_offset(vol, records, byte_i)?.map(|off| (off, old_b, new_b));

    Ok(Some(PlannedIndexBlockAlloc {
        new_vcn,
        first_lcn,
        clusters,
        disk_offset: first_lcn * vol.bytes_per_cluster(),
        volume_bitmap_writes,
        i30_bitmap_write,
        extended_runs: Some(runs),
    }))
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
}
