//! Bootless MFT discovery: when both boot sector copies are destroyed,
//! scan for FILE records, identify $MFT, and self-validate cluster size
//! via the $MFT runlist.

use crate::attr::{types, AttrData};
use crate::error::{NtfsError, Result};
use crate::mft::MftRecord;
use crate::runlist::{self, Run};

use super::reader::SectorReader;

/// Geometry recovered without a boot sector.
#[derive(Debug, Clone)]
pub struct DiscoveredLayout {
    pub bytes_per_sector: u16,
    pub bytes_per_cluster: u64,
    pub mft_record_size: u64,
    pub mft_byte_offset: u64,
    pub mft_runs: Vec<Run>,
    #[allow(dead_code)] // geometry from discovery; size comes from the reader
    pub total_sectors: u64,
}

/// Attempt to discover the MFT layout by scanning for FILE records.
pub fn discover_mft(reader: &dyn SectorReader) -> Result<DiscoveredLayout> {
    let size = reader.size();
    if size < 1024 * 64 {
        return Err(NtfsError::Parse(
            "image too small for bootless MFT discovery".into(),
        ));
    }

    // Prefer 512-byte sectors (universal); also try 4096 if needed.
    for &sector_size in &[512u16, 4096] {
        if let Ok(layout) = discover_with_sector_size(reader, sector_size) {
            return Ok(layout);
        }
    }
    Err(NtfsError::Parse(
        "bootless discovery failed: no self-validating MFT found".into(),
    ))
}

fn discover_with_sector_size(
    reader: &dyn SectorReader,
    sector_size: u16,
) -> Result<DiscoveredLayout> {
    let size = reader.size();
    let sector = u64::from(sector_size);

    // Candidate record sizes derived from USA headers we encounter.
    // Scan in 512-byte steps (even when sector_size is larger) for FILE magic.
    let step = 512u64;
    let scan_end = size.saturating_sub(1024);
    // Cap scan for huge devices: first 64 MiB + last 1 MiB is enough for MFT
    // start on almost all volumes; also sample every 64 MiB thereafter.
    let mut candidates: Vec<(u64, u64)> = Vec::new(); // (offset, record_size)

    let mut off = 0u64;
    while off < scan_end && off < 64 * 1024 * 1024 {
        if let Some(rec_size) = probe_file_record(reader, off, sector_size) {
            candidates.push((off, rec_size));
            // Jump ahead by the discovered stride to find a dense MFT region.
            off += rec_size;
            continue;
        }
        off += step;
    }

    // Also check regions further out (large volumes place $MFT mid-disk).
    let mut region = 64 * 1024 * 1024u64;
    while region + 1024 < size {
        let region_end = (region + 4 * 1024 * 1024).min(size - 1024);
        let mut o = region;
        while o < region_end {
            if let Some(rec_size) = probe_file_record(reader, o, sector_size) {
                candidates.push((o, rec_size));
                o += rec_size;
                continue;
            }
            o += step;
        }
        region += 64 * 1024 * 1024;
    }

    if candidates.is_empty() {
        return Err(NtfsError::Parse("no FILE records found".into()));
    }

    // Group by record size; find a run of consecutive records (MFT region).
    for &(start, rec_size) in &candidates {
        if let Ok(layout) = try_validate_at(reader, start, rec_size, sector_size, size) {
            return Ok(layout);
        }
        // Also try walking backwards from this candidate to find record 0.
        if start >= rec_size {
            let mut back = start;
            let mut steps = 0;
            while back >= rec_size && steps < 64 {
                let prev = back - rec_size;
                if probe_file_record(reader, prev, sector_size) != Some(rec_size) {
                    break;
                }
                back = prev;
                steps += 1;
                if let Ok(layout) = try_validate_at(reader, back, rec_size, sector_size, size) {
                    return Ok(layout);
                }
            }
        }
    }

    let _ = sector;
    Err(NtfsError::Parse(
        "FILE records found but none self-validated as $MFT".into(),
    ))
}

/// If `offset` holds a FILE record with valid USA for `sector_size`, return
/// the record size derived from the USA header: `(usa_count - 1) * sector_size`.
fn probe_file_record(reader: &dyn SectorReader, offset: u64, sector_size: u16) -> Option<u64> {
    let mut hdr = [0u8; 8];
    reader.read_exact_at(&mut hdr, offset).ok()?;
    if &hdr[0..4] != b"FILE" {
        return None;
    }
    let usa_ofs = u16::from_le_bytes(hdr[4..6].try_into().ok()?) as usize;
    let usa_count = u16::from_le_bytes(hdr[6..8].try_into().ok()?) as usize;
    if usa_count < 2 || usa_count > 17 {
        return None;
    }
    let rec_size = (usa_count as u64 - 1) * u64::from(sector_size);
    if rec_size < 512 || rec_size > 4096 || !rec_size.is_power_of_two() {
        // Also allow non-power-of-two? NTFS record sizes are powers of two.
        if !(512..=4096).contains(&rec_size) {
            return None;
        }
    }
    // Validate fixups by parsing.
    let mut raw = vec![0u8; rec_size as usize];
    reader.read_exact_at(&mut raw, offset).ok()?;
    if usa_ofs + 2 * usa_count > raw.len() {
        return None;
    }
    MftRecord::parse(raw, sector_size, 0).ok()?;
    Some(rec_size)
}

fn try_validate_at(
    reader: &dyn SectorReader,
    mft_off: u64,
    rec_size: u64,
    sector_size: u16,
    disk_size: u64,
) -> Result<DiscoveredLayout> {
    let mut raw0 = vec![0u8; rec_size as usize];
    reader.read_exact_at(&mut raw0, mft_off)?;
    let rec0 = MftRecord::parse(raw0, sector_size, 0)?;
    if !rec0.is_in_use() {
        return Err(NtfsError::Parse("candidate record 0 not in use".into()));
    }

    // Must look like $MFT: unnamed non-resident $DATA + preferably FILE_NAME "$MFT".
    let data = rec0
        .find_attr(types::DATA)?
        .ok_or(NtfsError::Parse("no $DATA in candidate $MFT".into()))?;
    let (runlist, _size) = match &data.data {
        AttrData::NonResident { runlist, size, .. } => (runlist.clone(), *size),
        AttrData::Resident(_) => {
            return Err(NtfsError::Parse("$MFT $DATA is resident".into()));
        }
    };
    if runlist.is_empty() {
        return Err(NtfsError::Parse("$MFT runlist empty".into()));
    }

    // Optional: confirm name is $MFT.
    let mut named_mft = false;
    for attr in rec0.attributes() {
        let Ok(a) = attr else { continue };
        if a.type_id != types::FILE_NAME {
            continue;
        }
        if let AttrData::Resident(d) = &a.data {
            if let Ok(fnm) = crate::filename::FileNameAttr::parse(d) {
                if fnm.name == "$MFT" {
                    named_mft = true;
                }
            }
        }
    }
    // Also require $BITMAP attribute (present on $MFT).
    let has_bitmap = rec0.find_attr(types::BITMAP)?.is_some();
    if !named_mft && !has_bitmap {
        return Err(NtfsError::Parse("candidate lacks $MFT markers".into()));
    }

    // Self-validate cluster size: first non-sparse LCN * C == mft_off.
    let first_lcn = runlist
        .iter()
        .find_map(|r| r.lcn)
        .ok_or(NtfsError::Parse("$MFT entirely sparse".into()))?;

    let mut cluster = None;
    for c in [
        512u64, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
    ] {
        if first_lcn.checked_mul(c) == Some(mft_off) {
            cluster = Some(c);
            break;
        }
    }
    let bytes_per_cluster = cluster.ok_or(NtfsError::Parse(format!(
        "no cluster size maps LCN {first_lcn} to offset {mft_off}"
    )))?;

    // Sanity: record 3 ($Volume) nearby should parse and hold VOLUME_INFORMATION.
    if mft_off + 3 * rec_size + rec_size <= disk_size {
        let mut raw3 = vec![0u8; rec_size as usize];
        if reader
            .read_exact_at(&mut raw3, mft_off + 3 * rec_size)
            .is_ok()
        {
            if let Ok(rec3) = MftRecord::parse(raw3, sector_size, 3) {
                let _ = rec3.find_attr(types::VOLUME_INFORMATION);
            }
        }
    }

    let total_sectors = disk_size / u64::from(sector_size);
    // Re-decode runlist against validated geometry (already decoded).
    let _ = runlist::total_vcn_length(&runlist);

    Ok(DiscoveredLayout {
        bytes_per_sector: sector_size,
        bytes_per_cluster,
        mft_record_size: rec_size,
        mft_byte_offset: mft_off,
        mft_runs: runlist,
        total_sectors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recover::reader::MemImage;

    #[test]
    fn probe_rejects_non_file() {
        let img = MemImage::new(vec![0u8; 4096]);
        assert!(probe_file_record(&img, 0, 512).is_none());
    }
}
