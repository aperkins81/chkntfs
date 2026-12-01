//! `$ATTRIBUTE_LIST` (0x20) entry encoding and MFT-record spill planning.
//!
//! `ATTR_LIST_ENTRY` layout (ntfs-3g `layout.h`):
//! ```text
//!  0  type (4)
//!  4  length (2) — 8-byte-aligned size of this entry
//!  6  name_length (1) — Unicode chars
//!  7  name_offset (1) — usually 26
//!  8  lowest_vcn (8)
//! 16  mft_reference (8)
//! 24  instance (2) — attribute id when lowest_vcn == 0
//! 26  name (name_length * 2)
//! ```
//! The list never contains an entry for `$ATTRIBUTE_LIST` itself.

use crate::alloc;
use crate::attr::types;
use crate::error::{NtfsError, Result};
use crate::volume::NtfsVolume;

/// One `$ATTRIBUTE_LIST` entry (decoded / to-encode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrListEntry {
    pub type_id: u32,
    pub name: String,
    pub lowest_vcn: i64,
    pub mft_ref: u64,
    pub instance: u16,
}

impl AttrListEntry {
    pub fn encode(&self) -> Vec<u8> {
        let name_units: Vec<u16> = self.name.encode_utf16().collect();
        let name_ofs = 26usize;
        let raw_len = name_ofs + name_units.len() * 2;
        let len = (raw_len + 7) & !7;
        let mut buf = vec![0u8; len];
        buf[0..4].copy_from_slice(&self.type_id.to_le_bytes());
        buf[4..6].copy_from_slice(&(len as u16).to_le_bytes());
        buf[6] = name_units.len() as u8;
        buf[7] = name_ofs as u8;
        buf[8..16].copy_from_slice(&(self.lowest_vcn as u64).to_le_bytes());
        buf[16..24].copy_from_slice(&self.mft_ref.to_le_bytes());
        buf[24..26].copy_from_slice(&self.instance.to_le_bytes());
        for (i, u) in name_units.iter().enumerate() {
            buf[name_ofs + i * 2..name_ofs + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        buf
    }
}

/// Decode a contiguous `$ATTRIBUTE_LIST` value into entries.
pub fn decode_entries(blob: &[u8]) -> Result<Vec<AttrListEntry>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 26 <= blob.len() {
        let len = u16::from_le_bytes(blob[pos + 4..pos + 6].try_into().unwrap()) as usize;
        if len < 26 || pos + len > blob.len() {
            return Err(NtfsError::Parse(format!(
                "ATTRIBUTE_LIST entry at {pos:#x} has bad length {len}"
            )));
        }
        let type_id = u32::from_le_bytes(blob[pos..pos + 4].try_into().unwrap());
        let name_len = blob[pos + 6] as usize;
        let name_ofs = blob[pos + 7] as usize;
        let lowest_vcn = i64::from_le_bytes(blob[pos + 8..pos + 16].try_into().unwrap());
        let mft_ref = u64::from_le_bytes(blob[pos + 16..pos + 24].try_into().unwrap());
        let instance = u16::from_le_bytes(blob[pos + 24..pos + 26].try_into().unwrap());
        let name = if name_len > 0 {
            let start = pos + name_ofs;
            let end = start + name_len * 2;
            if name_ofs < 26 || end > pos + len {
                return Err(NtfsError::Parse(format!(
                    "ATTRIBUTE_LIST entry at {pos:#x} bad name"
                )));
            }
            let units: Vec<u16> = blob[start..end]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes(c.try_into().unwrap()))
                .collect();
            String::from_utf16(&units).unwrap_or_default()
        } else {
            String::new()
        };
        out.push(AttrListEntry {
            type_id,
            name,
            lowest_vcn,
            mft_ref,
            instance,
        });
        pos += len;
    }
    Ok(out)
}

/// Encode a sorted list of entries into a contiguous `$ATTRIBUTE_LIST` value.
pub fn encode_blob(entries: &[AttrListEntry]) -> Vec<u8> {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| {
        a.type_id
            .cmp(&b.type_id)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.lowest_vcn.cmp(&b.lowest_vcn))
            .then_with(|| a.instance.cmp(&b.instance))
    });
    let mut blob = Vec::new();
    for e in &sorted {
        blob.extend_from_slice(&e.encode());
    }
    blob
}

/// One attribute slice inside an MFT record buffer (header+body).
#[derive(Debug, Clone)]
pub struct RawAttrBytes {
    pub offset: usize,
    pub type_id: u32,
    pub name: String,
    pub id: u16,
    pub bytes: Vec<u8>,
}

/// Walk attributes in a logical (USA-applied) MFT record buffer.
pub fn list_raw_attrs(raw: &[u8]) -> Result<Vec<RawAttrBytes>> {
    if raw.len() < 42 || &raw[0..4] != b"FILE" {
        return Err(NtfsError::Parse("not a FILE record".into()));
    }
    let first = u16::from_le_bytes(raw[20..22].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    let mut p = first;
    while p + 8 <= raw.len() {
        let type_id = u32::from_le_bytes(raw[p..p + 4].try_into().unwrap());
        if type_id == 0xFFFF_FFFF || type_id == 0 {
            break;
        }
        let len = u32::from_le_bytes(raw[p + 4..p + 8].try_into().unwrap()) as usize;
        if len < 16 || p + len > raw.len() {
            return Err(NtfsError::Parse(format!(
                "attribute at {p:#x} bad length {len}"
            )));
        }
        let name_len = raw[p + 9] as usize;
        let name_ofs = u16::from_le_bytes(raw[p + 10..p + 12].try_into().unwrap()) as usize;
        let id = u16::from_le_bytes(raw[p + 14..p + 16].try_into().unwrap());
        let name = if name_len > 0 {
            let start = p + name_ofs;
            let end = start + name_len * 2;
            if name_ofs < 16 || end > p + len {
                return Err(NtfsError::Parse(format!(
                    "attribute at {p:#x} bad name"
                )));
            }
            let units: Vec<u16> = raw[start..end]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes(c.try_into().unwrap()))
                .collect();
            String::from_utf16(&units).unwrap_or_default()
        } else {
            String::new()
        };
        out.push(RawAttrBytes {
            offset: p,
            type_id,
            name,
            id,
            bytes: raw[p..p + len].to_vec(),
        });
        p += len;
    }
    Ok(out)
}

/// Planned `$ATTRIBUTE_LIST` spill: base rewritten with the list; selected
/// attributes relocated into a new extension MFT record.
#[derive(Debug)]
pub struct SpillPlan {
    pub base_raw: Vec<u8>,
    pub extension_raw: Vec<u8>,
    pub extension_number: u64,
    /// Absolute disk offset + old/new byte for `$MFT/$BITMAP`.
    pub mft_bitmap_write: (u64, u8, u8),
}

fn attr_matches(a: &RawAttrBytes, type_id: u32, name: &str) -> bool {
    a.type_id == type_id && a.name == name
}

/// Build an empty in-use extension MFT record pointing at `base_ref`.
pub fn build_extension_header(
    record_size: usize,
    sector_size: usize,
    base_ref: u64,
    sequence: u16,
    is_directory: bool,
) -> Vec<u8> {
    let mut rec = vec![0u8; record_size];
    rec[0..4].copy_from_slice(b"FILE");
    let usa_ofs = 0x30usize;
    let usa_count = record_size / sector_size + 1;
    rec[4..6].copy_from_slice(&(usa_ofs as u16).to_le_bytes());
    rec[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
    rec[16..18].copy_from_slice(&sequence.to_le_bytes());
    rec[18..20].copy_from_slice(&1u16.to_le_bytes()); // link count
    let first = ((usa_ofs + 2 * usa_count) + 7) & !7;
    rec[20..22].copy_from_slice(&(first as u16).to_le_bytes());
    let flags: u16 = if is_directory { 0x0003 } else { 0x0001 };
    rec[22..24].copy_from_slice(&flags.to_le_bytes());
    rec[28..32].copy_from_slice(&(record_size as u32).to_le_bytes());
    rec[32..40].copy_from_slice(&base_ref.to_le_bytes());
    rec[first..first + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    rec[24..28].copy_from_slice(&(((first + 4 + 7) & !7) as u32).to_le_bytes());
    rec[40..42].copy_from_slice(&0u16.to_le_bytes()); // next attr id
    rec
}

fn put_attr_bytes(rec: &mut [u8], off: usize, attr_bytes: &[u8]) -> std::result::Result<usize, ()> {
    if off + attr_bytes.len() > rec.len() {
        return Err(());
    }
    rec[off..off + attr_bytes.len()].copy_from_slice(attr_bytes);
    Ok(off + attr_bytes.len())
}

fn put_resident_attr(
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
    rec[off + 8] = 0;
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

/// Spill attributes matching `move_specs` (type_id, name) from `base_raw` into
/// a newly allocated extension MFT record, inserting a resident `$ATTRIBUTE_LIST`
/// into the base. Returns `None` when no free MFT record exists or the rewrite
/// does not fit.
pub fn plan_spill_to_extension(
    vol: &NtfsVolume,
    base_number: u64,
    base_raw: &[u8],
    move_specs: &[(u32, &str)],
) -> Result<Option<SpillPlan>> {
    if move_specs.is_empty() {
        return Ok(None);
    }
    let attrs = list_raw_attrs(base_raw)?;
    let mut stay = Vec::new();
    let mut move_attrs = Vec::new();
    for a in attrs {
        if a.type_id == types::ATTRIBUTE_LIST {
            // Drop any existing list; we rebuild it.
            continue;
        }
        if move_specs
            .iter()
            .any(|(t, n)| attr_matches(&a, *t, n))
        {
            move_attrs.push(a);
        } else {
            stay.push(a);
        }
    }
    if move_attrs.is_empty() {
        return Ok(None);
    }

    let Some((ext_num, bmp_off, bmp_old, bmp_new)) = alloc::plan_allocate_mft_record(vol)? else {
        return Ok(None);
    };

    let record_size = vol.mft_record_size() as usize;
    let sector_size = vol.boot.bytes_per_sector as usize;
    let base_seq = u16::from_le_bytes(base_raw[16..18].try_into().unwrap());
    let base_ref = base_number | ((base_seq as u64) << 48);
    let is_dir = u16::from_le_bytes(base_raw[22..24].try_into().unwrap()) & 0x0002 != 0;

    // Extension record: header + moved attributes.
    let mut ext = build_extension_header(record_size, sector_size, base_ref, 1, is_dir);
    let mut eoff = u16::from_le_bytes(ext[20..22].try_into().unwrap()) as usize;
    let mut next_id = 0u16;
    for a in &move_attrs {
        // Preserve original attribute instance ids in the extension.
        eoff = match put_attr_bytes(&mut ext, eoff, &a.bytes) {
            Ok(n) => n,
            Err(()) => return Ok(None),
        };
        next_id = next_id.max(a.id.wrapping_add(1));
    }
    if eoff + 4 > ext.len() {
        return Ok(None);
    }
    ext[eoff..eoff + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    ext[24..28].copy_from_slice(&(((eoff + 4 + 7) & !7) as u32).to_le_bytes());
    ext[40..42].copy_from_slice(&next_id.to_le_bytes());

    let ext_ref = ext_num | (1u64 << 48);

    // Build ATTRIBUTE_LIST covering stay (base) + moved (extension).
    let mut entries = Vec::new();
    for a in &stay {
        let lowest = if a.bytes[8] != 0 {
            // non-resident: starting VCN at +0x10
            i64::from_le_bytes(a.bytes[0x10..0x18].try_into().unwrap())
        } else {
            0
        };
        entries.push(AttrListEntry {
            type_id: a.type_id,
            name: a.name.clone(),
            lowest_vcn: lowest,
            mft_ref: base_ref,
            instance: a.id,
        });
    }
    for a in &move_attrs {
        let lowest = if a.bytes[8] != 0 {
            i64::from_le_bytes(a.bytes[0x10..0x18].try_into().unwrap())
        } else {
            0
        };
        entries.push(AttrListEntry {
            type_id: a.type_id,
            name: a.name.clone(),
            lowest_vcn: lowest,
            mft_ref: ext_ref,
            instance: a.id,
        });
    }
    let list_blob = encode_blob(&entries);
    // Sanity: encoded list must round-trip.
    let _ = decode_entries(&list_blob)?;

    // Rebuild base: keep FILE header fields, rewrite attribute stream.
    let mut base = base_raw.to_vec();
    // Clear from first_attr to end.
    let first = u16::from_le_bytes(base[20..22].try_into().unwrap()) as usize;
    for b in &mut base[first..] {
        *b = 0;
    }
    // Choose attribute id for the new ATTRIBUTE_LIST.
    let mut max_id = 0u16;
    for a in &stay {
        max_id = max_id.max(a.id);
    }
    let list_id = max_id.wrapping_add(1);

    // Insert attributes in type order: stay attrs + ATTRIBUTE_LIST, sorted.
    let mut placed: Vec<(u32, Vec<u8>)> = stay
        .iter()
        .map(|a| (a.type_id, a.bytes.clone()))
        .collect();
    // Build ATTRIBUTE_LIST attribute bytes via put into a temp buffer then extract.
    let mut tmp = vec![0u8; record_size];
    let list_end = match put_resident_attr(
        &mut tmp,
        0,
        types::ATTRIBUTE_LIST,
        "",
        list_id,
        &list_blob,
    ) {
        Ok(n) => n,
        Err(()) => return Ok(None),
    };
    placed.push((types::ATTRIBUTE_LIST, tmp[..list_end].to_vec()));
    placed.sort_by_key(|(t, _)| *t);

    let mut boff = first;
    for (_, bytes) in &placed {
        boff = match put_attr_bytes(&mut base, boff, bytes) {
            Ok(n) => n,
            Err(()) => return Ok(None),
        };
    }
    if boff + 4 > base.len() {
        return Ok(None);
    }
    base[boff..boff + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    base[24..28].copy_from_slice(&(((boff + 4 + 7) & !7) as u32).to_le_bytes());
    base[40..42].copy_from_slice(&(list_id.wrapping_add(1)).to_le_bytes());

    Ok(Some(SpillPlan {
        base_raw: base,
        extension_raw: ext,
        extension_number: ext_num,
        mft_bitmap_write: (bmp_off, bmp_old, bmp_new),
    }))
}

/// Grow a resident attribute's content in-place when there is free room in
/// the MFT record (attribute must be last, or content must fit in current len).
pub fn grow_resident_attr_content(
    record_raw: &mut [u8],
    attr_offset: usize,
    new_content: &[u8],
) -> Result<()> {
    if attr_offset + 22 > record_raw.len() || record_raw[attr_offset + 8] != 0 {
        return Err(NtfsError::Parse("not a resident attribute".into()));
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
    // The attribute must lie inside the record before its bounds are trusted.
    if attr_offset + old_attr_len > record_raw.len() {
        return Err(NtfsError::Parse("grow: attribute length exceeds record".into()));
    }
    let new_attr_len = (content_ofs + new_content.len() + 7) & !7;
    if new_attr_len > old_attr_len {
        let next = attr_offset + old_attr_len;
        if next + 4 > record_raw.len() {
            return Err(NtfsError::Parse("grow: no end marker room".into()));
        }
        let next_type = u32::from_le_bytes(record_raw[next..next + 4].try_into().unwrap());
        if next_type != 0xFFFF_FFFF {
            return Err(NtfsError::Parse(
                "grow: attribute is not last in record".into(),
            ));
        }
        if attr_offset + new_attr_len + 4 > record_raw.len() {
            return Err(NtfsError::Parse("grow: overflows MFT record".into()));
        }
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
            "grow: content exceeds attribute length".into(),
        ));
    }
    record_raw[attr_offset + 16..attr_offset + 20]
        .copy_from_slice(&(new_content.len() as u32).to_le_bytes());
    record_raw[attr_offset + content_ofs..attr_offset + content_ofs + new_content.len()]
        .copy_from_slice(new_content);
    Ok(())
}

/// Locate `$INDEX_ROOT "$I30"` offset inside a logical MFT record buffer.
pub fn find_i30_index_root_offset(raw: &[u8]) -> Option<usize> {
    let attrs = list_raw_attrs(raw).ok()?;
    attrs
        .into_iter()
        .find(|a| a.type_id == types::INDEX_ROOT && a.name == "$I30")
        .map(|a| a.offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_roundtrip_named() {
        let e = AttrListEntry {
            type_id: types::INDEX_ALLOCATION,
            name: "$I30".into(),
            lowest_vcn: 0,
            mft_ref: 0x0001_0000_0000_002A,
            instance: 7,
        };
        let blob = e.encode();
        assert_eq!(blob.len() % 8, 0);
        assert!(blob.len() >= 26 + 8);
        let decoded = decode_entries(&blob).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0], e);
    }

    #[test]
    fn entry_roundtrip_unnamed() {
        let e = AttrListEntry {
            type_id: types::STANDARD_INFORMATION,
            name: String::new(),
            lowest_vcn: 0,
            mft_ref: 42,
            instance: 1,
        };
        let blob = encode_blob(std::slice::from_ref(&e));
        let decoded = decode_entries(&blob).unwrap();
        assert_eq!(decoded, vec![e]);
    }

    #[test]
    fn encode_blob_sorts_by_type() {
        let a = AttrListEntry {
            type_id: types::INDEX_ROOT,
            name: "$I30".into(),
            lowest_vcn: 0,
            mft_ref: 5,
            instance: 3,
        };
        let b = AttrListEntry {
            type_id: types::STANDARD_INFORMATION,
            name: String::new(),
            lowest_vcn: 0,
            mft_ref: 5,
            instance: 1,
        };
        let blob = encode_blob(&[a.clone(), b.clone()]);
        let decoded = decode_entries(&blob).unwrap();
        assert_eq!(decoded[0].type_id, types::STANDARD_INFORMATION);
        assert_eq!(decoded[1].type_id, types::INDEX_ROOT);
    }

    #[test]
    fn grow_resident_last_attr() {
        let mut rec = vec![0u8; 256];
        rec[0..4].copy_from_slice(b"FILE");
        rec[20..22].copy_from_slice(&0x38u16.to_le_bytes());
        let off = 0x38usize;
        // Minimal resident attr: content 4 bytes at +0x18, attr len 0x20.
        rec[off..off + 4].copy_from_slice(&0x90u32.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&0x20u32.to_le_bytes());
        rec[off + 8] = 0;
        rec[off + 16..off + 20].copy_from_slice(&4u32.to_le_bytes());
        rec[off + 20..off + 22].copy_from_slice(&0x18u16.to_le_bytes());
        rec[off + 0x18..off + 0x1C].copy_from_slice(&[1, 2, 3, 4]);
        rec[off + 0x20..off + 0x24].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let new = vec![9u8; 12];
        grow_resident_attr_content(&mut rec, off, &new).unwrap();
        let clen = u32::from_le_bytes(rec[off + 16..off + 20].try_into().unwrap());
        assert_eq!(clen, 12);
        assert_eq!(&rec[off + 0x18..off + 0x18 + 12], new.as_slice());
    }

    // Regression (fuzz): an attribute header claiming a length beyond the
    // record used to let the content slice go out of range.
    #[test]
    fn grow_rejects_attr_len_beyond_record() {
        let mut rec = vec![0u8; 256];
        rec[0..4].copy_from_slice(b"FILE");
        rec[20..22].copy_from_slice(&0x38u16.to_le_bytes());
        let off = 0x38usize;
        rec[off..off + 4].copy_from_slice(&0x90u32.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&0xFFFFu32.to_le_bytes()); // bogus len
        rec[off + 8] = 0;
        rec[off + 20..off + 22].copy_from_slice(&0x8000u16.to_le_bytes()); // content ofs
        assert!(grow_resident_attr_content(&mut rec, off, &[0u8; 8]).is_err());
    }
}
