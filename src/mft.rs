//! MFT (Master File Table) record parsing, including update-sequence fixups.
//!
//! Layout of an MFT record (typically 1024 bytes, sometimes 2048/4096):
//! ```text
//! 0x00  4   magic "FILE" (0xF6BAAD... "BAAD" means the record was not
//!             fully written and is unrecoverable)
//! 0x04  2   USA offset (to the update sequence array)
//! 0x06  2   USA size (count of u16 entries: 1 USN + one fixup per sector)
//! 0x08  8   $LogFile sequence number
//! 0x10  2   sequence number
//! 0x12  2   hard link count
//! 0x14  2   offset of first attribute
//! 0x16  2   flags (0x01 = in use, 0x02 = directory)
//! 0x18  4   used size
//! 0x1C  4   allocated size
//! 0x20  8   base MFT record reference (0 for base records)
//! 0x28  2   next attribute id
//! 0x2A  2   (XP+) unused / align
//! ...      update sequence array (usa_count u16s)
//! ...      attributes, terminated by type 0xFFFFFFFF
//! ```

use crate::attr::{AttrData, Attribute};
use crate::error::{NtfsError, Result};

pub const FLAG_IN_USE: u16 = 0x0001;
pub const FLAG_DIRECTORY: u16 = 0x0002;

#[derive(Debug, Clone)]
pub struct MftRecord {
    /// Raw record bytes with fixups applied.
    pub raw: Vec<u8>,
    /// MFT record number, tracked by the caller.
    pub number: u64,
    /// True if the magic was "BAAD" (partially written / unrecoverable).
    pub is_baad: bool,
}

impl MftRecord {
    /// Parse (and fix up) a record. `sector_size` is needed to apply fixups.
    pub fn parse(raw: Vec<u8>, sector_size: u16, number: u64) -> Result<Self> {
        if raw.len() < 48 || !raw.len().is_multiple_of(usize::from(sector_size)) {
            return Err(NtfsError::Parse(format!(
                "record {number} size {} not a multiple of sector size",
                raw.len()
            )));
        }
        let magic: [u8; 4] = raw[0..4].try_into().unwrap();
        let is_baad = &magic == b"BAAD";
        if &magic != b"FILE" && !is_baad {
            return Err(NtfsError::BadRecordMagic { found: magic });
        }

        let mut raw = raw;
        if !is_baad {
            Self::apply_fixups(&mut raw, sector_size, number)?;
        }
        Ok(Self {
            raw,
            number,
            is_baad,
        })
    }

    /// The update sequence array stores one u16 per sector of the record plus
    /// one common USN. Each sector's trailing 2 bytes must equal the USN and
    /// are replaced with the per-sector original value from the array.
    fn apply_fixups(raw: &mut [u8], sector_size: u16, number: u64) -> Result<()> {
        let usa_ofs = u16::from_le_bytes(raw[4..6].try_into().unwrap()) as usize;
        let usa_count = u16::from_le_bytes(raw[6..8].try_into().unwrap()) as usize;
        let sector_size = usize::from(sector_size);
        let sectors = raw.len() / sector_size;
        if usa_count != sectors + 1 {
            // Some images are sloppy here; only enforce when larger.
            if usa_count > sectors + 1 {
                return Err(NtfsError::Parse(format!(
                    "record {number}: usa_count {usa_count} != sectors+1 {sectors}",
                )));
            }
        }
        if usa_ofs + 2 * usa_count > raw.len() || usa_count < 1 {
            return Err(NtfsError::Parse(format!(
                "record {number}: invalid USA offset {usa_ofs} size {usa_count}"
            )));
        }
        let read_usn =
            |raw: &[u8], i: usize| u16::from_le_bytes(raw[usa_ofs + 2 * i..usa_ofs + 2 * i + 2].try_into().unwrap());
        let usn = read_usn(raw, 0);
        for s in 0..usa_count.saturating_sub(1) {
            let tail = s * sector_size + sector_size - 2;
            let stored = u16::from_le_bytes(raw[tail..tail + 2].try_into().unwrap());
            if stored != usn {
                return Err(NtfsError::FixupMismatch {
                    record: number,
                    sector: s,
                    stored,
                    expected: usn,
                });
            }
            let replacement = read_usn(raw, s + 1).to_le_bytes();
            raw[tail..tail + 2].copy_from_slice(&replacement);
        }
        Ok(())
    }

    pub fn flags(&self) -> u16 {
        u16::from_le_bytes(self.raw[22..24].try_into().unwrap())
    }
    pub fn is_in_use(&self) -> bool {
        self.flags() & FLAG_IN_USE != 0
    }
    pub fn is_directory(&self) -> bool {
        self.flags() & FLAG_DIRECTORY != 0
    }
    #[allow(dead_code)] // exercised by mutational fuzz_smoke; not used in check/fix paths
    pub fn used_size(&self) -> u32 {
        u32::from_le_bytes(self.raw[24..28].try_into().unwrap())
    }
    #[allow(dead_code)] // exercised by mutational fuzz_smoke; not used in check/fix paths
    pub fn allocated_size(&self) -> u32 {
        u32::from_le_bytes(self.raw[28..32].try_into().unwrap())
    }
    /// Base record reference; low 48 bits = MFT number, high 16 = sequence.
    pub fn base_record_ref(&self) -> u64 {
        u64::from_le_bytes(self.raw[32..40].try_into().unwrap())
    }
    pub fn base_record_number(&self) -> u64 {
        self.base_record_ref() & 0x0000_FFFF_FFFF_FFFF
    }
    pub fn sequence_number(&self) -> u16 {
        u16::from_le_bytes(self.raw[16..18].try_into().unwrap())
    }
    pub fn first_attr_offset(&self) -> usize {
        u16::from_le_bytes(self.raw[20..22].try_into().unwrap()) as usize
    }

    /// Iterate attributes in this record.
    pub fn attributes(&self) -> impl Iterator<Item = Result<Attribute<'_>>> {
        AttributeIter {
            record: self,
            offset: self.first_attr_offset(),
        }
    }

    /// Find the first attribute with the given type id and (empty) name.
    pub fn find_attr(&self, type_id: u32) -> Result<Option<Attribute<'_>>> {
        for attr in self.attributes() {
            let attr = attr?;
            if attr.type_id == type_id && attr.name.is_empty() {
                return Ok(Some(attr));
            }
        }
        Ok(None)
    }

    /// Collect all attributes of a type id (e.g. multiple $DATA streams).
    pub fn find_attrs(&self, type_id: u32) -> Result<Vec<Attribute<'_>>> {
        let mut v = Vec::new();
        for attr in self.attributes() {
            let attr = attr?;
            if attr.type_id == type_id {
                v.push(attr);
            }
        }
        Ok(v)
    }

    /// Resident attribute content as raw bytes (error if non-resident).
    pub fn resident_data<'a>(&self, attr: &Attribute<'a>) -> Result<&'a [u8]> {
        match &attr.data {
            AttrData::Resident(d) => Ok(d),
            AttrData::NonResident { .. } => Err(NtfsError::Parse(format!(
                "attribute {:#010x} in record {} is non-resident",
                attr.type_id, self.number
            ))),
        }
    }
}

struct AttributeIter<'a> {
    record: &'a MftRecord,
    offset: usize,
}

impl<'a> Iterator for AttributeIter<'a> {
    type Item = Result<Attribute<'a>>;
    fn next(&mut self) -> Option<Self::Item> {
        let raw = &self.record.raw;
        if self.offset + 4 > raw.len() {
            return None;
        }
        let type_id = u32::from_le_bytes(raw[self.offset..self.offset + 4].try_into().unwrap());
        if type_id == 0xFFFF_FFFF || type_id == 0 {
            return None; // end marker
        }
        match Attribute::parse(self.record, self.offset) {
            Ok(attr) => {
                let next = self.offset + attr.len as usize;
                if next <= self.offset {
                    return Some(Err(NtfsError::BadAttrLen {
                        offset: self.offset,
                        len: attr.len,
                    }));
                }
                self.offset = next;
                Some(Ok(attr))
            }
            Err(e) => {
                // Stop iterating on malformed attributes; surface the error.
                self.offset = raw.len();
                Some(Err(e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record_with_header(used: u32, flags: u16) -> Vec<u8> {
        // Minimal 512-byte record with 1 sector => usa_count 2.
        let mut r = vec![0u8; 512];
        r[0..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa_ofs
        r[6..8].copy_from_slice(&2u16.to_le_bytes()); // usa_count (1 sector + USN)
        r[20..22].copy_from_slice(&56u16.to_le_bytes()); // first attr offset
        r[22..24].copy_from_slice(&flags.to_le_bytes());
        r[24..28].copy_from_slice(&used.to_le_bytes());
        // USA at 48: usn=0x1234, fixup for sector 0's last 2 bytes
        r[48..50].copy_from_slice(&0x1234u16.to_le_bytes());
        r[50..52].copy_from_slice(&0xBEEFu16.to_le_bytes());
        // and sector tail must currently hold the USN
        r[510..512].copy_from_slice(&0x1234u16.to_le_bytes());
        // attribute end marker at 56
        r[56..60].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        r
    }

    #[test]
    fn fixups_applied_and_usn_replaced() {
        let raw = record_with_header(60, FLAG_IN_USE);
        let rec = MftRecord::parse(raw, 512, 5).unwrap();
        assert!(rec.is_in_use());
        assert!(!rec.is_directory());
        // tail replaced with fixup value
        let tail = u16::from_le_bytes(rec.raw[510..512].try_into().unwrap());
        assert_eq!(tail, 0xBEEF);
        assert_eq!(rec.attributes().count(), 0); // only end marker
    }

    #[test]
    fn fixup_mismatch_rejected() {
        let mut raw = record_with_header(60, 1);
        raw[510..512].copy_from_slice(&0x0000u16.to_le_bytes()); // wrong USN
        let err = MftRecord::parse(raw, 512, 7).unwrap_err();
        assert!(matches!(err, NtfsError::FixupMismatch { .. }));
    }
}
