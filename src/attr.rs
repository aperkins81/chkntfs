//! Attribute headers (resident and non-resident) inside an MFT record.
//!
//! Common header:
//! ```text
//! 0x00  4   type (0x10 $STANDARD_INFORMATION ... 0x100 $LOGGED_UTILITY_STREAM)
//! 0x04  4   total attribute length
//! 0x08  1   non-resident flag
//! 0x09  1   name length in characters
//! 0x0A  2   name offset
//! 0x0C  2   flags (0x0001 compressed, 0x4000 encrypted, 0x8000 sparse)
//! 0x0E  2   attribute id
//! ```
//! Resident adds:
//! ```text
//! 0x10  4   content length
//! 0x14  2   content offset
//! 0x16  2   indexed flag
//! ```
//! Non-resident adds:
//! ```text
//! 0x10  8   starting VCN
//! 0x18  8   last VCN
//! 0x20  2   runlist offset
//! 0x22  2   compression unit size (0 = none)
//! 0x24  4   unused
//! 0x28  8   allocated size (bytes)
//! 0x30  8   data size (bytes)
//! 0x38  8   initialized size (bytes)
//! ```

use crate::error::{NtfsError, Result};
use crate::mft::MftRecord;
use crate::runlist::{self, Run};

pub mod types {
    pub const STANDARD_INFORMATION: u32 = 0x10;
    pub const ATTRIBUTE_LIST: u32 = 0x20;
    pub const FILE_NAME: u32 = 0x30;
    pub const OBJECT_ID: u32 = 0x40;
    pub const SECURITY_DESCRIPTOR: u32 = 0x50;
    pub const VOLUME_NAME: u32 = 0x60;
    pub const VOLUME_INFORMATION: u32 = 0x70;
    pub const DATA: u32 = 0x80;
    pub const INDEX_ROOT: u32 = 0x90;
    pub const INDEX_ALLOCATION: u32 = 0xA0;
    pub const BITMAP: u32 = 0xB0;
    pub const REPARSE_POINT: u32 = 0xC0;
    pub const EA_INFORMATION: u32 = 0xD0;
    pub const EA: u32 = 0xE0;
    pub const LOGGED_UTILITY_STREAM: u32 = 0x100;

    pub fn name(t: u32) -> &'static str {
        match t {
            STANDARD_INFORMATION => "$STANDARD_INFORMATION",
            ATTRIBUTE_LIST => "$ATTRIBUTE_LIST",
            FILE_NAME => "$FILE_NAME",
            OBJECT_ID => "$OBJECT_ID",
            SECURITY_DESCRIPTOR => "$SECURITY_DESCRIPTOR",
            VOLUME_NAME => "$VOLUME_NAME",
            VOLUME_INFORMATION => "$VOLUME_INFORMATION",
            DATA => "$DATA",
            INDEX_ROOT => "$INDEX_ROOT",
            INDEX_ALLOCATION => "$INDEX_ALLOCATION",
            BITMAP => "$BITMAP",
            REPARSE_POINT => "$REPARSE_POINT",
            EA_INFORMATION => "$EA_INFORMATION",
            EA => "$EA",
            LOGGED_UTILITY_STREAM => "$LOGGED_UTILITY_STREAM",
            _ => "(unknown)",
        }
    }
}

pub const ATTR_FLAG_COMPRESSED: u16 = 0x0001;
pub const ATTR_FLAG_ENCRYPTED: u16 = 0x4000;
#[allow(dead_code)] // NTFS attribute flag; sparse handling not yet wired
pub const ATTR_FLAG_SPARSE: u16 = 0x8000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrData<'a> {
    Resident(&'a [u8]),
    NonResident {
        runlist: Vec<Run>,
        allocated: u64,
        size: u64,         // real data size in bytes
        initialized: u64, // initialized data size in bytes
        compression_unit: u16,
    },
}

#[derive(Debug, Clone)]
pub struct Attribute<'a> {
    pub record: &'a MftRecord,
    /// Offset of this attribute's header within the record.
    pub offset: usize,
    pub type_id: u32,
    pub len: u32,
    pub non_resident: bool,
    pub name: String,
    pub flags: u16,
    #[allow(dead_code)] // attribute instance id from the MFT header
    pub id: u16,
    pub data: AttrData<'a>,
}

impl<'a> Attribute<'a> {
    pub fn parse(record: &'a MftRecord, offset: usize) -> Result<Self> {
        let raw = &record.raw;
        if offset + 16 > raw.len() {
            return Err(NtfsError::Parse(format!(
                "attribute header at {offset:#x} truncated"
            )));
        }
        let le = |o: usize, n: usize| -> u64 {
            (0..n).fold(0u64, |acc, i| acc | (raw[o + i] as u64) << (8 * i))
        };
        let type_id = le(offset, 4) as u32;
        let len = le(offset + 4, 4) as u32;
        if len < 16 || offset + len as usize > raw.len() {
            return Err(NtfsError::BadAttrLen { offset, len });
        }
        let non_resident = raw[offset + 8] != 0;
        let name_len = raw[offset + 9] as usize;
        let name_ofs = le(offset + 10, 2) as usize;
        let flags = le(offset + 12, 2) as u16;
        let id = le(offset + 14, 2) as u16;

        let name = if name_len > 0 {
            let start = offset + name_ofs;
            let end = start + name_len * 2;
            if end > raw.len() || name_ofs < 16 {
                return Err(NtfsError::Parse(format!(
                    "attribute at {offset:#x} has invalid name offset"
                )));
            }
            let bytes = &raw[start..end];
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes(c.try_into().unwrap()))
                .collect();
            String::from_utf16(&units).unwrap_or_default()
        } else {
            String::new()
        };

        let data = if !non_resident {
            let content_len = le(offset + 16, 4) as usize;
            let content_ofs = le(offset + 20, 2) as usize;
            let start = offset + content_ofs;
            let end = start + content_len;
            if end > raw.len() || end > offset + len as usize || content_ofs < 16 {
                return Err(NtfsError::Parse(format!(
                    "resident attribute at {offset:#x} content ({content_ofs}+{content_len}) out of bounds"
                )));
            }
            AttrData::Resident(&raw[start..end])
        } else {
            // Non-resident header is 0x40 bytes; the record must contain it
            // (a `len`-only check is not enough when len < 0x40).
            if offset + 0x40 > raw.len() {
                return Err(NtfsError::Parse(format!(
                    "non-resident attribute at {offset:#x} header truncated"
                )));
            }
            let runlist_ofs = le(offset + 32, 2) as usize;
            let compression_unit = le(offset + 34, 2) as u16;
            let allocated = le(offset + 40, 8);
            let size = le(offset + 48, 8);
            let initialized = le(offset + 56, 8);
            if runlist_ofs < 0x40 || runlist_ofs >= len as usize {
                return Err(NtfsError::Parse(format!(
                    "non-resident attribute at {offset:#x} invalid runlist offset {runlist_ofs:#x}"
                )));
            }
            let rl_start = offset + runlist_ofs;
            let rl_end = (offset + len as usize).min(raw.len());
            if rl_start >= rl_end {
                return Err(NtfsError::Parse(format!(
                    "non-resident attribute at {offset:#x} runlist out of bounds"
                )));
            }
            let runs = runlist::decode(&raw[rl_start..rl_end])?;
            AttrData::NonResident {
                runlist: runs,
                allocated,
                size,
                initialized,
                compression_unit,
            }
        };

        Ok(Self {
            record,
            offset,
            type_id,
            len,
            non_resident,
            name,
            flags,
            id,
            data,
        })
    }

    pub fn is_compressed(&self) -> bool {
        self.flags & ATTR_FLAG_COMPRESSED != 0
    }
    pub fn is_encrypted(&self) -> bool {
        self.flags & ATTR_FLAG_ENCRYPTED != 0
    }
    #[allow(dead_code)] // sparse detection for future check/repair paths
    pub fn is_sparse(&self) -> bool {
        self.flags & ATTR_FLAG_SPARSE != 0
    }

    pub fn type_name(&self) -> &'static str {
        types::name(self.type_id)
    }
}

#[cfg(test)]
mod tests {
    use crate::mft::MftRecord;

    // Regression (fuzz): a non-resident attribute header whose 16-byte
    // length ends exactly at the record end used to read past the slice
    // when decoding the 0x40-byte non-resident fields.
    #[test]
    fn nonresident_header_truncated_at_record_end() {
        let mut raw = vec![0u8; 512];
        raw[0..4].copy_from_slice(b"FILE");
        raw[4..6].copy_from_slice(&48u16.to_le_bytes());
        raw[6..8].copy_from_slice(&2u16.to_le_bytes());
        raw[20..22].copy_from_slice(&56u16.to_le_bytes());
        raw[48..50].copy_from_slice(&1u16.to_le_bytes()); // USN
        raw[510..512].copy_from_slice(&1u16.to_le_bytes()); // sector tail = USN
        // Non-resident attribute at 496: only 16 bytes remain, so the
        // 0x40-byte header cannot fit. Must be an error, not a panic.
        raw[20..22].copy_from_slice(&496u16.to_le_bytes()); // first attr = 496
        raw[496..500].copy_from_slice(&0x80u32.to_le_bytes()); // $DATA
        raw[500..504].copy_from_slice(&16u32.to_le_bytes()); // len = 16
        raw[504] = 1; // non-resident
        let rec = MftRecord::parse(raw, 512, 0).unwrap();
        let mut it = rec.attributes();
        assert!(it.next().unwrap().is_err());
    }
}
