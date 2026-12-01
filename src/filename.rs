//! $FILE_NAME attribute content parsing (layout.h FILE_NAME_ATTR).

use crate::error::{NtfsError, Result};

/// Namespace of a file name (layout.h FILE_NAME_TYPE_FLAGS).
#[allow(dead_code)] // NTFS name-type constant; only DOS-only is special-cased
pub const NAME_POSIX: u8 = 0x00;
#[allow(dead_code)] // NTFS name-type constant; only DOS-only is special-cased
pub const NAME_WINDOWS: u8 = 0x01;
pub const NAME_DOS: u8 = 0x02;
#[allow(dead_code)] // NTFS name-type constant; only DOS-only is special-cased
pub const NAME_WINDOWS_AND_DOS: u8 = 0x03;

#[derive(Debug, Clone)]
pub struct FileNameAttr {
    /// Full 64-bit MFT reference of the parent directory
    /// (low 48 bits = record, high 16 = sequence).
    pub parent_ref: u64,
    pub parent_record: u64,
    pub parent_sequence: u16,
    #[allow(dead_code)] // parsed from $FILE_NAME; unused by current checks
    pub allocated_size: u64,
    #[allow(dead_code)] // parsed from $FILE_NAME; unused by current checks
    pub data_size: u64,
    #[allow(dead_code)] // parsed from $FILE_NAME; unused by current checks
    pub file_attributes: u32,
    #[allow(dead_code)] // parsed from $FILE_NAME; length implied by name_units
    pub name_length: u8,
    pub name_type: u8,
    /// Name as UTF-16 code units (needed for collation).
    pub name_units: Vec<u16>,
    /// Name as a Rust string (lossy).
    pub name: String,
}

impl FileNameAttr {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 0x42 {
            return Err(NtfsError::Parse(format!(
                "$FILE_NAME content too short ({} bytes, need >= 0x42)",
                data.len()
            )));
        }
        let parent_ref = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let allocated_size = u64::from_le_bytes(data[0x28..0x30].try_into().unwrap());
        let data_size = u64::from_le_bytes(data[0x30..0x38].try_into().unwrap());
        let file_attributes = u32::from_le_bytes(data[0x38..0x3c].try_into().unwrap());
        let name_length = data[0x40];
        let name_type = data[0x41];
        let end = 0x42 + name_length as usize * 2;
        if end > data.len() {
            return Err(NtfsError::Parse(format!(
                "$FILE_NAME name ({name_length} chars) overflows attribute ({end} > {})",
                data.len()
            )));
        }
        let name_units: Vec<u16> = data[0x42..end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let name = String::from_utf16(&name_units).unwrap_or_default();
        Ok(Self {
            parent_ref,
            parent_record: parent_ref & 0x0000_FFFF_FFFF_FFFF,
            parent_sequence: (parent_ref >> 48) as u16,
            allocated_size,
            data_size,
            file_attributes,
            name_length,
            name_type,
            name_units,
            name,
        })
    }

    pub fn is_dos_only(&self) -> bool {
        self.name_type == NAME_DOS
    }
}
