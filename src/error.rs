use thiserror::Error;

#[derive(Debug, Error)]
pub enum NtfsError {
    #[error("I/O error at offset {offset:#x}: {source}")]
    Io {
        offset: u64,
        #[source]
        source: std::io::Error,
    },
    #[error("boot sector is not NTFS: bad OEM magic {found:?} (expected \"NTFS    \")")]
    BadOem { found: [u8; 8] },
    #[error("boot sector signature 0x{found:#06x} is not 0xAA55")]
    BadBootSig { found: u16 },
    #[error("invalid bytes/sector value {found}")]
    BadBytesPerSector { found: u16 },
    #[error("invalid sectors/cluster value {found}")]
    BadSectorsPerCluster { found: u8 },
    #[error("MFT record has bad magic {found:?}")]
    BadRecordMagic { found: [u8; 4] },
    #[error("MFT record {record} fixup mismatch at sector {sector}: stored USN {stored:#06x} != expected {expected:#06x}")]
    FixupMismatch {
        record: u64,
        sector: usize,
        stored: u16,
        expected: u16,
    },
    #[error("attribute at offset {offset:#x} has invalid length {len}")]
    BadAttrLen { offset: usize, len: u32 },
    #[error("runlist header {header:#04x} at offset {offset:#x} is invalid")]
    BadRunlistHeader { header: u8, offset: usize },
    #[error("runlist data is truncated at offset {offset:#x}")]
    RunlistTruncated { offset: usize },
    #[error("attribute {attr:#010x} ({wanted}) not found in record {record}")]
    AttrNotFound {
        attr: u32,
        wanted: &'static str,
        record: u64,
    },
    #[error("record {record} is outside the MFT (size {mft_size} bytes)")]
    RecordOutOfRange {
        record: u64,
        mft_size: u64,
    },
    #[error("volume structure parse failed: {0}")]
    Parse(String),
}

pub type Result<T> = std::result::Result<T, NtfsError>;
