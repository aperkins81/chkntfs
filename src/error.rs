use thiserror::Error;

/// Decode an 8-byte OEM field as printable ASCII (non-printables → `.`).
pub fn oem_ascii(found: &[u8; 8]) -> String {
    found
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

fn bad_oem_message(found: &[u8; 8]) -> String {
    let ascii = oem_ascii(found);
    let hint = if found.starts_with(b"exFAT") {
        "; this looks like exFAT — chkntfs only handles NTFS"
    } else if found.starts_with(b"FAT")
        || found.starts_with(b"MSDOS")
        || found.starts_with(b"MSWIN")
        || found.starts_with(b"mkfs.fat")
    {
        "; this looks like FAT — chkntfs only handles NTFS"
    } else {
        ""
    };
    format!("boot sector is not NTFS: OEM \"{ascii}\" {found:?} (expected \"NTFS    \"){hint}")
}

#[derive(Debug, Error)]
pub enum NtfsError {
    #[error("I/O error at offset {offset:#x}: {source}")]
    Io {
        offset: u64,
        #[source]
        source: std::io::Error,
    },
    /// A classified I/O failure (device-gone, permission-denied,
    /// destination-full, …) already rendered into a user-facing message at
    /// the failing site. Sites classify locally; a shared classifier
    /// unifies them at merge time.
    #[error("{0}")]
    IoClassified(String),
    #[error("{}", bad_oem_message(.found))]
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
