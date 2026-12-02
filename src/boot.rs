//! NTFS boot sector (BPB) parsing and validation.
//!
//! Layout (512 bytes, sector 0; backup copy in the last sector of the volume):
//! ```text
//! 0x00  3   jmp instruction (0xEB 0x52 0x90)
//! 0x03  8   OEM label "NTFS    "
//! 0x0B  2   bytes per sector
//! 0x0D  1   sectors per cluster
//! 0x0E  2   reserved sectors (must be 0)
//! 0x10  7   reserved (must be 0)
//! 0x17  1   reserved (must be 0)
//! 0x18  2   sectors per track
//! 0x1A  2   heads
//! 0x1C  4   hidden sectors
//! 0x20  4   unused (must be 0)
//! 0x24  4   unused (0x00008000 = "reserved for later")
//! 0x28  8   total sectors
//! 0x30  8   $MFT LCN
//! 0x38  8   $MFTMirr LCN
//! 0x40  1   clusters per MFT record (signed; negative = 2^-value bytes)
//! 0x41  4   unused
//! 0x45  1   clusters per index record (signed)
//! 0x46  4   unused
//! 0x4A  8   volume serial number
//! 0x52  4   checksum
//! 0x1FE 2   0xAA55 signature
//! ```

use crate::error::{NtfsError, Result};

#[derive(Debug, Clone)]
pub struct BootSector {
    pub raw: Vec<u8>, // 512 bytes as read from disk
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub mft_mirr_lcn: u64,
    pub raw_clusters_per_mft_record: u8,
    pub raw_clusters_per_index_record: u8,
    pub serial: u64,
}

impl BootSector {
    pub fn parse(raw: Vec<u8>) -> Result<Self> {
        if raw.len() != 512 {
            return Err(NtfsError::Parse(format!(
                "boot sector must be 512 bytes, got {}",
                raw.len()
            )));
        }
        let b = &raw[..];
        let oem: [u8; 8] = b[3..11].try_into().unwrap();
        if &oem != b"NTFS    " {
            return Err(NtfsError::BadOem { found: oem });
        }
        let sig = u16::from_le_bytes(b[510..512].try_into().unwrap());
        if sig != 0xAA55 {
            return Err(NtfsError::BadBootSig { found: sig });
        }
        let bytes_per_sector = u16::from_le_bytes(b[11..13].try_into().unwrap());
        if !bytes_per_sector.is_power_of_two() || !(512..=4096).contains(&bytes_per_sector) {
            return Err(NtfsError::BadBytesPerSector {
                found: bytes_per_sector,
            });
        }
        let sectors_per_cluster = b[13];
        if !sectors_per_cluster.is_power_of_two() || sectors_per_cluster == 0 || sectors_per_cluster > 128 {
            return Err(NtfsError::BadSectorsPerCluster {
                found: sectors_per_cluster,
            });
        }
        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            total_sectors: u64::from_le_bytes(b[40..48].try_into().unwrap()),
            mft_lcn: u64::from_le_bytes(b[48..56].try_into().unwrap()),
            mft_mirr_lcn: u64::from_le_bytes(b[56..64].try_into().unwrap()),
            raw_clusters_per_mft_record: b[64],
            raw_clusters_per_index_record: b[69],
            serial: u64::from_le_bytes(b[72..80].try_into().unwrap()),
            raw,
        })
    }

    pub fn bytes_per_cluster(&self) -> u64 {
        u64::from(self.bytes_per_sector) * u64::from(self.sectors_per_cluster)
    }

    pub fn total_clusters(&self) -> u64 {
        self.total_sectors / u64::from(self.sectors_per_cluster)
    }

    /// MFT record size in bytes. A positive raw value counts clusters;
    /// a negative value (two's complement i8) means 2^(-value) bytes.
    pub fn mft_record_size(&self) -> u64 {
        signed_size_encoding(self.raw_clusters_per_mft_record, self.bytes_per_cluster())
    }

    /// Index record size in bytes (same signed encoding; 0 means 1 cluster).
    pub fn index_record_size(&self) -> u64 {
        signed_size_encoding(self.raw_clusters_per_index_record, self.bytes_per_cluster())
    }

    /// Offset (bytes) of the backup boot sector: the last sector of the volume.
    /// A zero total (corrupt BPB) maps to 0 and a huge total saturates
    /// instead of overflowing.
    pub fn backup_boot_offset(&self) -> u64 {
        self.total_sectors
            .saturating_sub(1)
            .saturating_mul(u64::from(self.bytes_per_sector))
    }

    pub fn oem(&self) -> String {
        String::from_utf8_lossy(&self.raw[3..11]).trim_end().to_string()
    }
}

fn signed_size_encoding(raw: u8, cluster_size: u64) -> u64 {
    let v = raw as i8;
    if v >= 0 {
        cluster_size * (v as u64).max(1)
    } else if v <= -64 {
        // Corrupt encoding (shift >= 64 would panic); real NTFS only uses
        // -1..=-12. Treat as "no meaningful size".
        0
    } else {
        1u64 << (-v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_boot(mut mutate: impl FnMut(&mut [u8])) -> Result<BootSector> {
        let mut b = vec![0u8; 512];
        b[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        b[3..11].copy_from_slice(b"NTFS    ");
        b[11..13].copy_from_slice(&512u16.to_le_bytes());
        b[13] = 8;
        b[40..48].copy_from_slice(&62500u64.to_le_bytes());
        b[48..56].copy_from_slice(&4u64.to_le_bytes()); // $MFT LCN
        b[56..64].copy_from_slice(&12500u64.to_le_bytes()); // $MFTMirr LCN
        b[64] = 0xF6; // 2^10 = 1024 bytes
        b[510..512].copy_from_slice(&0xAA55u16.to_le_bytes());
        mutate(&mut b);
        BootSector::parse(b)
    }

    #[test]
    fn parses_valid_boot() {
        let boot = mk_boot(|_| {}).unwrap();
        assert_eq!(boot.bytes_per_cluster(), 4096);
        assert_eq!(boot.mft_record_size(), 1024);
        assert_eq!(boot.total_clusters(), 62500 / 8);
        assert_eq!(boot.backup_boot_offset(), (62500 - 1) * 512);
    }

    #[test]
    fn rejects_bad_oem() {
        let e = mk_boot(|b| b[3..11].copy_from_slice(b"FAT32   ")).unwrap_err();
        assert!(matches!(e, NtfsError::BadOem { .. }));
        let msg = e.to_string();
        assert!(msg.contains("FAT32"), "{msg}");
        assert!(msg.contains("looks like FAT"), "{msg}");
    }

    #[test]
    fn rejects_exfat_oem_with_hint() {
        let e = mk_boot(|b| b[3..11].copy_from_slice(b"exFAT   ")).unwrap_err();
        assert!(matches!(e, NtfsError::BadOem { found } if &found == b"exFAT   "));
        let msg = e.to_string();
        assert!(msg.contains("exFAT"), "{msg}");
        assert!(msg.contains("only handles NTFS"), "{msg}");
    }

    #[test]
    fn rejects_bad_signature() {
        let e = mk_boot(|b| b[510] = 0x00).unwrap_err();
        assert!(matches!(e, NtfsError::BadBootSig { .. }));
    }

    #[test]
    fn positive_mft_size_encoding() {
        let boot = mk_boot(|b| b[64] = 2).unwrap(); // 2 clusters = 8192 bytes
        assert_eq!(boot.mft_record_size(), 8192);
    }

    // Regression (fuzz): a corrupt signed size byte must not panic.
    #[test]
    fn extreme_size_encoding_does_not_panic() {
        // 0x80 as i8 = -128 -> shift of 128 would overflow; clamps to 0.
        let boot = mk_boot(|b| b[64] = 0x80).unwrap();
        assert_eq!(boot.mft_record_size(), 0);
        // 0xFF as i8 = -1 is a legal encoding: 2^1 bytes.
        let boot = mk_boot(|b| b[69] = 0xFF).unwrap();
        assert_eq!(boot.index_record_size(), 2);
    }

    // Regression (fuzz): total_sectors == 0 must not underflow.
    #[test]
    fn zero_total_sectors_backup_offset() {
        let boot = mk_boot(|b| b[40..48].copy_from_slice(&0u64.to_le_bytes())).unwrap();
        assert_eq!(boot.backup_boot_offset(), 0);
        assert_eq!(boot.total_clusters(), 0);
    }

    // Regression (fuzz): u64::MAX total_sectors must saturate, not overflow.
    #[test]
    fn huge_total_sectors_backup_offset_saturates() {
        let boot = mk_boot(|b| {
            b[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        })
        .unwrap();
        assert_eq!(boot.backup_boot_offset(), u64::MAX);
    }
}
