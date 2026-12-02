//! Volume-level access: boot sector + MFT navigation + attribute data reads.

use crate::attr::{types, AttrData, Attribute};
use crate::boot::BootSector;
use crate::disk::Disk;
use crate::error::{NtfsError, Result};
use crate::mft::MftRecord;
use crate::runlist::{self, Run};
use std::path::Path;

pub const MFT_MFT: u64 = 0;
pub const MFT_MFTMIRR: u64 = 1;
pub const MFT_LOGFILE: u64 = 2;
pub const MFT_VOLUME: u64 = 3;
pub const MFT_ATTRDEF: u64 = 4;
pub const MFT_ROOT: u64 = 5;
pub const MFT_BITMAP: u64 = 6;
#[allow(dead_code)] // NTFS well-known record number ($Boot)
pub const MFT_BOOT: u64 = 7;
pub const MFT_BADCLUS: u64 = 8;
#[allow(dead_code)] // NTFS well-known record number ($Secure)
pub const MFT_SECURE: u64 = 9;
pub const MFT_UPCASE: u64 = 10;
#[allow(dead_code)] // NTFS well-known record number ($Extend)
pub const MFT_EXTEND: u64 = 11;

#[derive(Debug)]
pub struct NtfsVolume {
    pub disk: Disk,
    pub boot: BootSector,
    /// Decoded $DATA runlist of the $MFT file itself.
    mft_runs: Vec<Run>,
}

impl NtfsVolume {
    /// Open read-only and parse the boot sector + $MFT layout.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::with_disk(Disk::open_ro(path)?)
    }

    /// Like [`Self::open`], but a fixed VHD footer is not part of the payload.
    pub fn open_payload(path: impl AsRef<Path>) -> Result<Self> {
        Self::with_disk(Disk::open_ro_payload(path)?)
    }

    /// Open read-write (fix mode only).
    pub fn open_rw(path: impl AsRef<Path>) -> Result<Self> {
        Self::with_disk(Disk::open_rw(path)?)
    }

    /// Test-only volume that skips boot/$MFT parsing. Enough for
    /// [`crate::fix::apply_plan_with`], which only touches `disk`.
    #[cfg(test)]
    pub fn from_disk_unchecked(disk: Disk) -> Self {
        Self {
            disk,
            boot: BootSector {
                raw: vec![0u8; 512],
                bytes_per_sector: 512,
                sectors_per_cluster: 8,
                total_sectors: 8,
                mft_lcn: 0,
                mft_mirr_lcn: 0,
                raw_clusters_per_mft_record: 0xF6, // 1024-byte records
                raw_clusters_per_index_record: 0,
                serial: 0,
            },
            mft_runs: Vec::new(),
        }
    }

    fn with_disk(disk: Disk) -> Result<Self> {
        let mut boot_raw = vec![0u8; 512];
        disk.read_exact_at(&mut boot_raw, 0)?;
        let boot = BootSector::parse(boot_raw)?;

        let mut vol = Self {
            disk,
            boot,
            mft_runs: Vec::new(),
        };
        // Record 0 lives at mft_lcn; read it directly to learn the real layout.
        let rec0_raw = vol.read_record_raw(MFT_MFT)?;
        let rec0 = MftRecord::parse(rec0_raw, vol.boot.bytes_per_sector, MFT_MFT)?;
        let data = rec0
            .find_attr(types::DATA)?
            .ok_or(NtfsError::AttrNotFound {
                attr: types::DATA,
                wanted: "$MFT $DATA",
                record: 0,
            })?;
        match &data.data {
            AttrData::NonResident { runlist, .. } => vol.mft_runs = runlist.clone(),
            AttrData::Resident(_) => {
                return Err(NtfsError::Parse(
                    "$MFT $DATA unexpectedly resident".to_string(),
                ));
            }
        }
        Ok(vol)
    }

    pub fn bytes_per_cluster(&self) -> u64 {
        self.boot.bytes_per_cluster()
    }

    pub fn mft_record_size(&self) -> u64 {
        self.boot.mft_record_size()
    }

    /// Size of the $MFT file in bytes (from its $DATA attribute).
    pub fn mft_size_bytes(&self) -> u64 {
        // Recomputed from runlist coverage; matches $DATA size for valid volumes.
        runlist::total_vcn_length(&self.mft_runs) * self.bytes_per_cluster()
    }

    /// Number of MFT slots that exist in the table.
    pub fn mft_record_count(&self) -> u64 {
        self.mft_size_bytes() / self.mft_record_size()
    }

    /// Absolute byte offset of MFT record `n`.
    pub fn record_offset(&self, n: u64) -> Result<u64> {
        let cluster_size = self.bytes_per_cluster();
        let rec_size = self.mft_record_size();
        if self.mft_runs.is_empty() {
            // Bootstrap: before $MFT's runlist is decoded we can only assume
            // the beginning of the MFT is contiguous from its first LCN.
            return Ok(self.boot.mft_lcn * cluster_size + n * rec_size);
        }
        let byte_off = n * rec_size;
        let vcn = byte_off / cluster_size;
        let within = byte_off % cluster_size;
        let (lcn, run_off) = runlist::vcn_to_lcn(&self.mft_runs, vcn).ok_or(
            NtfsError::RecordOutOfRange {
                record: n,
                mft_size: self.mft_size_bytes(),
            },
        )?;
        match lcn {
            Some(lcn) => Ok(lcn * cluster_size + run_off * cluster_size + within),
            None => Err(NtfsError::Parse(format!(
                "record {n} falls in a sparse MFT region"
            ))),
        }
    }

    /// Read raw record bytes (fixups not yet applied).
    pub fn read_record_raw(&self, n: u64) -> Result<Vec<u8>> {
        let off = self.record_offset(n)?;
        let mut buf = vec![0u8; self.mft_record_size() as usize];
        self.disk.read_exact_at(&mut buf, off)?;
        Ok(buf)
    }

    /// Read and parse (fix up) MFT record `n`.
    pub fn read_record(&self, n: u64) -> Result<MftRecord> {
        let raw = self.read_record_raw(n)?;
        MftRecord::parse(raw, self.boot.bytes_per_sector, n)
    }

    /// Read up to `max_len` bytes of an attribute's data stream.
    /// Non-resident data is assembled cluster-by-cluster; sparse holes read as
    /// zeros. Compressed/encrypted streams are returned raw (not decoded).
    pub fn read_attr_data(&self, attr: &Attribute<'_>, max_len: u64) -> Result<Vec<u8>> {
        match &attr.data {
            AttrData::Resident(d) => {
                let n = (d.len() as u64).min(max_len) as usize;
                Ok(d[..n].to_vec())
            }
            AttrData::NonResident {
                runlist,
                size,
                initialized,
                ..
            } => {
                let want = (*size).min(max_len);
                let mut out = vec![0u8; want as usize];
                let cluster_size = self.bytes_per_cluster() as usize;
                let mut vcn: u64 = 0;
                for run in runlist {
                    let run_end_vcn = run.vcn + run.length;
                    while vcn < run_end_vcn {
                        if vcn * cluster_size as u64 >= want {
                            break;
                        }
                        if let Some(lcn) = run.lcn {
                            // Advance the source LCN within the run.
                            let src = (lcn + (vcn - run.vcn)) * cluster_size as u64;
                            let dst = vcn as usize * cluster_size;
                            let n = cluster_size.min(out.len() - dst.min(out.len()));
                            if dst < out.len() {
                                self.disk.read_exact_at(&mut out[dst..dst + n], src)?;
                            }
                        }
                        // sparse: leave zeros
                        vcn += 1;
                    }
                    if vcn * cluster_size as u64 >= want {
                        break;
                    }
                }
                // Anything beyond `initialized` is undefined; we leave zeros.
                let _ = initialized;
                Ok(out)
            }
        }
    }

    /// Fully read a non-resident attribute (or resident content) up to its
    /// declared size.
    pub fn read_attr_data_all(&self, attr: &Attribute<'_>) -> Result<Vec<u8>> {
        let size = match &attr.data {
            AttrData::Resident(d) => d.len() as u64,
            AttrData::NonResident { size, .. } => *size,
        };
        self.read_attr_data(attr, size)
    }
}

/// Parsed `$VOLUME_INFORMATION` content from record 3.
#[derive(Debug, Clone)]
pub struct VolumeInfo {
    pub major: u8,
    pub minor: u8,
    pub flags: u16,
}

impl VolumeInfo {
    pub const DIRTY: u16 = 0x0001;
    pub const CHKDSK_MOUNT_PENDING: u16 = 0x0002; // confirmed by ntfsfix analysis
    #[allow(dead_code)] // NTFS $VOLUME_INFORMATION flag bit; not checked today
    pub const RESIZED_LOGFILE: u16 = 0x0004;

    pub fn is_dirty(&self) -> bool {
        self.flags & Self::DIRTY != 0
    }
    pub fn chkdsk_mount_pending(&self) -> bool {
        self.flags & Self::CHKDSK_MOUNT_PENDING != 0
    }
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 12 {
            return Err(NtfsError::Parse(format!(
                "$VOLUME_INFORMATION content too short ({} bytes)",
                data.len()
            )));
        }
        Ok(Self {
            major: data[8],
            minor: data[9],
            flags: u16::from_le_bytes(data[10..12].try_into().unwrap()),
        })
    }
}

/// Convenience: read record 3 and extract label + version info.
pub fn volume_metadata(vol: &NtfsVolume) -> Result<(String, VolumeInfo)> {
    let rec = vol.read_record(MFT_VOLUME)?;
    let name_attr = rec
        .find_attr(types::VOLUME_NAME)?
        .ok_or(NtfsError::AttrNotFound {
            attr: types::VOLUME_NAME,
            wanted: "$VOLUME_NAME",
            record: MFT_VOLUME,
        })?;
    let name_data = rec.resident_data(&name_attr)?;
    let units: Vec<u16> = name_data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let label = String::from_utf16(&units).unwrap_or_default();

    let info_attr = rec
        .find_attr(types::VOLUME_INFORMATION)?
        .ok_or(NtfsError::AttrNotFound {
            attr: types::VOLUME_INFORMATION,
            wanted: "$VOLUME_INFORMATION",
            record: MFT_VOLUME,
        })?;
    let info = VolumeInfo::parse(rec.resident_data(&info_attr)?)?;
    Ok((label, info))
}
