//! Whole-disk NTFS volume discovery (v0.16).
//!
//! Scans a raw device/image for NTFS boot sectors (OEM `NTFS    ` + 0xAA55)
//! and pairs them with matching backup boot sectors when possible.

use crate::boot::BootSector;
use crate::error::Result;

use super::reader::SectorReader;

/// A candidate NTFS volume found on a whole-disk image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeCandidate {
    /// Byte offset of the primary boot sector on the parent device.
    pub offset: u64,
    /// Volume size in bytes (from BPB total_sectors × bytes_per_sector).
    pub size: u64,
    /// Volume serial from the boot sector.
    pub serial: u64,
    /// Higher when primary+backup agree (2) vs primary-only (1).
    pub boot_score: u8,
}

/// Scan `reader` for NTFS boot sectors. Dedupes by (size, serial), keeping
/// the highest `boot_score`.
pub fn scan_ntfs_volumes(reader: &dyn SectorReader) -> Result<Vec<VolumeCandidate>> {
    let size = reader.size();
    let sector = 512u64;
    let mut found: Vec<VolumeCandidate> = Vec::new();

    // Sample schedule: every sector in the first 1 MiB (partition tables +
    // early volumes), then every 1 MiB thereafter, plus the last sector of
    // the device (common backup-boot location for whole-disk single volumes).
    let mut offsets: Vec<u64> = Vec::new();
    let first = (1024 * 1024u64).min(size);
    let mut off = 0u64;
    while off + sector <= first {
        offsets.push(off);
        off += sector;
    }
    off = first;
    while off + sector <= size {
        offsets.push(off);
        off += 1024 * 1024;
    }
    if size >= sector {
        let last = size - sector;
        if offsets.last() != Some(&last) {
            offsets.push(last);
        }
    }

    for &off in &offsets {
        let mut buf = vec![0u8; sector as usize];
        if reader.read_exact_at(&mut buf, off).is_err() {
            continue;
        }
        let Ok(boot) = BootSector::parse(buf) else {
            continue;
        };
        let vol_size = boot
            .total_sectors
            .saturating_mul(u64::from(boot.bytes_per_sector));
        if vol_size == 0 || off.saturating_add(vol_size) > size.saturating_add(sector) {
            // Allow slight overflow for backup-at-end ambiguity.
            if vol_size == 0 {
                continue;
            }
        }
        let mut score = 1u8;
        // Backup boot at end of this volume.
        let backup_off = off.saturating_add(boot.backup_boot_offset());
        if backup_off + sector <= size && backup_off != off {
            let mut bbuf = vec![0u8; sector as usize];
            if reader.read_exact_at(&mut bbuf, backup_off).is_ok() {
                if let Ok(bboot) = BootSector::parse(bbuf) {
                    if bboot.serial == boot.serial
                        && bboot.total_sectors == boot.total_sectors
                        && bboot.mft_lcn == boot.mft_lcn
                    {
                        score = 2;
                    }
                }
            }
        }
        found.push(VolumeCandidate {
            offset: off,
            size: vol_size,
            serial: boot.serial,
            boot_score: score,
        });
    }

    dedupe_candidates(found)
}

fn dedupe_candidates(mut found: Vec<VolumeCandidate>) -> Result<Vec<VolumeCandidate>> {
    // Prefer higher boot_score, then lower offset.
    found.sort_by(|a, b| {
        b.boot_score
            .cmp(&a.boot_score)
            .then(a.offset.cmp(&b.offset))
    });
    let mut out: Vec<VolumeCandidate> = Vec::new();
    for c in found {
        if out
            .iter()
            .any(|e| e.size == c.size && e.serial == c.serial)
        {
            continue;
        }
        out.push(c);
    }
    out.sort_by_key(|c| c.offset);
    Ok(out)
}


/// Copy `[offset, offset+size)` from `src` into `dest` (read-only on source).
pub fn extract_volume_slice(
    src: &std::path::Path,
    offset: u64,
    size: u64,
    dest: &std::path::Path,
) -> anyhow::Result<()> {
    use crate::disk::Disk;
    use std::io::Write;
    let disk = Disk::open_ro(src)?;
    if offset.saturating_add(size) > disk.size {
        anyhow::bail!(
            "volume slice [{offset}, {}) exceeds device size {}",
            offset + size,
            disk.size
        );
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut out = std::fs::File::create(dest)?;
    const CHUNK: usize = 1024 * 1024;
    let mut left = size;
    let mut pos = offset;
    let mut buf = vec![0u8; CHUNK];
    while left > 0 {
        let n = CHUNK.min(left as usize);
        disk.read_exact_at(&mut buf[..n], pos)?;
        out.write_all(&buf[..n])?;
        pos += n as u64;
        left -= n as u64;
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recover::reader::MemImage;

    fn plant_boot(buf: &mut [u8], offset: usize, serial: u64, total_sectors: u64) {
        let b = &mut buf[offset..offset + 512];
        b.fill(0);
        b[3..11].copy_from_slice(b"NTFS    ");
        b[11..13].copy_from_slice(&512u16.to_le_bytes());
        b[13] = 8; // sectors per cluster
        b[40..48].copy_from_slice(&total_sectors.to_le_bytes());
        b[48..56].copy_from_slice(&4u64.to_le_bytes()); // mft_lcn
        b[56..64].copy_from_slice(&1u64.to_le_bytes()); // mirr
        b[64] = 0xF6;
        b[69] = 1;
        b[72..80].copy_from_slice(&serial.to_le_bytes());
        b[510] = 0x55;
        b[511] = 0xAA;
    }

    #[test]
    fn finds_two_planted_boots() {
        let size = 8 * 1024 * 1024usize;
        let mut data = vec![0u8; size];
        // Volume A at 0, 1 MiB (2048 sectors).
        plant_boot(&mut data, 0, 0x1111, 2048);
        // Its backup at last sector of volume.
        plant_boot(&mut data, (2048 - 1) * 512, 0x1111, 2048);
        // Volume B at 4 MiB, 2 MiB (4096 sectors).
        let b_off = 4 * 1024 * 1024;
        plant_boot(&mut data, b_off, 0x2222, 4096);
        plant_boot(
            &mut data,
            b_off + (4096 - 1) * 512,
            0x2222,
            4096,
        );

        let img = MemImage::new(data);
        let found = scan_ntfs_volumes(&img).unwrap();
        assert!(
            found.len() >= 2,
            "expected >=2 candidates, got {found:?}"
        );
        let a = found.iter().find(|c| c.serial == 0x1111).expect("vol A");
        let b = found.iter().find(|c| c.serial == 0x2222).expect("vol B");
        assert_eq!(a.offset, 0);
        assert_eq!(a.boot_score, 2);
        assert_eq!(b.offset, b_off as u64);
        assert_eq!(b.boot_score, 2);
    }

    #[test]
    fn dedupes_by_size_and_serial() {
        let mut v = vec![
            VolumeCandidate {
                offset: 100,
                size: 1000,
                serial: 1,
                boot_score: 1,
            },
            VolumeCandidate {
                offset: 0,
                size: 1000,
                serial: 1,
                boot_score: 2,
            },
        ];
        v = dedupe_candidates(v).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].offset, 0);
        assert_eq!(v[0].boot_score, 2);
    }
}
