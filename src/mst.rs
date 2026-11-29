//! Generic multi-sector-header (update sequence) fixup handling, shared by
//! MFT records ("FILE"), index blocks ("INDX"), and log restart pages ("RSTR").
//!
//! Every NTFS multi-sector record starts with NTFS_RECORD: magic (4 bytes),
//! usa_ofs (u16 at +4), usa_count (u16 at +6). The update sequence array holds
//! one common USN plus one replacement value per sector; each sector's last
//! two bytes must equal the USN on disk and are replaced by the array value
//! after validation.

use crate::error::{NtfsError, Result};

/// Apply update-sequence fixups in place. `label` names the record kind for
/// error messages (e.g. "MFT record 12", "INDX block vcn 5").
pub fn apply_usa_fixups(
    raw: &mut [u8],
    sector_size: u16,
    label: &str,
) -> std::result::Result<(), String> {
    let sector_size = usize::from(sector_size);
    if raw.len() < 8 || raw.len() % sector_size != 0 {
        return Err(format!("{label}: size {} not a multiple of sector size", raw.len()));
    }
    let usa_ofs = u16::from_le_bytes(raw[4..6].try_into().unwrap()) as usize;
    let usa_count = u16::from_le_bytes(raw[6..8].try_into().unwrap()) as usize;
    let sectors = raw.len() / sector_size;
    if usa_count < 1 {
        return Err(format!("{label}: invalid usa_count {usa_count}"));
    }
    if usa_count > sectors + 1 {
        return Err(format!(
            "{label}: usa_count {usa_count} exceeds sectors+1 ({sectors})"
        ));
    }
    if usa_ofs + 2 * usa_count > raw.len() {
        return Err(format!("{label}: USA at {usa_ofs} overflows record"));
    }
    let read_usn =
        |buf: &[u8], i: usize| u16::from_le_bytes(buf[usa_ofs + 2 * i..usa_ofs + 2 * i + 2].try_into().unwrap());
    let usn = read_usn(raw, 0);
    for s in 0..usa_count.saturating_sub(1) {
        let tail = s * sector_size + sector_size - 2;
        let stored = u16::from_le_bytes(raw[tail..tail + 2].try_into().unwrap());
        if stored != usn {
            return Err(format!(
                "{label}: fixup mismatch in sector {s} (stored {stored:#06x}, expected {usn:#06x})"
            ));
        }
        let replacement = read_usn(raw, s + 1).to_le_bytes();
        raw[tail..tail + 2].copy_from_slice(&replacement);
    }
    Ok(())
}
