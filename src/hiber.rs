//! Windows hibernation / Fast Startup detection via root `hiberfil.sys`.
//!
//! Clearing the dirty flag (or deleting hiberfil) from Linux while a
//! hibernated session is present can discard that session. chkntfs detects
//! the file and its well-known `$DATA` magic so `check` can warn and `fix`
//! can refuse to plan clear-dirty unless `--force` is given.

use crate::attr::{types, AttrData, Attribute};
use crate::error::Result;
use crate::index::{file_record_numbers, walk_directory_index};
use crate::upcase::UpCase;
use crate::volume::{volume_metadata, NtfsVolume, MFT_ROOT};
use std::cmp::Ordering;

/// Outcome of scanning the volume for hibernation markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HiberStatus {
    /// No hibernation markers (or file present but clean volume without magic).
    NotHibernated,
    /// `hiberfil.sys` `$DATA` starts with a known hibernation magic.
    HibernatedConfirmed,
    /// Root `hiberfil.sys` exists, volume is dirty, but magic was unreadable.
    HibernatedSuspected,
}

impl HiberStatus {
    /// Confirmed or suspected hibernation — clear-dirty should be blocked.
    pub fn is_hibernated(self) -> bool {
        matches!(
            self,
            Self::HibernatedConfirmed | Self::HibernatedSuspected
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotHibernated => "not-hibernated",
            Self::HibernatedConfirmed => "confirmed",
            Self::HibernatedSuspected => "suspected",
        }
    }
}

/// Known Windows hibernation / Fast Startup file magics (first 4 bytes).
pub const HIBER_MAGICS: &[&[u8; 4]] = &[b"HIBR", b"hibr", b"WAKE", b"wake"];

/// True when `buf` begins with one of [`HIBER_MAGICS`].
pub fn magic_matches(buf: &[u8]) -> bool {
    buf.len() >= 4 && HIBER_MAGICS.iter().any(|m| &buf[..4] == m.as_slice())
}

fn utf16_name(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn attr_data_size(attr: &Attribute<'_>) -> u64 {
    match &attr.data {
        AttrData::Resident(d) => d.len() as u64,
        AttrData::NonResident { size, .. } => *size,
    }
}

/// Look up root `hiberfil.sys` (case-insensitive via `$UpCase`) and classify.
pub fn detect_hibernation(vol: &NtfsVolume) -> Result<HiberStatus> {
    let dirty = volume_metadata(vol)?.1.is_dirty();
    let upcase = match UpCase::load(vol) {
        Ok(u) => u,
        Err(_) => return Ok(HiberStatus::NotHibernated),
    };

    let root = match vol.read_record(MFT_ROOT) {
        Ok(r) => r,
        Err(_) => return Ok(HiberStatus::NotHibernated),
    };
    let nums = file_record_numbers(vol, &root);
    let mut records = Vec::with_capacity(nums.len());
    for n in nums {
        match vol.read_record(n) {
            Ok(r) => records.push(r),
            Err(_) => continue,
        }
    }
    if records.is_empty() {
        return Ok(HiberStatus::NotHibernated);
    }

    let mut findings = Vec::new();
    let entries = walk_directory_index(vol, &records, &upcase, &mut findings);
    let target = utf16_name("hiberfil.sys");
    let Some(entry) = entries.into_iter().find(|de| {
        upcase.collate_names(&de.fname.name_units, &target) == Ordering::Equal
    }) else {
        return Ok(HiberStatus::NotHibernated);
    };

    classify_hiberfil(vol, entry.record, dirty)
}

fn classify_hiberfil(vol: &NtfsVolume, record_num: u64, dirty: bool) -> Result<HiberStatus> {
    let base = match vol.read_record(record_num) {
        Ok(r) => r,
        Err(_) => {
            return Ok(if dirty {
                HiberStatus::HibernatedSuspected
            } else {
                HiberStatus::NotHibernated
            });
        }
    };
    let nums = file_record_numbers(vol, &base);
    let mut records = Vec::with_capacity(nums.len());
    for n in nums {
        if let Ok(r) = vol.read_record(n) {
            records.push(r);
        }
    }

    let Some(attr) = records.iter().find_map(|rec| rec.find_attr(types::DATA).ok().flatten())
    else {
        return Ok(if dirty {
            HiberStatus::HibernatedSuspected
        } else {
            HiberStatus::NotHibernated
        });
    };

    if attr_data_size(&attr) == 0 {
        return Ok(if dirty {
            HiberStatus::HibernatedSuspected
        } else {
            HiberStatus::NotHibernated
        });
    }

    match vol.read_attr_data(&attr, 8) {
        Ok(head) if magic_matches(&head) => Ok(HiberStatus::HibernatedConfirmed),
        Ok(_) => Ok(HiberStatus::NotHibernated),
        Err(_) => Ok(if dirty {
            HiberStatus::HibernatedSuspected
        } else {
            HiberStatus::NotHibernated
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_detects_known_prefixes() {
        assert!(magic_matches(b"HIBRxxxx"));
        assert!(magic_matches(b"hibr"));
        assert!(magic_matches(b"WAKE\0\0\0\0"));
        assert!(magic_matches(b"wakeFILE"));
        assert!(!magic_matches(b"HIB"));
        assert!(!magic_matches(b""));
        assert!(!magic_matches(b"XXXX"));
        assert!(!magic_matches(b"Hibr")); // mixed case not in the set
    }

    #[test]
    fn status_is_hibernated() {
        assert!(!HiberStatus::NotHibernated.is_hibernated());
        assert!(HiberStatus::HibernatedConfirmed.is_hibernated());
        assert!(HiberStatus::HibernatedSuspected.is_hibernated());
        assert_eq!(HiberStatus::HibernatedConfirmed.as_str(), "confirmed");
        assert_eq!(HiberStatus::HibernatedSuspected.as_str(), "suspected");
    }
}
