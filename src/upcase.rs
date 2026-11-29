//! $UpCase table loading and COLLATION_FILE_NAME ordering
//! (spec: libntfs-3g collate.c ntfs_collate_file_name + unistr.c
//! ntfs_names_full_collate, CASE_SENSITIVE mode).

use crate::attr::types;
use crate::error::Result;
use crate::filename::FileNameAttr;
use crate::volume::{NtfsVolume, MFT_UPCASE};
use std::cmp::Ordering;

#[derive(Debug, Clone)]
pub struct UpCase {
    /// Table of 128KiB / 2 UTF-16 code units (upcase_len in libntfs terms).
    pub table: Vec<u16>,
}

impl UpCase {
    /// Load $UpCase from MFT record 10 (unnamed $DATA, 128KiB on NT 3.1+).
    pub fn load(vol: &NtfsVolume) -> Result<Self> {
        let rec = vol.read_record(MFT_UPCASE)?;
        let attr = rec
            .find_attr(types::DATA)?
            .ok_or(crate::error::NtfsError::AttrNotFound {
                attr: types::DATA,
                wanted: "$UpCase $DATA",
                record: MFT_UPCASE,
            })?;
        let blob = vol.read_attr_data_all(&attr)?;
        let table: Vec<u16> = blob
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes(c.try_into().unwrap()))
            .collect();
        Ok(Self { table })
    }

    pub fn upcase(&self, c: u16) -> u16 {
        let idx = c as usize;
        if idx < self.table.len() {
            self.table[idx]
        } else {
            c
        }
    }

    /// COLLATION_FILE_NAME ordering, mirroring ntfs_names_full_collate with
    /// CASE_SENSITIVE: pairwise upcased comparison, shorter name sorts first
    /// when one is a prefix of the other.
    pub fn collate_names(&self, a: &[u16], b: &[u16]) -> Ordering {
        let n = a.len().min(b.len());
        for i in 0..n {
            let ua = self.upcase(a[i]);
            let ub = self.upcase(b[i]);
            match ua.cmp(&ub) {
                Ordering::Equal => continue,
                other => return other,
            }
        }
        a.len().cmp(&b.len())
    }

    /// Compare two FILE_NAME keys as index keys (whole FILE_NAME_ATTR content,
    /// collation reads the embedded name).
    pub fn collate_file_names(&self, a: &FileNameAttr, b: &FileNameAttr) -> Ordering {
        self.collate_names(&a.name_units, &b.name_units)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upcase() -> UpCase {
        // identity table with one override: 'a' -> 'A'
        let mut table: Vec<u16> = (0u16..128).collect();
        table['a' as usize] = 'A' as u16;
        UpCase { table }
    }

    #[test]
    fn collation_upcases_and_orders() {
        let u = upcase();
        let a: Vec<u16> = "apple".utf16_units();
        let b: Vec<u16> = "Banana".utf16_units();
        // 'A' (0x41) < 'B' (0x42)
        assert_eq!(u.collate_names(&a, &b), Ordering::Less);
        let c: Vec<u16> = "apple".utf16_units();
        assert_eq!(u.collate_names(&a, &c), Ordering::Equal);
        let d: Vec<u16> = "apples".utf16_units();
        assert_eq!(u.collate_names(&a, &d), Ordering::Less); // prefix first
    }

    trait Utf16Units {
        fn utf16_units(&self) -> Vec<u16>;
    }
    impl Utf16Units for &str {
        fn utf16_units(&self) -> Vec<u16> {
            self.encode_utf16().collect()
        }
    }
    impl Utf16Units for str {
        fn utf16_units(&self) -> Vec<u16> {
            self.encode_utf16().collect()
        }
    }
}
