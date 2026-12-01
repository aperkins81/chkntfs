//! $STANDARD_INFORMATION (0x10) parsing and consistency checks.
//! Spec (layout.h line 901): four sle64 timestamps at +0/+8/+16/+24,
//! FILE_ATTR_FLAGS at +32; NT 3.x records are 48 bytes, 3.0+ are 72.

use crate::attr::{types, Attribute};
use crate::error::Result;
use crate::mft::MftRecord;

#[derive(Debug, Clone, Default)]
pub struct StandardInfo {
    pub creation_time: i64,
    pub last_data_change_time: i64,
    #[allow(dead_code)] // parsed; repair focuses on zeroed create/data times
    pub last_mft_change_time: i64,
    #[allow(dead_code)] // parsed; repair focuses on zeroed create/data times
    pub last_access_time: i64,
    #[allow(dead_code)] // parsed; not checked beyond presence of $STANDARD_INFORMATION
    pub file_attributes: u32,
}

/// Extract the four $FILE_NAME timestamps from its raw content bytes
/// (creation at +8, data change +0x10, MFT change +0x18, access +0x20).
pub fn file_name_times(raw: &[u8]) -> (i64, i64, i64, i64) {
    if raw.len() < 0x28 {
        return (0, 0, 0, 0);
    }
    let t = |o: usize| i64::from_le_bytes(raw[o..o + 8].try_into().unwrap());
    (t(8), t(0x10), t(0x18), t(0x20))
}

impl StandardInfo {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 48 {
            return Err(crate::error::NtfsError::Parse(format!(
                "$STANDARD_INFORMATION content too short ({} bytes, need >= 48)",
                data.len()
            )));
        }
        let t = |o: usize| i64::from_le_bytes(data[o..o + 8].try_into().unwrap());
        Ok(Self {
            creation_time: t(0),
            last_data_change_time: t(8),
            last_mft_change_time: t(16),
            last_access_time: t(24),
            file_attributes: u32::from_le_bytes(data[32..36].try_into().unwrap()),
        })
    }

    /// Load from a record, if present and resident.
    pub fn of_record(rec: &MftRecord) -> Result<Option<StandardInfo>> {
        match si_attribute(rec) {
            Some(attr) => Ok(Some(Self::parse(rec.resident_data(&attr)?)?)),
            None => Ok(None),
        }
    }

    /// chkdsk-style sanity: SI timestamps must be set when the $FILE_NAME
    /// carries real times; zero/stale SI is the interrupted-write signature
    /// chkdsk repairs by copying the $FILE_NAME times into SI.
    pub fn timestamp_issue(&self, fname_raw: &[u8]) -> Option<String> {
        let (c, d, _m, _a) = file_name_times(fname_raw);
        if self.creation_time <= 0 && c > 0 {
            return Some(
                "$STANDARD_INFORMATION creation time is zero while $FILE_NAME carries a real time"
                    .into(),
            );
        }
        if self.last_data_change_time <= 0 && d > 0 {
            return Some(
                "$STANDARD_INFORMATION data-change time is zero while $FILE_NAME carries a real time"
                    .into(),
            );
        }
        None
    }
}

/// Rebuild SI content with timestamps copied from a $FILE_NAME (chkdsk's
/// repair when SI times are zero/stale). Returns patched content bytes.
pub fn sync_si_from_filename(si_content: &[u8], fname_raw: &[u8]) -> Vec<u8> {
    let mut out = si_content.to_vec();
    let (c, d, m, a) = file_name_times(fname_raw);
    let t = |o: &mut Vec<u8>, pos: usize, v: i64| {
        if pos + 8 <= o.len() {
            o[pos..pos + 8].copy_from_slice(&v.to_le_bytes());
        }
    };
    t(&mut out, 0, c);
    t(&mut out, 8, d);
    t(&mut out, 16, m);
    t(&mut out, 24, a);
    out
}

/// Find the $STANDARD_INFORMATION attribute of a record (resident, unnamed).
pub fn si_attribute<'a>(rec: &'a MftRecord) -> Option<Attribute<'a>> {
    rec.attributes()
        .flatten()
        .find(|a| a.type_id == types::STANDARD_INFORMATION && a.name.is_empty() && !a.non_resident)
}
