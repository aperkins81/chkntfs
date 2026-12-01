//! Shared USN_RECORD_V2/V3 parser for check + recover hints.

use crate::error::{NtfsError, Result};

/// One decoded change-journal record (subset useful for undeletion hints).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnRecord {
    pub length: u32,
    pub major: u16,
    pub minor: u16,
    pub file_ref: u64,
    pub parent_ref: u64,
    pub usn: i64,
    pub reason: u32,
    pub name: String,
}

/// Decode one USN_RECORD_V2/V3 at the start of `buf`.
pub fn parse_usn_record(buf: &[u8]) -> Result<UsnRecord> {
    if buf.len() < 0x3C {
        return Err(NtfsError::Parse("USN record truncated".into()));
    }
    let length = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let major = u16::from_le_bytes(buf[4..6].try_into().unwrap());
    let minor = u16::from_le_bytes(buf[6..8].try_into().unwrap());
    if !(2..=4).contains(&major) || length < 0x3C || length as usize > buf.len() {
        return Err(NtfsError::Parse(format!(
            "USN record bad header v{major}.{minor} len {length}"
        )));
    }
    let file_ref = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let parent_ref = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let usn = i64::from_le_bytes(buf[24..32].try_into().unwrap());
    // V2 layout: TimeStamp@32, Reason@40, SourceInfo@44, SecurityId@48,
    // FileAttributes@52, FileNameLength@56, FileNameOffset@58, name...
    let reason = u32::from_le_bytes(buf[40..44].try_into().unwrap());
    let name_len = u16::from_le_bytes(buf[56..58].try_into().unwrap()) as usize;
    let name_ofs = u16::from_le_bytes(buf[58..60].try_into().unwrap()) as usize;
    let name = if name_ofs > 0 && name_len > 0 && name_ofs + name_len <= length as usize {
        let units: Vec<u16> = buf[name_ofs..name_ofs + name_len]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes(c.try_into().unwrap()))
            .collect();
        String::from_utf16(&units).unwrap_or_default()
    } else {
        String::new()
    };
    Ok(UsnRecord {
        length,
        major,
        minor,
        file_ref,
        parent_ref,
        usn,
        reason,
        name,
    })
}

/// Walk a `$J` blob, skipping leading zero padding, collecting valid records.
pub fn parse_usn_stream(blob: &[u8], max_records: usize) -> Vec<UsnRecord> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    // Skip leading zeros (common sparse journal head).
    while pos + 8 <= blob.len() && blob[pos..pos + 8].iter().all(|&b| b == 0) {
        pos += 8;
        if pos > 4096 {
            break;
        }
    }
    while pos + 0x3C <= blob.len() && out.len() < max_records {
        match parse_usn_record(&blob[pos..]) {
            Ok(rec) => {
                let step = (rec.length as usize).max(8);
                pos += step;
                if !rec.name.is_empty() {
                    out.push(rec);
                }
            }
            Err(_) => {
                // Align forward and keep scanning (journal may be sparse).
                pos = (pos + 8) & !7;
                if pos == 0 {
                    break;
                }
            }
        }
    }
    out
}

/// True when the first record of a journal stream looks structurally valid.
pub fn first_record_looks_valid(head: &[u8]) -> bool {
    let start = if head.len() >= 16 && head[..8].iter().all(|&b| b == 0) {
        8
    } else {
        0
    };
    if head.len() < start + 8 {
        return false;
    }
    let len = u32::from_le_bytes(head[start..start + 4].try_into().unwrap());
    let major = u16::from_le_bytes(head[start + 4..start + 6].try_into().unwrap());
    (2..=4).contains(&major) && len >= 0x38 && (len as usize) <= 1 << 20
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_v2(name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
        let name_ofs = 0x3Cusize;
        let length = ((name_ofs + name_bytes.len() + 7) & !7) as u32;
        let mut buf = vec![0u8; length as usize];
        buf[0..4].copy_from_slice(&length.to_le_bytes());
        buf[4..6].copy_from_slice(&2u16.to_le_bytes()); // major
        buf[6..8].copy_from_slice(&0u16.to_le_bytes());
        buf[8..16].copy_from_slice(&42u64.to_le_bytes()); // file ref
        buf[16..24].copy_from_slice(&5u64.to_le_bytes()); // parent = root
        buf[56..58].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf[58..60].copy_from_slice(&(name_ofs as u16).to_le_bytes());
        buf[name_ofs..name_ofs + name_bytes.len()].copy_from_slice(&name_bytes);
        buf
    }

    #[test]
    fn parse_named_record() {
        let raw = sample_v2("gone.txt");
        let r = parse_usn_record(&raw).unwrap();
        assert_eq!(r.major, 2);
        assert_eq!(r.file_ref & 0xFFFF_FFFF_FFFF, 42);
        assert_eq!(r.name, "gone.txt");
        assert!(first_record_looks_valid(&raw));
    }

    #[test]
    fn stream_skips_zeros() {
        let mut blob = vec![0u8; 16];
        blob.extend_from_slice(&sample_v2("a.bin"));
        let recs = parse_usn_stream(&blob, 10);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].name, "a.bin");
    }
}
