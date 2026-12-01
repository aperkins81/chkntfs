//! $LogFile restart page parsing (spec: libntfs-3g logfile.h).
//!
//! The first log page is a RESTART_PAGE_HEADER ("RSTR", itself a
//! multi-sector record with update sequence fixups), optionally followed by a
//! second restart page, then "RCRD" record pages. An "empty" journal on a
//! cleanly formatted volume is all 0xFF — there are no restart pages at all.
//! If restart pages exist, the restart area's client table tells whether any
//! transaction is pending.

use crate::attr::types;
use crate::error::Result;
use crate::mst;
use crate::volume::{NtfsVolume, MFT_LOGFILE};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalState {
    /// Volume freshly formatted / journal fully cleared (all 0xFF or 0x00).
    Cleared,
    /// Restart pages present, no client records claim in-progress work.
    Clean,
    /// Restart pages present with client records marked allocated/active.
    HasPendingRecords,
    /// Pages present but unparseable (version or layout unknown).
    Unrecognized,
}

#[derive(Debug, Clone)]
pub struct RestartInfo {
    pub state: JournalState,
    pub size: u64,
    pub system_page_size: u32,
    pub log_page_size: u32,
    pub version: (u16, u16),
    /// Number of log clients in the client id table (v1.1+ restart area).
    pub log_clients: u16,
    pub details: String,
}

/// Inspect the journal: read up to the first two pages and classify.
pub fn inspect(vol: &NtfsVolume) -> Result<RestartInfo> {
    let rec = vol.read_record(MFT_LOGFILE)?;
    let attr = rec
        .find_attr(types::DATA)?
        .ok_or(crate::error::NtfsError::AttrNotFound {
            attr: types::DATA,
            wanted: "$LogFile $DATA",
            record: MFT_LOGFILE,
        })?;
    let size = match &attr.data {
        crate::attr::AttrData::NonResident { size, .. } => *size,
        crate::attr::AttrData::Resident(d) => d.len() as u64,
    };

    // Read the head of the log (first two system pages worth, capped).
    let head_len = (2 * 4096).min(size) as usize;
    let head = vol.read_attr_data(&attr, head_len as u64)?;

    let mut info = RestartInfo {
        state: JournalState::Unrecognized,
        size,
        system_page_size: 0,
        log_page_size: 0,
        version: (0, 0),
        log_clients: 0,
        details: String::new(),
    };

    if head.is_empty() || head.iter().all(|&b| b == 0xFF) {
        info.state = JournalState::Cleared;
        info.details = "no restart pages: journal cleared (all 0xFF)".into();
        return Ok(info);
    }
    if head.iter().all(|&b| b == 0x00) {
        info.state = JournalState::Cleared;
        info.details = "no restart pages: journal zeroed".into();
        return Ok(info);
    }

    // Assemble the first restart page. Page size is typically 4096 but the
    // real system_page_size lives in the header; validate it, then re-read
    // with the true size if needed. All short/corrupt pages fall through to
    // the pure classifier below, which is total (never panics).
    let mut page: Vec<u8>;
    let mut page_size = 4096usize;
    loop {
        if page_size > head.len() && page_size > head_len {
            // need a bigger read
            let want = page_size.min(size as usize);
            page = vol.read_attr_data(&attr, want as u64)?;
        } else {
            page = head[..page_size.min(head.len())].to_vec();
            if page.len() < page_size {
                page = vol.read_attr_data(&attr, page_size as u64)?;
            }
        }
        // RSTR header fields must be present before they are read.
        if page.len() < 24 || &page[0..4] != b"RSTR" {
            break;
        }
        let sys_page =
            u32::from_le_bytes(page[16..20].try_into().unwrap()) as usize;
        if sys_page != page_size && sys_page.is_power_of_two() && sys_page >= 512 {
            page_size = sys_page;
            continue; // re-read with the declared system page size
        }
        break;
    }

    let mut info = classify_restart_page(&page);
    info.size = size;
    Ok(info)
}

/// Pure (no I/O) restart-page classification for the first RSTR page:
/// magic check, update-sequence fixup application, and restart-area parse.
/// Total over arbitrary bytes: never panics, always classifies. Exposed so
/// the fuzz harness can drive it directly.
pub fn classify_restart_page(page: &[u8]) -> RestartInfo {
    let mut info = RestartInfo {
        state: JournalState::Unrecognized,
        size: 0,
        system_page_size: 0,
        log_page_size: 0,
        version: (0, 0),
        log_clients: 0,
        details: String::new(),
    };
    if page.len() < 4 {
        info.details = format!("restart page too short ({} bytes)", page.len());
        return info;
    }
    if &page[0..4] != b"RSTR" {
        info.details = format!("first page magic is {:?}", &page[0..4]);
        return info;
    }
    // RSTR pages are multi-sector protected: usa_ofs/usa_count at +4/+6.
    let mut fixed = page.to_vec();
    if let Err(e) = mst::apply_usa_fixups(&mut fixed, 512, "RSTR page 0") {
        info.details = format!("restart page fixups invalid: {e}");
        return info;
    }
    classify_restart_area(&fixed, &mut info);
    info
}

/// Parse the fixup-applied restart page's header and restart area.
/// `fixed` is a nonzero multiple of 512 bytes (guaranteed by the caller's
/// successful fixup application).
fn classify_restart_area(fixed: &[u8], info: &mut RestartInfo) {
    let system_page_size = u32::from_le_bytes(fixed[16..20].try_into().unwrap());
    let log_page_size = u32::from_le_bytes(fixed[20..24].try_into().unwrap());
    let restart_area_offset = u16::from_le_bytes(fixed[24..26].try_into().unwrap()) as usize;
    let minor = u16::from_le_bytes(fixed[26..28].try_into().unwrap());
    let major = u16::from_le_bytes(fixed[28..30].try_into().unwrap());
    info.system_page_size = system_page_size;
    info.log_page_size = log_page_size;
    info.version = (major, minor);

    // RESTART_AREA (v1.1) at restart_area_offset:
    //   0x00 current_lsn (8), 0x08 log_clients (u16) at +8, flags u16 at +0x0E,
    //   0x18 in_use... we only need log_clients and flags.
    if major == 1 && minor >= 1 && restart_area_offset + 0x10 <= fixed.len() {
        let flags = u16::from_le_bytes(
            fixed[restart_area_offset + 0x0E..restart_area_offset + 0x10]
                .try_into()
                .unwrap(),
        );
        let log_clients = u16::from_le_bytes(
            fixed[restart_area_offset + 0x08..restart_area_offset + 0x0A]
                .try_into()
                .unwrap(),
        );
        info.log_clients = log_clients;
        // RESTART_AREA_* flags (logfile.h): 0x0002 = volume clean mount flag,
        // 0x0004 = chkdsk has been run... A single flag bit does not prove
        // pending transactions; a positive client table with allocated
        // entries does. Conservative: >=1 client => report records present.
        if log_clients > 0 {
            info.state = if flags & 0x0002 != 0 {
                JournalState::Clean
            } else {
                JournalState::HasPendingRecords
            };
            info.details = format!(
                "restart area v{major}.{minor}: {log_clients} log client(s), flags {flags:#06x}"
            );
        } else {
            info.state = JournalState::Clean;
            info.details = format!("restart area v{major}.{minor}: no log clients");
        }
    } else {
        info.state = JournalState::Unrecognized;
        info.details = format!("unsupported restart area v{major}.{minor} or bad offset");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_rstr_page() -> Vec<u8> {
        // 4096-byte RSTR page: USA at 0x30 (9 entries for 8 sectors),
        // system/log page size 4096, restart area v1.1 at 0x40 with 1 client.
        let mut page = vec![0u8; 4096];
        page[0..4].copy_from_slice(b"RSTR");
        page[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        page[6..8].copy_from_slice(&9u16.to_le_bytes()); // 8 sectors + USN
        page[16..20].copy_from_slice(&4096u32.to_le_bytes());
        page[20..24].copy_from_slice(&4096u32.to_le_bytes());
        page[24..26].copy_from_slice(&0x40u16.to_le_bytes()); // restart area ofs
        page[26..28].copy_from_slice(&1u16.to_le_bytes()); // minor
        page[28..30].copy_from_slice(&1u16.to_le_bytes()); // major
        page[0x40 + 0x08..0x40 + 0x0A].copy_from_slice(&1u16.to_le_bytes()); // 1 client
        // USA: USN 7 at 0x30, fixups at 0x32..; sector tails hold the USN.
        page[0x30..0x32].copy_from_slice(&7u16.to_le_bytes());
        for s in 0..8 {
            let tail = s * 512 + 510;
            page[tail..tail + 2].copy_from_slice(&7u16.to_le_bytes());
        }
        page
    }

    #[test]
    fn classifies_valid_restart_page() {
        let info = classify_restart_page(&valid_rstr_page());
        assert_eq!(info.state, JournalState::HasPendingRecords);
        assert_eq!(info.version, (1, 1));
        assert_eq!(info.log_clients, 1);
    }

    // Regression (fuzz): short pages and garbage magic must classify, not panic.
    #[test]
    fn classify_total_over_arbitrary_bytes() {
        classify_restart_page(&[]);
        classify_restart_page(&[0x52]);
        classify_restart_page(b"RSTR");
        classify_restart_page(b"RSTRshort");
        let mut junk = vec![0xFFu8; 4096];
        junk[0..4].copy_from_slice(b"RSTR");
        junk[6..8].copy_from_slice(&0xFFFFu16.to_le_bytes());
        classify_restart_page(&junk);
    }
}
