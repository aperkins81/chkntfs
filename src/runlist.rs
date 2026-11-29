//! Runlist (data runs) decoding for non-resident attributes.
//!
//! A runlist maps virtual cluster numbers (VCNs) to logical cluster numbers
//! (LCNs). Each run is encoded as a header byte: low nibble = length field
//! size, high nibble = offset field size. Lengths are unsigned LE; offsets
//! are *signed* LE deltas from the previous run's LCN. An offset of -1
//! (all bits set) marks a sparse run.

use crate::error::{NtfsError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// First VCN covered by this run.
    pub vcn: u64,
    /// First LCN of the run, or `None` for a sparse run.
    pub lcn: Option<u64>,
    /// Length in clusters.
    pub length: u64,
}

/// Decode a runlist. `data` should start at the runlist offset within the
/// attribute header (past the header fields).
pub fn decode(data: &[u8]) -> Result<Vec<Run>> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut vcn: u64 = 0;
    let mut lcn: i128 = 0; // running absolute LCN as signed to allow sparse -1

    loop {
        if pos >= data.len() {
            // A well-formed runlist is always zero-terminated, so hitting the
            // end without one is technically malformed, but be lenient.
            break;
        }
        let header = data[pos];
        if header == 0 {
            break; // end of runlist
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = (header >> 4) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 {
            return Err(NtfsError::BadRunlistHeader {
                header,
                offset: pos,
            });
        }
        pos += 1;
        if pos + len_size + off_size > data.len() {
            return Err(NtfsError::RunlistTruncated { offset: pos });
        }

        let mut length: u64 = 0;
        for i in (0..len_size).rev() {
            length |= u64::from(data[pos + i]) << (8 * i);
        }
        pos += len_size;

        let mut delta: i128 = 0;
        for i in (0..off_size).rev() {
            delta |= i128::from(data[pos + i]) << (8 * i);
        }
        // Sign-extend delta from off_size*8 bits (only when an offset exists).
        let bits = off_size * 8;
        if off_size > 0 && bits < 128 && delta & (1i128 << (bits - 1)) != 0 {
            delta |= -1i128 << bits;
        }
        pos += off_size;

        // Per the NTFS data-runs spec: an omitted offset field (offset size 0)
        // means the run is unmapped/sparse — $BadClus/$BAD uses this encoding.
        let is_sparse = (off_size > 0 && delta == -1) || off_size == 0;
        if !is_sparse {
            lcn += delta;
        }

        let run_lcn = if is_sparse {
            None // sparse
        } else {
            if lcn < 0 {
                return Err(NtfsError::Parse(format!(
                    "runlist offset underflow at byte {pos} (lcn {lcn})"
                )));
            }
            Some(lcn as u64)
        };

        runs.push(Run {
            vcn,
            lcn: run_lcn,
            length,
        });
        vcn += length;
    }

    Ok(runs)
}

/// Map a VCN to (start LCN, run-relative offset) using a decoded runlist.
pub fn vcn_to_lcn(runs: &[Run], vcn: u64) -> Option<(Option<u64>, u64)> {
    for run in runs {
        if vcn < run.vcn + run.length {
            return Some((run.lcn, vcn - run.vcn));
        }
    }
    None
}

/// Total clusters covered by the runlist.
pub fn total_vcn_length(runs: &[Run]) -> u64 {
    runs.last().map(|r| r.vcn + r.length).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_single_run() {
        // header: len=1 byte, off=2 bytes; length=0x20; offset=0x0010
        let data = [0x21, 0x20, 0x10, 0x00, 0x00];
        let runs = decode(&data).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].vcn, 0);
        assert_eq!(runs[0].lcn, Some(0x10));
        assert_eq!(runs[0].length, 0x20);
        assert_eq!(vcn_to_lcn(&runs, 0x1F), Some((Some(0x10), 0x1F)));
        assert_eq!(vcn_to_lcn(&runs, 0x20), None);
    }

    #[test]
    fn decodes_consecutive_runs_with_negative_delta() {
        // run 1: len 8 @ lcn 100; run 2: len 4 @ lcn 50 (delta -50)
        let mut data = vec![0x21, 8, 100, 0];
        data.push(0x11); // len=1 byte, off=1 byte
        data.push(4); // length
        let neg: i8 = -50;
        data.push(neg as u8); // signed delta
        data.push(0x00); // terminator
        let runs = decode(&data).unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[1].vcn, 8);
        assert_eq!(runs[1].lcn, Some(50));
        assert_eq!(runs[1].length, 4);
    }

    #[test]
    fn decodes_sparse_run() {
        // run 1: len 4 @ lcn 0x64; run 2: len 2, sparse (offset = -1)
        let data = [0x21, 4, 0x64, 0x00, 0x31, 2, 0xFF, 0xFF, 0xFF, 0x00];
        let runs = decode(&data).unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].lcn, Some(0x64));
        assert_eq!(runs[1].vcn, 4);
        assert_eq!(runs[1].lcn, None);
        assert_eq!(runs[1].length, 2);
        assert_eq!(vcn_to_lcn(&runs, 5), Some((None, 1)));
    }

    #[test]
    fn rejects_bad_header() {
        assert!(decode(&[0x01]).is_err()); // len_size = 0
        assert!(decode(&[0xF2, 0, 0]).is_err()); // len_size = 2 ok? off=15 > 8
    }
}
