//! `$BadClus:$Bad` sparse runlist helpers (chkdsk `/b` analog).
//!
//! NTFS records bad clusters in MFT record 8's named `$DATA` stream `$Bad`.
//! The stream is sparse and sized to the volume: non-sparse runs mark bad
//! LCNs (typically with VCN == LCN); everything else is a hole.

use crate::error::{NtfsError, Result};
use crate::runlist::{self, Run};

/// Collect LCNs listed as bad from a `$Bad` runlist (non-sparse runs).
pub fn bad_lcns_from_runs(runs: &[Run]) -> Vec<u64> {
    let mut out = Vec::new();
    for run in runs {
        let Some(lcn) = run.lcn else {
            continue;
        };
        for i in 0..run.length {
            out.push(lcn + i);
        }
    }
    out
}

/// Build a volume-covering sparse runlist with allocated runs only at `bad`
/// LCNs (VCN == LCN). `bad` must be sorted ascending and unique; out-of-range
/// entries are skipped. Empty `bad` yields a single all-sparse run.
pub fn runs_covering_bad(bad: &[u64], total_clusters: u64) -> Result<Vec<Run>> {
    if total_clusters == 0 {
        return Err(NtfsError::Parse(
            "$BadClus rescan: volume reports zero clusters".into(),
        ));
    }
    let mut runs = Vec::new();
    let mut vcn = 0u64;
    let mut i = 0usize;
    while i < bad.len() {
        let lcn = bad[i];
        if lcn >= total_clusters || lcn < vcn {
            i += 1;
            continue;
        }
        if lcn > vcn {
            runs.push(Run {
                vcn,
                lcn: None,
                length: lcn - vcn,
            });
        }
        // Coalesce contiguous bad LCNs into one allocated run.
        let start = lcn;
        let mut end = lcn + 1;
        i += 1;
        while i < bad.len() && bad[i] == end && end < total_clusters {
            end += 1;
            i += 1;
        }
        runs.push(Run {
            vcn: start,
            lcn: Some(start),
            length: end - start,
        });
        vcn = end;
    }
    if vcn < total_clusters {
        runs.push(Run {
            vcn,
            lcn: None,
            length: total_clusters - vcn,
        });
    }
    Ok(runs)
}

/// Rewrite a non-resident `$Bad` attribute's runlist in-place inside an
/// already-fixup-applied MFT record. Preserves attribute length; sets
/// allocated size from non-sparse clusters and data/initialized from
/// `data_size` (volume byte size).
pub fn patch_bad_runlist(
    record_raw: &mut [u8],
    attr_offset: usize,
    new_runs: &[Run],
    cluster_size: u64,
    data_size: u64,
) -> Result<()> {
    if attr_offset + 0x40 > record_raw.len() || record_raw[attr_offset + 8] == 0 {
        return Err(NtfsError::Parse(
            "$BadClus:$Bad is not a non-resident attribute".into(),
        ));
    }
    let attr_len =
        u32::from_le_bytes(record_raw[attr_offset + 4..attr_offset + 8].try_into().unwrap())
            as usize;
    let rl_ofs =
        u16::from_le_bytes(record_raw[attr_offset + 0x20..attr_offset + 0x22].try_into().unwrap())
            as usize;
    if rl_ofs < 0x40 || rl_ofs >= attr_len {
        return Err(NtfsError::Parse("$BadClus:$Bad bad runlist offset".into()));
    }
    let encoded = runlist::encode(new_runs)?;
    let room = attr_len - rl_ofs;
    if encoded.len() > room {
        return Err(NtfsError::Parse(format!(
            "$BadClus:$Bad encoded runlist ({} bytes) does not fit in room ({room})",
            encoded.len()
        )));
    }
    let start = attr_offset + rl_ofs;
    record_raw[start..start + encoded.len()].copy_from_slice(&encoded);
    for b in &mut record_raw[start + encoded.len()..attr_offset + attr_len] {
        *b = 0;
    }
    let last_vcn = runlist::total_vcn_length(new_runs).saturating_sub(1);
    let allocated_clusters: u64 = new_runs
        .iter()
        .filter(|r| r.lcn.is_some())
        .map(|r| r.length)
        .sum();
    let allocated = allocated_clusters * cluster_size;
    record_raw[attr_offset + 0x18..attr_offset + 0x20].copy_from_slice(&last_vcn.to_le_bytes());
    record_raw[attr_offset + 0x28..attr_offset + 0x30].copy_from_slice(&allocated.to_le_bytes());
    record_raw[attr_offset + 0x30..attr_offset + 0x38].copy_from_slice(&data_size.to_le_bytes());
    record_raw[attr_offset + 0x38..attr_offset + 0x40].copy_from_slice(&data_size.to_le_bytes());
    Ok(())
}

/// Keep only LCNs that still fail a probe. `is_still_bad` returns true when
/// the cluster should remain on the bad list.
pub fn prune_readable_bad<F>(listed: &[u64], mut is_still_bad: F) -> Vec<u64>
where
    F: FnMut(u64) -> bool,
{
    listed
        .iter()
        .copied()
        .filter(|&lcn| is_still_bad(lcn))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_drops_readable_cluster_from_synthetic_bad_list() {
        // Synthetic $Bad map: clusters 10 and 20 listed bad; 10 now reads clean.
        let listed = bad_lcns_from_runs(&[
            Run {
                vcn: 0,
                lcn: None,
                length: 10,
            },
            Run {
                vcn: 10,
                lcn: Some(10),
                length: 1,
            },
            Run {
                vcn: 11,
                lcn: None,
                length: 9,
            },
            Run {
                vcn: 20,
                lcn: Some(20),
                length: 1,
            },
            Run {
                vcn: 21,
                lcn: None,
                length: 79,
            },
        ]);
        assert_eq!(listed, vec![10, 20]);

        let still = prune_readable_bad(&listed, |lcn| lcn != 10);
        assert_eq!(still, vec![20]);

        let rebuilt = runs_covering_bad(&still, 100).expect("rebuild");
        assert_eq!(bad_lcns_from_runs(&rebuilt), vec![20]);
        assert_eq!(runlist::total_vcn_length(&rebuilt), 100);
        // Round-trip through encode/decode.
        let enc = runlist::encode(&rebuilt).expect("encode");
        let dec = runlist::decode(&enc).expect("decode");
        assert_eq!(bad_lcns_from_runs(&dec), vec![20]);
    }

    #[test]
    fn empty_bad_is_all_sparse() {
        let runs = runs_covering_bad(&[], 50).expect("empty");
        assert!(bad_lcns_from_runs(&runs).is_empty());
        assert_eq!(runs.len(), 1);
        assert!(runs[0].lcn.is_none());
        assert_eq!(runs[0].length, 50);
    }

    #[test]
    fn coalesce_contiguous_bad_clusters() {
        let runs = runs_covering_bad(&[5, 6, 7], 20).expect("contig");
        let allocated: Vec<_> = runs.iter().filter(|r| r.lcn.is_some()).collect();
        assert_eq!(allocated.len(), 1);
        assert_eq!(allocated[0].lcn, Some(5));
        assert_eq!(allocated[0].length, 3);
    }
}
