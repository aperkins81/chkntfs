//! NTFS compression-unit decoding, ported from libntfs-3g compress.c
//! (ntfs_decompress). Used to *verify* compressed file data in checks.
//!
//! Format: each compression unit is a sequence of 4 KiB sub-blocks. Each
//! sub-block starts with a 2-byte header: bits 0-11 = compressed size - 3,
//! bit 15 = compressed flag, 0 = end of unit data. A compressed sub-block is
//! a token stream: each tag byte describes 8 tokens — bit 1 = phrase token
//! (two bytes: back-reference with length), bit 0 = symbol (literal byte).

use crate::error::{NtfsError, Result};

pub const NTFS_SB_SIZE: usize = 0x1000;
pub const SB_SIZE_MASK: u16 = 0x0FFF;
pub const SB_IS_COMPRESSED: u16 = 0x8000;

/// Decompress `src` (one compression unit's compressed bytes) into `dest`.
/// Faithful port of ntfs_decompress(); returns a parse error on malformed
/// input rather than a C-style errno.
pub fn decompress_unit(dest: &mut [u8], src: &[u8]) -> std::result::Result<(), String> {
    let cb_end = src.len();
    let dest_end = dest.len();
    let mut cb = 0usize; // position in src
    let mut d = 0usize; // position in dest

    'next_sb: loop {
        if cb == cb_end || d == dest_end {
            return Ok(()); // complete
        }
        if cb_end - cb < 2 {
            return Err("truncated sub-block header".into());
        }
        let hdr = u16::from_le_bytes(src[cb..cb + 2].try_into().unwrap());
        if hdr == 0 {
            return Ok(()); // complete
        }
        let dest_sb_start = d;
        let dest_sb_end = d + NTFS_SB_SIZE;
        if dest_sb_end > dest_end {
            return Err("sub-block destination overflow".into());
        }
        if cb_end - cb < 6 {
            return Err("truncated sub-block".into());
        }
        let cb_sb_start = cb;
        let cb_sb_end = cb_sb_start + (hdr & SB_SIZE_MASK) as usize + 3;
        if cb_sb_end > cb_end {
            return Err("compressed sub-block overflows unit data".into());
        }

        if hdr & SB_IS_COMPRESSED == 0 {
            // Uncompressed sub-block: 4096 literal bytes.
            cb += 2;
            if cb_sb_end - cb != NTFS_SB_SIZE {
                return Err("uncompressed sub-block not full size".into());
            }
            dest[d..d + NTFS_SB_SIZE].copy_from_slice(&src[cb..cb + NTFS_SB_SIZE]);
            cb += NTFS_SB_SIZE;
            d += NTFS_SB_SIZE;
            continue 'next_sb;
        }

        // Compressed sub-block.
        cb += 2;
        'next_tag: loop {
            if cb > cb_sb_end || d > dest_sb_end {
                return Err("token stream out of range".into());
            }
            if cb == cb_sb_end || d == dest_sb_end {
                break; // finish compressed sub-block
            }
            let mut tag = src[cb];
            cb += 1;
            for _token in 0..8 {
                if cb > cb_sb_end || d > dest_sb_end {
                    return Err("token out of range".into());
                }
                if cb == cb_sb_end || d == dest_sb_end {
                    break 'next_tag;
                }
                if tag & 1 == 0 {
                    // Symbol token: one literal byte.
                    dest[d] = src[cb];
                    d += 1;
                    cb += 1;
                } else {
                    // Phrase token.
                    if d == dest_sb_start {
                        return Err("phrase token first in sub-block".into());
                    }
                    if cb_sb_end - cb < 2 {
                        return Err("truncated phrase token".into());
                    }
                    // lg = floor(log2(dest position in sb - 1) capped at 4)
                    let mut lg = 0u16;
                    let mut i = (d - dest_sb_start - 1) as u16;
                    while i >= 0x10 {
                        i >>= 1;
                        lg += 1;
                    }
                    let pt = u16::from_le_bytes(src[cb..cb + 2].try_into().unwrap());
                    let back = ((pt >> (12 - lg)) as usize) + 1;
                    if back > d - dest_sb_start {
                        return Err("phrase back-reference underflows sub-block".into());
                    }
                    let dest_back_addr = d - back;
                    let length = ((pt & (0x0FFF >> lg)) as usize) + 3;
                    if d + length > dest_sb_end {
                        return Err("phrase length overflows sub-block".into());
                    }
                    // Copy with correct overlapping behaviour.
                    let max_non_overlap = d - dest_back_addr;
                    if length <= max_non_overlap {
                        dest.copy_within(dest_back_addr..dest_back_addr + length, d);
                        d += length;
                    } else {
                        dest.copy_within(
                            dest_back_addr..dest_back_addr + max_non_overlap,
                            d,
                        );
                        let mut dd = d + max_non_overlap;
                        let mut ss = dest_back_addr + max_non_overlap;
                        for _ in 0..(length - max_non_overlap) {
                            dest[dd] = dest[ss];
                            dd += 1;
                            ss += 1;
                        }
                        d += length;
                    }
                    cb += 2;
                }
                tag >>= 1;
            }
        }
        // Fill an incomplete sub-block with zeros.
        if d < dest_sb_end {
            dest[d..dest_sb_end].fill(0);
            d = dest_sb_end;
        }
        // If the input had bytes left over, skip them (libntfs parity).
        cb = cb_sb_end;
    }
}

/// Byte size of one compression unit for an attribute with the header's
/// compression_unit value (log2 of unit size in clusters).
pub fn unit_size_bytes(cluster_size: u64, compression_unit: u16) -> u64 {
    if compression_unit > 20 || compression_unit == 0 {
        return 0;
    }
    cluster_size << compression_unit
}

/// Read the raw (compressed) on-disk bytes of one unit's allocated clusters
/// from a runlist, skipping sparse holes. Returns (bytes, allocated_clusters).
pub fn read_unit_raw(
    vol: &crate::volume::NtfsVolume,
    runlist: &[crate::runlist::Run],
    unit_vcn: u64,
    unit_clusters: u64,
) -> Result<(Vec<u8>, u64)> {
    let cluster = vol.bytes_per_cluster();
    let mut buf = Vec::new();
    let mut allocated = 0u64;
    for run in runlist {
        // Runs before/after this unit are irrelevant.
        if run.vcn + run.length <= unit_vcn || run.vcn >= unit_vcn + unit_clusters {
            continue;
        }
        let overlap_start = unit_vcn.max(run.vcn);
        let overlap_end = (unit_vcn + unit_clusters).min(run.vcn + run.length);
        if let Some(lcn) = run.lcn {
            let src = lcn * cluster + (overlap_start - run.vcn) * cluster;
            let n = ((overlap_end - overlap_start) * cluster) as usize;
            let mut chunk = vec![0u8; n];
            vol.disk.read_exact_at(&mut chunk, src)?;
            buf.extend_from_slice(&chunk);
            allocated += overlap_end - overlap_start;
        }
    }
    Ok((buf, allocated))
}

/// Validate one compression unit: classify and decompress when compressed.
/// `unit_vcn`/`unit_clusters` locate the unit; `expected_out` is how many
/// decompressed bytes this unit should produce (unit size, or less for the
/// final unit).
pub fn verify_unit(
    vol: &crate::volume::NtfsVolume,
    runlist: &[crate::runlist::Run],
    unit_vcn: u64,
    unit_clusters: u64,
    unit_bytes: usize,
    expected_out: usize,
) -> std::result::Result<(), String> {
    let (raw, allocated) = read_unit_raw(vol, runlist, unit_vcn, unit_clusters)
        .map_err(|e| e.to_string())?;
    if allocated == 0 {
        return Ok(()); // sparse unit: all zeros, fine
    }
    if allocated == unit_clusters {
        return Ok(()); // stored uncompressed: raw bytes, fine
    }
    if raw.is_empty() {
        return Err("compressed unit has no data".into());
    }
    let mut out = vec![0u8; unit_bytes];
    decompress_unit(&mut out, &raw)?;
    // The unit must decompress to its full size; the caller checks the
    // trailing (uninitialized) region against expected_out.
    if expected_out > unit_bytes {
        return Err("expected output exceeds unit size".into());
    }
    Ok(())
}

// Silence unused import lint helper.
#[allow(dead_code)]
fn _unused(e: NtfsError) -> String {
    e.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sub-block header: size bits = total sub-block bytes - 3.
    fn hdr(is_compressed: bool, total_bytes: usize) -> u16 {
        let h = ((total_bytes - 3) & SB_SIZE_MASK as usize) as u16;
        if is_compressed {
            h | SB_IS_COMPRESSED
        } else {
            h
        }
    }

    #[test]
    fn uncompressed_sub_block() {
        // One uncompressed 4096-byte sub-block: hdr(0x0FFF, no compress bit).
        let mut src = Vec::new();
        src.extend_from_slice(&hdr(false, 2 + NTFS_SB_SIZE).to_le_bytes());
        src.extend_from_slice(&(0..NTFS_SB_SIZE).map(|i| 0x41u8.wrapping_add(i as u8)).collect::<Vec<u8>>());
        src.push(0);
        src.push(0); // end marker
        let mut dest = vec![0u8; NTFS_SB_SIZE];
        decompress_unit(&mut dest, &src).unwrap();
        assert_eq!(dest[0], 0x41);
        assert_eq!(dest[NTFS_SB_SIZE - 1], 0x41u8.wrapping_add((NTFS_SB_SIZE - 1) as u8));
    }

    #[test]
    fn literal_symbols_then_zero_fill() {
        // tag 0x00 = 8 symbol tokens, then end of sub-block; rest zero-filled.
        let mut src = Vec::new();
        let lit: Vec<u8> = b"12345678".to_vec();
        let total = 2 + 1 + lit.len(); // header + tag + literals
        src.extend_from_slice(&hdr(true, total).to_le_bytes());
        src.push(0x00); // 8 symbols
        src.extend_from_slice(&lit);
        src.push(0);
        src.push(0);
        let mut dest = vec![0u8; NTFS_SB_SIZE];
        decompress_unit(&mut dest, &src).unwrap();
        assert_eq!(&dest[..8], b"12345678");
        assert!(dest[8..].iter().all(|&b| b == 0));
    }

    #[test]
    fn phrase_token_overlapping_copy() {
        // tag 0b100: symbol, symbol, phrase(back=1, len=5) -> "ABBBBBB".
        // dest pos at phrase = 2, lg=0, back=(pt>>12)+1=1, len=(pt&0xFFF)+3=5.
        let pt: u16 = (0 << 12) | (5 - 3);
        let mut src = Vec::new();
        let total = 2 + 1 + 2 + 2; // header + tag + 2 literals + phrase
        src.extend_from_slice(&hdr(true, total).to_le_bytes());
        src.push(0b100); // t0 symbol, t1 symbol, t2 phrase
        src.push(b'A');
        src.push(b'B');
        src.extend_from_slice(&pt.to_le_bytes());
        src.push(0);
        src.push(0);
        let mut dest = vec![0u8; NTFS_SB_SIZE];
        decompress_unit(&mut dest, &src).unwrap();
        assert_eq!(&dest[..7], b"ABBBBBB");
        assert!(dest[7..].iter().all(|&b| b == 0));
    }

    #[test]
    fn phrase_back_reference_underflow_rejected() {
        // Phrase token as FIRST token of sub-block is illegal.
        let pt: u16 = 0;
        let mut src = Vec::new();
        let total = 2 + 1 + 2;
        src.extend_from_slice(&hdr(true, total).to_le_bytes());
        src.push(0b001); // phrase first
        src.extend_from_slice(&pt.to_le_bytes());
        let mut dest = vec![0u8; NTFS_SB_SIZE];
        assert!(decompress_unit(&mut dest, &src).is_err());
    }

    #[test]
    fn unit_size_math() {
        assert_eq!(unit_size_bytes(4096, 4), 65536);
        assert_eq!(unit_size_bytes(4096, 0), 0);
        assert_eq!(unit_size_bytes(4096, 21), 0);
    }
}
