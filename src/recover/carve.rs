//! R4 signature carving over free clusters (PhotoRec-style).
//!
//! v0.5.0: contiguous-only carve. v0.8.0 (R6): opt-in fragmented carving via
//! `--carve --fragmented` — greedy best-first chaining with a small beam over
//! ordered candidate clusters, using per-signature `block_score` hooks and a
//! whole-file `validate_final` acceptance gate. Candidates are `$Bitmap` free
//! clusters when the bitmap is readable. Without it, in-use MFT runs supply
//! the unreferenced pool (`mft-unref`); if that walk finds nothing, each
//! header beams over the next `--fragmented-budget` clusters (`header-window`).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use sha2::{Digest, Sha256};

use crate::attr::{types, AttrData};
use crate::events::{ClusterState, ProgressEvent, ProgressSink};
#[cfg(test)]
use crate::events::NullSink;
use crate::volume::MFT_BITMAP;

use super::extract::{RecoverOptions, RecoverVolume};
use super::manifest::{ManifestEntry, ManifestWriter, RecoverStatus, UnreadableRangeSer};
use super::reader::{SectorReader, UnreadableRange};

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

/// Per-cluster plausibility scorer for fragmented reassembly.
#[derive(Clone, Copy)]
enum Scorer {
    /// JPEG: entropy + marker walk.
    Jpeg,
    /// PNG: chunk-CRC continuation across the chain/buffer boundary.
    Png,
    /// ZIP: local-header continuation + entropy.
    Zip,
    /// Generic: byte entropy only.
    Entropy,
}

/// Whole-file acceptance gate for fragmented reassembly.
#[derive(Clone, Copy)]
enum Validator {
    Jpeg,
    Png,
    Zip,
    /// Footer presence (always true for footer-less signatures).
    Footer,
    /// OLE compound file: sector shift at `0x1E` is 9 or 12.
    Ole,
    /// ISO BMFF: first atom size is in `8..=max_len`.
    Mp4,
    /// ID3: the four size bytes at offset 6 are syncsafe.
    Mp3,
    /// SQLite: page size at offset 16 is a power of two from 512 to 65536.
    Sqlite,
}

/// One built-in file signature.
struct Sig {
    name: &'static str,
    ext: &'static str,
    header: &'static [u8],
    /// Byte offset of `header`. Offset 0 wins over a later offset.
    header_at: usize,
    /// Optional footer; when present, carve ends at footer (inclusive).
    footer: Option<&'static [u8]>,
    /// Max bytes to emit when no footer is found.
    max_len: u64,
    /// v0.8.0 hook: per-cluster plausibility for fragmented reassembly.
    scorer: Scorer,
    /// v0.8.0 hook: whole-file acceptance gate for fragmented reassembly.
    validator: Validator,
}

const SIGS: &[Sig] = &[
    Sig {
        name: "jpeg",
        ext: "jpg",
        header: &[0xFF, 0xD8, 0xFF],
        header_at: 0,
        footer: Some(&[0xFF, 0xD9]),
        max_len: 32 * 1024 * 1024,
        scorer: Scorer::Jpeg,
        validator: Validator::Jpeg,
    },
    Sig {
        name: "png",
        ext: "png",
        header: &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
        header_at: 0,
        footer: Some(&[0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82]),
        max_len: 64 * 1024 * 1024,
        scorer: Scorer::Png,
        validator: Validator::Png,
    },
    Sig {
        name: "gif",
        ext: "gif",
        header: b"GIF8",
        header_at: 0,
        footer: Some(&[0x00, 0x3B]),
        max_len: 16 * 1024 * 1024,
        scorer: Scorer::Entropy,
        validator: Validator::Footer,
    },
    Sig {
        name: "pdf",
        ext: "pdf",
        header: b"%PDF-",
        header_at: 0,
        footer: Some(b"%%EOF"),
        max_len: 64 * 1024 * 1024,
        scorer: Scorer::Entropy,
        validator: Validator::Footer,
    },
    Sig {
        name: "zip",
        ext: "zip",
        header: &[0x50, 0x4B, 0x03, 0x04],
        header_at: 0,
        footer: Some(&[0x50, 0x4B, 0x05, 0x06]),
        max_len: 64 * 1024 * 1024,
        scorer: Scorer::Zip,
        validator: Validator::Zip,
    },
    Sig {
        name: "elf",
        ext: "elf",
        header: &[0x7F, 0x45, 0x4C, 0x46],
        header_at: 0,
        footer: None,
        max_len: 16 * 1024 * 1024,
        scorer: Scorer::Entropy,
        validator: Validator::Footer,
    },
    Sig {
        name: "pe",
        ext: "exe",
        header: &[0x4D, 0x5A],
        header_at: 0,
        footer: None,
        max_len: 16 * 1024 * 1024,
        scorer: Scorer::Entropy,
        validator: Validator::Footer,
    },
    Sig {
        name: "ole",
        ext: "ole",
        header: &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
        header_at: 0,
        footer: None,
        max_len: 32 * 1024 * 1024,
        scorer: Scorer::Entropy,
        validator: Validator::Ole,
    },
    Sig {
        name: "mp4",
        ext: "mp4",
        header: b"ftyp",
        header_at: 4,
        footer: None,
        max_len: 64 * 1024 * 1024,
        scorer: Scorer::Entropy,
        validator: Validator::Mp4,
    },
    Sig {
        name: "mp3",
        ext: "mp3",
        header: b"ID3",
        header_at: 0,
        footer: None,
        max_len: 16 * 1024 * 1024,
        scorer: Scorer::Entropy,
        validator: Validator::Mp3,
    },
    Sig {
        name: "sqlite",
        ext: "sqlite",
        header: b"SQLite format 3\0",
        header_at: 0,
        footer: None,
        max_len: 64 * 1024 * 1024,
        scorer: Scorer::Entropy,
        validator: Validator::Sqlite,
    },
];

/// Longest header at offset 0 wins. A later `header_at` matches only when
/// nothing at offset 0 did.
fn match_sig(buf: &[u8]) -> Option<&'static Sig> {
    let mut best_at_zero: Option<&'static Sig> = None;
    for sig in SIGS {
        if sig.header_at != 0 || !sig.header_matches(buf) {
            continue;
        }
        if best_at_zero.is_none_or(|best| sig.header.len() > best.header.len()) {
            best_at_zero = Some(sig);
        }
    }
    if let Some(sig) = best_at_zero {
        return Some(sig);
    }
    SIGS.iter()
        .find(|sig| sig.header_at != 0 && sig.header_matches(buf))
}

impl Sig {
    /// v0.8.0 hook: score how plausible `buf` is as the next cluster of the
    /// candidate chain in `ctx` (0.0 = implausible, 1.0 = verified).
    fn block_score(&self, buf: &[u8], ctx: &ScoreCtx<'_>) -> f32 {
        match self.scorer {
            Scorer::Jpeg => jpeg_block_score(buf),
            Scorer::Png => png_block_score(buf, ctx),
            Scorer::Zip => zip_block_score(buf),
            Scorer::Entropy => generic_block_score(buf),
        }
    }

    /// v0.8.0 hook: whole-file acceptance gate for an assembled chain.
    fn validate_final(&self, data: &[u8]) -> bool {
        match self.validator {
            Validator::Jpeg => jpeg_validate_final(data),
            Validator::Png => png_validate_final(data),
            Validator::Zip => zip_validate_final(data),
            Validator::Footer => match self.footer {
                Some(f) => find_in(data, f).is_some(),
                None => true,
            },
            Validator::Ole => ole_accept(data),
            Validator::Mp4 => mp4_accept(data, self.max_len),
            Validator::Mp3 => mp3_accept(data),
            Validator::Sqlite => sqlite_accept(data),
        }
    }

    /// Header bytes at `header_at`, plus the match constraints that are not
    /// a single fixed string (MP4 brand, ID3 version bytes).
    fn header_matches(&self, buf: &[u8]) -> bool {
        let Some(end) = self.header_at.checked_add(self.header.len()) else {
            return false;
        };
        if buf.len() < end || &buf[self.header_at..end] != self.header {
            return false;
        }
        match self.validator {
            Validator::Mp4 => {
                buf.len() >= 12 && matches!(&buf[8..12], b"isom" | b"mp42" | b"avc1" | b"qt  ")
            }
            Validator::Mp3 => buf.len() >= 5 && buf[3] != 0xFF && buf[4] != 0xFF,
            _ => true,
        }
    }

    /// Accept rule stands in for a footer. ELF/PE stay on `Validator::Footer`.
    fn accepts_by_rule(&self) -> bool {
        matches!(
            self.validator,
            Validator::Ole | Validator::Mp4 | Validator::Mp3 | Validator::Sqlite
        )
    }

    /// True when `block_score` depends on the chain contents (no per-cluster
    /// score caching possible).
    fn chain_dependent(&self) -> bool {
        matches!(self.scorer, Scorer::Png)
    }
}

fn ole_accept(data: &[u8]) -> bool {
    let Some(bytes) = data.get(0x1E..0x20) else {
        return false;
    };
    let shift = u16::from_le_bytes([bytes[0], bytes[1]]);
    shift == 9 || shift == 12
}

fn mp4_accept(data: &[u8], max_len: u64) -> bool {
    let Some(bytes) = data.get(..4) else {
        return false;
    };
    let mut raw = [0u8; 4];
    raw.copy_from_slice(bytes);
    let size = u64::from(u32::from_be_bytes(raw));
    (8..=max_len).contains(&size)
}

fn mp3_accept(data: &[u8]) -> bool {
    let Some(size) = data.get(6..10) else {
        return false;
    };
    size.iter().all(|b| b & 0x80 == 0)
}

fn sqlite_accept(data: &[u8]) -> bool {
    let Some(bytes) = data.get(16..18) else {
        return false;
    };
    let raw = u16::from_be_bytes([bytes[0], bytes[1]]);
    // SQLite stores a 65536-byte page as the u16 value 1.
    let page = if raw == 1 { 65536u32 } else { u32::from(raw) };
    (512..=65536).contains(&page) && page.is_power_of_two()
}

// ---------------------------------------------------------------------------
// Scoring helpers
// ---------------------------------------------------------------------------

/// Context passed to `Sig::block_score` during fragmented reassembly.
struct ScoreCtx<'a> {
    /// The chain assembled so far (header cluster first).
    chain: &'a [u8],
}

/// Scores below this are treated as "not a plausible continuation".
const COLLAPSE_THRESHOLD: f32 = 0.2;
/// Scores within this epsilon count as ties (contiguity then decides).
const SCORE_TIE_EPS: f32 = 1e-4;
/// Chunks larger than this are CRC-verified only in `validate_final`.
const PNG_MAX_CRC_CHUNK: u64 = 256 * 1024;

fn crc32_table() -> &'static [u32; 256] {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *e = c;
        }
        t
    })
}

/// Feed `data` into a running CRC-32 (IEEE) state (no start/final inversion).
fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    let t = crc32_table();
    for &b in data {
        crc = (crc >> 8) ^ t[((crc ^ u32::from(b)) & 0xFF) as usize];
    }
    crc
}

#[cfg(test)]
fn crc32_ieee(data: &[u8]) -> u32 {
    !crc32_update(0xFFFF_FFFF, data)
}

/// Shannon entropy of `buf` in bits per byte (0.0..=8.0).
fn shannon_entropy(buf: &[u8]) -> f32 {
    if buf.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in buf {
        counts[b as usize] += 1;
    }
    let n = buf.len() as f32;
    let mut h = 0.0f32;
    for &c in &counts {
        if c == 0 {
            continue;
        }
        let p = c as f32 / n;
        h -= p * p.log2();
    }
    h
}

/// Free-space clusters are usually zero-padded past the file tail; scoring the
/// zero prefix only would reward junk, so drop trailing zeros before entropy.
fn trim_trailing_zeros(buf: &[u8]) -> &[u8] {
    let mut end = buf.len();
    while end > 0 && buf[end - 1] == 0 {
        end -= 1;
    }
    &buf[..end]
}

// --- JPEG ------------------------------------------------------------------

fn jpeg_block_score(buf: &[u8]) -> f32 {
    let eff = trim_trailing_zeros(buf);
    let h = shannon_entropy(eff) / 8.0;
    0.75 * h + 0.25 * jpeg_marker_score(eff)
}

/// Fraction of plausible JPEG marker structures in `buf` (0.0..=1.0).
fn jpeg_marker_score(buf: &[u8]) -> f32 {
    // Marker bytes that carry a 2-byte length (SOFn, DHT, DAC, DQT, DNL, DRI,
    // SOS, APPn, COM); everything else valid is standalone (RSTn, SOI, EOI, TEM).
    const LENGTH_BEARING: std::ops::RangeInclusive<u8> = 0xC0..=0xFE;
    let mut good = 0u32;
    let mut judged = 0u32;
    let mut i = 0usize;
    while i + 2 <= buf.len() {
        if buf[i] != 0xFF {
            i += 1;
            continue;
        }
        let m = buf[i + 1];
        if m == 0x00 || m == 0xFF {
            i += 2; // entropy byte stuffing / fill
            continue;
        }
        if m == 0x01 || m == 0xD8 || m == 0xD9 || (0xD0..=0xD7).contains(&m) {
            good += 1;
            judged += 1;
            i += 2;
            continue;
        }
        if LENGTH_BEARING.contains(&m) && i + 4 <= buf.len() {
            let len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]);
            judged += 1;
            if len >= 2 {
                good += 1;
                i = (i + 2 + len as usize).min(buf.len());
            } else {
                i += 2;
            }
        } else {
            judged += 1; // invalid marker code
            i += 2;
        }
    }
    if judged == 0 {
        0.0
    } else {
        good as f32 / judged as f32
    }
}

fn jpeg_validate_final(data: &[u8]) -> bool {
    // Whole-file gate: EOI reached.
    find_in(data, &[0xFF, 0xD9]).is_some()
}

// --- PNG -------------------------------------------------------------------

/// Structural state of a PNG byte stream at the end of the assembled chain.
enum PngState {
    /// Chain ends exactly at a chunk boundary.
    Boundary,
    /// Chain ends inside an 8-byte chunk header.
    PartialHeader,
    /// Chain ends inside chunk data or CRC.
    MidChunk {
        data_start: u64,
        data_len: u64,
        crc_pos: u64,
    },
    /// Chain is structurally implausible (bad chunk type / length).
    Broken,
}

fn png_type_plausible(t: &[u8]) -> bool {
    t.len() == 4 && t.iter().all(|b| b.is_ascii_alphabetic())
}

/// Walk the chunk headers of `chain` (without re-verifying earlier chunk CRCs —
/// every appended cluster was boundary-checked when it was appended, and
/// `validate_final` re-verifies the whole stream).
fn png_walk(chain: &[u8]) -> PngState {
    if chain.len() < 8 {
        return PngState::PartialHeader;
    }
    let n = chain.len() as u64;
    let mut pos: u64 = 8;
    loop {
        if pos == n {
            return PngState::Boundary;
        }
        if n - pos < 8 {
            return PngState::PartialHeader;
        }
        let p = pos as usize;
        let len = u32::from_be_bytes([chain[p], chain[p + 1], chain[p + 2], chain[p + 3]]) as u64;
        if !png_type_plausible(&chain[p + 4..p + 8]) || len > 0x7FFF_FFFF {
            return PngState::Broken;
        }
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(len) else {
            return PngState::Broken;
        };
        let crc_pos = data_end;
        if n < crc_pos || n < crc_pos + 4 {
            return PngState::MidChunk {
                data_start,
                data_len: len,
                crc_pos,
            };
        }
        pos = crc_pos + 4;
    }
}

/// Read a big-endian u32 at stream offset `pos`, where the stream is the
/// concatenation of `chain` then `buf`.
fn stream_read_u32(chain: &[u8], buf: &[u8], pos: u64) -> Option<u32> {
    let alen = chain.len() as u64;
    let mut bytes = [0u8; 4];
    for (k, slot) in bytes.iter_mut().enumerate() {
        let p = pos + k as u64;
        *slot = if p < alen {
            *chain.get(p as usize)?
        } else {
            *buf.get((p - alen) as usize)?
        };
    }
    Some(u32::from_be_bytes(bytes))
}

fn png_block_score(buf: &[u8], ctx: &ScoreCtx<'_>) -> f32 {
    let chain = ctx.chain;
    match png_walk(chain) {
        PngState::Broken => 0.0,
        PngState::PartialHeader => 0.5 * shannon_entropy(trim_trailing_zeros(buf)) / 8.0,
        PngState::Boundary => {
            // `buf` must begin a fresh chunk header.
            if buf.len() >= 8 {
                let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                if len <= 0x7FFF_FFFF && png_type_plausible(&buf[4..8]) {
                    0.9
                } else {
                    0.0
                }
            } else {
                0.0
            }
        }
        PngState::MidChunk {
            data_start,
            data_len,
            crc_pos,
        } => {
            let chain_len = chain.len() as u64;
            let stream_end = chain_len + buf.len() as u64;
            let data_end = data_start + data_len;
            if data_len <= PNG_MAX_CRC_CHUNK && crc_pos + 4 <= stream_end {
                // CRC is reachable: verify the chunk that straddles the
                // chain/buffer boundary — the strongest possible signal.
                // PNG CRCs cover chunk type + data; the type is in the chain.
                let mut crc = crc32_update(
                    0xFFFF_FFFF,
                    &chain[(data_start - 4) as usize..data_start as usize],
                );
                let in_chain_end = data_end.min(chain_len);
                if data_start < in_chain_end {
                    crc = crc32_update(crc, &chain[data_start as usize..in_chain_end as usize]);
                }
                if data_end > chain_len {
                    crc = crc32_update(crc, &buf[..(data_end - chain_len) as usize]);
                }
                let computed = !crc;
                match stream_read_u32(chain, buf, crc_pos) {
                    Some(stored) if computed == stored => 1.0, // verified continuation
                    Some(_) => 0.0, // CRC mismatch: wrong cluster
                    None => 0.0,
                }
            } else {
                // Chunk data extends beyond this cluster; CRC not decidable.
                0.5 * shannon_entropy(trim_trailing_zeros(buf)) / 8.0
            }
        }
    }
}

fn png_validate_final(data: &[u8]) -> bool {
    // Whole-file gate: complete chunk CRC walk ending in IEND.
    if data.len() < 8 {
        return false;
    }
    let n = data.len();
    let mut pos = 8usize;
    let mut saw_iend = false;
    loop {
        if pos + 8 > n {
            return false;
        }
        let len = u32::from_be_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
        ]) as usize;
        let ctype = &data[pos + 4..pos + 8];
        if !png_type_plausible(ctype) {
            return false;
        }
        let Some(data_start) = pos.checked_add(8) else {
            return false;
        };
        let Some(data_end) = data_start.checked_add(len) else {
            return false;
        };
        if data_end + 4 > n {
            return false; // truncated chunk
        }
        let stored = u32::from_be_bytes([
            data[data_end],
            data[data_end + 1],
            data[data_end + 2],
            data[data_end + 3],
        ]);
        // PNG chunk CRCs cover type + data.
        let mut crc = crc32_update(0xFFFF_FFFF, ctype);
        crc = crc32_update(crc, &data[data_start..data_end]);
        if !crc != stored {
            return false;
        }
        if ctype == b"IEND" {
            saw_iend = true;
        }
        pos = data_end + 4;
        if saw_iend {
            return true;
        }
    }
}

// --- ZIP --------------------------------------------------------------------

fn zip_local_header_plausible(buf: &[u8]) -> bool {
    if buf.len() < 30 || !buf.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        return false;
    }
    let method = u16::from_le_bytes([buf[8], buf[9]]);
    let fnlen = u16::from_le_bytes([buf[26], buf[27]]);
    let eflen = u16::from_le_bytes([buf[28], buf[29]]);
    method <= 99 && (1..1024).contains(&fnlen) && eflen < 1024
}

fn zip_block_score(buf: &[u8]) -> f32 {
    let h = shannon_entropy(trim_trailing_zeros(buf)) / 8.0;
    let mut s = 0.6 * h;
    if zip_local_header_plausible(buf) {
        s = s.max(0.9);
    } else if buf.starts_with(&[0x50, 0x4B, 0x01, 0x02])
        || buf.starts_with(&[0x50, 0x4B, 0x05, 0x06])
        || buf.starts_with(&[0x50, 0x4B, 0x07, 0x08])
    {
        s = s.max(0.8);
    } else if let Some(p) = find_in(buf, &[0x50, 0x4B, 0x03, 0x04]) {
        if zip_local_header_plausible(&buf[p..]) {
            s = s.max(0.7);
        }
    }
    s
}

fn zip_validate_final(data: &[u8]) -> bool {
    // Whole-file gate: EOCD present and the central directory it points at
    // matches entry-by-entry.
    let Some(eocd) = find_in(data, &[0x50, 0x4B, 0x05, 0x06]) else {
        return false;
    };
    if eocd + 22 > data.len() {
        return false; // EOCD record itself truncated
    }
    let total_entries = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        data[eocd + 12],
        data[eocd + 13],
        data[eocd + 14],
        data[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        data[eocd + 16],
        data[eocd + 17],
        data[eocd + 18],
        data[eocd + 19],
    ]) as usize;
    if cd_offset + 4 > eocd {
        return false; // central directory outside the carved stream
    }
    if !data[cd_offset..].starts_with(&[0x50, 0x4B, 0x01, 0x02]) {
        return false;
    }
    let mut pos = cd_offset;
    for _ in 0..total_entries {
        if pos + 46 > eocd || !data[pos..].starts_with(&[0x50, 0x4B, 0x01, 0x02]) {
            return false;
        }
        let fnlen = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let eflen = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let clen = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        pos += 46 + fnlen + eflen + clen;
    }
    pos == cd_offset + cd_size && pos <= eocd
}

fn generic_block_score(buf: &[u8]) -> f32 {
    shannon_entropy(trim_trailing_zeros(buf)) / 8.0
}

// ---------------------------------------------------------------------------
// Bitmap access
// ---------------------------------------------------------------------------

/// Load volume `$Bitmap` bits; `None` if unavailable.
fn load_bitmap_bits<R: SectorReader>(vol: &RecoverVolume<R>) -> Option<Vec<u8>> {
    let rec = vol.read_record(MFT_BITMAP).ok()?;
    let attr = rec.find_attr(types::DATA).ok().flatten()?;
    let (bits, _) = super::extract::read_attr_bytes(vol, &attr).ok()?;
    Some(bits)
}

fn bit_allocated(bits: &[u8], lcn: u64) -> bool {
    let byte = (lcn / 8) as usize;
    let bit = (lcn % 8) as u8;
    byte < bits.len() && bits[byte] & (1 << bit) != 0
}

/// Printed when `--fragmented` has no `$Bitmap` and in-use runs still decode.
const NOTE_MFT_UNREF: &str =
    "note: $Bitmap unavailable; --fragmented candidate pool is mft-unref";
/// Printed when `--fragmented` has no `$Bitmap` and no in-use run decodes.
const NOTE_HEADER_WINDOW: &str =
    "note: $Bitmap unavailable; --fragmented candidate pool is header-window";

#[cfg(test)]
thread_local! {
    static FRAG_POOL_NOTE: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

fn note_frag_pool(note: &'static str) {
    eprintln!("{note}");
    #[cfg(test)]
    FRAG_POOL_NOTE.with(|cell| cell.set(Some(note)));
}

fn note_pool_stopped() {
    eprintln!(
        "carve stopped during candidate-pool build \
         (manifest kept; cluster cursor unchanged)"
    );
}

/// Ordered candidate LCNs. `None` means a stop landed during the build; the
/// caller must return without moving `carve_resume_lcn`.
fn collect_candidate_lcns(
    total_clusters: u64,
    start_lcn: u64,
    stop: Option<&AtomicBool>,
    mut is_candidate: impl FnMut(u64) -> bool,
) -> Option<Vec<u64>> {
    // Manual loop so a stop request during the (potentially huge, one
    // entry per free cluster) pool build is honored without scanning a
    // single data cluster.
    let mut list = Vec::new();
    for lcn in 1..total_clusters {
        if lcn.is_multiple_of(1 << 20) && stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            note_pool_stopped();
            return None;
        }
        if lcn >= start_lcn && is_candidate(lcn) {
            list.push(lcn);
        }
    }
    Some(list)
}

enum MftRefs {
    /// At least one in-range cluster is named by an in-use non-resident run.
    Hits(HashSet<u64>),
    /// The walk decoded nothing it can trust. Do not treat the disk as free.
    Empty,
    Stopped,
}

/// Clusters referenced by in-use non-resident runs, collected the same way
/// `check_mft_scan` builds `used_ranges`. Out-of-range runs are skipped.
/// An empty set means the walk found nothing.
fn mft_referenced_clusters<R: SectorReader>(
    vol: &RecoverVolume<R>,
    total_clusters: u64,
    stop: Option<&AtomicBool>,
) -> MftRefs {
    let total_records = vol.mft_record_count();
    if total_records == 0 || total_clusters == 0 {
        return MftRefs::Empty;
    }
    let mut referenced = HashSet::new();
    for n in 0..total_records {
        if n.is_multiple_of(256) && stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            note_pool_stopped();
            return MftRefs::Stopped;
        }
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if rec.is_baad || !rec.is_in_use() {
            continue;
        }
        for attr in rec.attributes() {
            let Ok(attr) = attr else { continue };
            let AttrData::NonResident { runlist, .. } = &attr.data else {
                continue;
            };
            for run in runlist {
                let Some(start) = run.lcn else { continue };
                let Some(end) = start.checked_add(run.length) else {
                    continue;
                };
                if run.length == 0 || end > total_clusters {
                    continue;
                }
                referenced.extend(start..end);
            }
        }
    }
    if referenced.is_empty() {
        MftRefs::Empty
    } else {
        MftRefs::Hits(referenced)
    }
}

fn find_in(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------------
// Fragmented reassembly (v0.8.0 / R6)
// ---------------------------------------------------------------------------

/// Beam width for the greedy best-first chain search.
const BEAM_WIDTH: usize = 4;
/// Default per-file cluster budget (`--fragmented-budget` overrides).
const DEFAULT_FRAGMENT_BUDGET: u64 = 256;
/// Upper bound on candidate clusters evaluated per beam step.
const MAX_STEP_CANDIDATES: usize = 8192;
/// How many footer-complete chains we run through `validate_final` at most.
const MAX_VALIDATION_ATTEMPTS: usize = 16;

/// One candidate reassembly chain in the beam.
#[derive(Clone)]
struct BeamChain {
    lcns: Vec<u64>,
    data: Vec<u8>,
    /// Sum of per-cluster block scores of the appended clusters.
    score: f32,
    /// Footer found; `data` truncated at the footer.
    complete: bool,
}

/// Result of a fragmented beam search.
struct FragOutcome {
    chain: BeamChain,
    /// `chain.complete` and `Sig::validate_final` accepted it.
    validated: bool,
}

fn contiguity(chain: &BeamChain) -> usize {
    chain
        .lcns
        .windows(2)
        .filter(|w| w[1] == w[0] + 1)
        .count()
}

/// Truncate `data` at a footer located at `pos`. ZIP's EOCD footer carries an
/// 18-byte body after its 4-byte signature; keep it so the record stays
/// parseable (fragmented path only — contiguous output is unchanged).
fn truncate_at_footer(sig: &Sig, data: &mut Vec<u8>, pos: usize) {
    let tail = if sig.name == "zip" { 18 } else { 0 };
    let footer_len = sig.footer.map(|f| f.len()).unwrap_or(0);
    data.truncate((pos + footer_len + tail).min(data.len()));
}

/// Greedy best-first chaining with a small beam: from the header cluster,
/// extend over `candidates` (ordered free LCNs, bitmap free runs first), keep
/// the highest-scoring chains, stop at footer hit or score collapse. Ties
/// break toward physically contiguous clusters (PhotoRec heuristic).
fn beam_search(
    sig: &Sig,
    header_lcn: u64,
    header_buf: &[u8],
    candidates: &[u64],
    width: usize,
    budget: usize,
    fetch: &dyn Fn(u64) -> Option<Vec<u8>>,
) -> FragOutcome {
    let budget = budget.max(1);
    let width = width.max(1);
    let pool = &candidates[..candidates.len().min(MAX_STEP_CANDIDATES)];
    let chain_dependent = sig.chain_dependent();
    let mut score_cache: HashMap<u64, f32> = HashMap::new();

    // Footer already inside the header cluster: done immediately.
    let mut data = header_buf.to_vec();
    if let Some(footer) = sig.footer
        && let Some(pos) = find_in(&data, footer)
    {
        truncate_at_footer(sig, &mut data, pos);
        let validated = sig.validate_final(&data);
        return FragOutcome {
            chain: BeamChain {
                lcns: vec![header_lcn],
                data,
                score: 0.0,
                complete: true,
            },
            validated,
        };
    }

    let mut beam = vec![BeamChain {
        lcns: vec![header_lcn],
        data,
        score: 0.0,
        complete: false,
    }];
    let mut finals: Vec<BeamChain> = Vec::new();

    while !beam.is_empty() {
        let mut next: Vec<BeamChain> = Vec::new();
        for chain in std::mem::take(&mut beam) {
            if chain.lcns.len() >= budget {
                finals.push(chain);
                continue;
            }
            let used: HashSet<u64> = chain.lcns.iter().copied().collect();
            let last = *chain.lcns.last().unwrap_or(&header_lcn);

            // Score every candidate cluster for this chain.
            let mut scored: Vec<(f32, u64)> = Vec::new();
            for &cand in pool {
                if used.contains(&cand) {
                    continue;
                }
                let cached = if chain_dependent {
                    None
                } else {
                    score_cache.get(&cand).copied()
                };
                let s = match cached {
                    Some(s) => s,
                    None => {
                        let Some(buf) = fetch(cand) else {
                            continue;
                        };
                        let ctx = ScoreCtx {
                            chain: &chain.data,
                        };
                        let s = sig.block_score(&buf, &ctx);
                        if !chain_dependent {
                            score_cache.insert(cand, s);
                        }
                        s
                    }
                };
                if s >= COLLAPSE_THRESHOLD {
                    scored.push((s, cand));
                }
            }

            if scored.is_empty() {
                // Score collapse: no plausible continuation for this chain.
                finals.push(chain);
                continue;
            }

            // Highest score first; near-ties break toward physical contiguity,
            // then lower LCN.
            scored.sort_by(|a, b| {
                let (sa, la) = *a;
                let (sb, lb) = *b;
                if (sa - sb).abs() > SCORE_TIE_EPS {
                    sb.total_cmp(&sa)
                } else {
                    let ca = la == last + 1;
                    let cb = lb == last + 1;
                    cb.cmp(&ca).then(la.cmp(&lb))
                }
            });
            scored.truncate(width);

            for (s, cand) in scored {
                let Some(buf) = fetch(cand) else {
                    continue;
                };
                let mut child = BeamChain {
                    data: chain.data.clone(),
                    lcns: chain.lcns.clone(),
                    score: chain.score + s,
                    complete: false,
                };
                child.data.extend_from_slice(&buf);
                child.lcns.push(cand);
                if let Some(footer) = sig.footer
                    && let Some(pos) = find_in(&child.data, footer)
                {
                    truncate_at_footer(sig, &mut child.data, pos);
                    child.complete = true;
                    finals.push(child);
                } else {
                    next.push(child);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        next.sort_by(|a, b| b.score.total_cmp(&a.score));
        next.truncate(width);
        beam = next;
    }

    // Selection: a footer-complete chain that passes the whole-file gate wins;
    // otherwise the highest-scoring final (ties toward contiguity).
    finals.sort_by(|a, b| {
        b.complete
            .cmp(&a.complete)
            .then(b.score.total_cmp(&a.score))
            .then(contiguity(b).cmp(&contiguity(a)))
    });
    let mut validated = false;
    let mut best: Option<&BeamChain> = None;
    let mut attempts = 0;
    for f in &finals {
        if !f.complete {
            break; // completes are sorted first
        }
        attempts += 1;
        if sig.validate_final(&f.data) {
            best = Some(f);
            validated = true;
            break;
        }
        if attempts >= MAX_VALIDATION_ATTEMPTS {
            break;
        }
    }
    // OLE/MP4/MP3/SQLite have no footer. The accept rule is the gate, so a
    // header that passes is reassembled rather than left partial.
    if !validated && sig.accepts_by_rule() {
        for f in &finals {
            if sig.validate_final(&f.data) {
                best = Some(f);
                validated = true;
                break;
            }
        }
    }
    let chain = best
        .or_else(|| finals.first())
        .expect("beam always yields at least the header chain")
        .clone();
    FragOutcome { chain, validated }
}

// ---------------------------------------------------------------------------
// Carve driver
// ---------------------------------------------------------------------------

/// Keep unreadable ranges that overlap any `[offset, offset+len)` span.
fn overlapping_unreadable(
    ranges: Vec<UnreadableRange>,
    spans: &[(u64, u64)],
) -> Vec<UnreadableRange> {
    ranges
        .into_iter()
        .filter(|r| {
            let rend = r.offset.saturating_add(r.len);
            spans.iter().any(|&(off, len)| {
                let end = off.saturating_add(len);
                r.offset < end && off < rend
            })
        })
        .collect()
}

/// Emit one carved file (shared by the contiguous and fragmented paths).
fn emit_carved(
    opts: &RecoverOptions,
    manifest: &mut ManifestWriter,
    counters: &mut [u64],
    sig: &Sig,
    sig_idx: usize,
    data: &[u8],
    mut status: RecoverStatus,
    mut reason: String,
    unreadable: Vec<UnreadableRange>,
    sink: &dyn ProgressSink,
) -> anyhow::Result<()> {
    // Map holes and rescue zero-fills are the same partial path extract uses.
    // Do not report those bytes as a clean carve.
    if !unreadable.is_empty() {
        status = RecoverStatus::Partial;
        reason = "one or more sectors unreadable (zero-filled)".to_string();
    }
    counters[sig_idx] += 1;
    let n = counters[sig_idx];
    let rel = format!("carved/{}/{:05}.{}", sig.name, n, sig.ext);
    // Carving is deterministic over the same source, so a resumed run
    // regenerates identical names; skip those already on disk.
    if manifest.already_done(&rel, None, 0) {
        sink.emit(ProgressEvent::Stats {
            label: "resumed-skipped",
            value: manifest.stats.resumed_skipped,
        });
        return Ok(());
    }
    let size = data.len() as u64;
    let sha = if opts.hash {
        let mut h = Sha256::new();
        h.update(data);
        Some(format!("{:x}", h.finalize()))
    } else {
        None
    };

    if !opts.dry_run {
        let abs = opts.output.join(&rel);
        if let Some(parent) = abs.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut f = File::create(&abs)?;
        f.write_all(data)?;
    }

    sink.emit(ProgressEvent::Carved {
        path: rel.clone(),
        bytes: size,
    });
    manifest.write_entry(&ManifestEntry {
        path: rel,
        mft_record: 0,
        size,
        status,
        stream: None,
        sha256: sha,
        unreadable: unreadable.iter().map(UnreadableRangeSer::from).collect(),
        reason: Some(reason),
    })?;
    Ok(())
}

/// Where a signature carve should start, and the per-signature counters
/// already consumed. `lcn <= 1` is a full scan from LCN 1 with counters at 0
/// when `counters` is empty.
#[derive(Debug, Clone)]
pub struct CarveResume {
    pub lcn: u64,
    pub counters: Vec<u64>,
}

impl CarveResume {
    #[cfg(test)]
    pub fn start() -> Self {
        Self {
            lcn: 1,
            counters: Vec::new(),
        }
    }
}

/// Carve free (or all, when bitmap missing) clusters for known signatures.
#[cfg(test)]
pub fn carve_free_clusters<R: SectorReader>(
    vol: &RecoverVolume<R>,
    opts: &RecoverOptions,
    manifest: &mut ManifestWriter,
) -> anyhow::Result<u64> {
    carve_free_clusters_with(vol, opts, manifest, &NullSink, None, &CarveResume::start())
}

pub fn carve_free_clusters_with<R: SectorReader>(
    vol: &RecoverVolume<R>,
    opts: &RecoverOptions,
    manifest: &mut ManifestWriter,
    sink: &dyn ProgressSink,
    stop: Option<&AtomicBool>,
    resume: &CarveResume,
) -> anyhow::Result<u64> {
    let bitmap = load_bitmap_bits(vol);
    carve_clusters_with(vol, opts, manifest, bitmap, sink, stop, resume)
}

/// Like [`carve_free_clusters_with`], but the caller supplies the `$Bitmap`
/// bits (mft-carve mode loads them from the carved record 6 instead of
/// walking the destroyed MFT). `None` scans every cluster on the contiguous
/// path. With `--fragmented` and no bitmap, the beam uses `mft-unref` or
/// `header-window`.
pub fn carve_clusters_with<R: SectorReader>(
    vol: &RecoverVolume<R>,
    opts: &RecoverOptions,
    manifest: &mut ManifestWriter,
    bitmap: Option<Vec<u8>>,
    sink: &dyn ProgressSink,
    stop: Option<&AtomicBool>,
    resume: &CarveResume,
) -> anyhow::Result<u64> {
    #[cfg(test)]
    FRAG_POOL_NOTE.with(|cell| cell.set(None));
    sink.emit(ProgressEvent::PhaseStart { name: "carve" });
    super::session::record_phase(opts, "carve");
    let cluster = vol.bytes_per_cluster.max(512);
    let disk_size = vol.reader.size();
    let total_clusters = disk_size / cluster;
    let start_lcn = resume.lcn.max(1);
    if start_lcn > 1 && start_lcn < total_clusters {
        eprintln!(
            "note: resuming carve at LCN {start_lcn} of {total_clusters} \
             (not re-reading clusters before this LCN)"
        );
        sink.emit(ProgressEvent::Stats {
            label: "carve_resume_lcn",
            value: start_lcn,
        });
    }
    // Prefer the caller-supplied $Bitmap (mft-carve mode loads it from the
    // carved record 6); otherwise fall back to reading it via the MFT.
    let bitmap = bitmap.or_else(|| load_bitmap_bits(vol));
    // `--fragmented` always beams. `$Bitmap` keeps the free-list path.
    // Without it, in-use runs name the clusters to skip (`mft-unref`); an
    // empty referenced set must not mark the whole disk free, so the beam
    // looks only at a per-header window (`header-window`).
    let mut referenced: Option<HashSet<u64>> = None;
    let mut header_window = false;
    let free_list: Vec<u64> = if !opts.fragmented {
        Vec::new()
    } else if let Some(bits) = bitmap.as_ref() {
        let Some(list) = collect_candidate_lcns(total_clusters, start_lcn, stop, |lcn| {
            !bit_allocated(bits, lcn)
        }) else {
            return Ok(0);
        };
        list
    } else {
        match mft_referenced_clusters(vol, total_clusters, stop) {
            MftRefs::Stopped => return Ok(0),
            MftRefs::Empty => {
                note_frag_pool(NOTE_HEADER_WINDOW);
                header_window = true;
                Vec::new()
            }
            MftRefs::Hits(set) => {
                note_frag_pool(NOTE_MFT_UNREF);
                let Some(list) =
                    collect_candidate_lcns(total_clusters, start_lcn, stop, |lcn| !set.contains(&lcn))
                else {
                    return Ok(0);
                };
                referenced = Some(set);
                list
            }
        }
    };
    let frag_active = opts.fragmented;
    let budget = opts
        .fragmented_budget
        .unwrap_or(DEFAULT_FRAGMENT_BUDGET)
        .clamp(1, 65536) as usize;
    let cache: std::cell::RefCell<HashMap<u64, Option<Vec<u8>>>> =
        std::cell::RefCell::new(HashMap::new());
    let carve_root = opts.output.join("carved");
    if !opts.dry_run {
        fs::create_dir_all(&carve_root)?;
        for s in SIGS {
            fs::create_dir_all(carve_root.join(s.name))?;
        }
    }

    let mut counters = [0u64; SIGS.len()];
    for (i, c) in resume.counters.iter().take(SIGS.len()).enumerate() {
        counters[i] = *c;
    }
    let mut carved = 0u64;
    let mut lcn = start_lcn; // skip boot; a saved cursor jumps ahead
    let mut cluster_buf = vec![0u8; cluster as usize];
    let mut stopped = false;

    while lcn < total_clusters {
        // Cooperative stop: a relaxed atomic load per cluster is negligible
        // next to the disk read below, so S/P/Q take effect within one
        // cluster instead of after a whole-volume scan.
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            eprintln!(
                "carve stopped at LCN {lcn} of {total_clusters} \
                 (manifest kept; re-run continues from this cluster \
                  without re-reading the prefix)"
            );
            super::session::record_carve_cursor(opts, lcn, &counters);
            stopped = true;
            break;
        }
        if lcn.is_multiple_of(4096) {
            sink.emit(ProgressEvent::ClusterRange {
                start: lcn,
                count: 4096.min(total_clusters.saturating_sub(lcn)),
                state: ClusterState::Reading,
            });
        }
        let free = match &bitmap {
            Some(bits) => !bit_allocated(bits, lcn),
            None => match &referenced {
                // mft-unref: referenced clusters are not carve candidates.
                Some(set) => !set.contains(&lcn),
                None => true,
            },
        };
        if !free {
            lcn += 1;
            continue;
        }
        let off = lcn * cluster;
        if off + cluster > disk_size {
            break;
        }
        vol.reader.clear_unreadable();
        if vol.reader.read_exact_at(&mut cluster_buf, off).is_err() {
            lcn += 1;
            continue;
        }
        let Some(sig) = match_sig(&cluster_buf) else {
            lcn += 1;
            continue;
        };
        let sig_idx = SIGS.iter().position(|s| s.name == sig.name).unwrap_or(0);

        // Header accept rules reject a contiguous match before the read
        // extends across later free clusters. Fragmented mode still beams
        // and records a partial when the rule fails.
        if !frag_active && sig.accepts_by_rule() && !sig.validate_final(&cluster_buf) {
            lcn += 1;
            continue;
        }

        // --- Fragmented path: beam-search reassembly. ---
        if frag_active {
            let file_gaps = std::cell::RefCell::new(vol.reader.take_unreadable());
            let mut window = Vec::new();
            let candidates: &[u64] = if header_window {
                // Only the next `budget` clusters after this header. Clusters
                // before the header are not candidates, and the list is not
                // volume-sized.
                let start = lcn.saturating_add(1);
                let end = start.saturating_add(budget as u64).min(total_clusters);
                window.extend(start..end);
                &window
            } else {
                &free_list
            };
            let out = {
                let fetch = |cand: u64| -> Option<Vec<u8>> {
                    let mut cache = cache.borrow_mut();
                    if let Some(hit) = cache.get(&cand) {
                        return hit.clone();
                    }
                    let coff = cand * cluster;
                    let v = if coff + cluster > disk_size {
                        None
                    } else {
                        let mut b = vec![0u8; cluster as usize];
                        vol.reader.clear_unreadable();
                        match vol.reader.read_exact_at(&mut b, coff) {
                            Ok(()) => {
                                file_gaps
                                    .borrow_mut()
                                    .extend(vol.reader.take_unreadable());
                                Some(b)
                            }
                            Err(_) => {
                                vol.reader.clear_unreadable();
                                None
                            }
                        }
                    };
                    cache.insert(cand, v.clone());
                    v
                };
                beam_search(
                    sig,
                    lcn,
                    &cluster_buf,
                    candidates,
                    BEAM_WIDTH,
                    budget,
                    &fetch,
                )
            };
            let status = if out.validated {
                RecoverStatus::CarvedFrag
            } else {
                RecoverStatus::CarvedPartial
            };
            let mut lcn_list = out
                .chain
                .lcns
                .iter()
                .take(12)
                .map(|l| l.to_string())
                .collect::<Vec<_>>()
                .join(",");
            if out.chain.lcns.len() > 12 {
                lcn_list.push_str(",…");
            }
            let reason = format!(
                "fragmented signature {} across {} cluster(s) [{}] (score {:.2}, {})",
                sig.name,
                out.chain.lcns.len(),
                lcn_list,
                out.chain.score,
                if out.validated { "reassembled" } else { "partial" }
            );
            let spans: Vec<(u64, u64)> = out
                .chain
                .lcns
                .iter()
                .map(|l| (l.saturating_mul(cluster), cluster))
                .collect();
            let gaps = overlapping_unreadable(file_gaps.into_inner(), &spans);
            emit_carved(
                opts,
                manifest,
                &mut counters,
                sig,
                sig_idx,
                &out.chain.data,
                status,
                reason,
                gaps,
                sink,
            )?;
            carved += 1;
            lcn += 1;
            continue;
        }

        // --- Contiguous path (unchanged default). ---
        let mut data = cluster_buf.clone();
        let mut end_lcn = lcn;
        let mut done = false;
        if let Some(footer) = sig.footer
            && let Some(pos) = find_in(&data, footer)
        {
            data.truncate(pos + footer.len());
            done = true;
        }
        while !done && (data.len() as u64) < sig.max_len {
            let next = end_lcn + 1;
            if next >= total_clusters {
                break;
            }
            let next_free = match &bitmap {
                Some(bits) => !bit_allocated(bits, next),
                None => true,
            };
            if !next_free {
                break;
            }
            let noff = next * cluster;
            if noff + cluster > disk_size {
                break;
            }
            let mut next_buf = vec![0u8; cluster as usize];
            if vol.reader.read_exact_at(&mut next_buf, noff).is_err() {
                break;
            }
            // Stop if another header begins this cluster (avoid swallowing next file).
            if match_sig(&next_buf).is_some() && sig.footer.is_some() {
                break;
            }
            data.extend_from_slice(&next_buf);
            end_lcn = next;
            if let Some(footer) = sig.footer
                && let Some(pos) = find_in(&data, footer)
            {
                data.truncate(pos + footer.len());
                done = true;
            }
        }
        if data.len() as u64 > sig.max_len {
            data.truncate(sig.max_len as usize);
        }

        let size = data.len() as u64;
        let reason = format!(
            "signature {} at LCN {}..{} (byte {}..{})",
            sig.name,
            lcn,
            end_lcn,
            lcn * cluster,
            lcn * cluster + size
        );
        let gaps = vol.reader.take_unreadable();
        emit_carved(
            opts,
            manifest,
            &mut counters,
            sig,
            sig_idx,
            &data,
            RecoverStatus::Carved,
            reason,
            gaps,
            sink,
        )?;
        carved += 1;
        lcn = end_lcn + 1;
    }
    if !stopped {
        super::session::clear_carve_cursor(opts);
    }
    Ok(carved)
}

#[cfg(test)]
mod tests {
    use super::super::discovery::DiscoveredLayout;
    use super::super::image::{MapFile, MapGapReader, Status};
    use super::super::reader::MemImage;
    use super::*;

    // ---- deterministic pseudo-random bytes (xorshift64*); avoids 0xFF so
    // synthetic entropy data never forms false JPEG markers ----
    fn rand_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed.wrapping_mul(0x2545_F491_4F6C_DD1D).max(1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            out.push((s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8 % 255);
        }
        out
    }

    fn png_chunk(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut c = Vec::with_capacity(12 + data.len());
        c.extend_from_slice(&(data.len() as u32).to_be_bytes());
        c.extend_from_slice(ctype);
        c.extend_from_slice(data);
        // PNG chunk CRC covers type + data.
        let mut crc = crc32_update(0xFFFF_FFFF, ctype);
        crc = crc32_update(crc, data);
        c.extend_from_slice(&(!crc).to_be_bytes());
        c
    }

    fn png_sig() -> Vec<u8> {
        vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
    }

    fn sig_by_name(name: &str) -> &'static Sig {
        SIGS.iter().find(|s| s.name == name).expect("sig")
    }

    #[test]
    fn matches_jpeg_png_pdf() {
        assert_eq!(match_sig(&[0xFF, 0xD8, 0xFF, 0xE0]).map(|s| s.name), Some("jpeg"));
        assert_eq!(
            match_sig(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]).map(|s| s.name),
            Some("png")
        );
        assert_eq!(match_sig(b"%PDF-1.4").map(|s| s.name), Some("pdf"));
        assert!(match_sig(b"notasignature").is_none());
    }

    fn ole_bytes(shift: u16) -> Vec<u8> {
        let mut h = vec![0u8; 0x20];
        h[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        h[0x1E..0x20].copy_from_slice(&shift.to_le_bytes());
        h
    }

    fn mp4_bytes(size: u32, brand: &[u8; 4]) -> Vec<u8> {
        let mut h = vec![0u8; 16];
        h[..4].copy_from_slice(&size.to_be_bytes());
        h[4..8].copy_from_slice(b"ftyp");
        h[8..12].copy_from_slice(brand);
        h
    }

    fn mp3_bytes(major: u8, revision: u8, size: [u8; 4]) -> Vec<u8> {
        let mut h = vec![0u8; 10];
        h[..3].copy_from_slice(b"ID3");
        h[3] = major;
        h[4] = revision;
        h[6..10].copy_from_slice(&size);
        h
    }

    fn sqlite_bytes(page: u16) -> Vec<u8> {
        let mut h = vec![0u8; 18];
        h[..16].copy_from_slice(b"SQLite format 3\0");
        h[16..18].copy_from_slice(&page.to_be_bytes());
        h
    }

    #[test]
    fn matches_appended_signatures_and_offset_zero_wins() {
        assert_eq!(match_sig(&ole_bytes(9)).map(|s| s.name), Some("ole"));
        assert_eq!(
            match_sig(&mp3_bytes(3, 0, [0, 0, 1, 0])).map(|s| s.name),
            Some("mp3")
        );
        assert_eq!(match_sig(&sqlite_bytes(4096)).map(|s| s.name), Some("sqlite"));
        for brand in [b"isom", b"mp42", b"avc1", b"qt  "] {
            assert_eq!(match_sig(&mp4_bytes(32, brand)).map(|s| s.name), Some("mp4"));
        }
        assert!(match_sig(&mp4_bytes(32, b"dash")).is_none());
        assert!(match_sig(b"ID3\xFF\x00").is_none());
        assert!(match_sig(&[0xFF, 0xFB, 0x90, 0x00]).is_none());

        // `MZ` at offset 0 beats `ftyp` at offset 4.
        let mut both = vec![0x4D, 0x5A, 0x00, 0x18];
        both.extend_from_slice(b"ftypisom");
        assert_eq!(match_sig(&both).map(|s| s.name), Some("pe"));
    }

    #[test]
    fn new_signature_accept_rules() {
        let ole = sig_by_name("ole");
        assert!(ole.validate_final(&ole_bytes(9)));
        assert!(ole.validate_final(&ole_bytes(12)));
        assert!(!ole.validate_final(&ole_bytes(8)));

        let mp4 = sig_by_name("mp4");
        assert!(mp4.validate_final(&mp4_bytes(8, b"isom")));
        assert!(mp4.validate_final(&mp4_bytes(64 * 1024 * 1024, b"isom")));
        assert!(!mp4.validate_final(&mp4_bytes(7, b"isom")));
        assert!(!mp4.validate_final(&mp4_bytes(64 * 1024 * 1024 + 1, b"isom")));

        let mp3 = sig_by_name("mp3");
        assert!(mp3.validate_final(&mp3_bytes(4, 0, [0x00, 0x00, 0x02, 0x00])));
        assert!(!mp3.validate_final(&mp3_bytes(4, 0, [0x00, 0x80, 0x00, 0x00])));

        let sqlite = sig_by_name("sqlite");
        assert!(sqlite.validate_final(&sqlite_bytes(512)));
        assert!(sqlite.validate_final(&sqlite_bytes(4096)));
        assert!(sqlite.validate_final(&sqlite_bytes(1)));
        assert!(!sqlite.validate_final(&sqlite_bytes(1000)));
        assert!(!sqlite.validate_final(&sqlite_bytes(256)));
    }

    #[test]
    fn find_footer() {
        let data = b"xxxx\xFF\xD9yyyy";
        assert_eq!(find_in(data, &[0xFF, 0xD9]), Some(4));
    }

    #[test]
    fn crc32_known_vectors() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        // update() composes like a one-shot pass
        let a = crc32_ieee(b"hello world");
        let b = !crc32_update(crc32_update(0xFFFF_FFFF, b"hello "), b"world");
        assert_eq!(a, b);
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(&[0u8; 4096]), 0.0);
        assert!(shannon_entropy(&rand_bytes(4096, 7)) > 7.5);
        // trailing zero trim keeps tail clusters scoreable: the diluted
        // full-cluster entropy is far below the trimmed prefix entropy.
        let mut tail = rand_bytes(76, 9);
        tail.extend_from_slice(&[0u8; 4020]);
        let trimmed = shannon_entropy(trim_trailing_zeros(&tail));
        assert!(trimmed > 5.0, "trimmed entropy {trimmed}");
        assert!(shannon_entropy(&tail) < trimmed);
        assert!(trim_trailing_zeros(&[0u8; 4096]).is_empty());
    }

    // ---- PNG scorer / validator ----

    #[test]
    fn png_block_score_crc_continuation() {
        let sig = png_sig();
        let idat = rand_bytes(48, 3);
        let mut png = sig.clone();
        png.extend_from_slice(&png_chunk(b"IHDR", &[1, 0, 0, 0, 0, 0, 0, 8, 6, 0, 0, 0, 1]));
        png.extend_from_slice(&png_chunk(b"IDAT", &idat));
        png.extend_from_slice(&png_chunk(b"IEND", b""));

        // Chain cut mid-IDAT; correct continuation → CRC verifies.
        let cut = 8 + 25 + 20; // sig + IHDR + 20 bytes of IDAT header+data
        let chain = png[..cut].to_vec();
        let right = png[cut..].to_vec();
        let ctx = ScoreCtx { chain: &chain };
        assert!(png_block_score(&right, &ctx) == 1.0);

        // Wrong cluster → CRC mismatch → 0.
        let wrong = rand_bytes(right.len(), 99);
        assert!(png_block_score(&wrong, &ctx) == 0.0);

        // Continuation too short to reach the CRC → neutral entropy blend.
        let ctx_short = ScoreCtx {
            chain: &png[..cut + 28],
        };
        let two = png[cut + 28..cut + 30].to_vec();
        let s = png_block_score(&two, &ctx_short);
        assert!((0.0..0.9).contains(&s), "neutral score was {s}");

        // Chain ends exactly at a chunk boundary: buf must start a valid header.
        let boundary = png[..8 + 25].to_vec();
        let ctx_b = ScoreCtx { chain: &boundary };
        assert!(png_block_score(&png_chunk(b"IDAT", &idat)[..8], &ctx_b) == 0.9);
        assert!(png_block_score(&[0u8, 0u8, 9u8, 9u8, 0u8, 1u8, 2u8, 3u8], &ctx_b) == 0.0);
    }

    #[test]
    fn png_validate_final_walk() {
        let sig = png_sig();
        let mut png = sig.clone();
        png.extend_from_slice(&png_chunk(b"IHDR", &[1, 0, 0, 0, 0, 0, 0, 8, 6, 0, 0, 0, 1]));
        png.extend_from_slice(&png_chunk(b"IDAT", &rand_bytes(64, 11)));
        png.extend_from_slice(&png_chunk(b"IEND", b""));
        assert!(png_validate_final(&png));

        // Corrupt one IDAT data byte → CRC walk fails.
        let mut bad = png.clone();
        let p = bad.len() - 32; // inside IDAT data (IEND is the last 12 bytes)
        bad[p] ^= 0xFF;
        assert!(!png_validate_final(&bad));

        // Missing IEND → not accepted.
        let noend: Vec<u8> = png[..png.len() - 12].to_vec();
        assert!(!png_validate_final(&noend));
    }

    // ---- JPEG scorer / validator ----

    #[test]
    fn jpeg_scorer_entropy_and_markers() {
        // Zero cluster collapses.
        assert!(jpeg_block_score(&[0u8; 4096]) < COLLAPSE_THRESHOLD);
        // Pure entropy data scores well below 1.0 (no markers).
        let s = jpeg_block_score(&rand_bytes(4096, 21));
        assert!((0.7..0.8).contains(&s), "entropy-only score {s}");
        // Marker-rich buffer scores higher than entropy alone.
        let mut markerish = vec![0xFF, 0xD8];
        for _ in 0..16 {
            markerish.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x45]);
            markerish.extend_from_slice(&rand_bytes(0x43, 33));
        }
        markerish.extend_from_slice(&rand_bytes(4096 - markerish.len(), 35));
        let m = jpeg_block_score(&markerish);
        assert!(m > 0.9, "marker-rich score {m}");
    }

    #[test]
    fn jpeg_validate_final_eoi() {
        let sig = sig_by_name("jpeg");
        let mut j = vec![0xFF, 0xD8, 0xFF];
        j.extend_from_slice(&rand_bytes(600, 41));
        assert!(!sig.validate_final(&j));
        j.extend_from_slice(&[0xFF, 0xD9]);
        assert!(sig.validate_final(&j));
    }

    // ---- ZIP scorer / validator ----

    fn make_zip() -> Vec<u8> {
        // Minimal store-method archive: local header + central dir + EOCD.
        let name = b"a.txt";
        let body = b"hello fragmented world";
        let mut z = Vec::new();
        z.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        z.extend_from_slice(&20u16.to_le_bytes()); // version
        z.extend_from_slice(&0u16.to_le_bytes()); // flags
        z.extend_from_slice(&0u16.to_le_bytes()); // method: store
        z.extend_from_slice(&0u16.to_le_bytes()); // time
        z.extend_from_slice(&0u16.to_le_bytes()); // date
        z.extend_from_slice(&crc32_ieee(body).to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes()); // csize
        z.extend_from_slice(&(body.len() as u32).to_le_bytes()); // usize
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes()); // extra len
        z.extend_from_slice(name);
        z.extend_from_slice(body);
        let cd_offset = z.len();
        let mut cd = Vec::new();
        cd.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&0u16.to_le_bytes()); // method
        cd.extend_from_slice(&0u16.to_le_bytes()); // time
        cd.extend_from_slice(&0u16.to_le_bytes()); // date
        cd.extend_from_slice(&crc32_ieee(body).to_le_bytes());
        cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk
        cd.extend_from_slice(&0u16.to_le_bytes()); // int attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        cd.extend_from_slice(name);
        z.extend_from_slice(&cd);
        z.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
        z.extend_from_slice(&0u16.to_le_bytes()); // disk
        z.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        z.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
        z.extend_from_slice(&1u16.to_le_bytes()); // total entries
        z.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        z.extend_from_slice(&(cd_offset as u32).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes()); // comment len
        z
    }

    #[test]
    fn zip_block_score_continuation() {
        let zip = make_zip();
        assert!(zip_block_score(&zip) >= 0.9);
        assert!(zip_block_score(&[0u8; 4096]) < COLLAPSE_THRESHOLD);
        // Compressed-looking data without structure scores mid-range.
        let s = zip_block_score(&rand_bytes(4096, 51));
        assert!((0.5..0.75).contains(&s), "zip entropy score {s}");
    }

    #[test]
    fn zip_validate_final_eocd_and_central_directory() {
        let zip = make_zip();
        let sig = sig_by_name("zip");
        // Truncate at the EOCD signature plus its 18-byte body, as the beam does.
        let pos = find_in(&zip, &[0x50, 0x4B, 0x05, 0x06]).unwrap();
        let mut data = zip.clone();
        truncate_at_footer(sig, &mut data, pos);
        assert_eq!(data, zip);
        assert!(sig.validate_final(&data));

        // Wrong central-directory offset → rejected.
        let mut bad = zip.clone();
        let e = find_in(&bad, &[0x50, 0x4B, 0x05, 0x06]).unwrap();
        bad[e + 16] = 0x01; // cd_offset += 1
        assert!(!zip_validate_final(&bad));

        // Wrong entry count → rejected.
        let mut bad2 = zip.clone();
        bad2[e + 10] = 0x02; // total entries = 2
        assert!(!zip_validate_final(&bad2));

        // No EOCD at all → rejected.
        assert!(!zip_validate_final(&zip[..e]));
    }

    // ---- beam behaviour ----

    fn fetch_map(map: &HashMap<u64, Vec<u8>>) -> impl Fn(u64) -> Option<Vec<u8>> + '_ {
        move |lcn| map.get(&lcn).cloned()
    }

    #[test]
    fn beam_survives_adversarial_decoy_scores() {
        // Adversarial setup with the chain-dependent PNG scorer: the decoy
        // cluster scores identically (0.9) to the true continuation at step 1
        // but corrupts the chunk stream, so every later candidate scores 0
        // (dead end). Greedy width-1 dies on the decoy; the beam keeps the
        // true path alive and it completes with a verified CRC walk.
        let sig = sig_by_name("png");
        let mut hdr = png_sig();
        hdr.extend_from_slice(&png_chunk(b"IHDR", &[1, 0, 0, 0, 0, 0, 0, 8, 6, 0, 0, 0, 1]));
        // True continuation: IDAT (valid CRC) + IEND in one cluster.
        let idat = rand_bytes(48, 131);
        let mut cont = png_chunk(b"IDAT", &idat);
        cont.extend_from_slice(&png_chunk(b"IEND", b""));
        // Decoy: plausible chunk header, bogus body, then a chunk length with
        // the high bit set so any walk past it is structurally Broken.
        let mut decoy = Vec::new();
        decoy.extend_from_slice(&48u32.to_be_bytes());
        decoy.extend_from_slice(b"IDAT");
        decoy.extend_from_slice(&rand_bytes(48, 133)); // data with a bogus CRC
        decoy.extend_from_slice(&rand_bytes(4, 135)); // bogus CRC
        decoy.extend_from_slice(&[0x80, 0x00, 0x00, 0x00]); // impossible length
        decoy.extend_from_slice(&rand_bytes(100, 137));
        assert!(png_block_score(&decoy, &ScoreCtx { chain: &hdr }) == 0.9);
        assert!(png_block_score(&cont, &ScoreCtx { chain: &hdr }) == 0.9);

        let map: HashMap<u64, Vec<u8>> = HashMap::from([
            (10u64, hdr.clone()),
            (20u64, decoy),
            (30u64, cont.clone()),
        ]);
        let fetch = fetch_map(&map);
        let candidates = [20u64, 30u64];

        // Greedy (width 1): the tie at 0.9 falls to the lower LCN — the decoy —
        // and the chain dead-ends without a footer.
        let greedy = beam_search(sig, 10, &map[&10], &candidates, 1, 8, &fetch);
        assert!(!greedy.validated);
        assert_eq!(greedy.chain.lcns, vec![10, 20]);

        // Beam (width 4): both candidates extend; only the true chain
        // completes and validates.
        let out = beam_search(sig, 10, &map[&10], &candidates, BEAM_WIDTH, 8, &fetch);
        assert!(out.validated);
        assert_eq!(out.chain.lcns, vec![10, 30]);
        assert!(out.chain.data.starts_with(&hdr));
        assert!(out.chain.data.ends_with(&cont));
        assert_eq!(out.chain.data.len(), hdr.len() + cont.len());
    }

    #[test]
    fn beam_tie_break_prefers_contiguous_cluster() {
        let sig = sig_by_name("jpeg");
        let mut hdr = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        hdr.extend_from_slice(&rand_bytes(4089, 81));
        let same = rand_bytes(4096, 83); // identical content → identical scores
        let map: HashMap<u64, Vec<u8>> =
            HashMap::from([(50u64, hdr), (51u64, same.clone()), (70u64, same)]);
        let fetch = fetch_map(&map);
        // width 1 + budget 2: only the single best candidate is appended, so
        // the tie-break alone decides between LCN 70 and contiguous LCN 51.
        let out = beam_search(sig, 50, &map[&50], &[70, 51], 1, 2, &fetch);
        assert_eq!(out.chain.lcns, vec![50, 51]);
    }

    #[test]
    fn beam_enforces_cluster_budget() {
        let sig = sig_by_name("jpeg");
        let mut hdr = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        hdr.extend_from_slice(&rand_bytes(4089, 91));
        let same = rand_bytes(4096, 93); // identical scores → deterministic ties
        let map: HashMap<u64, Vec<u8>> = HashMap::from([
            (10u64, hdr),
            (11u64, same.clone()),
            (21u64, same.clone()),
            (22u64, same),
        ]);
        let fetch = fetch_map(&map);
        // Budget 2 = header + one cluster; the endless high-entropy pool must
        // not extend the chain past it.
        let out = beam_search(sig, 10, &map[&10], &[11, 21, 22], BEAM_WIDTH, 2, &fetch);
        assert!(!out.chain.complete);
        assert!(!out.validated);
        assert_eq!(out.chain.lcns.len(), 2);
        // Final tie-break among equal incomplete chains favors contiguity.
        assert_eq!(out.chain.lcns, vec![10, 11]);
    }

    #[test]
    fn beam_stops_on_score_collapse() {
        let sig = sig_by_name("jpeg");
        let mut hdr = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        hdr.extend_from_slice(&rand_bytes(4089, 101));
        let map: HashMap<u64, Vec<u8>> = HashMap::from([
            (10u64, hdr),
            (11u64, rand_bytes(4096, 103)), // plausible continuation
            (12u64, vec![0u8; 4096]),       // zero cluster → collapse
            (13u64, vec![0u8; 4096]),       // zero cluster → collapse
        ]);
        let fetch = fetch_map(&map);
        let out = beam_search(sig, 10, &map[&10], &[11, 12, 13], BEAM_WIDTH, 16, &fetch);
        assert_eq!(out.chain.lcns, vec![10, 11]);
        assert!(!out.validated);
    }

    #[test]
    fn beam_completes_footer_within_header_cluster() {
        let sig = sig_by_name("jpeg");
        let mut hdr = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        hdr.extend_from_slice(&[0u8; 64]);
        hdr.extend_from_slice(&[0xFF, 0xD9]);
        let map: HashMap<u64, Vec<u8>> = HashMap::from([(10u64, hdr.clone())]);
        let fetch = fetch_map(&map);
        let out = beam_search(sig, 10, &hdr, &[], BEAM_WIDTH, 4, &fetch);
        assert!(out.chain.complete);
        assert!(out.validated);
        assert_eq!(out.chain.lcns, vec![10]);
        assert_eq!(out.chain.data, hdr);
    }

    #[test]
    fn beam_validates_footerless_accept_rule() {
        let sig = sig_by_name("sqlite");
        let mut hdr = sqlite_bytes(4096);
        hdr.resize(64, 0);
        let fetch = |_lcn: u64| None;
        let out = beam_search(sig, 3, &hdr, &[], BEAM_WIDTH, 4, &fetch);
        assert!(out.validated);
        assert_eq!(out.chain.lcns, vec![3]);

        let bad = sqlite_bytes(1000);
        let out = beam_search(sig, 3, &bad, &[], BEAM_WIDTH, 4, &fetch);
        assert!(!out.validated);
        assert_eq!(out.chain.lcns, vec![3]);
    }

    // ---- end-to-end over synthetic volumes ----

    fn test_opts(out: &std::path::Path, fragmented: bool, budget: Option<u64>) -> RecoverOptions {
        RecoverOptions {
            output: out.to_path_buf(),
            rescue: false,
            hash: true,
            include: None,
            max_size: None,
            deleted: false,
            deleted_partial: false,
            carve: true,
            deleted_hints: false,
            mft_carve: false,
            auto_fallback: false,
            fragmented,
            fragmented_budget: budget,
            dry_run: false,
            adaptive: Default::default(),
            resume: false,
            force_restart: false,
            map: None,
        }
    }

    fn empty_layout(bpc: u64) -> DiscoveredLayout {
        DiscoveredLayout {
            bytes_per_sector: 512,
            bytes_per_cluster: bpc,
            mft_record_size: 1024,
            mft_byte_offset: 0,
            mft_runs: vec![],
            total_sectors: 0,
        }
    }

    fn pool_note() -> Option<&'static str> {
        FRAG_POOL_NOTE.with(|cell| cell.get())
    }

    /// In-use FILE record whose `$DATA` runlist is `runs`. Fixups match
    /// `MftRecord::parse`.
    fn in_use_data_record(runs: &[crate::runlist::Run]) -> Vec<u8> {
        let encoded = crate::runlist::encode(runs).unwrap();
        let run_ofs = 64usize;
        let attr_len = (run_ofs + encoded.len() + 7) & !7;
        let mut attr = vec![0u8; attr_len];
        attr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        attr[4..8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        attr[8] = 1; // non-resident
        attr[32..34].copy_from_slice(&(run_ofs as u16).to_le_bytes());
        attr[run_ofs..run_ofs + encoded.len()].copy_from_slice(&encoded);

        let size = 1024usize;
        let sector = 512usize;
        let usa_count = size / sector + 1;
        let usa_ofs = 48usize;
        let first = (usa_ofs + 2 * usa_count + 7) & !7;
        let mut rec = vec![0u8; size];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&(usa_ofs as u16).to_le_bytes());
        rec[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
        rec[16..18].copy_from_slice(&1u16.to_le_bytes());
        rec[20..22].copy_from_slice(&(first as u16).to_le_bytes());
        rec[22..24].copy_from_slice(&1u16.to_le_bytes()); // in use
        rec[28..32].copy_from_slice(&(size as u32).to_le_bytes());
        rec[first..first + attr.len()].copy_from_slice(&attr);
        let mut pos = first + attr.len();
        rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        pos += 4;
        rec[24..28].copy_from_slice(&(pos as u32).to_le_bytes());
        let usn: u16 = 0x0001;
        rec[usa_ofs..usa_ofs + 2].copy_from_slice(&usn.to_le_bytes());
        for i in 0..usa_count - 1 {
            let tail = i * sector + sector - 2;
            let saved = u16::from_le_bytes(rec[tail..tail + 2].try_into().unwrap());
            rec[usa_ofs + 2 * (i + 1)..usa_ofs + 2 * (i + 1) + 2]
                .copy_from_slice(&saved.to_le_bytes());
            rec[tail..tail + 2].copy_from_slice(&usn.to_le_bytes());
        }
        rec
    }

    /// Counts which LCNs `read_exact_at` touches.
    struct LcnReadMask {
        inner: MemImage,
        cluster: u64,
        mask: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl SectorReader for LcnReadMask {
        fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> crate::error::Result<()> {
            let lcn = offset / self.cluster;
            if lcn < 64 {
                self.mask.fetch_or(1u64 << lcn, Ordering::Relaxed);
            }
            self.inner.read_exact_at(buf, offset)
        }
        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    #[test]
    fn fragmented_without_bitmap_reassembles_from_mft_unref() {
        // Two in-use runs cover every scanned cluster except a 3-cluster
        // split JPEG. No $Bitmap. The beam must reassemble `carved-frag`
        // and must not read the referenced clusters.
        let cluster = 4096usize;
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        jpeg.extend_from_slice(&rand_bytes(64, 121));
        let tail_len = 2 * cluster + 96 - jpeg.len() - 2;
        let mut mid = rand_bytes(tail_len, 123);
        mid[0] = 0x42;
        jpeg.extend_from_slice(&mid);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(jpeg.len(), 2 * cluster + 96);
        let (p0, rest) = jpeg.split_at(cluster);
        let (p1, p2) = rest.split_at(cluster);

        let mut img = vec![0u8; cluster * 8];
        let rec = in_use_data_record(&[
            crate::runlist::Run { vcn: 0, lcn: Some(2), length: 2 },
            crate::runlist::Run { vcn: 2, lcn: Some(5), length: 2 },
            // Past the volume: skipped, must not abort the carve.
            crate::runlist::Run { vcn: 4, lcn: Some(1000), length: 2 },
        ]);
        img[..rec.len()].copy_from_slice(&rec);
        for (lcn, part) in [(1usize, p0), (4, p1), (7, p2)] {
            let off = lcn * cluster;
            img[off..off + part.len()].copy_from_slice(part);
        }

        let mask = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let vol = RecoverVolume::from_discovered(
            LcnReadMask {
                inner: MemImage::new(img),
                cluster: cluster as u64,
                mask: std::sync::Arc::clone(&mask),
            },
            DiscoveredLayout {
                bytes_per_sector: 512,
                bytes_per_cluster: cluster as u64,
                mft_record_size: 1024,
                mft_byte_offset: 0,
                mft_runs: vec![crate::runlist::Run {
                    vcn: 0,
                    lcn: Some(0),
                    length: 1,
                }],
                total_sectors: 0,
            },
        );
        let out = std::env::temp_dir().join(format!(
            "chkntfs_frag_mft_unref_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&out);
        let opts = test_opts(&out, true, None);
        let mut manifest = ManifestWriter::create(&out, 512).unwrap();
        let n = carve_free_clusters(&vol, &opts, &mut manifest).unwrap();
        let (_, stats) = manifest.finish().unwrap();
        assert_eq!(pool_note(), Some(NOTE_MFT_UNREF));
        assert!(n >= 1, "expected the planted JPEG, carved {n}");
        assert!(
            stats.carved_frag >= 1,
            "expected carved-frag, got {stats:?}"
        );
        let files = fs::read_dir(out.join("carved/jpeg")).unwrap();
        let mut found = false;
        for f in files.flatten() {
            if fs::read(f.path()).unwrap() == jpeg {
                found = true;
            }
        }
        assert!(found, "reassembled JPEG not found under carved/jpeg");
        let seen = mask.load(Ordering::Relaxed);
        let referenced = (1u64 << 2) | (1u64 << 3) | (1u64 << 5) | (1u64 << 6);
        assert_eq!(
            seen & referenced,
            0,
            "referenced clusters were read as carve candidates: mask {seen:#x}"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn fragmented_without_mft_header_window_respects_budget() {
        // No decodable MFT runs and no $Bitmap. The second JPEG cluster sits
        // 10 clusters past the header: budget 4 cannot see it, a budget that
        // covers the gap can.
        let cluster = 4096usize;
        let mut part0 = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        part0.extend_from_slice(&rand_bytes(cluster - part0.len(), 131));
        let mut tail = rand_bytes(512, 133);
        tail[0] = 0x11;
        tail.extend_from_slice(&[0xFF, 0xD9]);
        let header_lcn = 1usize;
        let second = header_lcn + 10;
        let mut img = vec![0u8; cluster * (second + 1)];
        img[header_lcn * cluster..header_lcn * cluster + part0.len()].copy_from_slice(&part0);
        img[second * cluster..second * cluster + tail.len()].copy_from_slice(&tail);
        let mut full = part0.clone();
        full.extend_from_slice(&tail);

        let run = |budget: u64, label: &str| {
            let out = std::env::temp_dir().join(format!(
                "chkntfs_frag_window_{label}_{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&out);
            let vol = RecoverVolume::from_discovered(
                MemImage::new(img.clone()),
                empty_layout(cluster as u64),
            );
            let opts = test_opts(&out, true, Some(budget));
            let mut manifest = ManifestWriter::create(&out, 512).unwrap();
            let _n = carve_free_clusters(&vol, &opts, &mut manifest).unwrap();
            let (_, stats) = manifest.finish().unwrap();
            let mut matched = false;
            if let Ok(files) = fs::read_dir(out.join("carved/jpeg")) {
                for f in files.flatten() {
                    if fs::read(f.path()).unwrap() == full {
                        matched = true;
                    }
                }
            }
            let note = pool_note();
            let _ = fs::remove_dir_all(&out);
            (stats, matched, note)
        };

        let (narrow, narrow_hit, narrow_note) = run(4, "narrow");
        assert_eq!(narrow_note, Some(NOTE_HEADER_WINDOW));
        assert_eq!(narrow.carved_frag, 0, "budget 4 must not reassemble across a 10-cluster gap");
        assert!(!narrow_hit, "budget 4 emitted the full JPEG");

        let (wide, wide_hit, wide_note) = run(10, "wide");
        assert_eq!(wide_note, Some(NOTE_HEADER_WINDOW));
        assert!(wide.carved_frag >= 1, "budget 10 should reassemble, got {wide:?}");
        assert!(wide_hit, "reassembled JPEG bytes mismatch");
    }

    #[test]
    fn fragmented_with_bitmap_does_not_print_pool_note() {
        let cluster = 4096usize;
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        jpeg.extend_from_slice(&rand_bytes(64, 141));
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        let mut img = vec![0u8; cluster * 4];
        img[cluster..cluster + jpeg.len()].copy_from_slice(&jpeg);
        let out = std::env::temp_dir().join(format!(
            "chkntfs_frag_bitmap_note_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&out);
        let vol = RecoverVolume::from_discovered(
            MemImage::new(img),
            empty_layout(cluster as u64),
        );
        let opts = test_opts(&out, true, None);
        let mut manifest = ManifestWriter::create(&out, 512).unwrap();
        // All clusters free. The bitmap path must not announce mft-unref
        // or header-window.
        let bits = vec![0u8; 8];
        let n = carve_clusters_with(
            &vol,
            &opts,
            &mut manifest,
            Some(bits),
            &NullSink,
            None,
            &CarveResume::start(),
        )
        .unwrap();
        assert!(n >= 1);
        assert_eq!(pool_note(), None);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn carve_honors_stop_before_scanning() {
        // Stop already requested: the scan loop must bail before reading a
        // single data cluster, even though a JPEG signature sits at LCN 1.
        let cluster = 4096usize;
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        jpeg.extend_from_slice(&rand_bytes(64, 111));
        jpeg.extend_from_slice(&rand_bytes(cluster + 512 - jpeg.len() - 2, 113));
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        let mut img = vec![0u8; cluster * 8];
        img[cluster..cluster + jpeg.len()].copy_from_slice(&jpeg);

        let out = std::env::temp_dir().join("chkntfs_carve_stop_pre");
        let _ = fs::remove_dir_all(&out);
        let vol = RecoverVolume::from_discovered(
            MemImage::new(img),
            empty_layout(cluster as u64),
        );
        let opts = test_opts(&out, false, None);
        let mut manifest = ManifestWriter::create(&out, 512).unwrap();
        let stop = AtomicBool::new(true);
        let n = carve_free_clusters_with(
            &vol,
            &opts,
            &mut manifest,
            &NullSink,
            Some(&stop),
            &CarveResume::start(),
        )
        .unwrap();
        assert_eq!(n, 0);
        let (_, stats) = manifest.finish().unwrap();
        assert_eq!(stats.carved, 0);
        assert!(!out.join("carved/jpeg/00001.jpg").exists());
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn carve_honors_stop_mid_scan() {
        // Stop set by the sink at the first progress event (LCN 4096): the
        // JPEG at LCN 1 is already carved, the one at LCN 6000 must not be.
        let cluster = 4096usize;
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        jpeg.extend_from_slice(&rand_bytes(64, 111));
        jpeg.extend_from_slice(&rand_bytes(cluster + 512 - jpeg.len() - 2, 113));
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        let mut img = vec![0u8; cluster * 8192];
        img[cluster..cluster + jpeg.len()].copy_from_slice(&jpeg);
        img[cluster * 6000..cluster * 6000 + jpeg.len()].copy_from_slice(&jpeg);

        let out = std::env::temp_dir().join("chkntfs_carve_stop_mid");
        let _ = fs::remove_dir_all(&out);
        let vol = RecoverVolume::from_discovered(
            MemImage::new(img),
            empty_layout(cluster as u64),
        );
        let opts = test_opts(&out, false, None);
        let mut manifest = ManifestWriter::create(&out, 512).unwrap();

        struct StopOnProgress<'a>(&'a AtomicBool);
        impl ProgressSink for StopOnProgress<'_> {
            fn emit(&self, event: ProgressEvent) {
                if let ProgressEvent::ClusterRange { .. } = event {
                    self.0.store(true, Ordering::Relaxed);
                }
            }
        }
        let stop = AtomicBool::new(false);
        let sink = StopOnProgress(&stop);
        let n = carve_free_clusters_with(
            &vol,
            &opts,
            &mut manifest,
            &sink,
            Some(&stop),
            &CarveResume::start(),
        )
        .unwrap();
        assert_eq!(n, 1, "first JPEG carved before the stop took effect");
        let (_, stats) = manifest.finish().unwrap();
        assert_eq!(stats.carved, 1);
        assert!(out.join("carved/jpeg/00001.jpg").exists());
        assert!(!out.join("carved/jpeg/00002.jpg").exists());
        let _ = fs::remove_dir_all(&out);
    }

    fn sample_jpeg(cluster: usize, seed: u64) -> Vec<u8> {
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        jpeg.extend_from_slice(&rand_bytes(64, seed));
        jpeg.extend_from_slice(&rand_bytes(cluster + 512 - jpeg.len() - 2, seed.wrapping_add(2)));
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        jpeg
    }

    /// Counts `read_exact_at` calls whose offset is strictly below `limit`.
    struct PrefixReadCounter {
        inner: MemImage,
        limit: u64,
        low: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl SectorReader for PrefixReadCounter {
        fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> crate::error::Result<()> {
            if offset < self.limit {
                self.low
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            self.inner.read_exact_at(buf, offset)
        }
        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    #[test]
    fn carve_resume_skips_prefix_and_keeps_numbering() {
        let cluster = 4096usize;
        let jpeg = sample_jpeg(cluster, 111);
        let mut jpeg2 = jpeg.clone();
        jpeg2[32] ^= 0x5A;
        let mut img = vec![0u8; cluster * 8192];
        img[cluster..cluster + jpeg.len()].copy_from_slice(&jpeg);
        img[cluster * 6000..cluster * 6000 + jpeg2.len()].copy_from_slice(&jpeg2);

        let out = std::env::temp_dir().join(format!(
            "chkntfs_carve_resume_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&out);
        fs::create_dir_all(&out).unwrap();
        let src = out.join("src.img");
        fs::write(&src, &img).unwrap();
        let mut opts = test_opts(&out, false, None);
        opts.resume = true;
        super::super::session::begin(&src, &opts).unwrap();

        let vol = RecoverVolume::from_discovered(
            MemImage::new(img.clone()),
            empty_layout(cluster as u64),
        );
        let mut manifest = ManifestWriter::create(&out, 512).unwrap();
        struct StopOnProgress<'a>(&'a AtomicBool);
        impl ProgressSink for StopOnProgress<'_> {
            fn emit(&self, event: ProgressEvent) {
                if let ProgressEvent::ClusterRange { .. } = event {
                    self.0.store(true, Ordering::Relaxed);
                }
            }
        }
        let stop = AtomicBool::new(false);
        let sink = StopOnProgress(&stop);
        let n = carve_clusters_with(
            &vol,
            &opts,
            &mut manifest,
            None,
            &sink,
            Some(&stop),
            &CarveResume::start(),
        )
        .unwrap();
        assert_eq!(n, 1);
        manifest.finish().unwrap();
        assert_eq!(fs::read(out.join("carved/jpeg/00001.jpg")).unwrap(), jpeg);

        let saved = super::super::session::RecoverSession::load(
            &super::super::session::session_path(&out),
        )
        .unwrap()
        .unwrap();
        let cursor = saved.carve_resume_lcn.expect("stop persists a cursor");
        assert!(cursor > 1 && cursor < 6000, "cursor {cursor} should sit between the two files");
        assert_eq!(saved.carve_counters.first().copied(), Some(1));

        let low = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reader = PrefixReadCounter {
            inner: MemImage::new(img),
            limit: cursor * cluster as u64,
            low: std::sync::Arc::clone(&low),
        };
        let vol2 = RecoverVolume::from_discovered(reader, empty_layout(cluster as u64));
        let mut manifest2 = ManifestWriter::create(&out, 512).unwrap();
        let resume = CarveResume {
            lcn: cursor,
            counters: saved.carve_counters.clone(),
        };
        let n2 = carve_clusters_with(
            &vol2,
            &opts,
            &mut manifest2,
            None,
            &NullSink,
            None,
            &resume,
        )
        .unwrap();
        assert_eq!(n2, 1, "signature past the cursor is carved");
        assert_eq!(low.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(
            fs::read(out.join("carved/jpeg/00001.jpg")).unwrap(),
            jpeg,
            "first file is not rewritten"
        );
        assert_eq!(fs::read(out.join("carved/jpeg/00002.jpg")).unwrap(), jpeg2);
        manifest2.finish().unwrap();
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn carve_completion_clears_cursor_and_next_run_starts_at_lcn_1() {
        let cluster = 4096usize;
        let jpeg = sample_jpeg(cluster, 111);
        let mut img = vec![0u8; cluster * 8];
        img[cluster..cluster + jpeg.len()].copy_from_slice(&jpeg);

        let out = std::env::temp_dir().join(format!(
            "chkntfs_carve_resume_done_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&out);
        fs::create_dir_all(&out).unwrap();
        let src = out.join("src.img");
        fs::write(&src, &img).unwrap();
        let mut opts = test_opts(&out, false, None);
        opts.resume = true;
        super::super::session::begin(&src, &opts).unwrap();
        super::super::session::record_carve_cursor(&opts, 4, &[3]);

        let vol = RecoverVolume::from_discovered(
            MemImage::new(img.clone()),
            empty_layout(cluster as u64),
        );
        let mut manifest = ManifestWriter::create(&out, 512).unwrap();
        let n = carve_clusters_with(
            &vol,
            &opts,
            &mut manifest,
            None,
            &NullSink,
            None,
            &CarveResume {
                lcn: 4,
                counters: vec![3],
            },
        )
        .unwrap();
        assert_eq!(n, 0, "cursor is past the only signature");
        manifest.finish().unwrap();
        let cleared = super::super::session::RecoverSession::load(
            &super::super::session::session_path(&out),
        )
        .unwrap()
        .unwrap();
        assert_eq!(cleared.carve_resume_lcn, None);
        assert!(cleared.carve_counters.is_empty());

        let (lcn, counters) = super::super::session::load_carve_cursor(&opts);
        assert_eq!(lcn, 1);
        assert!(counters.is_empty());
        let low = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reader = PrefixReadCounter {
            inner: MemImage::new(img),
            limit: 4 * cluster as u64,
            low: std::sync::Arc::clone(&low),
        };
        let vol2 = RecoverVolume::from_discovered(reader, empty_layout(cluster as u64));
        let mut manifest2 = ManifestWriter::create(&out, 512).unwrap();
        let n2 = carve_clusters_with(
            &vol2,
            &opts,
            &mut manifest2,
            None,
            &NullSink,
            None,
            &CarveResume { lcn, counters },
        )
        .unwrap();
        assert_eq!(n2, 1);
        assert!(
            low.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "the run after a cleared cursor reads the prefix"
        );
        assert_eq!(fs::read(out.join("carved/jpeg/00001.jpg")).unwrap(), jpeg);
        manifest2.finish().unwrap();
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn carve_plants_one_file_per_new_signature() {
        let cluster = 4096usize;
        let planted = [
            (1usize, ole_bytes(9), "ole", "ole"),
            (3, mp4_bytes(32, b"isom"), "mp4", "mp4"),
            (5, mp3_bytes(3, 0, [0, 0, 0, 1]), "mp3", "mp3"),
            (7, sqlite_bytes(4096), "sqlite", "sqlite"),
        ];
        let mut img = vec![0u8; cluster * 10];
        for (lcn, hdr, _, _) in &planted {
            let off = lcn * cluster;
            img[off..off + hdr.len()].copy_from_slice(hdr);
        }
        let bad = ole_bytes(8);
        img[9 * cluster..9 * cluster + bad.len()].copy_from_slice(&bad);

        // Only the planted clusters are free, so a footer-less carve stops
        // at the next allocated cluster instead of swallowing its neighbor.
        let mut bits = vec![0xFFu8; 2];
        for lcn in [1u64, 3, 5, 7, 9] {
            bits[(lcn / 8) as usize] &= !(1 << (lcn % 8));
        }

        let out = std::env::temp_dir().join(format!(
            "chkntfs_carve_new_sigs_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&out);
        let vol = RecoverVolume::from_discovered(MemImage::new(img), empty_layout(cluster as u64));
        let opts = test_opts(&out, false, None);
        let mut manifest = ManifestWriter::create(&out, 512).unwrap();
        let n = carve_clusters_with(
            &vol,
            &opts,
            &mut manifest,
            Some(bits),
            &NullSink,
            None,
            &CarveResume::start(),
        )
        .unwrap();
        assert_eq!(n, 4);
        for (lcn, hdr, name, ext) in &planted {
            let path = out.join(format!("carved/{name}/00001.{ext}"));
            let got = fs::read(&path).unwrap_or_else(|_| panic!("missing {}", path.display()));
            assert!(
                got.starts_with(hdr),
                "LCN {lcn} header was not the start of {}",
                path.display()
            );
            assert!(!out.join(format!("carved/{name}/00002.{ext}")).exists());
        }
        manifest.finish().unwrap();
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn seven_counter_session_resumes_with_new_slots_at_zero() {
        let cluster = 4096usize;
        let mut img = vec![0u8; cluster * 8];
        let hdr = sqlite_bytes(4096);
        img[5 * cluster..5 * cluster + hdr.len()].copy_from_slice(&hdr);

        let out = std::env::temp_dir().join(format!(
            "chkntfs_carve_seven_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&out);
        fs::create_dir_all(&out).unwrap();
        let src = out.join("src.img");
        fs::write(&src, &img).unwrap();
        let mut opts = test_opts(&out, false, None);
        opts.resume = true;
        super::super::session::begin(&src, &opts).unwrap();

        struct StopAfterRead {
            inner: MemImage,
            stop: std::sync::Arc<AtomicBool>,
            armed: AtomicBool,
        }
        impl SectorReader for StopAfterRead {
            fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> crate::error::Result<()> {
                self.inner.read_exact_at(buf, offset)?;
                if self.armed.swap(false, Ordering::Relaxed) {
                    self.stop.store(true, Ordering::Relaxed);
                }
                Ok(())
            }
            fn size(&self) -> u64 {
                self.inner.size()
            }
        }

        let prior = vec![4u64, 0, 0, 0, 1, 0, 2];
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let vol = RecoverVolume::from_discovered(
            StopAfterRead {
                inner: MemImage::new(img.clone()),
                stop: std::sync::Arc::clone(&stop),
                armed: AtomicBool::new(true),
            },
            empty_layout(cluster as u64),
        );
        let mut manifest = ManifestWriter::create(&out, 512).unwrap();
        let n = carve_clusters_with(
            &vol,
            &opts,
            &mut manifest,
            None,
            &NullSink,
            Some(stop.as_ref()),
            &CarveResume {
                lcn: 1,
                counters: prior.clone(),
            },
        )
        .unwrap();
        assert_eq!(n, 0, "stop fires before the SQLite cluster");
        manifest.finish().unwrap();

        let saved = super::super::session::RecoverSession::load(
            &super::super::session::session_path(&out),
        )
        .unwrap()
        .unwrap();
        assert!(saved.carve_resume_lcn.unwrap_or(1) > 1);
        assert_eq!(saved.carve_counters.len(), SIGS.len());
        assert_eq!(&saved.carve_counters[..7], prior.as_slice());
        assert!(saved.carve_counters[7..].iter().all(|c| *c == 0));

        let vol2 = RecoverVolume::from_discovered(MemImage::new(img), empty_layout(cluster as u64));
        let mut manifest2 = ManifestWriter::create(&out, 512).unwrap();
        let n2 = carve_clusters_with(
            &vol2,
            &opts,
            &mut manifest2,
            None,
            &NullSink,
            None,
            &CarveResume {
                lcn: saved.carve_resume_lcn.expect("cursor"),
                counters: saved.carve_counters,
            },
        )
        .unwrap();
        assert_eq!(n2, 1);
        assert!(out.join("carved/sqlite/00001.sqlite").exists());
        manifest2.finish().unwrap();
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn fragmented_end_to_end_reassembles_split_jpeg() {
        let src = std::path::Path::new("tests/fixtures/pop.img");
        if !src.exists() {
            eprintln!("skip: pop.img not built");
            return;
        }
        // Real volume structure (so $Bitmap loads), but everything happens in
        // memory — the source image is never written (read-only guarantee).
        let boot_vol =
            RecoverVolume::from_disk_boot(crate::disk::Disk::open_ro(src).unwrap()).unwrap();
        let layout = DiscoveredLayout {
            bytes_per_sector: boot_vol.bytes_per_sector,
            bytes_per_cluster: boot_vol.bytes_per_cluster,
            mft_record_size: boot_vol.mft_record_size,
            mft_byte_offset: 0,
            mft_runs: boot_vol.mft_runs.clone(),
            total_sectors: 0,
        };
        let img_bytes = fs::read(src).unwrap();
        let vol =
            RecoverVolume::from_discovered(MemImage::new(img_bytes), layout);
        let bits = load_bitmap_bits(&vol).expect("pop.img must have a $Bitmap");
        let cluster = vol.bytes_per_cluster as usize;

        // Three pairwise discontiguous free clusters near the start of the
        // first free run (inside the beam candidate pool).
        let free: Vec<u64> = (1..(vol.reader.size() / cluster as u64))
            .filter(|&lcn| !bit_allocated(&bits, lcn))
            .take(64)
            .collect();
        let a = free[0];
        let b = *free.iter().find(|&&l| l >= a + 2).expect("second free run");
        let c = *free.iter().find(|&&l| l >= b + 2).expect("third free run");

        // JPEG split across the three clusters: header | entropy | entropy+EOI.
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        jpeg.extend_from_slice(&rand_bytes(64, 121));
        let tail_len = 2 * cluster + 96 - jpeg.len() - 2;
        let mut mid = rand_bytes(tail_len, 123);
        mid[0] = 0x42; // continuation clusters must not look like new headers
        jpeg.extend_from_slice(&mid);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(jpeg.len(), 2 * cluster + 96);
        let (p0, rest) = jpeg.split_at(cluster);
        let (p1, p2) = rest.split_at(cluster);
        {
            let mut data = vol.reader.data.lock().unwrap();
            for (lcn, part) in [(a, p0), (b, p1), (c, p2)] {
                let off = lcn as usize * cluster;
                data[off..off + part.len()].copy_from_slice(part);
            }
        }

        let out = std::env::temp_dir().join("chkntfs_frag_e2e");
        let _ = fs::remove_dir_all(&out);
        let opts = test_opts(&out, true, None);
        let mut manifest = ManifestWriter::create(&out, 512).unwrap();
        let n = carve_free_clusters(&vol, &opts, &mut manifest).unwrap();
        let (mpath, stats) = manifest.finish().unwrap();
        assert_eq!(
            pool_note(),
            None,
            "a readable $Bitmap must not print the mft-unref / header-window note"
        );
        assert!(n >= 1, "expected at least the planted JPEG, carved {n}");
        assert!(
            stats.carved_frag >= 1,
            "expected a carved-frag reassembly, got {stats:?}"
        );

        // The planted bytes must have been reassembled verbatim.
        let files = fs::read_dir(out.join("carved/jpeg")).unwrap();
        let mut found = false;
        for f in files.flatten() {
            if fs::read(f.path()).unwrap() == jpeg {
                found = true;
            }
        }
        assert!(found, "reassembled JPEG not found under carved/jpeg");
        let man = fs::read_to_string(&mpath).unwrap();
        assert!(man.contains("\"carved-frag\""));
        assert!(!man.contains("\"carved-partial\""));
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn carve_across_map_hole_is_partial_not_clean() {
        let cluster = 4096usize;
        let mut first = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        first.extend_from_slice(&rand_bytes(cluster - first.len(), 11));
        assert!(!first.windows(2).any(|w| w == [0xFF, 0xD9]));
        let mut second = rand_bytes(cluster - 2, 13);
        second.extend_from_slice(&[0xFF, 0xD9]);
        let mut img = vec![0u8; cluster * 3];
        img[cluster..cluster * 2].copy_from_slice(&first);
        img[cluster * 2..].copy_from_slice(&second);

        let size = img.len() as u64;
        let mut map = MapFile::new(size, 512);
        map.set(0, size, Status::Finished);
        map.set((cluster * 2) as u64, cluster as u64, Status::Bad);
        let reader = MapGapReader::new(MemImage::new(img), map);

        let out = std::env::temp_dir().join(format!(
            "chkntfs_carve_map_hole_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&out);
        let vol = RecoverVolume::from_discovered(reader, empty_layout(cluster as u64));
        let opts = test_opts(&out, false, None);
        let mut manifest = ManifestWriter::create(&out, 512).unwrap();
        let n = carve_free_clusters_with(
            &vol,
            &opts,
            &mut manifest,
            &NullSink,
            None,
            &CarveResume::start(),
        )
        .unwrap();
        assert_eq!(n, 1);
        let (mpath, stats) = manifest.finish().unwrap();
        assert_eq!(stats.carved, 0);
        assert_eq!(stats.partial, 1);
        let man = fs::read_to_string(mpath).unwrap();
        assert!(man.contains("\"status\":\"partial\""));
        assert!(man.contains("one or more sectors unreadable (zero-filled)"));
        assert!(man.contains("\"unreadable\""));
        assert!(!man.contains("\"status\":\"carved\""));
        let got = fs::read(out.join("carved/jpeg/00001.jpg")).unwrap();
        assert!(got.starts_with(&[0xFF, 0xD8, 0xFF]));
        assert!(got.len() > cluster);
        assert!(got[cluster..].iter().all(|b| *b == 0));
        let _ = fs::remove_dir_all(&out);
    }
}
