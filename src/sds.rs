//! `$Secure` `$SDS` stream: parsing, validation, and rebuild planning, plus
//! quota ($Quota $Q/$O) entry helpers (v0.9.0 E4).
//!
//! All semantics are validated against ntfs-3g `libntfs-3g/security.c`
//! (upstream `edge` branch, spec source #1) and `include/ntfs-3g/layout.h`:
//!
//! - `$SDS` entries are `SECURITY_DESCRIPTOR_HEADER { hash le32, security_id
//!   le32, offset le64, length le32 }` followed by the self-relative
//!   security descriptor (SDS_ENTRY). Entries are 16-byte aligned
//!   (`ALIGN_SDS_ENTRY`), must not cross the 256 KiB cache-manager block
//!   (`ALIGN_SDS_BLOCK = 0x40000`), and every descriptor is stored **twice**
//!   with a fixed 0x40000 offset between the copies.
//! - `ntfs_security_hash` folds each le32 word: `hash = word + rol32(hash, 3)`.
//! - `$SII` INDEX_ENTRY: key = le32 security_id (COLLATION_NTOFS_ULONG),
//!   data = `{ hash, security_id, dataoffsl, dataoffsh, length }` where the
//!   64-bit $SDS offset is split into two le32 halves ("documented as badly
//!   aligned" — this is the 32-bit offset wraparound encoding used when the
//!   stream grows past 4 GiB).
//! - `$SDH` INDEX_ENTRY: key = `{ hash, security_id }`
//!   (COLLATION_NTOFS_SECURITY_HASH), data = the same fields plus the
//!   0x00490049 filler that is *not* counted in `data_length`.
//! - `$Quota $Q`: key = le32 owner_id, data = QUOTA_CONTROL_ENTRY
//!   (version=2, flags, bytes_used le64, …). `$O`: key = SID
//!   (COLLATION_NTOFS_SID = 17), data = le32 owner_id.
//!
//! Everything in this module is pure (no I/O) so the repair math is
//! unit-testable; `fix.rs` packages the results into byte-precise plans.

use crate::error::{NtfsError, Result};
use std::collections::{HashMap, HashSet};

pub const SDS_HEADER_LEN: usize = 20;
/// 16-byte $SDS entry alignment (secure.c `ALIGN_SDS_ENTRY`).
pub const ALIGN_SDS_ENTRY: u64 = 16;
/// 256 KiB $SDS block alignment / second-copy distance (secure.c
/// `ALIGN_SDS_BLOCK`): the Windows cache manager's maximum, so a descriptor
/// may never cross this boundary and each one is written twice this far apart.
pub const ALIGN_SDS_BLOCK: u64 = 0x40000;
/// Lowest security_id ever assigned (secure.c `FIRST_SECURITY_ID`).
pub const FIRST_SECURITY_ID: u32 = 0x100;
/// Predefined quota owner ids that are never usage-reaccounted.
pub const QUOTA_DEFAULTS_ID: u32 = 0x0000_0001;
/// Cap on streams we are willing to rebuild in one plan.
pub const MAX_REBUILD_STREAM: u64 = 64 << 20;

pub fn rol32(v: u32, n: u32) -> u32 {
    v.rotate_left(n)
}

/// `ntfs_security_hash`: fold each le32 word of the descriptor with
/// `hash = word + rol32(hash, 3)`.
pub fn security_hash(descriptor: &[u8]) -> u32 {
    let mut hash: u32 = 0;
    for chunk in descriptor.chunks_exact(4) {
        let word = u32::from_le_bytes(chunk.try_into().unwrap());
        hash = word.wrapping_add(rol32(hash, 3));
    }
    hash
}

/// One `$SDS` entry: header fields plus the descriptor content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdsEntry {
    pub hash: u32,
    pub security_id: u32,
    pub descriptor: Vec<u8>,
}

impl SdsEntry {
    /// Total on-disk entry length (header + descriptor), as stored in the
    /// header `length` field.
    pub fn length(&self) -> u32 {
        SDS_HEADER_LEN as u32 + self.descriptor.len() as u32
    }
    /// Same entry with the stored hash recomputed from the descriptor
    /// (heals a hash-mangled header).
    pub fn with_recomputed_hash(&self) -> Self {
        Self {
            hash: security_hash(&self.descriptor),
            security_id: self.security_id,
            descriptor: self.descriptor.clone(),
        }
    }
}

/// Structural problems found while scanning a `$SDS` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdsProblem {
    /// Header `hash` field disagrees with the descriptor content.
    HashMismatch { offset: u64, stored: u32, computed: u32 },
    /// Header `offset` field does not point at the entry itself.
    OffsetFieldBad { offset: u64, field: u64 },
    /// Header `length` is out of bounds.
    LengthBad { offset: u64, length: u32 },
    /// The second copy (offset + 0x40000) differs from the primary.
    CopyMismatch { offset: u64 },
    /// The descriptor content does not parse as a self-relative SD.
    DescriptorUnusable { offset: u64, security_id: u32 },
}

impl SdsProblem {
    pub fn describe(&self) -> String {
        match self {
            SdsProblem::HashMismatch { offset, stored, computed } => format!(
                "$SDS entry at {offset:#x}: stored hash {stored:#010x} != computed {computed:#010x}"
            ),
            SdsProblem::OffsetFieldBad { offset, field } => format!(
                "$SDS entry at {offset:#x}: offset field says {field:#x}"
            ),
            SdsProblem::LengthBad { offset, length } => format!(
                "$SDS entry at {offset:#x}: implausible length {length:#x}"
            ),
            SdsProblem::CopyMismatch { offset } => format!(
                "$SDS entry at {offset:#x}: second copy at {:#x} differs from the primary",
                offset + ALIGN_SDS_BLOCK
            ),
            SdsProblem::DescriptorUnusable { offset, security_id } => format!(
                "$SDS entry at {offset:#x} (security_id {security_id}): descriptor is not a valid self-relative security descriptor"
            ),
        }
    }
}

/// Minimal self-relative SECURITY_DESCRIPTOR sanity: revision 1, control has
/// the self-relative bit, owner/group offsets in bounds.
pub fn descriptor_looks_sane(desc: &[u8]) -> bool {
    if desc.len() < 20 {
        return false;
    }
    let revision = desc[0];
    let control = u16::from_le_bytes(desc[2..4].try_into().unwrap());
    if revision != 1 || control & 0x8000 == 0 {
        return false;
    }
    let owner = u32::from_le_bytes(desc[4..8].try_into().unwrap());
    let group = u32::from_le_bytes(desc[8..12].try_into().unwrap());
    let in_bounds = |o: u32| o == 0 || o as usize + 8 <= desc.len();
    in_bounds(owner) && in_bounds(group)
}

/// Result of scanning a `$SDS` stream.
#[derive(Debug, Default)]
pub struct SdsScan {
    /// Valid entries, keyed by their *primary* stream offset, ascending.
    pub entries: Vec<(u64, SdsEntry)>,
    pub problems: Vec<SdsProblem>,
}

/// Scan a `$SDS` stream. Primary entries (header offset == position) are
/// collected; the second copy at +0x40000 is verified byte-identical and is
/// used to *recover* an entry whose primary is damaged. Zero padding and
/// unrecoverable garbage are skipped.
pub fn scan_sds_stream(data: &[u8]) -> SdsScan {
    let mut scan = SdsScan::default();
    let mut primaries: HashMap<u64, (u64 /*pos*/, SdsEntry)> = HashMap::new();
    // Secondary candidates: (claimed primary offset, actual pos, entry bytes).
    let mut secondaries: Vec<(u64, u64, Vec<u8>)> = Vec::new();

    let mut pos: u64 = 0;
    while pos + SDS_HEADER_LEN as u64 <= data.len() as u64 {
        let p = pos as usize;
        let hash = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
        let id = u32::from_le_bytes(data[p + 4..p + 8].try_into().unwrap());
        let offset_field = u64::from_le_bytes(data[p + 8..p + 16].try_into().unwrap());
        let length = u32::from_le_bytes(data[p + 16..p + 20].try_into().unwrap());
        // Padding test uses only this position's own 16 bytes (hash + id +
        // offset): the length field at +16 may legitimately belong to the
        // *next* header when padding ends exactly at a 16-byte boundary.
        if hash == 0 && id == 0 && offset_field == 0 {
            pos += ALIGN_SDS_ENTRY;
            continue;
        }
        let plausible = length >= SDS_HEADER_LEN as u32
            && length as u64 <= ALIGN_SDS_BLOCK
            && pos + length as u64 <= data.len() as u64;
        let is_primary = offset_field == pos;
        let is_secondary = !is_primary
            && offset_field.checked_add(ALIGN_SDS_BLOCK) == Some(pos)
            && offset_field + length as u64 <= data.len() as u64;
        if !plausible {
            scan.problems.push(SdsProblem::LengthBad { offset: pos, length });
            pos += ALIGN_SDS_ENTRY;
            continue;
        }
        if !is_primary && !is_secondary {
            // Plausible length but the offset field points elsewhere: this
            // looks like a real entry with a mangled offset.
            scan.problems.push(SdsProblem::OffsetFieldBad { offset: pos, field: offset_field });
            pos += ALIGN_SDS_ENTRY;
            continue;
        }
        let raw = data[p..p + length as usize].to_vec();
        let entry = SdsEntry {
            hash,
            security_id: id,
            descriptor: raw[SDS_HEADER_LEN..].to_vec(),
        };
        if !descriptor_looks_sane(&entry.descriptor) {
            scan.problems.push(SdsProblem::DescriptorUnusable { offset: pos, security_id: id });
        } else if is_primary {
            let computed = security_hash(&entry.descriptor);
            if computed != hash {
                scan.problems.push(SdsProblem::HashMismatch {
                    offset: pos,
                    stored: hash,
                    computed,
                });
            }
            primaries.insert(pos, (pos, entry));
        } else {
            secondaries.push((offset_field, pos, raw));
        }
        pos += (length as u64 + ALIGN_SDS_ENTRY - 1) & !(ALIGN_SDS_ENTRY - 1);
    }

    // Merge second copies: verify against the primary when both exist,
    // otherwise promote the surviving copy.
    for (want_off, pos, raw) in secondaries {
        match primaries.get(&want_off) {
            Some((_, primary)) => {
                if primary.descriptor.as_slice() != &raw[SDS_HEADER_LEN..] {
                    scan.problems.push(SdsProblem::CopyMismatch { offset: want_off });
                }
            }
            None => {
                let entry = SdsEntry {
                    hash: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
                    security_id: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
                    descriptor: raw[SDS_HEADER_LEN..].to_vec(),
                };
                if descriptor_looks_sane(&entry.descriptor) {
                    primaries.insert(want_off, (pos, entry));
                }
            }
        }
    }

    let mut entries: Vec<(u64, SdsEntry)> =
        primaries.into_iter().map(|(off, (_, e))| (off, e)).collect();
    entries.sort_by_key(|(off, _)| *off);
    scan.entries = entries;
    scan
}

/// An entry placed into the rebuilt `$SDS` stream.
#[derive(Debug, Clone)]
pub struct SdsPlacedEntry {
    pub entry: SdsEntry,
    /// Primary copy offset within the $SDS stream.
    pub offset: u64,
}

/// Planned layout of the rebuilt `$SDS` stream.
#[derive(Debug, Clone)]
pub struct SdsLayout {
    pub placed: Vec<SdsPlacedEntry>,
    /// Total stream length: end of the last second copy (ntfs-3g keeps the
    /// data size marking the end of the last secondary copy).
    pub stream_len: u64,
}

/// Plan the rebuilt `$SDS` layout following secure.c `entersecurityattr`:
/// 16-byte entry alignment; when the last byte of the entry would fall into
/// the wrong 256 KiB half-block (`(offs + len - 1) & 0x40000 != 0`), skip to
/// the next 512 KiB period so the second copy at +0x40000 never collides.
pub fn plan_sds_layout(entries: &[SdsEntry]) -> Result<SdsLayout> {
    let mut placed = Vec::with_capacity(entries.len());
    let mut offs: u64 = 0;
    for entry in entries {
        let len = entry.length() as u64;
        offs = (offs + ALIGN_SDS_ENTRY - 1) & !(ALIGN_SDS_ENTRY - 1);
        if (offs + len - 1) & ALIGN_SDS_BLOCK != 0 {
            offs = ((offs + len - 1) | (ALIGN_SDS_BLOCK - 1)) + 1;
        }
        placed.push(SdsPlacedEntry {
            entry: entry.clone(),
            offset: offs,
        });
        offs += len;
    }
    let stream_len = placed
        .last()
        .map(|p| p.offset + ALIGN_SDS_BLOCK + p.entry.length() as u64)
        .unwrap_or(0);
    if stream_len > MAX_REBUILD_STREAM {
        return Err(NtfsError::Parse(format!(
            "rebuilt $SDS stream ({stream_len} bytes) exceeds the {MAX_REBUILD_STREAM}-byte rebuild cap"
        )));
    }
    Ok(SdsLayout { placed, stream_len })
}

/// Render the rebuilt `$SDS` stream: zero fill, primary copy of every entry,
/// and the byte-identical second copy at +0x40000 (ntfs-3g writes both).
pub fn render_sds_stream(layout: &SdsLayout) -> Vec<u8> {
    let mut buf = vec![0u8; layout.stream_len as usize];
    for p in &layout.placed {
        let mut blob = Vec::with_capacity(p.entry.length() as usize);
        blob.extend_from_slice(&p.entry.hash.to_le_bytes());
        blob.extend_from_slice(&p.entry.security_id.to_le_bytes());
        blob.extend_from_slice(&p.offset.to_le_bytes());
        blob.extend_from_slice(&p.entry.length().to_le_bytes());
        blob.extend_from_slice(&p.entry.descriptor);
        for at in [p.offset, p.offset + ALIGN_SDS_BLOCK] {
            let start = at as usize;
            buf[start..start + blob.len()].copy_from_slice(&blob);
        }
    }
    buf
}

/// The "badly aligned" 64-bit $SDS offset as used in $SII/$SDH entry data:
/// low 32 bits first, then the high 32 bits (secure.c `dataoffsl`/`dataoffsh`).
/// This is what makes offsets beyond 4 GiB (the 32-bit wraparound case)
/// encodable at all.
pub fn encode_split_offset(offset: u64) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&(offset as u32).to_le_bytes());
    out[4..8].copy_from_slice(&((offset >> 32) as u32).to_le_bytes());
    out
}

pub fn decode_split_offset(bytes: &[u8]) -> u64 {
    let low = u32::from_le_bytes(bytes.get(0..4).map(|s| s.try_into().unwrap()).unwrap_or([0; 4]));
    let high = u32::from_le_bytes(bytes.get(4..8).map(|s| s.try_into().unwrap()).unwrap_or([0; 4]));
    low as u64 | ((high as u64) << 32)
}

/// Build a `$SII` INDEX_ENTRY (40 bytes): key = security_id,
/// data = { hash, security_id, offset (split), length }.
pub fn build_sii_entry(security_id: u32, hash: u32, sds_offset: u64, sds_length: u32) -> Vec<u8> {
    let mut e = vec![0u8; 40];
    e[0..2].copy_from_slice(&20u16.to_le_bytes()); // data_offset
    e[2..4].copy_from_slice(&20u16.to_le_bytes()); // data_length
    e[8..10].copy_from_slice(&40u16.to_le_bytes()); // length
    e[10..12].copy_from_slice(&4u16.to_le_bytes()); // key_length
    e[12..14].copy_from_slice(&0u16.to_le_bytes()); // flags
    e[16..20].copy_from_slice(&security_id.to_le_bytes()); // key
    e[20..24].copy_from_slice(&hash.to_le_bytes());
    e[24..28].copy_from_slice(&security_id.to_le_bytes());
    e[28..36].copy_from_slice(&encode_split_offset(sds_offset));
    e[36..40].copy_from_slice(&sds_length.to_le_bytes());
    e
}

/// Build a `$SDH` INDEX_ENTRY (48 bytes): key = { hash, security_id },
/// data = { hash, security_id, offset (split), length } plus the 0x00490049
/// filler that is *not* counted in `data_length` (secure.c `newsdh.fill3`).
pub fn build_sdh_entry(hash: u32, security_id: u32, sds_offset: u64, sds_length: u32) -> Vec<u8> {
    let mut e = vec![0u8; 48];
    e[0..2].copy_from_slice(&24u16.to_le_bytes()); // data_offset
    e[2..4].copy_from_slice(&20u16.to_le_bytes()); // data_length (excludes filler)
    e[8..10].copy_from_slice(&48u16.to_le_bytes()); // length
    e[10..12].copy_from_slice(&8u16.to_le_bytes()); // key_length
    e[12..14].copy_from_slice(&0u16.to_le_bytes()); // flags
    e[16..20].copy_from_slice(&hash.to_le_bytes()); // key.hash
    e[20..24].copy_from_slice(&security_id.to_le_bytes()); // key.security_id
    e[24..28].copy_from_slice(&hash.to_le_bytes());
    e[28..32].copy_from_slice(&security_id.to_le_bytes());
    e[32..40].copy_from_slice(&encode_split_offset(sds_offset));
    e[40..44].copy_from_slice(&sds_length.to_le_bytes());
    e[44..48].copy_from_slice(&0x0049_0049u32.to_le_bytes()); // "II" filler
    e
}

/// Decode a `$SII` entry's data payload into its summary fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiiSummary {
    pub security_id: u32,
    pub hash: u32,
    pub sds_offset: u64,
    pub sds_length: u32,
}

/// Parse a `$SII` entry (key + 20-byte data) into its summary.
pub fn parse_sii_entry(key: &[u8], data: &[u8]) -> Option<SiiSummary> {
    if key.len() < 4 || data.len() < 20 {
        return None;
    }
    Some(SiiSummary {
        security_id: u32::from_le_bytes(key[..4].try_into().unwrap()),
        hash: u32::from_le_bytes(data[0..4].try_into().unwrap()),
        sds_offset: decode_split_offset(&data[8..16]),
        sds_length: u32::from_le_bytes(data[16..20].try_into().unwrap()),
    })
}

/// Cross-check $SII entries against the scanned $SDS stream. Each entry's
/// offset/length must land exactly on the matching descriptor.
pub fn crosscheck_sii(sii: &[SiiSummary], scan: &SdsScan) -> Vec<String> {
    let mut issues = Vec::new();
    for s in sii {
        let found = scan.entries.iter().find(|(off, e)| {
            *off == s.sds_offset && e.security_id == s.security_id && e.length() == s.sds_length
        });
        match found {
            Some((_, e)) if e.hash == s.hash => {}
            Some((_, e)) => issues.push(format!(
                "security_id {}: $SII hash {:#010x} != $SDS hash {:#010x} at {:#x}",
                s.security_id, s.hash, e.hash, s.sds_offset
            )),
            None => issues.push(format!(
                "security_id {}: $SII points at {:#x} (+{}) which is not that descriptor in $SDS",
                s.security_id, s.sds_offset, s.sds_length
            )),
        }
    }
    issues
}

// ---------------------------------------------------------------------------
// Live-descriptor selection and lost-id resolution (repair planning)
// ---------------------------------------------------------------------------

/// One in-use file's security facts, enough to plan re-pointing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSec {
    pub record: u64,
    /// First $FILE_NAME's parent record (base), for inheritance walks.
    pub parent: u64,
}

/// Choose which scanned descriptors survive the rebuild:
/// - ids referenced by no live file are orphans and are dropped;
/// - ids with an unusable descriptor are dropped (their files get re-pointed);
/// - surviving entries have their hash recomputed (heals hash mangling).
///
/// Returns (kept entries in scan order, dropped orphan ids, lost ids that
/// live files reference but that have no usable descriptor).
pub fn select_live_descriptors(
    scan: &SdsScan,
    live_ids: &HashSet<u32>,
) -> (Vec<SdsEntry>, Vec<u32>, Vec<u32>) {
    let mut kept: Vec<SdsEntry> = Vec::new();
    let mut orphans: Vec<u32> = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    for (_, entry) in &scan.entries {
        if entry.security_id == 0 {
            continue;
        }
        if !seen.insert(entry.security_id) {
            continue; // duplicate id: first sane copy wins
        }
        if live_ids.contains(&entry.security_id) {
            kept.push(entry.with_recomputed_hash());
        } else {
            orphans.push(entry.security_id);
        }
    }
    let kept_ids: HashSet<u32> = kept.iter().map(|e| e.security_id).collect();
    let lost: Vec<u32> = live_ids
        .iter()
        .copied()
        .filter(|id| *id != 0 && !kept_ids.contains(id))
        .collect();
    (kept, orphans, lost)
}

/// Resolution of dangling security_ids: files are re-pointed to the kept
/// descriptor their parent chain inherits from (byte-identical content —
/// the "equivalent descriptor" of the roadmap), or to a fresh inherited
/// descriptor when the inherited content is not yet any kept entry.
#[derive(Debug, Default)]
pub struct LostResolution {
    /// New descriptors to append (inherited content, fresh ids).
    pub new_entries: Vec<SdsEntry>,
    /// (file record, new security_id) re-points.
    pub repoints: Vec<(u64, u32)>,
    pub notes: Vec<String>,
}

/// Resolve every lost security_id. For each file: find the closest ancestor
/// (parent chain, bounded) whose security_id has a kept descriptor and
/// inherit its content — exactly what a fresh file creation would inherit.
/// Re-point targets are deduplicated by content (ntfs-3g setsecurityattr's
/// dedup-by-hash behaviour): an equivalent kept descriptor always wins over
/// creating a duplicate. Chains may pass through records re-pointed earlier
/// in this same resolution (parent dir fixed first, then the child).
pub fn resolve_lost_ids(
    lost: &[u32],
    files_by_id: &HashMap<u32, Vec<FileSec>>,
    kept: &mut Vec<SdsEntry>,
    sec_id_of: &HashMap<u64, u32>,
    parent_of: &HashMap<u64, u64>,
) -> LostResolution {
    let mut res = LostResolution::default();
    let equivalent_id = |kept: &[SdsEntry], content: &[u8], new_entries: &[SdsEntry]| {
        kept.iter()
            .chain(new_entries.iter())
            .find(|e| e.descriptor == content)
            .map(|e| e.security_id)
    };
    for &id in lost {
        let Some(files) = files_by_id.get(&id) else {
            continue;
        };
        for file in files {
            // Inheritance anchor: walk the parent chain of this file.
            let mut anchor: Option<Vec<u8>> = None;
            let mut p = file.parent;
            let mut hops = 0;
            let mut visited: HashSet<u64> = HashSet::new();
            while p != 0 && hops < 16 && visited.insert(p) {
                let pid = sec_id_of
                    .get(&p)
                    .copied()
                    // A parent fixed earlier in this resolution inherits
                    // its re-pointed id.
                    .or_else(|| {
                        res.repoints
                            .iter()
                            .rev()
                            .find(|(rec, _)| *rec == p)
                            .map(|(_, new_id)| *new_id)
                    });
                match pid {
                    Some(pid) if kept.iter().any(|e| e.security_id == pid) => {
                        anchor = Some(
                            kept.iter()
                                .find(|e| e.security_id == pid)
                                .unwrap()
                                .descriptor
                                .clone(),
                        );
                        break;
                    }
                    _ => {}
                }
                p = parent_of.get(&p).copied().unwrap_or(0);
                hops += 1;
            }
            let Some(content) = anchor else {
                res.notes.push(format!(
                    "security_id {id}: record {} has no ancestor descriptor to inherit; left untouched",
                    file.record
                ));
                continue;
            };
            // Equivalent kept (or freshly created) descriptor wins.
            if let Some(eq) = equivalent_id(kept, &content, &res.new_entries) {
                res.repoints.push((file.record, eq));
                continue;
            }
            // Fresh inherited descriptor with the next free id.
            let mut new_id = kept
                .iter()
                .map(|e| e.security_id)
                .max()
                .unwrap_or(FIRST_SECURITY_ID - 1)
                + 1;
            while kept.iter().any(|e| e.security_id == new_id) {
                new_id += 1;
            }
            let entry = SdsEntry {
                hash: security_hash(&content),
                security_id: new_id,
                descriptor: content,
            };
            kept.push(entry.clone());
            res.new_entries.push(entry);
            res.repoints.push((file.record, new_id));
            res.notes.push(format!(
                "security_id {id}: record {} re-pointed to fresh inherited descriptor {new_id}",
                file.record
            ));
        }
        if !res.notes.iter().any(|n| n.contains(&format!("security_id {id}:"))) && !files.is_empty()
        {
            res.notes.push(format!(
                "security_id {id}: {} file(s) re-pointed to inherited descriptors",
                files.len()
            ));
        }
    }
    res
}

// ---------------------------------------------------------------------------
// Quota entry helpers
// ---------------------------------------------------------------------------

/// Owner id from a $Q entry key (le32).
pub fn quota_owner_id(key: &[u8]) -> Option<u32> {
    if key.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes(key[..4].try_into().unwrap()))
}

/// `bytes_used` of a $Q entry (QUOTA_CONTROL_ENTRY at data offset 0:
/// version le32, flags le32, bytes_used le64). Only version-2 entries.
pub fn quota_bytes_used(key: &[u8], data: &[u8]) -> Option<u64> {
    if key.len() < 4 || data.len() < 16 {
        return None;
    }
    let version = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if version != 2 {
        return None;
    }
    Some(u64::from_le_bytes(data[8..16].try_into().unwrap()))
}

/// Byte offset of `bytes_used` inside a full $Q INDEX_ENTRY, given the key
/// length (16-byte entry header + key + version + flags).
pub fn quota_bytes_used_field_offset(key_len: usize) -> usize {
    16 + key_len + 8
}

/// Patch `bytes_used` inside a full $Q entry byte blob (in place in the
/// returned copy). Returns `None` when the entry is not a reaccountable
/// user entry (version != 2, or the predefined owner ids).
pub fn patch_quota_entry(entry: &[u8], new_used: u64) -> Option<Vec<u8>> {
    if entry.len() < 16 {
        return None;
    }
    let key_len = u16::from_le_bytes(entry[10..12].try_into().unwrap()) as usize;
    let owner = quota_owner_id(&entry[16..(16 + key_len).min(entry.len())])?;
    if owner == 0 || owner == QUOTA_DEFAULTS_ID {
        return None;
    }
    let at = quota_bytes_used_field_offset(key_len);
    if at + 8 > entry.len() {
        return None;
    }
    let version = u32::from_le_bytes(
        entry[16 + key_len..16 + key_len + 4].try_into().ok()?,
    );
    if version != 2 {
        return None;
    }
    let mut out = entry.to_vec();
    out[at..at + 8].copy_from_slice(&new_used.to_le_bytes());
    Some(out)
}

/// Owner id from an $O entry: the 4-byte data after the SID key.
pub fn quota_o_owner(key: &[u8], data: &[u8]) -> Option<u32> {
    let _ = key;
    if data.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes(data[..4].try_into().unwrap()))
}

// ---------------------------------------------------------------------------
// View-index tree construction (INDEX_ROOT + INDX blocks for $SII/$SDH)
// ---------------------------------------------------------------------------

/// Append a child VCN to a complete view entry blob (promotes it to a NODE
/// entry) — used for separator entries moved into the root of a large index.
pub fn append_child_to_entry(entry: &[u8], child_vcn: u64) -> Result<Vec<u8>> {
    if entry.len() < 16 || !entry.len().is_multiple_of(8) {
        return Err(NtfsError::Parse("view entry not 8-aligned".into()));
    }
    let mut out = entry.to_vec();
    let new_len = out.len() + 8;
    if new_len > 0xFFFF {
        return Err(NtfsError::Parse("view entry too large for child".into()));
    }
    let mut flags = u16::from_le_bytes(out[12..14].try_into().unwrap());
    flags |= crate::index::IE_NODE;
    out[8..10].copy_from_slice(&(new_len as u16).to_le_bytes());
    out[12..14].copy_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&child_vcn.to_le_bytes());
    Ok(out)
}

/// Build an INDX block from pre-encoded (complete) view entries, mirroring
/// `index::build_indx_block` but for entries that carry their own data
/// payloads ($SII/$SDH style). `end_child_vcn` marks the block as a node.
pub fn build_view_indx_block(
    vcn: u64,
    block_size: usize,
    sector_size: u16,
    entries: &[Vec<u8>],
    end_child_vcn: Option<u64>,
    usn: u16,
) -> Result<Vec<u8>> {
    let sector_size = usize::from(sector_size);
    if block_size < 0x40
        || !block_size.is_power_of_two()
        || !block_size.is_multiple_of(sector_size)
    {
        return Err(NtfsError::Parse(format!("invalid index block size {block_size}")));
    }
    let is_node = end_child_vcn.is_some();
    let usa_count = block_size / sector_size + 1;
    let usa_ofs = 0x28usize;
    let mut first_entry = usa_ofs + 2 * usa_count;
    first_entry = (first_entry + 7) & !7;
    let hdr_len = 0x18usize;

    let mut block = vec![0u8; block_size];
    block[0..4].copy_from_slice(b"INDX");
    block[4..6].copy_from_slice(&(usa_ofs as u16).to_le_bytes());
    block[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
    block[16..24].copy_from_slice(&vcn.to_le_bytes());
    let entries_rel = (first_entry - hdr_len) as u32;
    block[0x18..0x1C].copy_from_slice(&entries_rel.to_le_bytes());
    block[0x20..0x24].copy_from_slice(&((block_size - hdr_len) as u32).to_le_bytes());
    let ih_flags: u32 = if is_node { crate::index::IH_LARGE } else { 0 };
    block[0x24..0x28].copy_from_slice(&ih_flags.to_le_bytes());

    let mut pos = first_entry;
    for ent in entries {
        if ent.len() < 0x10 || ent.len() % 8 != 0 || pos + ent.len() > block_size {
            return Err(NtfsError::Parse(
                "view entry malformed or overflows index block".into(),
            ));
        }
        block[pos..pos + ent.len()].copy_from_slice(ent);
        pos += ent.len();
    }
    let end_len = if end_child_vcn.is_some() { 0x18usize } else { 0x10 };
    if pos + end_len > block_size {
        return Err(NtfsError::Parse("end marker overflows index block".into()));
    }
    block[pos..pos + 8].fill(0);
    block[pos + 8..pos + 10].copy_from_slice(&(end_len as u16).to_le_bytes());
    let mut end_flags = crate::index::IE_END;
    if end_child_vcn.is_some() {
        end_flags |= crate::index::IE_NODE;
    }
    block[pos + 12..pos + 14].copy_from_slice(&end_flags.to_le_bytes());
    if let Some(child) = end_child_vcn {
        block[pos + end_len - 8..pos + end_len].copy_from_slice(&child.to_le_bytes());
    }
    pos += end_len;
    block[0x1C..0x20].copy_from_slice(&((pos - hdr_len) as u32).to_le_bytes());

    // USA transform (same layout as index::build_indx_block).
    block[usa_ofs..usa_ofs + 2].copy_from_slice(&usn.to_le_bytes());
    for i in 0..(usa_count - 1) {
        let tail = i * sector_size + sector_size - 2;
        let saved = u16::from_le_bytes(block[tail..tail + 2].try_into().unwrap());
        block[usa_ofs + 2 * (i + 1)..usa_ofs + 2 * (i + 1) + 2]
            .copy_from_slice(&saved.to_le_bytes());
        block[tail..tail + 2].copy_from_slice(&usn.to_le_bytes());
    }
    Ok(block)
}

/// Build resident INDEX_ROOT content for a view index from pre-encoded
/// entries. `root_header16` is the existing root's first 16 bytes (indexed
/// attribute type, collation rule, index block size, clusters per block) —
/// preserved verbatim. `entries_offset` mirrors the existing root's
/// INDEX_HEADER entries_offset. `allocated_size` seeds the INDEX_HEADER
/// allocated field but is normalised to the final index_length, matching
/// ntfs-3g's `ntfs_ir_truncate` invariant (allocated == index_length for
/// resident roots, content covering allocated + 16).
pub fn build_view_root_content(
    root_header16: &[u8],
    entries_offset: u32,
    allocated_size: u32,
    entries: &[Vec<u8>],
    end_child_vcn: Option<u64>,
) -> Vec<u8> {
    let _ = allocated_size; // see doc comment: normalised below
    let mut out = root_header16.to_vec();
    let large = end_child_vcn.is_some() || entries.iter().any(|e| {
        e.len() >= 14 && u16::from_le_bytes(e[12..14].try_into().unwrap()) & crate::index::IE_NODE != 0
    });
    // INDEX_HEADER (relative offsets, measured from byte 16).
    out.extend_from_slice(&entries_offset.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // index_length, filled below
    out.extend_from_slice(&allocated_size.to_le_bytes());
    out.extend_from_slice(&(if large { crate::index::IH_LARGE as u16 } else { 0u16 }).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    while out.len() < 16 + entries_offset as usize {
        out.push(0);
    }
    for ent in entries {
        out.extend_from_slice(ent);
    }
    // End marker.
    let end_len = if end_child_vcn.is_some() { 0x18usize } else { 0x10 };
    let end = vec![0u8; end_len];
    out.extend_from_slice(&end);
    let n = out.len();
    out[n - end_len + 8..n - end_len + 10].copy_from_slice(&(end_len as u16).to_le_bytes());
    let mut flags = crate::index::IE_END;
    if let Some(child) = end_child_vcn {
        flags |= crate::index::IE_NODE;
        out[n - 8..n].copy_from_slice(&child.to_le_bytes());
    }
    out[n - end_len + 12..n - end_len + 14].copy_from_slice(&flags.to_le_bytes());
    let new_index_length = (out.len() - 16) as u32;
    out[20..24].copy_from_slice(&new_index_length.to_le_bytes());
    // ntfs-3g (ntfs_ir_truncate + the AT_INDEX_ROOT validation in attrib.c)
    // keeps allocated_size == index_length for resident roots and requires
    // the attribute content to cover allocated_size + 16 — keep both true.
    out[24..28].copy_from_slice(&new_index_length.to_le_bytes());
    out
}

/// A planned two-level view-index tree: leaf blocks plus the separator
/// entries that move up into the root.
///
/// B+ convention (ntfs-3g `index.c` `ntfs_ie_lookup` / split machinery): an
/// internal entry (K, V) means "subtree V holds keys < K"; the root's
/// end-marker child holds the remaining keys. Splits move a real entry up
/// (with its full data payload), which is why separator entries stay
/// complete — a lookup that collides with a separator key returns it
/// directly with valid data.
#[derive(Debug, Clone)]
pub struct ViewTreePlan {
    /// Per-leaf complete entry blobs, in collation order.
    pub leaves: Vec<Vec<Vec<u8>>>,
    /// Root entries: the last entry of each leaf except the final leaf,
    /// promoted with the leaf's child VCN appended.
    pub root_entries: Vec<Vec<u8>>,
    /// VCN of the final leaf (root end-marker child).
    pub end_child_vcn: u64,
}

/// Plan a two-level view tree over sorted `entries`. `entry_len` is the
/// per-entry encoded size (SII: 40, SDH: 48).
pub fn plan_view_tree(
    entries: &[Vec<u8>],
    entry_len: usize,
    block_size: usize,
    sector_size: u16,
) -> Result<ViewTreePlan> {
    let sector_size = usize::from(sector_size);
    if !block_size.is_power_of_two() || block_size < 0x40 || !block_size.is_multiple_of(sector_size) {
        return Err(NtfsError::Parse(format!("invalid index block size {block_size}")));
    }
    let usa_count = block_size / sector_size + 1;
    let first_entry = ((0x28 + 2 * usa_count) + 7) & !7;
    let usable = block_size - first_entry - 0x10;
    let capacity = usable / entry_len.max(1);
    if capacity == 0 {
        return Err(NtfsError::Parse("index block too small for one entry".into()));
    }
    let mut leaves: Vec<Vec<Vec<u8>>> = Vec::new();
    for chunk in entries.chunks(capacity) {
        leaves.push(chunk.to_vec());
    }
    if leaves.is_empty() {
        // Keep a LARGE index structurally valid: one empty leaf.
        leaves.push(Vec::new());
    }
    // Move each non-final leaf's last entry up as the separator, with that
    // leaf's VCN attached (subtree = keys < separator).
    let mut root_entries = Vec::new();
    for i in 0..leaves.len().saturating_sub(1) {
        let last = leaves[i].last().cloned().ok_or_else(|| {
            NtfsError::Parse("empty non-final leaf".into())
        })?;
        leaves[i].pop();
        root_entries.push(append_child_to_entry(&last, i as u64)?);
    }
    let end_child_vcn = (leaves.len() - 1) as u64;
    Ok(ViewTreePlan {
        leaves,
        root_entries,
        end_child_vcn,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first mkntfs descriptor of a standard `mkntfs -F -f` image
    /// (security_id 0x100, hash 0xf80312f0, entry length 124) — golden data
    /// captured from a real image to pin the ntfs-3g semantics.
    const MKNTFS_DESC_100: &[u8] = &[
        0x01, 0x00, 0x04, 0x80, 0x48, 0x00, 0x00, 0x00, 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x00, 0x00, 0x02, 0x00, 0x34, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00,
        0x89, 0x00, 0x12, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x18, 0x00, 0x89, 0x00, 0x12, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
    ];
    const MKNTFS_DESC_101: &[u8] = &[
        0x01, 0x00, 0x04, 0x80, 0x48, 0x00, 0x00, 0x00, 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x00, 0x00, 0x02, 0x00, 0x34, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00,
        0x9F, 0x01, 0x12, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x18, 0x00, 0x9F, 0x01, 0x12, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
    ];

    fn mkntfs_entries() -> Vec<SdsEntry> {
        vec![
            SdsEntry {
                hash: security_hash(MKNTFS_DESC_100),
                security_id: 0x100,
                descriptor: MKNTFS_DESC_100.to_vec(),
            },
            SdsEntry {
                hash: security_hash(MKNTFS_DESC_101),
                security_id: 0x101,
                descriptor: MKNTFS_DESC_101.to_vec(),
            },
        ]
    }

    #[test]
    fn security_hash_matches_mkntfs_golden() {
        // Golden values from a real mkntfs image (ntfs_security_hash fold).
        assert_eq!(security_hash(MKNTFS_DESC_100), 0xf803_12f0);
        assert_eq!(security_hash(MKNTFS_DESC_101), 0x00b3_2451);
        // Empty descriptors hash to 0 (empty word loop).
        assert_eq!(security_hash(&[]), 0);
    }

    #[test]
    fn layout_matches_mkntfs_golden_stream() {
        // Real mkntfs stream: entry 0x100 at 0, entry 0x101 at 0x80 (16-byte
        // alignment of 124-byte entries), second copies at +0x40000, stream
        // length 0x400FC.
        let layout = plan_sds_layout(&mkntfs_entries()).unwrap();
        assert_eq!(layout.placed[0].offset, 0);
        assert_eq!(layout.placed[1].offset, 0x80);
        assert_eq!(layout.stream_len, 0x400FC);
    }

    #[test]
    fn layout_skips_second_copy_region() {
        // An entry that would spill into the odd 256 KiB half (the second
        // copy territory) must be bumped past it to the next 512 KiB period.
        let big = vec![1u8; (0x40000 - 0x100) as usize]; // first entry nearly fills block 0
        let entries3 = vec![
            SdsEntry { hash: 3, security_id: 0x102, descriptor: big },
            SdsEntry { hash: 4, security_id: 0x103, descriptor: vec![9u8; 0x200] },
        ];
        let layout3 = plan_sds_layout(&entries3).unwrap();
        let second_start = layout3.placed[1].offset;
        let second_len = layout3.placed[1].entry.length() as u64;
        // The bumped entry must live entirely inside an even 256 KiB block.
        assert_eq!((second_start + second_len - 1) & ALIGN_SDS_BLOCK, 0);
        assert_eq!(second_start, 0x40000 * 2); // skipped the whole copy region
    }

    #[test]
    fn render_and_rescan_roundtrip() {
        let entries = mkntfs_entries();
        let layout = plan_sds_layout(&entries).unwrap();
        let stream = render_sds_stream(&layout);
        assert_eq!(stream.len() as u64, layout.stream_len);
        let scan = scan_sds_stream(&stream);
        assert!(scan.problems.is_empty(), "{:?}", scan.problems);
        assert_eq!(scan.entries.len(), 2);
        assert_eq!(scan.entries[0].1.security_id, 0x100);
        assert_eq!(scan.entries[0].0, 0);
        assert_eq!(scan.entries[1].1.security_id, 0x101);
        assert_eq!(scan.entries[1].0, 0x80);
    }

    #[test]
    fn scan_detects_hash_mangle() {
        let entries = mkntfs_entries();
        let layout = plan_sds_layout(&entries).unwrap();
        let mut stream = render_sds_stream(&layout);
        stream[0] ^= 0xFF; // mangle the stored hash of the first primary
        let scan = scan_sds_stream(&stream);
        assert!(scan
            .problems
            .iter()
            .any(|p| matches!(p, SdsProblem::HashMismatch { offset: 0, .. })));
        // The entry itself survives (content intact) with the wrong hash.
        assert_eq!(scan.entries[0].1.security_id, 0x100);
    }

    #[test]
    fn scan_detects_second_copy_mismatch_and_recovers_lost_primary() {
        let entries = mkntfs_entries();
        let layout = plan_sds_layout(&entries).unwrap();
        let mut stream = render_sds_stream(&layout);
        // Case 1: second copy of entry 0x101 differs -> CopyMismatch.
        stream[0x40080 + 40] ^= 0xFF;
        let scan = scan_sds_stream(&stream);
        assert!(scan
            .problems
            .iter()
            .any(|p| matches!(p, SdsProblem::CopyMismatch { offset: 0x80 })));
        // Case 2: primary of 0x100 fully destroyed -> recovered from the
        // second copy.
        let mut stream2 = render_sds_stream(&layout);
        for b in &mut stream2[0..124] {
            *b = 0;
        }
        let scan2 = scan_sds_stream(&stream2);
        assert!(scan2.entries.iter().any(|(off, e)| *off == 0 && e.security_id == 0x100));
    }

    #[test]
    fn scan_detects_offset_field_mangle() {
        let entries = mkntfs_entries();
        let layout = plan_sds_layout(&entries).unwrap();
        let mut stream = render_sds_stream(&layout);
        stream[0x80 + 8] = 0x77; // offset field no longer self-referential
        let scan = scan_sds_stream(&stream);
        assert!(scan
            .problems
            .iter()
            .any(|p| matches!(p, SdsProblem::OffsetFieldBad { offset: 0x80, .. })));
    }

    #[test]
    fn select_live_drops_orphans_and_heals_hash() {
        let entries = mkntfs_entries();
        let layout = plan_sds_layout(&entries).unwrap();
        let mut stream = render_sds_stream(&layout);
        stream[0] ^= 0xFF; // hash-mangled primary
        let scan = scan_sds_stream(&stream);
        let mut live = std::collections::HashSet::new();
        live.insert(0x100);
        let (kept, orphans, lost) = select_live_descriptors(&scan, &live);
        // 0x101 is referenced by no file -> orphaned and dropped.
        assert_eq!(orphans, vec![0x101]);
        assert!(lost.is_empty());
        assert_eq!(kept.len(), 1);
        // The kept entry's hash is recomputed (heals the mangled field).
        assert_eq!(kept[0].hash, 0xf803_12f0);
        // A live id with no descriptor at all -> lost.
        let mut live2 = std::collections::HashSet::new();
        live2.insert(0x300);
        let (_, _, lost2) = select_live_descriptors(&scan, &live2);
        assert_eq!(lost2, vec![0x300]);
    }

    #[test]
    fn resolve_lost_repoints_to_equivalent_or_inherits() {
        let kept = mkntfs_entries();
        // File 40 (child of root 5) uses the lost id 0x200; root's id 0x100
        // is kept -> inherited content == a kept descriptor, so the file is
        // re-pointed to it (equivalent-descriptor case).
        let mut files_by_id = HashMap::new();
        files_by_id.insert(0x200, vec![FileSec { record: 40, parent: 5 }]);
        let mut sec_id_of = HashMap::new();
        sec_id_of.insert(5u64, 0x100u32);
        sec_id_of.insert(40u64, 0x200u32);
        let mut parent_of = HashMap::new();
        parent_of.insert(40u64, 5u64);
        let mut kept_mut = kept;
        let res = resolve_lost_ids(&[0x200], &files_by_id, &mut kept_mut, &sec_id_of, &parent_of);
        assert!(res.new_entries.is_empty());
        assert_eq!(res.repoints, vec![(40, 0x100)]);

        // A chain through a directory that is itself re-pointed in the same
        // resolution: dir 6 has lost id 0x300 (fixed first), file 41 under
        // dir 6 has lost id 0x200 and must inherit through dir 6's re-point.
        let mut files_by_id2 = HashMap::new();
        files_by_id2.insert(0x300, vec![FileSec { record: 6, parent: 5 }]);
        files_by_id2.insert(0x200, vec![FileSec { record: 41, parent: 6 }]);
        let mut sec_id_of2 = HashMap::new();
        sec_id_of2.insert(5u64, 0x100u32);
        sec_id_of2.insert(6u64, 0x300u32);
        sec_id_of2.insert(41u64, 0x200u32);
        let mut parent_of2 = HashMap::new();
        parent_of2.insert(6u64, 5u64);
        parent_of2.insert(41u64, 6u64);
        let mut kept2 = mkntfs_entries();
        let res2 = resolve_lost_ids(
            &[0x300, 0x200],
            &files_by_id2,
            &mut kept2,
            &sec_id_of2,
            &parent_of2,
        );
        assert!(res2.new_entries.is_empty());
        assert_eq!(res2.repoints, vec![(6, 0x100), (41, 0x100)]);

        // No ancestor with a kept descriptor -> files left untouched + note.
        let mut files_by_id3 = HashMap::new();
        files_by_id3.insert(0x200, vec![FileSec { record: 50, parent: 0 }]);
        let mut sec_id_of3 = HashMap::new();
        sec_id_of3.insert(50u64, 0x200u32);
        let mut kept3 = mkntfs_entries();
        let res3 = resolve_lost_ids(&[0x200], &files_by_id3, &mut kept3, &sec_id_of3, &HashMap::new());
        assert!(res3.new_entries.is_empty());
        assert!(res3.repoints.is_empty());
        assert!(!res3.notes.is_empty());
    }

    #[test]
    fn split_offset_encoding_wraps_past_32_bits() {
        // Low half first, then high half — the secure.c "badly aligned" pair.
        assert_eq!(encode_split_offset(0), [0u8; 8]);
        assert_eq!(encode_split_offset(0x80), {
            let mut b = [0u8; 8];
            b[0] = 0x80;
            b
        });
        let beyond4g = 0x1_0000_0080u64;
        let enc = encode_split_offset(beyond4g);
        assert_eq!(u32::from_le_bytes(enc[0..4].try_into().unwrap()), 0x80);
        assert_eq!(u32::from_le_bytes(enc[4..8].try_into().unwrap()), 1);
        assert_eq!(decode_split_offset(&enc), beyond4g);
        // Through a $SII entry: offsets beyond 4 GiB survive encode+parse.
        let e = build_sii_entry(7, 0xABCD, beyond4g, 124);
        assert_eq!(e.len(), 40);
        let sum = parse_sii_entry(&e[16..20], &e[20..40]).unwrap();
        assert_eq!(sum.sds_offset, beyond4g);
        assert_eq!(sum.security_id, 7);
        assert_eq!(sum.hash, 0xABCD);
        assert_eq!(sum.sds_length, 124);
    }

    #[test]
    fn sii_sdh_entry_layout_matches_ntfs3g() {
        // Golden layout from a real image: $SII entry 40 bytes with
        // data_offset=20 data_length=20; $SDH 48 bytes with data_offset=24,
        // data_length=20 and the 0x00490049 filler tail.
        let sii = build_sii_entry(0x101, 0x00b3_2451, 0x80, 124);
        assert_eq!(sii.len(), 40);
        assert_eq!(u16::from_le_bytes(sii[0..2].try_into().unwrap()), 20);
        assert_eq!(u16::from_le_bytes(sii[2..4].try_into().unwrap()), 20);
        assert_eq!(u16::from_le_bytes(sii[8..10].try_into().unwrap()), 40);
        assert_eq!(u16::from_le_bytes(sii[10..12].try_into().unwrap()), 4);
        assert_eq!(sii[16..20], 0x101u32.to_le_bytes());

        let sdh = build_sdh_entry(0x00b3_2451, 0x101, 0x80, 124);
        assert_eq!(sdh.len(), 48);
        assert_eq!(u16::from_le_bytes(sdh[0..2].try_into().unwrap()), 24);
        assert_eq!(u16::from_le_bytes(sdh[2..4].try_into().unwrap()), 20);
        assert_eq!(u16::from_le_bytes(sdh[8..10].try_into().unwrap()), 48);
        assert_eq!(u16::from_le_bytes(sdh[10..12].try_into().unwrap()), 8);
        assert_eq!(sdh[44..48], 0x0049_0049u32.to_le_bytes());
    }

    #[test]
    fn crosscheck_sii_flags_desync() {
        let scan = {
            let layout = plan_sds_layout(&mkntfs_entries()).unwrap();
            scan_sds_stream(&render_sds_stream(&layout))
        };
        // A $SII entry pointing at the wrong offset must be flagged.
        let bad = vec![SiiSummary {
            security_id: 0x100,
            hash: 0xf803_12f0,
            sds_offset: 0x40, // not the real 0
            sds_length: 124,
        }];
        assert!(!crosscheck_sii(&bad, &scan).is_empty());
        // A matching one passes.
        let good = vec![SiiSummary {
            security_id: 0x101,
            hash: 0x00b3_2451,
            sds_offset: 0x80,
            sds_length: 124,
        }];
        assert!(crosscheck_sii(&good, &scan).is_empty());
    }

    #[test]
    fn quota_entry_patch_math() {
        // Golden $Q entry from a real image: key=0x100 (first user id),
        // QUOTA_CONTROL_ENTRY version 2, bytes_used 0.
        let mut entry = vec![0u8; 88];
        entry[0..2].copy_from_slice(&20u16.to_le_bytes()); // data_offset
        entry[2..4].copy_from_slice(&64u16.to_le_bytes()); // data_length
        entry[8..10].copy_from_slice(&88u16.to_le_bytes()); // length
        entry[10..12].copy_from_slice(&4u16.to_le_bytes()); // key_length
        entry[16..20].copy_from_slice(&0x100u32.to_le_bytes()); // key
        entry[20..24].copy_from_slice(&2u32.to_le_bytes()); // version
        // bytes_used at 16+4+8 = 28 stays zero; flags before it.
        assert_eq!(quota_bytes_used_field_offset(4), 28);

        let patched = patch_quota_entry(&entry, 0x1234_5678).unwrap();
        assert_eq!(
            u64::from_le_bytes(patched[28..36].try_into().unwrap()),
            0x1234_5678
        );
        // Owner-id 1 (quota defaults) and version != 2 are never patched.
        let mut defaults = entry.clone();
        defaults[16..20].copy_from_slice(&1u32.to_le_bytes());
        assert!(patch_quota_entry(&defaults, 5).is_none());
        let mut badver = entry.clone();
        badver[20..24].copy_from_slice(&3u32.to_le_bytes());
        assert!(patch_quota_entry(&badver, 5).is_none());
        // Helper reads agree.
        assert_eq!(quota_bytes_used(&entry[16..20], &entry[20..84]), Some(0));
        assert_eq!(quota_bytes_used(&patched[16..20], &patched[20..84]), Some(0x1234_5678));
    }

    #[test]
    fn view_tree_plan_moves_separators_up() {
        // 100 SII entries (40 bytes) over 4096-byte blocks: capacity is
        // (4096 - 0x40 - 0x10) / 40 = 101 -> one leaf, no separators.
        let entries: Vec<Vec<u8>> = (0..100u32)
            .map(|i| build_sii_entry(0x100 + i, i, 0, 124))
            .collect();
        let plan = plan_view_tree(&entries, 40, 4096, 512).unwrap();
        assert_eq!(plan.leaves.len(), 1);
        assert!(plan.root_entries.is_empty());
        assert_eq!(plan.end_child_vcn, 0);

        // 102 entries -> two leaves (100 + 2); the first leaf's last entry
        // moves up as the root separator with the first leaf's VCN attached,
        // so the first leaf keeps 99 entries.
        let entries: Vec<Vec<u8>> = (0..102u32)
            .map(|i| build_sii_entry(0x100 + i, i, 0, 124))
            .collect();
        let plan = plan_view_tree(&entries, 40, 4096, 512).unwrap();
        assert_eq!(plan.leaves.len(), 2);
        assert_eq!(plan.leaves[0].len(), 99);
        assert_eq!(plan.leaves[1].len(), 2);
        assert_eq!(plan.root_entries.len(), 1);
        let sep = &plan.root_entries[0];
        assert_eq!(sep.len(), 48); // 40 + child VCN
        // Separator key = first leaf's last key (0x100+99), child = VCN 0.
        assert_eq!(sep[16..20], (0x100u32 + 99).to_le_bytes());
        assert_eq!(u64::from_le_bytes(sep[40..48].try_into().unwrap()), 0);
        assert_eq!(plan.end_child_vcn, 1);
        // NODE flag set on the promoted entry.
        assert_ne!(
            u16::from_le_bytes(sep[12..14].try_into().unwrap()) & crate::index::IE_NODE,
            0
        );
    }

    #[test]
    fn view_indx_block_roundtrip() {
        let entries: Vec<Vec<u8>> = (0..10u32)
            .map(|i| build_sdh_entry(i, 0x100 + i, 0x40 * i as u64, 124))
            .collect();
        let mut block = build_view_indx_block(3, 4096, 512, &entries, None, 7).unwrap();
        crate::mst::apply_usa_fixups(&mut block, 512, "test").unwrap();
        let flags = u32::from_le_bytes(block[0x24..0x28].try_into().unwrap());
        assert_eq!(flags & crate::index::IH_LARGE, 0); // leaf
        let view = crate::index::IndexBlockView::new(&block, 0);
        assert_eq!(view.block_vcn(), 3);
        let mut count = 0;
        for e in view.entries() {
            let e = e.unwrap();
            if e.is_end() {
                break;
            }
            count += 1;
        }
        assert_eq!(count, 10);
        // Node block with an end-marker child.
        let node = build_view_indx_block(1, 4096, 512, &entries[..2], Some(9), 7).unwrap();
        let mut node = node;
        crate::mst::apply_usa_fixups(&mut node, 512, "test").unwrap();
        let view = crate::index::IndexBlockView::new(&node, 0);
        let mut end_child = None;
        for e in view.entries() {
            let e = e.unwrap();
            if e.is_end() {
                end_child = e.child_vcn();
            }
        }
        assert_eq!(end_child, Some(9));
    }

    #[test]
    fn view_root_content_rebuild_preserves_header() {
        // Real mkntfs $Q root header: type 0x80, collation 16, blocks 4096.
        let mut header = Vec::new();
        header.extend_from_slice(&0x80u32.to_le_bytes());
        header.extend_from_slice(&16u32.to_le_bytes());
        header.extend_from_slice(&4096u32.to_le_bytes());
        header.extend_from_slice(&1u32.to_le_bytes());
        let sii: Vec<Vec<u8>> = (0..3u32)
            .map(|i| build_sii_entry(0x100 + i, i, 0, 124))
            .collect();
        let root = build_view_root_content(&header, 16, 0x1000, &sii, None);
        // Header preserved; entries_offset 16; index_length covers entries.
        assert_eq!(&root[..16], &header[..]);
        assert_eq!(u32::from_le_bytes(root[16..20].try_into().unwrap()), 16);
        let index_length = u32::from_le_bytes(root[20..24].try_into().unwrap());
        assert_eq!(index_length as usize + 16, root.len());
        assert_eq!(root.len(), 16 + 16 + 3 * 40 + 16);
        // LARGE flag when a child is attached.
        let root_node = build_view_root_content(&header, 16, 0x1000, &[], Some(5));
        assert_ne!(
            u16::from_le_bytes(root_node[16 + 12..16 + 14].try_into().unwrap()) & crate::index::IH_LARGE as u16,
            0
        );
    }
}
