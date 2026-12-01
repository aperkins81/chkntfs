//! v0.7.0 — MFT carving / synthetic tree rebuild (R5).
//!
//! When the `$MFT` runlist itself is destroyed, neither boot-based recovery
//! nor bootless discovery can locate the MFT. This module scans the whole
//! raw device for FILE records (and INDX index blocks), validating each hit
//! with the same USA-fixup + attribute-offset discipline as `discovery.rs`,
//! then attacks the core problem: carved records carry their own *sequence*
//! number but not their MFT *record number* (that is positional). Numbers
//! are recovered from the `(record, sequence)` reference web — every
//! `$FILE_NAME` parent ref and every `$INDEX_ROOT`/INDX entry contains such
//! pairs — via tiered matching, with stale duplicate copies (defrag residue)
//! deduplicated by content hash and preferring higher sequence numbers.
//! Records whose number cannot be recovered uniquely get synthetic ids
//! emitted as `mft-<offset>/`; dangling parent refs land in `lost+found/`.
//! Extraction reuses the `extract.rs` read paths; every entry is manifest
//! status `mft-carved` (reduced confidence: records may be stale).
//!
//! The scan is a full sequential read of the source device — records can
//! live anywhere once the `$MFT` runlist is gone — so expect throughput-bound
//! runtime on large volumes (progress is reported on stderr). The source
//! device is only ever read.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::attr::{types, AttrData};
use crate::events::{ClusterState, NullSink, ProgressEvent, ProgressSink};
use crate::filename::{FileNameAttr, NAME_DOS};
use crate::index::{IndexBlockView, IndexRoot};
use crate::mft::MftRecord;
use crate::runlist::Run;
use crate::volume::MFT_ROOT;

use super::extract::{
    extract_owned, glob_match, read_attr_bytes, sanitize_name, sanitize_stream_name,
    OwnedAttr, OwnedAttrData, RecoverOptions, RecoverVolume,
};
use super::manifest::{print_summary, ManifestEntry, ManifestWriter, RecoverStats, RecoverStatus};
use super::reader::SectorReader;

/// Node-id bit marking a synthetic (unnumbered) carved record.
const SYNTH_BIT: u64 = 1 << 63;
/// Sequential scan window size (bytes).
const SCAN_WINDOW: u64 = 4 * 1024 * 1024;
/// Fallback scan chunk when a whole window read fails (bad sectors).
const SCAN_CHUNK: u64 = 64 * 1024;
/// Progress reporting interval (bytes).
const PROGRESS_EVERY: u64 = 1024 * 1024 * 1024;

/// An MFT position reference: (record number, sequence number).
type RefPair = (u64, u16);

/// The full reference web carved from the device.
#[derive(Debug, Default)]
struct RefWeb {
    /// (dir number, dir seq) -> child refs, from `$INDEX_ROOT`/INDX entries.
    child_slots: HashMap<RefPair, Vec<RefPair>>,
    /// Every `(number, seq)` claim seen anywhere, with vote counts.
    votes: HashMap<RefPair, u32>,
}

impl RefWeb {
    fn vote(&mut self, r: RefPair) {
        *self.votes.entry(r).or_insert(0) += 1;
    }
}

/// One carved FILE record: compact facts plus the references it contributes.
/// Record bytes are re-read from the (read-only) source at extraction time,
/// keeping the scan's memory footprint proportional to record count.
#[derive(Debug, Clone)]
struct CarvedRec {
    /// Byte offset on the source device.
    offset: u64,
    /// The record's own sequence number (MFT header +16).
    seq: u16,
    /// Sector size the record validated with.
    sector_size: u16,
    /// Record size in bytes.
    size: u64,
    /// FNV-1a of the fixup-applied record bytes (stale-copy dedupe).
    hash: u64,
    is_dir: bool,
    /// Best `$FILE_NAME` (non-DOS preferred), when any.
    name: Option<String>,
    /// That name's parent ref.
    parent: Option<RefPair>,
    /// All `$FILE_NAME` parent refs (hardlinks included).
    parent_refs: Vec<RefPair>,
    /// `((dir no, dir seq), (child no, child seq))` pairs from this record's
    /// resident `$I30` `$INDEX_ROOT` entries.
    index_refs: Vec<(RefPair, RefPair)>,
    /// `$ATTRIBUTE_LIST` entry + base-record refs.
    extra_refs: Vec<RefPair>,
    /// Metafile number when the name identifies a system file (numbering seed).
    seed: Option<u64>,
    /// `$MFT`'s own `$DATA` runlist (only for records named `$MFT`).
    mft_runs: Option<Vec<Run>>,
}

/// Numbering result: carved offset -> recovered number (None = synthetic).
#[derive(Debug, Default)]
struct Numbering {
    number_of: HashMap<u64, Option<u64>>,
    real: u64,
    synthetic: u64,
}

impl Numbering {
    fn get(&self, offset: u64) -> Option<u64> {
        self.number_of.get(&offset).copied().flatten()
    }
}

/// Directory-graph node used for path reconstruction (bound numbers only).
struct Node {
    name: String,
    parent: u64,
    is_dir: bool,
}

// ---------------------------------------------------------------------------
// Phase A — whole-device record scan
// ---------------------------------------------------------------------------

fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Validate a "FILE" magic hit and harvest its facts. Mirrors the
/// candidate-validation approach of `discovery.rs`: USA offset/count sanity,
/// full fixup application via `MftRecord::parse`, first-attribute offset in
/// range. Only in-use records are kept (free records are noise for carving).
fn validate_file_record<R: SectorReader>(
    reader: &R,
    offset: u64,
    cluster_votes: &mut HashMap<u64, u32>,
) -> Option<CarvedRec> {
    let mut hdr = [0u8; 8];
    reader.read_exact_at(&mut hdr, offset).ok()?;
    if &hdr[0..4] != b"FILE" {
        return None;
    }
    let usa_ofs = u16::from_le_bytes(hdr[4..6].try_into().ok()?) as usize;
    let usa_count = u16::from_le_bytes(hdr[6..8].try_into().ok()?) as usize;
    if !(2..=17).contains(&usa_count) {
        return None;
    }

    let mut best: Option<(u16, u64, MftRecord)> = None;
    for sector in [512u16, 4096] {
        let size = (usa_count as u64 - 1) * u64::from(sector);
        if !(512..=4096).contains(&size) {
            continue;
        }
        let mut raw = vec![0u8; size as usize];
        if reader.read_exact_at(&mut raw, offset).is_err() {
            continue;
        }
        let Ok(rec) = MftRecord::parse(raw, sector, 0) else {
            continue;
        };
        // Attrs offset sanity: first attribute must sit after the USA,
        // 8-aligned, and inside the record, and must parse.
        let first = rec.first_attr_offset();
        if first < usa_ofs + 2 * usa_count
            || first % 8 != 0
            || first + 16 > size as usize
            || !matches!(rec.attributes().next(), Some(Ok(_)))
        {
            continue;
        }
        if best.as_ref().is_none_or(|(_, s, _)| size < *s) {
            best = Some((sector, size, rec));
        }
    }
    let (sector_size, size, rec) = best?;
    if rec.is_baad || !rec.is_in_use() {
        return None;
    }

    let hash = fnv1a(&rec.raw);
    let carved = harvest_facts(&rec, offset, sector_size, size, hash);
    if let Some(c) = carved.1 {
        *cluster_votes.entry(c).or_insert(0) += 1;
    }
    Some(carved.0)
}

/// Pull name/parent/index/attr-list facts out of a parsed record.
fn harvest_facts(
    rec: &MftRecord,
    offset: u64,
    sector_size: u16,
    size: u64,
    hash: u64,
) -> (CarvedRec, Option<u64>) {
    let mut parent_refs: Vec<RefPair> = Vec::new();
    let mut index_refs: Vec<(RefPair, RefPair)> = Vec::new();
    let mut extra_refs: Vec<RefPair> = Vec::new();
    let mut best: Option<(u8, String, RefPair)> = None; // prefer non-DOS
    let mut cluster_vote = None;

    for attr in rec.attributes() {
        let Ok(a) = attr else { break };
        match a.type_id {
            types::FILE_NAME => {
                let Ok(d) = rec.resident_data(&a) else { continue };
                let Ok(fnm) = FileNameAttr::parse(d) else { continue };
                let pr: RefPair = (fnm.parent_record, fnm.parent_sequence);
                if !parent_refs.contains(&pr) {
                    parent_refs.push(pr);
                }
                if !fnm.name.is_empty() {
                    let rank = if fnm.name_type == NAME_DOS { 0 } else { 1 };
                    if best.as_ref().is_none_or(|(r, _, _)| rank > *r) {
                        best = Some((rank, fnm.name.clone(), pr));
                    }
                }
            }
            types::INDEX_ROOT if a.name == "$I30" => {
                let Ok(d) = rec.resident_data(&a) else { continue };
                let Ok(root) = IndexRoot::parse(d) else { continue };
                // Cluster-size vote: mkntfs stores clusters per index block
                // as a plain count when the block is >= one cluster.
                let count = root.clusters_per_index_block;
                if count >= 1 {
                    let block = u64::from(root.index_block_size);
                    let c = block / count as u64;
                    if c >= 512 && c.is_power_of_two() && block >= 512 && block.is_power_of_two()
                    {
                        cluster_vote = Some(c);
                    }
                }
                for e in root.entries() {
                    let Ok(e) = e else { break };
                    if e.is_end() {
                        break;
                    }
                    let Ok(fnm) = e.file_name() else { continue };
                    let slot: RefPair = (fnm.parent_record, fnm.parent_sequence);
                    let child: RefPair = (e.record_number(), e.sequence());
                    index_refs.push((slot, child));
                }
            }
            types::ATTRIBUTE_LIST => {
                let Ok(d) = rec.resident_data(&a) else { continue };
                let mut pos = 0usize;
                while pos + 24 <= d.len() {
                    let len =
                        u16::from_le_bytes(d[pos + 4..pos + 6].try_into().unwrap()) as usize;
                    if len < 24 || pos + len > d.len() {
                        break;
                    }
                    let mref = u64::from_le_bytes(d[pos + 16..pos + 24].try_into().unwrap());
                    let r: RefPair = (mref & 0x0000_FFFF_FFFF_FFFF, (mref >> 48) as u16);
                    if !extra_refs.contains(&r) {
                        extra_refs.push(r);
                    }
                    pos += len;
                }
            }
            _ => {}
        }
    }

    // Extension-record base reference is a (number, seq) claim too.
    let base = rec.base_record_ref();
    let base_no = base & 0x0000_FFFF_FFFF_FFFF;
    if base_no != 0 {
        let r: RefPair = (base_no, (base >> 48) as u16);
        if !extra_refs.contains(&r) {
            extra_refs.push(r);
        }
    }

    let (name, parent) = match best {
        Some((_, n, p)) => (Some(n), Some(p)),
        None => (None, None),
    };
    let mut mft_runs = None;
    if name.as_deref() == Some("$MFT") {
        if let Ok(Some(data)) = rec.find_attr(types::DATA) {
            if let AttrData::NonResident { runlist, .. } = &data.data {
                mft_runs = Some(runlist.clone());
            }
        }
    }
    let seed = name.as_deref().and_then(metafile_number);

    (
        CarvedRec {
            offset,
            seq: rec.sequence_number(),
            sector_size,
            size,
            hash,
            is_dir: rec.is_directory(),
            name,
            parent,
            parent_refs,
            index_refs,
            extra_refs,
            seed,
            mft_runs,
        },
        cluster_vote,
    )
}

/// System metafiles are numbered by definition; their carved records seed
/// the numbering (names verified by NTFS, positions fixed by the format).
fn metafile_number(name: &str) -> Option<u64> {
    Some(match name {
        "$MFT" => 0,
        "$MFTMirr" => 1,
        "$LogFile" => 2,
        "$Volume" => 3,
        "$AttrDef" => 4,
        "." => 5,
        "$Bitmap" => 6,
        "$Boot" => 7,
        "$BadClus" => 8,
        "$Secure" => 9,
        "$UpCase" => 10,
        "$Extend" => 11,
        _ => return None,
    })
}

/// Validate an "INDX" magic hit; returns (slot, child) refs for entries with
/// parseable `$FILE_NAME` keys ($I30-style blocks — other index kinds
/// contribute nothing). USA-validated like FILE records.
fn validate_indx<R: SectorReader>(reader: &R, offset: u64) -> Option<Vec<(RefPair, RefPair)>> {
    let mut hdr = [0u8; 8];
    reader.read_exact_at(&mut hdr, offset).ok()?;
    if &hdr[0..4] != b"INDX" {
        return None;
    }
    let usa_count = u16::from_le_bytes(hdr[6..8].try_into().ok()?) as usize;
    if !(2..=4097).contains(&usa_count) || !(usa_count - 1).is_power_of_two() {
        return None;
    }
    for sector in [512u16, 4096] {
        let block = (usa_count as u64 - 1) * u64::from(sector);
        if !(512..=2 * 1024 * 1024).contains(&block) {
            continue;
        }
        let mut raw = vec![0u8; block as usize];
        if reader.read_exact_at(&mut raw, offset).is_err() {
            continue;
        }
        if mst_fixup(&mut raw, sector).is_err() {
            continue;
        }
        if raw.len() < 0x28 {
            continue;
        }
        let view = IndexBlockView::new(&raw, offset);
        let mut refs = Vec::new();
        for entry in view.entries() {
            let Ok(e) = entry else { break };
            if e.is_end() {
                break;
            }
            let Ok(fnm) = e.file_name() else { continue };
            let slot: RefPair = (fnm.parent_record, fnm.parent_sequence);
            let child: RefPair = (e.record_number(), e.sequence());
            refs.push((slot, child));
        }
        if refs.is_empty() {
            continue; // not an $I30-style block (or garbage)
        }
        return Some(refs);
    }
    None
}

fn mst_fixup(raw: &mut [u8], sector_size: u16) -> Result<(), String> {
    crate::mst::apply_usa_fixups(raw, sector_size, "carved record")
}

/// Scan the entire device for FILE records and INDX blocks. All 512-aligned
/// magic hits are validated; validated records are skipped past, so the walk
/// stays allocator-friendly. Validation always re-reads candidate bytes from
/// the reader, so window boundaries cannot cut a record in half.
/// INDX-derived (slot, child) refs plus per-cluster-size votes.
type ScanOut = (Vec<CarvedRec>, Vec<(RefPair, RefPair)>, HashMap<u64, u32>);

fn scan_device<R: SectorReader>(
    reader: &R,
    sink: &dyn ProgressSink,
    stop: Option<&AtomicBool>,
) -> ScanOut {
    let size = reader.size();
    let mut recs: Vec<CarvedRec> = Vec::new();
    let mut indx_refs: Vec<(RefPair, RefPair)> = Vec::new();
    let mut cluster_votes: HashMap<u64, u32> = HashMap::new();
    let mut window = vec![0u8; SCAN_WINDOW as usize];
    let mut off = 0u64;
    let mut last_report = 0u64;

    while off < size {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            eprintln!("mft-carve: stop requested at byte {off}; using records found so far");
            break;
        }
        let want = SCAN_WINDOW.min(size - off) as usize;
        if reader.read_exact_at(&mut window[..want], off).is_ok() {
            scan_window_buf(
                &window[..want],
                off,
                reader,
                &mut recs,
                &mut indx_refs,
                &mut cluster_votes,
            );
        } else {
            // Bad sectors: fall back to smaller chunks and skip what fails.
            let mut sub = off;
            let end = off + want as u64;
            let mut chunk = vec![0u8; SCAN_CHUNK as usize];
            while sub < end {
                let n = (SCAN_CHUNK).min(end - sub) as usize;
                if reader.read_exact_at(&mut chunk[..n], sub).is_ok() {
                    scan_window_buf(
                        &chunk[..n],
                        sub,
                        reader,
                        &mut recs,
                        &mut indx_refs,
                        &mut cluster_votes,
                    );
                } else {
                    sink.emit(ProgressEvent::Bad {
                        offset: sub,
                        len: n as u64,
                    });
                }
                sub += n as u64;
            }
        }
        off += want as u64;
        if off - last_report >= PROGRESS_EVERY && off < size {
            last_report = off;
            sink.emit(ProgressEvent::ClusterRange {
                start: off / 512,
                count: (PROGRESS_EVERY / 512).max(1),
                state: ClusterState::Reading,
            });
            eprintln!(
                "mft-carve: scanned {off} / {size} bytes, {} records, {} index blocks",
                recs.len(),
                indx_refs.len()
            );
        }
    }
    (recs, indx_refs, cluster_votes)
}

fn scan_window_buf<R: SectorReader>(
    buf: &[u8],
    base: u64,
    reader: &R,
    recs: &mut Vec<CarvedRec>,
    indx_refs: &mut Vec<(RefPair, RefPair)>,
    cluster_votes: &mut HashMap<u64, u32>,
) {
    let mut p = 0usize;
    while p + 512 <= buf.len() {
        if &buf[p..p + 4] == b"FILE" {
            if let Some(rec) = validate_file_record(reader, base + p as u64, cluster_votes) {
                p += rec.size as usize; // jump past the validated record
                recs.push(rec);
                continue;
            }
        } else if &buf[p..p + 4] == b"INDX" {
            if let Some(refs) = validate_indx(reader, base + p as u64) {
                indx_refs.extend(refs);
            }
        }
        p += 512;
    }
}

/// Keep only records matching the predominant (sector, record-size) pair —
/// the whole volume uses one geometry; outliers are validation impostors.
fn majority_geometry(recs: Vec<CarvedRec>) -> Vec<CarvedRec> {
    let mut counts: HashMap<(u16, u64), u32> = HashMap::new();
    for r in &recs {
        *counts.entry((r.sector_size, r.size)).or_insert(0) += 1;
    }
    let mut best: Option<(u16, u64)> = None;
    let mut best_key = (0u32, u64::MAX, u64::MAX);
    for (&(s, z), &c) in &counts {
        let key = (c, u64::MAX - z, u64::from(u16::MAX - s));
        if key > best_key {
            best_key = key;
            best = Some((s, z));
        }
    }
    let Some(best) = best else {
        return recs;
    };
    recs.into_iter()
        .filter(|r| (r.sector_size, r.size) == best)
        .collect()
}

/// How strongly `offset` sits inside a contiguous run of records spaced
/// `size` apart — the live MFT region scores high, defrag residue low.
fn region_score(offsets: &HashSet<u64>, offset: u64, size: u64) -> u32 {
    let mut score = 0;
    for k in 1..=32u64 {
        if offsets.contains(&(offset + k * size)) {
            score += 1;
        }
        if offset >= k * size && offsets.contains(&(offset - k * size)) {
            score += 1;
        }
    }
    score
}

/// Dedupe stale duplicate copies by content hash, keeping the copy with the
/// strongest MFT-region evidence (then the lowest offset).
fn dedupe_copies(recs: Vec<CarvedRec>) -> Vec<CarvedRec> {
    let offsets: HashSet<u64> = recs.iter().map(|r| r.offset).collect();
    let mut by_hash: HashMap<u64, CarvedRec> = HashMap::new();
    for r in recs {
        match by_hash.get(&r.hash) {
            Some(cur) => {
                let a = region_score(&offsets, r.offset, r.size);
                let b = region_score(&offsets, cur.offset, cur.size);
                if a > b || (a == b && r.offset < cur.offset) {
                    by_hash.insert(r.hash, r);
                }
            }
            None => {
                by_hash.insert(r.hash, r);
            }
        }
    }
    let mut out: Vec<CarvedRec> = by_hash.into_values().collect();
    out.sort_by_key(|r| r.offset);
    out
}

/// Build the reference web from surviving records and INDX blocks.
fn build_web(recs: &[CarvedRec], indx_refs: Vec<(RefPair, RefPair)>) -> RefWeb {
    let mut web = RefWeb::default();
    for r in recs {
        for pr in &r.parent_refs {
            web.vote(*pr);
        }
        for (slot, child) in &r.index_refs {
            web.child_slots.entry(*slot).or_default().push(*child);
            web.vote(*slot);
            web.vote(*child);
        }
        for er in &r.extra_refs {
            web.vote(*er);
        }
    }
    for (slot, child) in indx_refs {
        web.child_slots.entry(slot).or_default().push(child);
        web.vote(slot);
        web.vote(child);
    }
    web
}

// ---------------------------------------------------------------------------
// Phase B — numbering recovery (the hard part)
// ---------------------------------------------------------------------------

/// Should claimant `a` displace current holder `b` for a number?
/// Higher sequence first (stale copies are older incarnations), then
/// stronger MFT-region evidence, then lower offset.
fn better_claim(a: &CarvedRec, b: &CarvedRec, offsets: &HashSet<u64>) -> bool {
    let sa = region_score(offsets, a.offset, a.size);
    let sb = region_score(offsets, b.offset, b.size);
    (a.seq, sa) > (b.seq, sb) || ((a.seq, sa) == (b.seq, sb) && a.offset < b.offset)
}

/// Tier 1: exact parent-slot match — the record's `$FILE_NAME` says its
/// parent is (P, PS), and the (P, PS) index slot holds a child (C, seq).
fn tier1_candidates(rec: &CarvedRec, web: &RefWeb) -> Vec<u64> {
    let mut cands: Vec<u64> = Vec::new();
    for &(p, ps) in &rec.parent_refs {
        if let Some(children) = web.child_slots.get(&(p, ps)) {
            for &(c, cs) in children {
                if cs == rec.seq && !cands.contains(&c) {
                    cands.push(c);
                }
            }
        }
    }
    cands
}

/// Tier 2: parent number matches a slot with any (possibly stale) parent seq.
fn tier2_candidates(rec: &CarvedRec, web: &RefWeb) -> Vec<u64> {
    let mut cands: Vec<u64> = Vec::new();
    let mut seen_parents: Vec<u64> = Vec::new();
    for &(p, _) in &rec.parent_refs {
        if seen_parents.contains(&p) {
            continue;
        }
        seen_parents.push(p);
        for ((sp, _), children) in &web.child_slots {
            if *sp != p {
                continue;
            }
            for &(c, cs) in children {
                if cs == rec.seq && !cands.contains(&c) {
                    cands.push(c);
                }
            }
        }
    }
    cands
}

/// Tier 3: exactly one position in the whole reference web is claimed to
/// have this record's sequence number. Self-claims (the record referencing
/// its parent/children/attr-list, not itself) are subtracted first.
fn tier3_candidates(rec: &CarvedRec, web: &RefWeb) -> Vec<u64> {
    let self_claims = |n: u64, s: u16| -> u32 {
        let mut c = 0;
        c += rec
            .parent_refs
            .iter()
            .filter(|&&(p, ps)| p == n && ps == s)
            .count() as u32;
        c += rec
            .index_refs
            .iter()
            .filter(|&&(_, (ch, cs))| ch == n && cs == s)
            .count() as u32;
        c += rec
            .extra_refs
            .iter()
            .filter(|&&(p, ps)| p == n && ps == s)
            .count() as u32;
        c
    };
    let mut cands: Vec<u64> = Vec::new();
    for (&(n, s), &count) in &web.votes {
        if s == rec.seq && count > self_claims(n, s) && !cands.contains(&n) {
            cands.push(n);
        }
    }
    cands
}

/// Recover MFT record numbers from the reference web. Tiers run in order
/// (seeds -> exact slot match -> loose slot match -> unique seq vote);
/// contested numbers prefer higher sequence numbers (stale copies lose).
/// Ambiguous or unmatched records stay unnumbered (synthetic ids).
fn assign_numbers(recs: &[CarvedRec], web: &RefWeb) -> Numbering {
    let offsets: HashSet<u64> = recs.iter().map(|r| r.offset).collect();
    let mut held: HashMap<u64, usize> = HashMap::new(); // number -> record idx
    let mut assigned: HashSet<usize> = HashSet::new();
    let mut released: Vec<usize> = Vec::new();

    // Try to give number `number` to record `idx`; on conflict the better
    // claimant (higher seq, stronger region evidence) wins and the loser is
    // released back into the pool for later tiers.
    fn contest(
        number: u64,
        idx: usize,
        recs: &[CarvedRec],
        offsets: &HashSet<u64>,
        held: &mut HashMap<u64, usize>,
        assigned: &mut HashSet<usize>,
        released: &mut Vec<usize>,
    ) {
        match held.get(&number) {
            None => {
                held.insert(number, idx);
                assigned.insert(idx);
            }
            Some(&w) => {
                if better_claim(&recs[idx], &recs[w], offsets) {
                    assigned.remove(&w);
                    released.push(w);
                    held.insert(number, idx);
                    assigned.insert(idx);
                }
            }
        }
    }

    for _round in 0..3 {
        released.clear();
        for i in 0..recs.len() {
            if assigned.contains(&i) {
                continue;
            }
            if let Some(n) = recs[i].seed {
                contest(
                    n,
                    i,
                    recs,
                    &offsets,
                    &mut held,
                    &mut assigned,
                    &mut released,
                );
            }
        }
        let tiers: [fn(&CarvedRec, &RefWeb) -> Vec<u64>; 3] =
            [tier1_candidates, tier2_candidates, tier3_candidates];
        for tier in tiers {
            for i in 0..recs.len() {
                if assigned.contains(&i) {
                    continue;
                }
                let cands = tier(&recs[i], web);
                if cands.len() == 1 {
                    contest(
                        cands[0],
                        i,
                        recs,
                        &offsets,
                        &mut held,
                        &mut assigned,
                        &mut released,
                    );
                }
            }
        }
        if released.is_empty() {
            break;
        }
    }

    let mut number_of: HashMap<u64, Option<u64>> = HashMap::new();
    for r in recs {
        number_of.insert(r.offset, None);
    }
    for (n, idx) in held {
        number_of.insert(recs[idx].offset, Some(n));
    }
    let real = number_of.values().filter(|v| v.is_some()).count() as u64;
    Numbering {
        number_of,
        real,
        synthetic: recs.len() as u64 - real,
    }
}

// ---------------------------------------------------------------------------
// Cluster-size recovery (needed to turn runlist LCNs into byte offsets)
// ---------------------------------------------------------------------------

/// Boot sector hint (read-only; usually destroyed in the R5 scenario, but
/// authoritative when it parses).
fn boot_cluster_hint<R: SectorReader>(reader: &R) -> Option<u64> {
    let mut raw = vec![0u8; 512];
    reader.read_exact_at(&mut raw, 0).ok()?;
    let boot = crate::boot::BootSector::parse(raw).ok()?;
    Some(boot.bytes_per_cluster())
}

/// All carved records must live inside the `$MFT` `$DATA` runlist's byte
/// range; only the true cluster size makes the run's LCN span contain them.
fn mft_region_cluster(recs: &[CarvedRec], mft_runs: &[Run]) -> Option<u64> {
    let candidates = [
        512u64, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072, 262144,
    ];
    let mut best: Option<(u64, u32)> = None;
    for c in candidates {
        let mut count = 0u32;
        'rec: for r in recs {
            for run in mft_runs {
                if let Some(lcn) = run.lcn {
                    let start = lcn * c;
                    let end = (lcn + run.length) * c;
                    if r.offset >= start && r.offset < end {
                        count += 1;
                        continue 'rec;
                    }
                }
            }
        }
        if best.is_none_or(|(_, b)| count > b) {
            best = Some((c, count));
        }
    }
    let (c, count) = best?;
    if count >= 8 {
        Some(c)
    } else {
        None
    }
}

fn choose_cluster_size(
    boot: Option<u64>,
    mft_signal: Option<u64>,
    root_votes: &HashMap<u64, u32>,
) -> Option<u64> {
    if let Some(b) = boot {
        return Some(b);
    }
    if let Some(m) = mft_signal {
        return Some(m);
    }
    root_votes
        .iter()
        .filter(|&(_, c)| *c > 0)
        .max_by_key(|(c, _)| **c)
        .map(|(&c, _)| c)
}

// ---------------------------------------------------------------------------
// Phase C — graph rebuild
// ---------------------------------------------------------------------------

/// Reconstruct one output path for record `id` (SYNTH_BIT-marked when the
/// number was not recoverable) under name `name` with parent number
/// `parent`. Mirrors `extract.rs::reconstruct_path`: root terminates the
/// chain; missing/non-directory/cyclic parents fall back to `lost+found/`.
/// Synthetic records are rooted at `mft-<offset>/`.
fn carved_reconstruct_path(
    id: u64,
    parent: u64,
    name: &str,
    nodes: &HashMap<u64, Node>,
) -> String {
    let leaf = sanitize_name(name);
    if id & SYNTH_BIT != 0 {
        return format!("mft-{}/{}", id & !SYNTH_BIT, leaf);
    }
    let mut chain = vec![leaf.clone()];
    let mut seen: HashSet<u64> = HashSet::new();
    seen.insert(id & !SYNTH_BIT);
    let mut cur = parent;
    loop {
        if cur == MFT_ROOT {
            break;
        }
        if !seen.insert(cur) {
            return format!("lost+found/{leaf}");
        }
        let Some(node) = nodes.get(&cur) else {
            return format!("lost+found/{leaf}");
        };
        if !node.is_dir {
            return format!("lost+found/{leaf}");
        }
        chain.push(node.name.clone());
        cur = node.parent;
    }
    chain.reverse();
    chain.join("/")
}

// ---------------------------------------------------------------------------
// Phase D — extraction
// ---------------------------------------------------------------------------

/// Run `recover --mft-carve`: whole-device scan, reference-based numbering,
/// synthetic tree rebuild, extraction via the existing read paths.
/// The source device is only ever read; everything is written to
/// `opts.output` plus a JSONL manifest with status `mft-carved`.
#[allow(dead_code)] // public NullSink wrapper; CLI/tests call `_with` or this
pub fn carve_mft<R: SectorReader>(
    reader: R,
    opts: &RecoverOptions,
) -> anyhow::Result<RecoverStats> {
    carve_mft_with(reader, opts, &NullSink)
}

pub fn carve_mft_with<R: SectorReader>(
    reader: R,
    opts: &RecoverOptions,
    sink: &dyn ProgressSink,
) -> anyhow::Result<RecoverStats> {
    carve_mft_with_stop(reader, opts, sink, None)
}

pub fn carve_mft_with_stop<R: SectorReader>(
    reader: R,
    opts: &RecoverOptions,
    sink: &dyn ProgressSink,
    stop: Option<&AtomicBool>,
) -> anyhow::Result<RecoverStats> {
    sink.emit(ProgressEvent::PhaseStart { name: "mft-carve" });
    super::session::record_phase(opts, "mft-carve");
    let size = reader.size();
    eprintln!(
        "mft-carve: scanning the full device for FILE records \
         (records can live anywhere without a $MFT runlist; expect a \
         throughput-bound sequential scan of {size} bytes)"
    );
    let (raw_recs, indx_refs, cluster_votes) = scan_device(&reader, sink, stop);
    if raw_recs.is_empty() {
        anyhow::bail!(
            "no valid FILE records found on the device; signature carving \
             may still recover file contents: try `chkntfs recover <dev> \
             --carve`"
        );
    }
    let recs = dedupe_copies(majority_geometry(raw_recs));
    let web = build_web(&recs, indx_refs);
    let numbering = assign_numbers(&recs, &web);
    eprintln!(
        "mft-carve: {} records survived validation; {} numbered by \
         reference, {} synthetic",
        recs.len(),
        numbering.real,
        numbering.synthetic
    );

    // Cluster size: boot hint > $MFT-data containment > $INDEX_ROOT votes.
    let boot = boot_cluster_hint(&reader);
    let mft_signal = recs
        .iter()
        .find(|r| numbering.get(r.offset) == Some(0))
        .and_then(|r| r.mft_runs.as_ref())
        .and_then(|runs| mft_region_cluster(&recs, runs));
    let cluster = choose_cluster_size(boot, mft_signal, &cluster_votes);
    match cluster {
        Some(c) => eprintln!("mft-carve: recovered cluster size {c}"),
        None => eprintln!(
            "mft-carve: warning: cluster size could not be recovered; \
             non-resident streams will be skipped, resident data still \
             extracts"
        ),
    }

    if !opts.dry_run {
        fs::create_dir_all(&opts.output)?;
        fs::create_dir_all(opts.output.join("lost+found"))?;
    } else {
        fs::create_dir_all(&opts.output)?;
    }

    let sector = recs[0].sector_size;
    let rec_size = recs[0].size;
    let vol = RecoverVolume::from_parts(reader, sector, cluster.unwrap_or(512), rec_size);

    // Graph nodes (bound numbers only) for path reconstruction.
    let mut nodes: HashMap<u64, Node> = HashMap::new();
    for r in &recs {
        if let (Some(n), Some(name)) = (numbering.get(r.offset), &r.name) {
            nodes.insert(
                n,
                Node {
                    name: sanitize_name(name),
                    parent: r.parent.map(|p| p.0).unwrap_or(MFT_ROOT),
                    is_dir: r.is_dir,
                },
            );
        }
    }
    // number -> record index (for $ATTRIBUTE_LIST extension lookups).
    let mut number_to_rec: HashMap<u64, usize> = HashMap::new();
    for (i, r) in recs.iter().enumerate() {
        if let Some(n) = numbering.get(r.offset) {
            number_to_rec.insert(n, i);
        }
    }

    let mut manifest = ManifestWriter::for_run(&opts.output, u64::from(sector), opts)?;

    for r in &recs {
        let id = match numbering.get(r.offset) {
            Some(n) => n,
            None => SYNTH_BIT | r.offset,
        };
        // Re-read the record bytes (fixups re-applied) from the source.
        let mut raw = vec![0u8; r.size as usize];
        if vol.reader.read_exact_at(&mut raw, r.offset).is_err() {
            continue;
        }
        let Ok(rec) = MftRecord::parse(raw, r.sector_size, id & !SYNTH_BIT) else {
            continue;
        };
        if rec.is_baad || !rec.is_in_use() {
            continue;
        }
        if rec.base_record_number() != 0 {
            continue; // extension record; extracted under its base
        }
        if (id & SYNTH_BIT) == 0 && id < 16 {
            continue; // system metafiles
        }
        if rec.is_directory() {
            continue;
        }
        if r.name.as_deref().is_some_and(|n| n.starts_with('$')) {
            continue;
        }

        let exts = carved_extension_records(&vol, &rec, &number_to_rec, &recs);
        let mut all_recs: Vec<MftRecord> = Vec::with_capacity(exts.len() + 1);
        all_recs.push(rec.clone());
        all_recs.extend(exts);

        let streams = carved_streams(&all_recs)?;
        if streams.is_empty() {
            continue;
        }

        let mut names = collect_file_names(&all_recs[0]);
        if names.is_empty() {
            let fallback = format!("record_{}", id & !SYNTH_BIT);
            let parent = r.parent.map(|p| p.0).unwrap_or(MFT_ROOT);
            names = vec![((parent, 0), fallback)];
        }

        let reparse = carved_reparse_note(&vol, &all_recs);
        for ((parent_no, _), name) in &names {
            let base_path = carved_reconstruct_path(id, *parent_no, name, &nodes);
            if let Some(pat) = &opts.include {
                if !glob_match(pat, &base_path) {
                    continue;
                }
            }
            if let Some(note) = &reparse {
                let entry = ManifestEntry {
                    path: base_path.clone(),
                    mft_record: id & !SYNTH_BIT,
                    size: 0,
                    status: RecoverStatus::Skipped,
                    stream: None,
                    sha256: None,
                    unreadable: vec![],
                    reason: Some(format!("{note} (mft-carved; target not followed)")),
                };
                manifest.write_entry(&entry)?;
            }
            for (stream_name, owned) in &streams {
                let out_path = match stream_name {
                    None => base_path.clone(),
                    Some(s) => {
                        format!("{}:{}", base_path, sanitize_stream_name(s))
                    }
                };
                if let Some(pat) = &opts.include {
                    if !glob_match(pat, &out_path) && !glob_match(pat, &base_path) {
                        continue;
                    }
                }
                if manifest.already_done(&out_path, stream_name.as_deref(), id & !SYNTH_BIT) {
                    sink.emit(ProgressEvent::Stats {
                        label: "resumed-skipped",
                        value: manifest.stats.resumed_skipped,
                    });
                    continue;
                }
                // Without a cluster size, non-resident streams would read
                // from garbage offsets — skip them (resident still works).
                if cluster.is_none()
                    && matches!(owned.data, OwnedAttrData::NonResident { .. })
                {
                    let size = match &owned.data {
                        OwnedAttrData::NonResident { size, .. } => *size,
                        OwnedAttrData::Resident(d) => d.len() as u64,
                    };
                    let entry = ManifestEntry {
                        path: out_path,
                        mft_record: id & !SYNTH_BIT,
                        size,
                        status: RecoverStatus::Skipped,
                        stream: stream_name.clone(),
                        sha256: None,
                        unreadable: vec![],
                        reason: Some(
                            "cluster size could not be recovered".into(),
                        ),
                    };
                    manifest.write_entry(&entry)?;
                    continue;
                }
                vol.reader.clear_unreadable();
                let mut entry = extract_owned(
                    &vol,
                    id & !SYNTH_BIT,
                    &out_path,
                    stream_name.clone(),
                    owned.clone(),
                    opts,
                    /* carved: */ true,
                )?;
                if id & SYNTH_BIT != 0 {
                    entry.reason = Some(match entry.reason {
                        Some(r) => format!("{r}; synthetic record id (real MFT number not recoverable)"),
                        None => "synthetic record id (real MFT number not recoverable)".into(),
                    });
                }
                sink.emit(ProgressEvent::Recovered {
                    path: entry.path.clone(),
                    bytes: entry.size,
                });
                manifest.write_entry(&entry)?;
            }
        }
    }

    // --carve support: use the carved record 6 ($Bitmap) when it was
    // numbered; otherwise carve all clusters (bitmap unknown).
    if opts.carve {
        let bits = load_carved_bitmap(&vol, &number_to_rec, &recs);
        super::carve::carve_clusters_with(&vol, opts, &mut manifest, bits, sink)?;
    }

    let (mpath, mut stats) = manifest.finish()?;
    super::session::record_phase(opts, "complete");
    stats.mft_ref_matched = numbering.real;
    stats.mft_synthetic = numbering.synthetic;
    print_summary(&stats, &mpath);
    Ok(stats)
}

/// Extension records referenced by the base record's `$ATTRIBUTE_LIST`,
/// resolved through the carved record map by number.
fn carved_extension_records<R: SectorReader>(
    vol: &RecoverVolume<R>,
    base: &MftRecord,
    number_to_rec: &HashMap<u64, usize>,
    recs: &[CarvedRec],
) -> Vec<MftRecord> {
    let Ok(Some(alist)) = base.find_attr(types::ATTRIBUTE_LIST) else {
        return Vec::new();
    };
    let Ok(d) = base.resident_data(&alist) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 24 <= d.len() {
        let len = u16::from_le_bytes(d[pos + 4..pos + 6].try_into().unwrap()) as usize;
        if len < 24 || pos + len > d.len() {
            break;
        }
        let mref = u64::from_le_bytes(d[pos + 16..pos + 24].try_into().unwrap());
        let num = mref & 0x0000_FFFF_FFFF_FFFF;
        if let Some(&idx) = number_to_rec.get(&num) {
            let cr = &recs[idx];
            let mut raw = vec![0u8; cr.size as usize];
            if vol.reader.read_exact_at(&mut raw, cr.offset).is_ok() {
                if let Ok(rec) = MftRecord::parse(raw, cr.sector_size, num) {
                    out.push(rec);
                }
            }
        }
        pos += len;
    }
    out
}

/// All `$DATA` streams across base + extension records.
fn carved_streams(records: &[MftRecord]) -> anyhow::Result<Vec<(Option<String>, OwnedAttr)>> {
    use crate::error::Result;

    fn inner(records: &[MftRecord]) -> Result<Vec<(Option<String>, OwnedAttr)>> {
        let mut out = Vec::new();
        for rec in records {
            for attr in rec.attributes() {
                let Ok(a) = attr else { continue };
                if a.type_id != types::DATA {
                    continue;
                }
                let name = if a.name.is_empty() {
                    None
                } else {
                    Some(a.name.clone())
                };
                out.push((name, OwnedAttr::from_attribute(&a)?));
            }
        }
        Ok(out)
    }
    Ok(inner(records)?)
}

/// Every distinct `$FILE_NAME` (parent, name) of a record — hardlinks emit
/// one path each. Non-DOS names preferred; DOS-only names kept as fallback.
fn collect_file_names(rec: &MftRecord) -> Vec<(RefPair, String)> {
    let mut non_dos: Vec<(RefPair, String)> = Vec::new();
    let mut dos: Vec<(RefPair, String)> = Vec::new();
    for attr in rec.attributes() {
        let Ok(a) = attr else { break };
        if a.type_id != types::FILE_NAME {
            continue;
        }
        let Ok(d) = rec.resident_data(&a) else { continue };
        let Ok(fnm) = FileNameAttr::parse(d) else { continue };
        if fnm.name.is_empty() {
            continue;
        }
        let pair = ((fnm.parent_record, fnm.parent_sequence), fnm.name);
        if fnm.name_type == NAME_DOS {
            if !dos.contains(&pair) {
                dos.push(pair);
            }
        } else if !non_dos.contains(&pair) {
            non_dos.push(pair);
        }
    }
    if non_dos.is_empty() {
        dos
    } else {
        non_dos
    }
}

/// Reparse-point note over base + extension records (tag decoded; targets
/// are never followed) — same labels as `extract.rs`.
fn carved_reparse_note<R: SectorReader>(
    vol: &RecoverVolume<R>,
    records: &[MftRecord],
) -> Option<String> {
    for rec in records {
        for attr in rec.attributes() {
            let Ok(a) = attr else { break };
            if a.type_id != types::REPARSE_POINT {
                continue;
            }
            let data = match &a.data {
                AttrData::Resident(d) => d.to_vec(),
                AttrData::NonResident { .. } => {
                    read_attr_bytes(vol, &a).map(|(d, _)| d).unwrap_or_default()
                }
            };
            if data.len() < 8 {
                return Some("reparse point (truncated)".into());
            }
            let tag = u32::from_le_bytes(data[0..4].try_into().unwrap());
            let label = match tag {
                0xA000_000C => "symlink",
                0xA000_0003 => "mount point",
                0xA000_001D => "lx symlink",
                0x8000_0017 => "WOF",
                _ => "unknown",
            };
            return Some(format!("reparse tag=0x{tag:08X} ({label})"));
        }
    }
    None
}

/// `$Bitmap` bits from the carved record 6, when it was numbered; otherwise
/// `None` (signature carve then covers all clusters).
fn load_carved_bitmap<R: SectorReader>(
    vol: &RecoverVolume<R>,
    number_to_rec: &HashMap<u64, usize>,
    recs: &[CarvedRec],
) -> Option<Vec<u8>> {
    let idx = *number_to_rec.get(&crate::volume::MFT_BITMAP)?;
    let cr = &recs[idx];
    let mut raw = vec![0u8; cr.size as usize];
    vol.reader.read_exact_at(&mut raw, cr.offset).ok()?;
    let rec = MftRecord::parse(raw, cr.sector_size, crate::volume::MFT_BITMAP).ok()?;
    let attr = rec.find_attr(types::DATA).ok().flatten()?;
    let (bits, _) = read_attr_bytes(vol, &attr).ok()?;
    Some(bits)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mft::{FLAG_DIRECTORY, FLAG_IN_USE};
    use crate::recover::reader::MemImage;

    // ---- synthetic-record builders (same style as src/mft.rs tests) ----

    fn fnm_content(parent: RefPair, name: &str, name_type: u8) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut c = vec![0u8; 0x42 + units.len() * 2];
        let pref = parent.0 | (u64::from(parent.1) << 48);
        c[0..8].copy_from_slice(&pref.to_le_bytes());
        c[0x40] = units.len() as u8;
        c[0x41] = name_type;
        for (i, u) in units.iter().enumerate() {
            c[0x42 + i * 2..0x42 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        c
    }

    fn resident_attr(type_id: u32, name: &str, content: &[u8]) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_ofs = 24usize;
        let content_ofs = (24 + units.len() * 2 + 7) & !7;
        let len = (content_ofs + content.len() + 7) & !7;
        let mut a = vec![0u8; len];
        a[0..4].copy_from_slice(&type_id.to_le_bytes());
        a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        a[9] = units.len() as u8;
        a[10..12].copy_from_slice(&(name_ofs as u16).to_le_bytes());
        a[16..20].copy_from_slice(&(content.len() as u32).to_le_bytes());
        a[20..22].copy_from_slice(&(content_ofs as u16).to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            a[name_ofs + i * 2..name_ofs + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        a[content_ofs..content_ofs + content.len()].copy_from_slice(content);
        a
    }

    fn index_root_content(block_size: u32, cpib: i8, entries: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        for (mref, key) in entries {
            let entry_len = (16 + key.len() + 7) & !7;
            body.extend_from_slice(&mref.to_le_bytes());
            body.extend_from_slice(&(entry_len as u16).to_le_bytes());
            body.extend_from_slice(&(key.len() as u16).to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes()); // leaf entry flags
            body.extend_from_slice(&0u16.to_le_bytes()); // pad
            body.extend_from_slice(key);
            body.resize(body.len() + (entry_len - 16 - key.len()), 0);
        }
        // End marker.
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&0x10u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&crate::index::IE_END.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());

        let total = 16 + 16 + body.len();
        let mut c = vec![0u8; total];
        c[0..4].copy_from_slice(&0x30u32.to_le_bytes()); // $FILE_NAME index
        c[4..8].copy_from_slice(&1u32.to_le_bytes()); // COLLATION_FILE_NAME
        c[8..12].copy_from_slice(&block_size.to_le_bytes());
        c[12] = cpib as u8;
        c[16..20].copy_from_slice(&16u32.to_le_bytes()); // entries at +32
        c[20..24].copy_from_slice(&((16 + body.len()) as u32).to_le_bytes());
        c[24..28].copy_from_slice(&((16 + body.len()) as u32).to_le_bytes());
        c[16 + 16..total].copy_from_slice(&body);
        c
    }

    fn nonresident_data_attr(runlist: &[u8], allocated: u64, size: u64, initialized: u64) -> Vec<u8> {
        let run_ofs = 64usize;
        let len = (run_ofs + runlist.len() + 7) & !7;
        let mut a = vec![0u8; len];
        a[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        a[8] = 1; // non-resident
        a[32..34].copy_from_slice(&(run_ofs as u16).to_le_bytes());
        a[40..48].copy_from_slice(&allocated.to_le_bytes());
        a[48..56].copy_from_slice(&size.to_le_bytes());
        a[56..64].copy_from_slice(&initialized.to_le_bytes());
        a[run_ofs..run_ofs + runlist.len()].copy_from_slice(runlist);
        a
    }

    fn build_record(
        size: usize,
        sector: u16,
        seq: u16,
        flags: u16,
        base_ref: u64,
        attrs: &[&[u8]],
    ) -> Vec<u8> {
        let usa_count = size / usize::from(sector) + 1;
        let usa_ofs = 48usize;
        let first = (usa_ofs + 2 * usa_count + 7) & !7;
        let mut r = vec![0u8; size];
        r[0..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&(usa_ofs as u16).to_le_bytes());
        r[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
        r[16..18].copy_from_slice(&seq.to_le_bytes());
        r[20..22].copy_from_slice(&(first as u16).to_le_bytes());
        r[22..24].copy_from_slice(&flags.to_le_bytes());
        r[28..32].copy_from_slice(&(size as u32).to_le_bytes());
        r[32..40].copy_from_slice(&base_ref.to_le_bytes());
        let mut pos = first;
        for a in attrs {
            r[pos..pos + a.len()].copy_from_slice(a);
            pos += a.len();
        }
        r[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        pos += 4;
        r[24..28].copy_from_slice(&(pos as u32).to_le_bytes());
        // USA transform: save tails, stamp the USN.
        let usn: u16 = 0x4D4B;
        r[usa_ofs..usa_ofs + 2].copy_from_slice(&usn.to_le_bytes());
        for i in 0..usa_count - 1 {
            let tail = i * usize::from(sector) + usize::from(sector) - 2;
            let saved = u16::from_le_bytes(r[tail..tail + 2].try_into().unwrap());
            r[usa_ofs + 2 * (i + 1)..usa_ofs + 2 * (i + 1) + 2]
                .copy_from_slice(&saved.to_le_bytes());
            r[tail..tail + 2].copy_from_slice(&usn.to_le_bytes());
        }
        r
    }

    fn fact_rec(offset: u64, seq: u16, parent_refs: Vec<RefPair>) -> CarvedRec {
        let parent = parent_refs.first().copied();
        CarvedRec {
            offset,
            seq,
            sector_size: 512,
            size: 1024,
            hash: offset, // distinct per default; tests override via dedupe
            is_dir: false,
            name: None,
            parent,
            parent_refs,
            index_refs: Vec::new(),
            extra_refs: Vec::new(),
            seed: None,
            mft_runs: None,
        }
    }

    fn web_with_slots(slots: Vec<(RefPair, Vec<RefPair>)>) -> RefWeb {
        let mut web = RefWeb::default();
        for (slot, children) in slots {
            for c in children {
                web.child_slots.entry(slot).or_default().push(c);
                web.vote(slot);
                web.vote(c);
            }
        }
        web
    }

    // ---- Phase B: numbering recovery ----

    #[test]
    fn numbering_recovers_from_reference_web() {
        // root (seeded by name ".") with one child slot; child matches by
        // (parent slot, seq).
        let mut root = fact_rec(0x40000, 3, vec![(5, 3)]);
        root.seed = Some(5);
        root.name = Some(".".into());
        root.is_dir = true;
        let recs = vec![root, fact_rec(0x40400, 6, vec![(5, 3)])];
        let web = web_with_slots(vec![((5, 3), vec![(100, 6)])]);
        let n = assign_numbers(&recs, &web);
        assert_eq!(n.get(0x40000), Some(5)); // seeded
        assert_eq!(n.get(0x40400), Some(100)); // tier-1 slot match
        assert_eq!(n.real, 2);
        assert_eq!(n.synthetic, 0);
    }

    #[test]
    fn ambiguous_and_unmatched_records_go_synthetic() {
        let recs = vec![
            // Two candidate numbers claim seq 9 under this parent slot.
            fact_rec(0x1000, 9, vec![(5, 1)]),
            // No slot mentions seq 4 anywhere.
            fact_rec(0x2000, 4, vec![(777, 2)]),
        ];
        let web = web_with_slots(vec![((5, 1), vec![(10, 9), (20, 9)])]);
        let n = assign_numbers(&recs, &web);
        assert_eq!(n.get(0x1000), None); // ambiguous
        assert_eq!(n.get(0x2000), None); // unmatched
        assert_eq!(n.synthetic, 2);
    }

    #[test]
    fn stale_copies_prefer_higher_sequence() {
        // Two incarnations of record 42: an old copy (seq 5, referenced by
        // a stale slot) and the live one (seq 7). The higher sequence wins.
        let live = fact_rec(0x3000, 7, vec![(31, 4)]);
        let stale = fact_rec(0x9000, 5, vec![(30, 3)]);
        let recs = vec![stale, live];
        let web = web_with_slots(vec![((30, 3), vec![(42, 5)]), ((31, 4), vec![(42, 7)])]);
        let n = assign_numbers(&recs, &web);
        assert_eq!(n.get(0x3000), Some(42)); // live copy
        assert_eq!(n.get(0x9000), None); // stale copy -> synthetic
    }

    #[test]
    fn tier3_ignores_self_derived_votes() {
        // The orphan's own parent ref is the only vote for (888, 1); it must
        // not number the orphan as its own parent.
        let recs = vec![fact_rec(0x5000, 1, vec![(888, 1)])];
        let mut web = RefWeb::default();
        web.vote((888, 1));
        let n = assign_numbers(&recs, &web);
        assert_eq!(n.get(0x5000), None);
    }

    #[test]
    fn tier3_matches_unique_external_vote() {
        // A dir with no $FILE_NAME-nameable evidence except other records'
        // index keys referencing its position (42, 5).
        let dir = fact_rec(0x6000, 5, vec![(5, 1)]);
        let mut web = RefWeb::default();
        web.vote((5, 1)); // dir's own parent claim (different seq)
        web.vote((42, 5)); // external claim about position 42
        web.vote((43, 5)); // a second claim -> ambiguous? no: only (42,5),(43,5) both seq 5...
        let n = assign_numbers(&[dir], &web);
        // Both 42 and 43 claim seq 5 -> ambiguous -> synthetic.
        assert_eq!(n.get(0x6000), None);
        // Drop the noise vote: unique claim wins.
        let mut web2 = RefWeb::default();
        web2.vote((42, 5));
        let n2 = assign_numbers(&[fact_rec(0x6000, 5, vec![(5, 1)])], &web2);
        assert_eq!(n2.get(0x6000), Some(42));
    }

    // ---- stale-copy dedupe ----

    #[test]
    fn dedupe_keeps_region_richest_copy() {
        let mk = |offset: u64, hash: u64| CarvedRec {
            hash,
            ..fact_rec(offset, 3, vec![])
        };
        // Three identical-content copies: one inside a dense record run,
        // two isolated defrag residue copies.
        let recs = vec![
            mk(0x1000, 7),
            mk(0x1400, 7),
            mk(0x1800, 7),
            mk(0x90000, 7),
            fact_rec(0x1C00, 3, vec![]), // neighbour, distinct content
        ];
        let out = dedupe_copies(recs);
        assert_eq!(out.len(), 2);
        // The surviving duplicate must be the one with region neighbours.
        let dup: Vec<&CarvedRec> = out.iter().filter(|r| r.hash == 7).collect();
        assert_eq!(dup.len(), 1);
        assert!(dup[0].offset == 0x1000 || dup[0].offset == 0x1400 || dup[0].offset == 0x1800);
    }

    // ---- Phase C: graph rebuild / paths ----

    fn nodes_fixture() -> HashMap<u64, Node> {
        let mut m: HashMap<u64, Node> = HashMap::new();
        m.insert(5, Node { name: ".".into(), parent: 5, is_dir: true });
        m.insert(10, Node { name: "docs".into(), parent: 5, is_dir: true });
        m.insert(11, Node { name: "deep".into(), parent: 10, is_dir: true });
        m.insert(12, Node { name: "notadir".into(), parent: 10, is_dir: false });
        m.insert(13, Node { name: "loop".into(), parent: 14, is_dir: true });
        m.insert(14, Node { name: "pool".into(), parent: 13, is_dir: true });
        m
    }

    #[test]
    fn reconstructs_nested_chain_to_root() {
        let nodes = nodes_fixture();
        // File "a.txt" with parent 11 -> docs/deep/a.txt (11's own name
        // comes from its node entry).
        let p = carved_reconstruct_path(20, 11, "a.txt", &nodes);
        assert_eq!(p, "docs/deep/a.txt");
        // Direct root child.
        assert_eq!(carved_reconstruct_path(21, 5, "top.txt", &nodes), "top.txt");
    }

    #[test]
    fn dangling_and_cyclic_parents_fall_back_to_lost_found() {
        let nodes = nodes_fixture();
        assert_eq!(
            carved_reconstruct_path(30, 999, "gone.txt", &nodes),
            "lost+found/gone.txt"
        );
        // Parent exists but is not a directory.
        assert_eq!(
            carved_reconstruct_path(31, 12, "odd.txt", &nodes),
            "lost+found/odd.txt"
        );
        // Cycle 13 <-> 14.
        assert_eq!(
            carved_reconstruct_path(32, 13, "round.bin", &nodes),
            "lost+found/round.bin"
        );
    }

    #[test]
    fn synthetic_records_emit_mft_offset_paths() {
        let nodes = nodes_fixture();
        assert_eq!(
            carved_reconstruct_path(SYNTH_BIT | 135168, 10, "orphan.txt", &nodes),
            "mft-135168/orphan.txt"
        );
    }

    // ---- Phase A: scanning / validation ----

    #[test]
    fn scan_finds_valid_records_and_rejects_garbage() {
        let good = build_record(
            1024,
            512,
            6,
            FLAG_IN_USE,
            0,
            &[
                &resident_attr(0x30, "", &fnm_content((5, 3), "hello.txt", 1)),
                &resident_attr(0x80, "", b"hello world"),
            ],
        );
        let mut img = vec![0u8; 64 * 1024];
        img[512..516].copy_from_slice(b"FILE"); // garbage magic
        img[2048..2048 + 1024].copy_from_slice(&good);
        img[8192..8196].copy_from_slice(b"FILE"); // magic, no USA
        let (recs, indx, _votes) = scan_device(&MemImage::new(img), &NullSink, None);
        assert_eq!(recs.len(), 1);
        assert!(indx.is_empty());
        assert_eq!(recs[0].offset, 2048);
        assert_eq!(recs[0].name.as_deref(), Some("hello.txt"));
        assert_eq!(recs[0].parent, Some((5, 3)));
        assert_eq!(recs[0].seed, None);
    }

    #[test]
    fn free_records_are_not_carved() {
        let free = build_record(1024, 512, 2, 0, 0, &[]);
        let mut img = vec![0u8; 32 * 1024];
        img[512..512 + 1024].copy_from_slice(&free);
        let (recs, _, _) = scan_device(&MemImage::new(img), &NullSink, None);
        assert!(recs.is_empty());
    }

    #[test]
    fn indx_blocks_feed_the_reference_web() {
        let key = fnm_content((5, 3), "hello.txt", 1);
        let block = crate::index::build_leaf_indx_block(
            0,
            4096,
            512,
            &[(100 | (6u64 << 48), key)],
            1,
        )
        .unwrap();
        let mut img = vec![0u8; 32 * 1024];
        img[0x1000..0x1000 + 4096].copy_from_slice(&block);
        let (_, indx_refs, _cluster) = scan_device(&MemImage::new(img), &NullSink, None);
        assert_eq!(indx_refs, vec![((5, 3), (100, 6))]);
    }

    // ---- Phases A-D end to end over a synthetic carved volume ----

    fn e2e_image() -> Vec<u8> {
        let sector = 512u16;
        let size = 1024usize;
        let mut img = vec![0u8; 1024 * 1024];

        // Root dir (record 5, seq 3) with two index entries.
        let entries = vec![
            (
                100u64 | (6u64 << 48),
                fnm_content((5, 3), "hello.txt", 1),
            ),
            (
                101u64 | (7u64 << 48),
                fnm_content((5, 3), "hello2.bin", 1),
            ),
        ];
        let root = build_record(
            size,
            sector,
            3,
            FLAG_IN_USE | FLAG_DIRECTORY,
            0,
            &[
                &resident_attr(0x30, "", &fnm_content((5, 3), ".", 1)),
                &resident_attr(
                    0x90,
                    "$I30",
                    &index_root_content(4096, 8, &entries),
                ),
            ],
        );
        img[0x20000..0x20000 + size].copy_from_slice(&root);

        // $MFT (record 0, seq 1) — data run covers the record region.
        let mft = build_record(
            size,
            sector,
            1,
            FLAG_IN_USE,
            0,
            &[
                &resident_attr(0x30, "", &fnm_content((5, 3), "$MFT", 1)),
                &nonresident_data_attr(&[0x21, 0x08, 0x00, 0x01], 4096, 4096, 4096),
            ],
        );
        img[0x20400..0x20400 + size].copy_from_slice(&mft);

        // hello.txt: resident data.
        let hello = build_record(
            size,
            sector,
            6,
            FLAG_IN_USE,
            0,
            &[
                &resident_attr(0x30, "", &fnm_content((5, 3), "hello.txt", 1)),
                &resident_attr(0x80, "", b"hello world"),
            ],
        );
        img[0x20800..0x20800 + size].copy_from_slice(&hello);

        // hello2.bin: non-resident data at LCN 32 (byte 0x4000).
        let hello2 = build_record(
            size,
            sector,
            7,
            FLAG_IN_USE,
            0,
            &[
                &resident_attr(0x30, "", &fnm_content((5, 3), "hello2.bin", 1)),
                &nonresident_data_attr(&[0x11, 0x01, 0x20], 512, 512, 512),
            ],
        );
        img[0x20C00..0x20C00 + size].copy_from_slice(&hello2);
        img[0x4000..0x4200].fill(b'B');

        // Orphan: parent 888 nowhere exists -> synthetic mft-<offset>/.
        let orphan = build_record(
            size,
            sector,
            9,
            FLAG_IN_USE,
            0,
            &[
                &resident_attr(0x30, "", &fnm_content((888, 1), "orphan.txt", 1)),
                &resident_attr(0x80, "", b"orphan"),
            ],
        );
        img[0x21000..0x21000 + size].copy_from_slice(&orphan);
        img
    }

    #[test]
    fn carve_mft_end_to_end() {
        let img = e2e_image();
        let out = std::env::temp_dir().join("chkntfs_mftcarve_test");
        let _ = fs::remove_dir_all(&out);
        let opts = RecoverOptions {
            output: out.clone(),
            rescue: false,
            hash: false,
            include: None,
            max_size: None,
            deleted: false,
            deleted_partial: false,
            carve: false,
            deleted_hints: false,
            fragmented: false,
            fragmented_budget: None,
            mft_carve: true,
            auto_fallback: false,
            dry_run: false,
            adaptive: Default::default(),
            resume: false,
            force_restart: false,
        };
        let stats = carve_mft(MemImage::new(img), &opts).unwrap();

        assert_eq!(stats.mft_ref_matched, 4); // 5, 0, 100, 101
        assert_eq!(stats.mft_synthetic, 1); // orphan
        assert_eq!(stats.mft_carved, 3); // hello, hello2, orphan

        assert_eq!(
            fs::read(out.join("hello.txt")).unwrap(),
            b"hello world".to_vec()
        );
        assert_eq!(
            fs::read(out.join("hello2.bin")).unwrap(),
            vec![b'B'; 512]
        );
        assert_eq!(
            fs::read(out.join("mft-135168/orphan.txt")).unwrap(),
            b"orphan".to_vec()
        );
        let manifest = fs::read_to_string(out.join("recover-manifest.jsonl")).unwrap();
        assert!(manifest.contains("\"mft-carved\""));
        assert!(manifest.contains("mft-135168"));
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn resume_skips_recovered_files_and_force_restart_redoes() {
        use crate::recover::extract::run_recover_disk;
        use crate::recover::session::{session_path, RecoverSession};

        let dir = std::env::temp_dir().join(format!("chkntfs_mftcarve_resume_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.img");
        fs::write(&src, e2e_image()).unwrap();
        let out = dir.join("out");
        let mut opts = RecoverOptions {
            output: out.clone(),
            rescue: false,
            hash: false,
            include: None,
            max_size: None,
            deleted: false,
            deleted_partial: false,
            carve: false,
            deleted_hints: false,
            fragmented: false,
            fragmented_budget: None,
            mft_carve: true,
            auto_fallback: false,
            dry_run: false,
            adaptive: Default::default(),
            resume: true,
            force_restart: false,
        };
        let manifest_path = out.join("recover-manifest.jsonl");

        let first = run_recover_disk(&src, &opts).unwrap();
        assert_eq!(first.mft_carved, 3);
        assert_eq!(first.resumed_skipped, 0);
        let manifest1 = fs::read_to_string(&manifest_path).unwrap();
        assert_eq!(manifest1.lines().count(), 3);
        let sess = RecoverSession::load(&session_path(&out)).unwrap().unwrap();
        assert_eq!(sess.last_phase.as_deref(), Some("complete"));
        assert_eq!(sess.source, src);

        // Second run: everything is skipped, nothing rewritten or duplicated.
        let second = run_recover_disk(&src, &opts).unwrap();
        assert_eq!(second.mft_carved, 0);
        assert_eq!(second.resumed_skipped, 3);
        assert_eq!(fs::read_to_string(&manifest_path).unwrap(), manifest1);
        assert!(!out.join("hello.1.txt").exists());

        // Changing options without --force-restart is refused, untouched.
        let mut other = opts.clone();
        other.hash = true;
        let err = run_recover_disk(&src, &other).unwrap_err().to_string();
        assert!(err.contains("--force-restart"), "{err}");
        assert_eq!(fs::read_to_string(&manifest_path).unwrap(), manifest1);

        // --force-restart: manifest rewritten and files re-extracted.
        other.force_restart = true;
        let third = run_recover_disk(&src, &other).unwrap();
        assert_eq!(third.mft_carved, 3);
        assert_eq!(third.resumed_skipped, 0);
        assert!(fs::read_to_string(&manifest_path).unwrap().contains("sha256"));

        // Partial progress: drop one entry from the manifest -> only it is redone.
        opts.hash = true;
        let text = fs::read_to_string(&manifest_path).unwrap();
        let kept: Vec<&str> = text.lines().filter(|l| !l.contains("orphan.txt")).collect();
        assert_eq!(kept.len(), 2);
        fs::write(&manifest_path, format!("{}\n", kept.join("\n"))).unwrap();
        let fourth = run_recover_disk(&src, &opts).unwrap();
        assert_eq!(fourth.resumed_skipped, 2);
        assert_eq!(fourth.mft_carved, 1);
        assert_eq!(fs::read_to_string(&manifest_path).unwrap().lines().count(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_fallback_carves_after_mft_carve_phase() {
        // v0.13 --auto-fallback on a volume with no locatable $MFT: the
        // discovery failure falls back into this module's tree pass and
        // the expanded contiguous signature carve must run AFTER it (one
        // manifest, tree entries first, no carve-first ordering).
        use crate::events::RecordingSink;
        use crate::recover::extract::run_recover_disk_with;

        let dir = std::env::temp_dir().join(format!(
            "chkntfs_mftcarve_auto_order_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // e2e_image has no boot sector and no self-validating $MFT, so both
        // the boot-based open and bootless discovery fail — the exact
        // condition that routes an auto-fallback run into mft-carve.
        let src = dir.join("src.img");
        fs::write(&src, e2e_image()).unwrap();
        let out = dir.join("out");
        let opts = RecoverOptions {
            output: out.clone(),
            rescue: false,
            hash: false,
            include: None,
            max_size: None,
            deleted: false,
            deleted_partial: false,
            carve: false,
            fragmented: false,
            fragmented_budget: None,
            deleted_hints: false,
            mft_carve: false,
            auto_fallback: true,
            dry_run: false,
            adaptive: Default::default(),
            resume: true,
            force_restart: false,
        };

        let sink = RecordingSink::new();
        let stats = run_recover_disk_with(&src, &opts, &sink).unwrap();

        // The auto-expanded carve ran after the mft-carve tree pass.
        let phases = sink.phase_names();
        assert_eq!(phases, vec!["mft-carve", "carve"], "phases: {phases:?}");
        assert_eq!(stats.mft_carved, 3);
        // Tree entries were written by the mft-carve pass itself.
        let manifest = fs::read_to_string(out.join("recover-manifest.jsonl")).unwrap();
        assert!(manifest.contains("\"mft-carved\""));
        assert!(out.join("carved").is_dir());
        let _ = fs::remove_dir_all(&dir);
    }
}
