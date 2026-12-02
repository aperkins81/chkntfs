//! Separate clusters referenced by more than one in-use file (`fix --deep`).
//!
//! The first owner in scan order (record number, then attribute order, then
//! VCN) keeps the cluster. Each later owner gets a freshly allocated cluster,
//! a byte copy, and a rewritten runlist. `$Bitmap` bits for those copies are
//! set in the same action. The split is skipped entirely when a run extends
//! past the volume, a shared LCN is listed in `$BadClus`, an owner is
//! compressed, encrypted, or sparse, no free cluster remains, or the new
//! runlist does not fit the MFT record.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::attr::{
    types, AttrData, Attribute, ATTR_FLAG_COMPRESSED, ATTR_FLAG_ENCRYPTED, ATTR_FLAG_SPARSE,
};
use crate::badclus::bad_lcns_from_runs;
use crate::error::{NtfsError, Result};
use crate::fix::{FixAction, FixPlan, PlannedWrite};
use crate::index::apply_usa_transform;
use crate::mft::MftRecord;
use crate::runlist::{self, Run};
use crate::volume::{NtfsVolume, MFT_BADCLUS, MFT_BITMAP};

struct Owner {
    record: u64,
    attr_offset: usize,
    vcn: u64,
    flags: u16,
    compression_unit: u16,
}

struct AttrRewrite {
    offset: usize,
    vcns: BTreeMap<u64, u64>,
}

struct BitmapMap {
    blob: Vec<u8>,
    runs: Vec<Run>,
    cluster: u64,
}

/// One bit per cluster. Used so a large volume does not allocate an owner
/// record for every referenced LCN.
struct Bits {
    words: Vec<u64>,
}

impl Bits {
    fn new(total: u64) -> Option<Self> {
        let words = usize::try_from(total / 64 + 1).ok()?;
        Some(Self {
            words: vec![0; words],
        })
    }

    fn insert(&mut self, lcn: u64) {
        let Some((word, mask)) = self.slot(lcn) else {
            return;
        };
        self.words[word] |= mask;
    }

    fn contains(&self, lcn: u64) -> bool {
        let Some((word, mask)) = self.slot(lcn) else {
            return false;
        };
        self.words[word] & mask != 0
    }

    fn slot(&self, lcn: u64) -> Option<(usize, u64)> {
        let word = usize::try_from(lcn / 64).ok()?;
        if word >= self.words.len() {
            return None;
        }
        let bit = (lcn % 64) as u32;
        Some((word, 1u64 << bit))
    }
}

/// Plan one `split-crosslink` action. A skip leaves `plan` unchanged.
pub fn plan_split(vol: &NtfsVolume, plan: &mut FixPlan) -> Result<()> {
    let total_clusters = vol.boot.total_clusters();
    let (Some(mut referenced), Some(mut doubled)) =
        (Bits::new(total_clusters), Bits::new(total_clusters))
    else {
        println!("note: cross-link split skipped (volume is too large to map)");
        return Ok(());
    };
    let mut saw_double = false;
    if each_referenced_lcn(vol, total_clusters, |lcn, _| {
        if referenced.contains(lcn) {
            if !doubled.contains(lcn) {
                doubled.insert(lcn);
                saw_double = true;
            }
        } else {
            referenced.insert(lcn);
        }
    })? {
        return Ok(());
    }
    if !saw_double {
        return Ok(());
    }

    let mut owners: BTreeMap<u64, Vec<Owner>> = BTreeMap::new();
    if each_referenced_lcn(vol, total_clusters, |lcn, owner| {
        if doubled.contains(lcn) {
            owners.entry(lcn).or_default().push(owner);
        }
    })? {
        return Ok(());
    }
    drop(doubled);
    if owners.is_empty() {
        return Ok(());
    }

    let bad = bad_lcn_set(vol)?;
    if owners.keys().any(|lcn| bad.contains(lcn)) {
        println!("note: cross-link split skipped (shared cluster listed in $BadClus)");
        return Ok(());
    }
    for lcn in bad {
        referenced.insert(lcn);
    }

    if owners
        .values()
        .flatten()
        .any(|o| unsplittable(o.flags, o.compression_unit))
    {
        println!("note: cross-link split skipped (compressed, encrypted, or sparse data)");
        return Ok(());
    }

    let Some(bitmap) = load_bitmap(vol)? else {
        return Ok(());
    };
    let overlay = overlay_map(plan);
    let mut avoid = referenced;
    let mut copies: Vec<(u64, u64)> = Vec::new();
    let mut moves: BTreeMap<(u64, usize), BTreeMap<u64, u64>> = BTreeMap::new();

    for (&src, refs) in &owners {
        for owner in refs.iter().skip(1) {
            let dst = match first_clear(&bitmap, &overlay, &avoid, total_clusters) {
                Ok(Some(dst)) => dst,
                Ok(None) => {
                    println!("note: cross-link split skipped (no free cluster)");
                    return Ok(());
                }
                Err(e) => {
                    println!("note: cross-link split skipped ({e})");
                    return Ok(());
                }
            };
            avoid.insert(dst);
            copies.push((src, dst));
            moves
                .entry((owner.record, owner.attr_offset))
                .or_default()
                .insert(owner.vcn, dst);
        }
    }

    let cluster = vol.bytes_per_cluster();
    let cluster_len = usize::try_from(cluster).unwrap_or(0);
    if cluster_len == 0 {
        println!("note: cross-link split skipped (unexpected cluster size)");
        return Ok(());
    }

    let mut writes = Vec::new();
    for &(src, dst) in &copies {
        let mut new = vec![0u8; cluster_len];
        let mut old = vec![0u8; cluster_len];
        vol.disk.read_exact_at(&mut new, src * cluster)?;
        vol.disk.read_exact_at(&mut old, dst * cluster)?;
        writes.push(PlannedWrite {
            offset: dst * cluster,
            old,
            new,
            live_source: None,
        });
    }

    let dsts: Vec<u64> = copies.iter().map(|&(_, dst)| dst).collect();
    let Some(bitmap_writes) = bitmap_writes(&bitmap, &overlay, &dsts)? else {
        println!("note: cross-link split skipped ($Bitmap bit already set or unmapped)");
        return Ok(());
    };
    writes.extend(bitmap_writes);

    let mut by_record: BTreeMap<u64, Vec<AttrRewrite>> = BTreeMap::new();
    for ((record, offset), vcns) in moves {
        by_record
            .entry(record)
            .or_default()
            .push(AttrRewrite { offset, vcns });
    }
    let record_count = by_record.len();
    for (record, mut patches) in by_record {
        patches.sort_by_key(|patch| std::cmp::Reverse(patch.offset));
        let rec = match vol.read_record(record) {
            Ok(r) => r,
            Err(e) => {
                println!("note: cross-link split skipped (record {record}: {e})");
                return Ok(());
            }
        };
        let mut raw = rec.raw;
        for patch in &patches {
            let offset = patch.offset;
            let replace = &patch.vcns;
            let runs = {
                let view = MftRecord {
                    raw: raw.clone(),
                    number: record,
                    is_baad: false,
                };
                let attr = match Attribute::parse(&view, offset) {
                    Ok(a) => a,
                    Err(e) => {
                        println!("note: cross-link split skipped (record {record}: {e})");
                        return Ok(());
                    }
                };
                match attr.data {
                    AttrData::NonResident { runlist, .. } => runlist,
                    AttrData::Resident(_) => {
                        println!(
                            "note: cross-link split skipped (record {record} attribute is resident)"
                        );
                        return Ok(());
                    }
                }
            };
            let new_runs = retarget_runs(&runs, replace)?;
            if runlist::total_vcn_length(&new_runs) != runlist::total_vcn_length(&runs) {
                return Err(NtfsError::Parse(
                    "cross-link retarget changed the cluster count".into(),
                ));
            }
            if !patch_nonresident_runlist(&mut raw, offset, &new_runs)? {
                println!(
                    "note: cross-link split skipped (runlist does not fit record {record})"
                );
                return Ok(());
            }
        }
        if apply_usa_transform(&mut raw, vol.boot.bytes_per_sector).is_err() {
            println!("note: cross-link split skipped (USA transform failed on record {record})");
            return Ok(());
        }
        let off = vol.record_offset(record)?;
        let mut old = vec![0u8; raw.len()];
        vol.disk.read_exact_at(&mut old, off)?;
        writes.push(PlannedWrite {
            offset: off,
            old,
            new: raw,
            live_source: None,
        });
    }

    let clusters = copies.len();
    plan.actions.push(FixAction {
        code: "split-crosslink".into(),
        description: format!(
            "separate {clusters} cross-linked cluster(s) onto fresh clusters, rewriting {record_count} MFT record(s)"
        ),
        writes,
    });
    Ok(())
}

/// `Ok(true)` when a run is out of range. The note is already printed.
fn each_referenced_lcn(vol: &NtfsVolume, total: u64, mut visit: impl FnMut(u64, Owner)) -> Result<bool> {
    for n in 0..vol.mft_record_count() {
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if rec.is_baad || !rec.is_in_use() {
            continue;
        }
        for attr in rec.attributes().flatten() {
            let AttrData::NonResident {
                runlist,
                compression_unit,
                ..
            } = &attr.data
            else {
                continue;
            };
            for run in runlist {
                let Some(base) = run.lcn else {
                    continue;
                };
                let Some(end) = base.checked_add(run.length) else {
                    println!(
                        "note: cross-link split skipped (out-of-range reference in record {n})"
                    );
                    return Ok(true);
                };
                if end > total {
                    println!(
                        "note: cross-link split skipped (out-of-range reference in record {n})"
                    );
                    return Ok(true);
                }
                for i in 0..run.length {
                    visit(
                        base + i,
                        Owner {
                            record: n,
                            attr_offset: attr.offset,
                            vcn: run.vcn + i,
                            flags: attr.flags,
                            compression_unit: *compression_unit,
                        },
                    );
                }
            }
        }
    }
    Ok(false)
}

fn unsplittable(flags: u16, compression_unit: u16) -> bool {
    compression_unit != 0
        || flags & (ATTR_FLAG_COMPRESSED | ATTR_FLAG_ENCRYPTED | ATTR_FLAG_SPARSE) != 0
}

fn bad_lcn_set(vol: &NtfsVolume) -> Result<HashSet<u64>> {
    let mut set = HashSet::new();
    let rec = match vol.read_record(MFT_BADCLUS) {
        Ok(r) => r,
        Err(_) => return Ok(set),
    };
    let Ok(attrs) = rec.find_attrs(types::DATA) else {
        return Ok(set);
    };
    let Some(bad) = attrs.into_iter().find(|a| a.name == "$Bad") else {
        return Ok(set);
    };
    let AttrData::NonResident { runlist, .. } = &bad.data else {
        return Ok(set);
    };
    set.extend(bad_lcns_from_runs(runlist));
    Ok(set)
}

/// `Ok(None)` means a note was already printed and the split should stop.
fn load_bitmap(vol: &NtfsVolume) -> Result<Option<BitmapMap>> {
    let rec = match vol.read_record(MFT_BITMAP) {
        Ok(r) => r,
        Err(_) => {
            println!("note: cross-link split skipped ($Bitmap unreadable)");
            return Ok(None);
        }
    };
    let Some(attr) = rec.find_attr(types::DATA)? else {
        println!("note: cross-link split skipped ($Bitmap $DATA missing)");
        return Ok(None);
    };
    let AttrData::NonResident { runlist, .. } = &attr.data else {
        println!("note: cross-link split skipped ($Bitmap $DATA is resident)");
        return Ok(None);
    };
    let runs = runlist.clone();
    let blob = vol.read_attr_data_all(&attr)?;
    Ok(Some(BitmapMap {
        blob,
        runs,
        cluster: vol.bytes_per_cluster(),
    }))
}

fn overlay_map(plan: &FixPlan) -> HashMap<u64, u8> {
    let mut map = HashMap::new();
    for action in &plan.actions {
        for w in &action.writes {
            for (i, &byte) in w.new.iter().enumerate() {
                map.insert(w.offset + i as u64, byte);
            }
        }
    }
    map
}

fn bitmap_off(map: &BitmapMap, byte_i: usize) -> Option<u64> {
    if map.cluster == 0 {
        return None;
    }
    let vcn = byte_i as u64 / map.cluster;
    let within = byte_i as u64 % map.cluster;
    let (lcn, run_off) = runlist::vcn_to_lcn(&map.runs, vcn)?;
    let lcn = lcn?;
    Some(lcn * map.cluster + run_off * map.cluster + within)
}

fn first_clear(
    map: &BitmapMap,
    overlay: &HashMap<u64, u8>,
    avoid: &Bits,
    total: u64,
) -> Result<Option<u64>> {
    for byte_i in 0..map.blob.len() {
        let Some(disk_off) = bitmap_off(map, byte_i) else {
            return Err(NtfsError::Parse("$Bitmap byte is not mapped".into()));
        };
        let base = overlay.get(&disk_off).copied().unwrap_or(map.blob[byte_i]);
        if base == 0xFF {
            continue;
        }
        for bit in 0..8u8 {
            if base & (1u8 << bit) != 0 {
                continue;
            }
            let lcn = byte_i as u64 * 8 + u64::from(bit);
            if lcn == 0 || lcn >= total || avoid.contains(lcn) {
                continue;
            }
            return Ok(Some(lcn));
        }
    }
    Ok(None)
}

/// One write per bitmap byte. `None` when a destination bit is already set
/// or the byte is not mapped (caller skips the whole plan).
fn bitmap_writes(
    map: &BitmapMap,
    overlay: &HashMap<u64, u8>,
    dsts: &[u64],
) -> Result<Option<Vec<PlannedWrite>>> {
    let mut masks: BTreeMap<usize, u8> = BTreeMap::new();
    for &lcn in dsts {
        let byte_i = (lcn / 8) as usize;
        let bit = (lcn % 8) as u8;
        if byte_i >= map.blob.len() {
            return Ok(None);
        }
        *masks.entry(byte_i).or_default() |= 1u8 << bit;
    }
    let mut writes = Vec::new();
    for (byte_i, bits) in masks {
        let Some(disk_off) = bitmap_off(map, byte_i) else {
            return Ok(None);
        };
        let base = overlay.get(&disk_off).copied().unwrap_or(map.blob[byte_i]);
        if base & bits != 0 {
            return Ok(None);
        }
        writes.push(PlannedWrite {
            offset: disk_off,
            old: vec![map.blob[byte_i]],
            new: vec![base | bits],
            live_source: None,
        });
    }
    Ok(Some(writes))
}

/// Rebuild runs so each VCN in `replace` points at its new LCN. Sparse runs
/// stay sparse. Adjacent clusters that land on contiguous LCNs merge.
fn retarget_runs(runs: &[Run], replace: &BTreeMap<u64, u64>) -> Result<Vec<Run>> {
    for &vcn in replace.keys() {
        let covered = runs
            .iter()
            .any(|run| vcn >= run.vcn && vcn < run.vcn + run.length);
        if !covered {
            return Err(NtfsError::Parse(format!(
                "cross-link retarget: VCN {vcn} is outside the runlist"
            )));
        }
    }
    let mut pieces = Vec::new();
    for run in runs {
        let end = run.vcn + run.length;
        let mut vcn = run.vcn;
        while vcn < end {
            if let Some(&new_lcn) = replace.get(&vcn) {
                if run.lcn.is_none() {
                    return Err(NtfsError::Parse(
                        "cross-link retarget: sparse VCN".into(),
                    ));
                }
                pieces.push(Run {
                    vcn,
                    lcn: Some(new_lcn),
                    length: 1,
                });
                vcn += 1;
                continue;
            }
            let next = replace
                .range((vcn + 1)..end)
                .next()
                .map(|(&key, _)| key)
                .unwrap_or(end);
            let lcn = run.lcn.map(|base| base + (vcn - run.vcn));
            pieces.push(Run {
                vcn,
                lcn,
                length: next - vcn,
            });
            vcn = next;
        }
    }
    Ok(coalesce(pieces))
}

fn coalesce(pieces: Vec<Run>) -> Vec<Run> {
    let mut out: Vec<Run> = Vec::new();
    for piece in pieces {
        if let Some(last) = out.last_mut() {
            let adjacent = last.vcn + last.length == piece.vcn;
            let contiguous = match (last.lcn, piece.lcn) {
                (None, None) => true,
                (Some(prev), Some(next)) => prev + last.length == next,
                _ => false,
            };
            if adjacent && contiguous {
                last.length += piece.length;
                continue;
            }
        }
        out.push(piece);
    }
    out
}

/// Splice `new_runs` into a non-resident attribute. Grows the attribute (and
/// shifts the record tail) when the encoding does not fit. Does not change
/// data size, initialized size, or allocated size.
///
/// `Ok(false)` means the record has no room; `raw` is left unchanged.
fn patch_nonresident_runlist(raw: &mut [u8], attr_offset: usize, new_runs: &[Run]) -> Result<bool> {
    if attr_offset + 0x40 > raw.len() || raw[attr_offset + 8] == 0 {
        return Err(NtfsError::Parse(
            "cross-link split: attribute is not non-resident".into(),
        ));
    }
    let attr_len =
        u32::from_le_bytes(raw[attr_offset + 4..attr_offset + 8].try_into().unwrap()) as usize;
    let rl_ofs =
        u16::from_le_bytes(raw[attr_offset + 0x20..attr_offset + 0x22].try_into().unwrap())
            as usize;
    if rl_ofs < 0x40 || attr_len < rl_ofs || attr_offset + attr_len > raw.len() {
        return Err(NtfsError::Parse(
            "cross-link split: bad runlist offset".into(),
        ));
    }
    let encoded = runlist::encode(new_runs)?;
    let room = attr_len - rl_ofs;
    if encoded.len() <= room {
        write_encoded(raw, attr_offset, rl_ofs, attr_len, &encoded);
        return Ok(true);
    }
    let new_attr_len = (rl_ofs + encoded.len()).div_ceil(8) * 8;
    if new_attr_len <= attr_len {
        return Ok(false);
    }
    let extra = new_attr_len - attr_len;
    if raw.len() < 28 {
        return Ok(false);
    }
    let used = u32::from_le_bytes(raw[24..28].try_into().unwrap()) as usize;
    let attr_end = attr_offset + attr_len;
    if used < attr_end || used > raw.len() || extra > raw.len() - used {
        return Ok(false);
    }
    raw.copy_within(attr_end..used, attr_end + extra);
    for byte in &mut raw[attr_end..attr_end + extra] {
        *byte = 0;
    }
    raw[attr_offset + 4..attr_offset + 8].copy_from_slice(&(new_attr_len as u32).to_le_bytes());
    raw[24..28].copy_from_slice(&((used + extra) as u32).to_le_bytes());
    write_encoded(raw, attr_offset, rl_ofs, new_attr_len, &encoded);
    Ok(true)
}

fn write_encoded(raw: &mut [u8], attr_offset: usize, rl_ofs: usize, attr_len: usize, encoded: &[u8]) {
    let start = attr_offset + rl_ofs;
    raw[start..start + encoded.len()].copy_from_slice(encoded);
    for byte in &mut raw[start + encoded.len()..attr_offset + attr_len] {
        *byte = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(vcn: u64, lcn: Option<u64>, length: u64) -> Run {
        Run { vcn, lcn, length }
    }

    #[test]
    fn retarget_splits_a_middle_cluster() {
        let runs = [run(0, Some(10), 3)];
        let replace = BTreeMap::from([(1, 50)]);
        let out = retarget_runs(&runs, &replace).unwrap();
        assert_eq!(
            out,
            vec![run(0, Some(10), 1), run(1, Some(50), 1), run(2, Some(12), 1)]
        );
        assert_eq!(runlist::decode(&runlist::encode(&out).unwrap()).unwrap(), out);
    }

    #[test]
    fn retarget_coalesces_contiguous_replacements() {
        let runs = [run(0, Some(10), 3)];
        let replace = BTreeMap::from([(0, 20), (1, 21)]);
        let out = retarget_runs(&runs, &replace).unwrap();
        assert_eq!(out, vec![run(0, Some(20), 2), run(2, Some(12), 1)]);
    }

    #[test]
    fn retarget_keeps_sparse_holes_and_merges_across_runs() {
        let runs = [run(0, None, 2), run(2, Some(10), 1), run(3, Some(30), 1)];
        let replace = BTreeMap::from([(3, 11)]);
        let out = retarget_runs(&runs, &replace).unwrap();
        assert_eq!(out, vec![run(0, None, 2), run(2, Some(10), 2)]);
    }

    fn record_with_data(attr_len: usize, lcn: u64) -> Vec<u8> {
        let mut raw = vec![0u8; 1024];
        raw[0..4].copy_from_slice(b"FILE");
        let attr_off = 0x38usize;
        let encoded = runlist::encode(&[run(0, Some(lcn), 1)]).unwrap();
        raw[attr_off..attr_off + 4].copy_from_slice(&0x80u32.to_le_bytes());
        raw[attr_off + 4..attr_off + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        raw[attr_off + 8] = 1;
        raw[attr_off + 0x20..attr_off + 0x22].copy_from_slice(&0x40u16.to_le_bytes());
        let size = 4096u64.to_le_bytes();
        raw[attr_off + 0x28..attr_off + 0x30].copy_from_slice(&size);
        raw[attr_off + 0x30..attr_off + 0x38].copy_from_slice(&size);
        raw[attr_off + 0x38..attr_off + 0x40].copy_from_slice(&size);
        let start = attr_off + 0x40;
        raw[start..start + encoded.len()].copy_from_slice(&encoded);
        let attr_end = attr_off + attr_len;
        raw[attr_end..attr_end + 4].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes());
        let used = (attr_end + 8) as u32;
        raw[24..28].copy_from_slice(&used.to_le_bytes());
        raw[28..32].copy_from_slice(&1024u32.to_le_bytes());
        raw
    }

    #[test]
    fn patch_in_place_keeps_sizes() {
        let mut raw = record_with_data(0x48, 10);
        let before = raw[0x38 + 0x28..0x38 + 0x40].to_vec();
        assert!(patch_nonresident_runlist(&mut raw, 0x38, &[run(0, Some(40), 1)]).unwrap());
        assert_eq!(&raw[0x38 + 0x28..0x38 + 0x40], before.as_slice());
        assert_eq!(u32::from_le_bytes(raw[24..28].try_into().unwrap()), 0x38 + 0x48 + 8);
        let decoded = runlist::decode(&raw[0x38 + 0x40..0x38 + 0x48]).unwrap();
        assert_eq!(decoded, vec![run(0, Some(40), 1)]);
    }

    #[test]
    fn patch_grows_when_the_encoding_does_not_fit() {
        let mut raw = record_with_data(0x48, 10);
        let huge = 1u64 << 40;
        assert!(patch_nonresident_runlist(&mut raw, 0x38, &[run(0, Some(huge), 1)]).unwrap());
        let new_len = u32::from_le_bytes(raw[0x38 + 4..0x38 + 8].try_into().unwrap()) as usize;
        assert!(new_len > 0x48);
        assert_eq!(new_len % 8, 0);
        let used = u32::from_le_bytes(raw[24..28].try_into().unwrap()) as usize;
        assert_eq!(used, 0x38 + 0x48 + 8 + (new_len - 0x48));
        let decoded = runlist::decode(&raw[0x38 + 0x40..0x38 + new_len]).unwrap();
        assert_eq!(decoded, vec![run(0, Some(huge), 1)]);
        let marker = 0x38 + new_len;
        assert_eq!(&raw[marker..marker + 4], &0xFFFFFFFFu32.to_le_bytes());
        assert_eq!(
            u64::from_le_bytes(raw[0x38 + 0x30..0x38 + 0x38].try_into().unwrap()),
            4096
        );
    }

    #[test]
    fn patch_refuses_when_the_record_has_no_room() {
        let mut raw = record_with_data(0x48, 10);
        let used = 1020u32;
        raw[24..28].copy_from_slice(&used.to_le_bytes());
        let snapshot = raw.clone();
        let huge = 1u64 << 40;
        assert!(!patch_nonresident_runlist(&mut raw, 0x38, &[run(0, Some(huge), 1)]).unwrap());
        assert_eq!(raw, snapshot);
    }
}
