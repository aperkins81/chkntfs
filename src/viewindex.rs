//! View index validation: named non-$I30 indexes with their own collation
//! rules and key formats — $Secure ($SDH/$SII), $Extend/$ObjId ($O),
//! $Quota ($O/$Q), $Reparse ($R).
//!
//! Spec (layout.h): COLLATION_BINARY=0, FILE_NAME=1, UNICODE_STRING=2,
//! NTOFS_ULONG=16, NTOFS_SID=17, NTOFS_SECURITY_HASH=18, NTOFS_ULONGS=19.
//! View entries use the header union as data_offset u16 + data_length u16
//! (instead of the directory-index MFT reference).

use crate::attr::types;
use crate::error::Result;
use crate::mft::MftRecord;
use crate::upcase::UpCase;
use crate::volume::NtfsVolume;
use std::cmp::Ordering;

/// Compare two keys under a collation rule (raw byte slices).
pub fn collate_keys(rule: u32, a: &[u8], b: &[u8]) -> Ordering {
    match rule {
        16 => {
            // NTOFS_ULONG: ascending le32
            let va = u32::from_le_bytes(a.get(..4).map(|s| s.try_into().unwrap()).unwrap_or([0; 4]));
            let vb = u32::from_le_bytes(b.get(..4).map(|s| s.try_into().unwrap()).unwrap_or([0; 4]));
            va.cmp(&vb).then(a.len().cmp(&b.len()))
        }
        18 => {
            // NTOFS_SECURITY_HASH: ascending le32 hash, then le32 security_id
            let g = |k: &[u8], i: usize| {
                k.get(i * 4..i * 4 + 4)
                    .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
                    .unwrap_or(0)
            };
            g(a, 0)
                .cmp(&g(b, 0))
                .then(g(a, 1).cmp(&g(b, 1)))
                .then(a.len().cmp(&b.len()))
        }
        19 => {
            // NTOFS_ULONGS: sequence of ascending le32
            let na = a.len() / 4;
            let nb = b.len() / 4;
            for i in 0..na.min(nb) {
                let va = u32::from_le_bytes(a[i * 4..i * 4 + 4].try_into().unwrap());
                let vb = u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
                match va.cmp(&vb) {
                    Ordering::Equal => continue,
                    other => return other,
                }
            }
            na.cmp(&nb)
        }
        // BINARY and everything else: bytewise, first byte most significant.
        _ => a.cmp(b),
    }
}

/// One view index entry: key bytes, optional data, entry disk location.
#[derive(Debug, Clone)]
pub struct ViewEntry {
    pub key: Vec<u8>,
    #[allow(dead_code)] // parsed header field; payload lives in `data`
    pub data_offset: u16,
    #[allow(dead_code)] // parsed header field; payload lives in `data`
    pub data_length: u16,
    /// The entry's data payload (starting `data_offset` bytes into the raw
    /// entry) — used by the v0.9.0 $SDS/$Quota cross-checks and repairs.
    pub data: Vec<u8>,
    #[allow(dead_code)] // parsed during walk; non-end entries returned to callers
    pub child_vcn: Option<u64>,
    #[allow(dead_code)] // walk skips end markers; field kept for structural completeness
    pub is_end: bool,
}

/// Walk a named index (INDEX_ROOT + INDEX_ALLOCATION named `name`) over the
/// given records, validating structure and key ordering under `rule`.
/// Returns all non-end entries. `findings` accumulates structural problems.
pub fn walk_named_index(
    vol: &NtfsVolume,
    records: &[MftRecord],
    name: &str,
    rule: u32,
    findings: &mut Vec<String>,
) -> Result<Vec<ViewEntry>> {
    let mut entries = Vec::new();
    // INDEX_ROOT (resident, named)
    let root_attr = match records
        .iter()
        .find_map(|r| r.find_attrs(types::INDEX_ROOT).ok().and_then(|v| v.into_iter().find(|a| a.name == name)))
    {
        Some(a) => a,
        None => return Ok(entries), // index absent: nothing to check
    };
    let root_data = root_attr.record.resident_data(&root_attr)?;
    if root_data.len() < 32 {
        findings.push(format!("${name} INDEX_ROOT too short"));
        return Ok(entries);
    }
    let index_block_size = u32::from_le_bytes(root_data[8..12].try_into().unwrap()) as usize;
    let root_rule = u32::from_le_bytes(root_data[4..8].try_into().unwrap());
    if root_rule != rule {
        findings.push(format!(
            "${name} collation rule is {root_rule}, expected {rule}"
        ));
    }
    let alloc = records
        .iter()
        .find_map(|r| r.find_attrs(types::INDEX_ALLOCATION).ok().and_then(|v| v.into_iter().find(|a| a.name == name)));

    // Root entries.
    let hdr = &root_data[16..];
    let entries_offset = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize + 16;
    let index_length = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize + 16;
    let mut child_vcns = Vec::new();
    let mut prev_key: Option<Vec<u8>> = None;
    let mut pos = entries_offset.min(root_data.len());
    let end = index_length.min(root_data.len());
    while pos + 16 <= end {
        let length = u16::from_le_bytes(root_data[pos + 8..pos + 10].try_into().unwrap()) as usize;
        if length < 16 || !length.is_multiple_of(8) || pos + length > end {
            findings.push(format!("${name} root: malformed entry at {pos:#x}"));
            break;
        }
        let flags = u16::from_le_bytes(root_data[pos + 12..pos + 14].try_into().unwrap());
        let key_len = u16::from_le_bytes(root_data[pos + 10..pos + 12].try_into().unwrap()) as usize;
        let is_end = flags & crate::index::IE_END != 0;
        let has_child = flags & crate::index::IE_NODE != 0;
        let child = if has_child {
            let v = u64::from_le_bytes(
                root_data[pos + length - 8..pos + length].try_into().unwrap(),
            );
            child_vcns.push(v);
            Some(v)
        } else {
            None
        };
        if !is_end {
            let key = root_data[pos + 16..(pos + 16 + key_len).min(root_data.len())].to_vec();
            if let Some(prev) = &prev_key {
                if collate_keys(rule, prev, &key) == Ordering::Greater {
                    findings.push(format!("${name} root: ordering violation at {pos:#x}"));
                }
            }
            prev_key = Some(key.clone());
            let data_offset = u16::from_le_bytes(root_data[pos..pos + 2].try_into().unwrap());
            let data_length = u16::from_le_bytes(root_data[pos + 2..pos + 4].try_into().unwrap());
            let data_start = (pos + data_offset as usize).min(root_data.len());
            let data_end = (data_start + data_length as usize).min(root_data.len());
            entries.push(ViewEntry {
                key,
                data_offset,
                data_length,
                data: root_data[data_start..data_end].to_vec(),
                child_vcn: child,
                is_end: false,
            });
        }
        if is_end {
            break;
        }
        pos += length;
    }

    // Allocation blocks (recursive walk via queue).
    if let Some(alloc) = &alloc {
        let mut visited = std::collections::HashSet::new();
        let mut queue = child_vcns;
        let mut guard = 0usize;
        while let Some(vcn) = queue.pop() {
            if !visited.insert(vcn) {
                findings.push(format!("${name}: VCN {vcn} referenced twice"));
                continue;
            }
            guard += 1;
            if guard > 65536 {
                findings.push(format!("${name}: walk exceeded 65536 blocks"));
                break;
            }
            let (view, _off) =
                match crate::index::read_index_block(vol, alloc, vcn, index_block_size) {
                    Ok(b) => b,
                    Err(e) => {
                        findings.push(format!("${name} block {vcn}: {e}"));
                        continue;
                    }
                };
            let v = crate::index::IndexBlockView::new(&view, _off);
            let mut prev_key: Option<Vec<u8>> = None;
            for entry in v.entries() {
                let e = match entry {
                    Ok(e) => e,
                    Err(e2) => {
                        findings.push(format!("${name} block {vcn}: {e2}"));
                        break;
                    }
                };
                if let Some(c) = e.child_vcn() {
                    queue.push(c);
                }
                if e.is_end() {
                    break;
                }
                let key = e.key_bytes().to_vec();
                if let Some(prev) = &prev_key {
                    if collate_keys(rule, prev, &key) == Ordering::Greater {
                        findings.push(format!("${name} block {vcn}: ordering violation"));
                    }
                }
                prev_key = Some(key.clone());
                let data_offset = u16::from_le_bytes(e.raw[0..2].try_into().unwrap());
                let data_length = u16::from_le_bytes(e.raw[2..4].try_into().unwrap());
                let data_start = (data_offset as usize).min(e.raw.len());
                let data_end = (data_start + data_length as usize).min(e.raw.len());
                entries.push(ViewEntry {
                    key,
                    data_offset,
                    data_length,
                    data: e.raw[data_start..data_end].to_vec(),
                    child_vcn: e.child_vcn(),
                    is_end: false,
                });
            }
        }
    }
    Ok(entries)
}

/// The upcase table parameter is unused for view indexes (no FILE_NAME
/// collation) but kept for signature symmetry.
pub fn _unused(_u: &UpCase) {}
