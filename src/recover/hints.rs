//! `$UsnJrnl` / `$LogFile` hints for deleted-file path reconstruction.

use std::collections::HashMap;

use crate::attr::types;
use crate::volume::{MFT_LOGFILE, MFT_ROOT};

use super::extract::{read_attr_bytes, NameInfo, RecoverVolume};
use super::reader::SectorReader;
use super::usn::{self, UsnRecord};

/// Hint associating an MFT record with a recovered name/parent.
#[derive(Debug, Clone)]
pub struct PathHint {
    pub parent: u64,
    pub name: String,
    pub source: &'static str,
}

/// Collect path hints from `$UsnJrnl:$J` and a soft `$LogFile` scan.
pub fn collect_deleted_hints<R: SectorReader>(
    vol: &RecoverVolume<R>,
    mft_count: u64,
) -> HashMap<u64, PathHint> {
    let mut map = HashMap::new();
    collect_usn_hints(vol, mft_count, &mut map);
    collect_logfile_hints(vol, mft_count, &mut map);
    map
}

fn collect_usn_hints<R: SectorReader>(
    vol: &RecoverVolume<R>,
    mft_count: u64,
    map: &mut HashMap<u64, PathHint>,
) {
    // Locate $UsnJrnl by name among user records (typically under $Extend).
    let search_to = mft_count.min(512);
    for n in 16..search_to {
        let Ok(rec) = vol.read_record(n) else {
            continue;
        };
        if !rec.is_in_use() {
            continue;
        }
        let Some(ni) = best_name(&rec) else {
            continue;
        };
        if ni != "$UsnJrnl" {
            continue;
        }
        let Ok(attrs) = rec.find_attrs(types::DATA) else {
            continue;
        };
        let Some(j) = attrs.into_iter().find(|a| a.name == "$J") else {
            continue;
        };
        // Cap read — journals can be huge; hints only need a recent window.
        let (blob, _) = match read_attr_bytes(vol, &j) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let window = if blob.len() > 4 * 1024 * 1024 {
            &blob[blob.len() - 4 * 1024 * 1024..]
        } else {
            &blob[..]
        };
        for rec in usn::parse_usn_stream(window, 4096) {
            insert_usn(map, mft_count, &rec);
        }
        break;
    }
}

fn insert_usn(map: &mut HashMap<u64, PathHint>, mft_count: u64, rec: &UsnRecord) {
    let file = rec.file_ref & 0x0000_FFFF_FFFF_FFFF;
    let parent = rec.parent_ref & 0x0000_FFFF_FFFF_FFFF;
    if file < 16 || file >= mft_count || rec.name.is_empty() {
        return;
    }
    if parent >= mft_count && parent != MFT_ROOT {
        return;
    }
    map.entry(file).or_insert(PathHint {
        parent,
        name: rec.name.clone(),
        source: "usn",
    });
}

fn collect_logfile_hints<R: SectorReader>(
    vol: &RecoverVolume<R>,
    mft_count: u64,
    map: &mut HashMap<u64, PathHint>,
) {
    let Ok(rec) = vol.read_record(MFT_LOGFILE) else {
        return;
    };
    let Ok(Some(attr)) = rec.find_attr(types::DATA) else {
        return;
    };
    let Ok((blob, _)) = read_attr_bytes(vol, &attr) else {
        return;
    };
    // Soft scan: look for UTF-16LE short filenames preceded by a plausible
    // parent MFT reference (FILE_NAME layout: parent@0, name_len@0x40).
    let cap = blob.len().min(2 * 1024 * 1024);
    let data = &blob[..cap];
    let mut pos = 0usize;
    while pos + 0x44 <= data.len() {
        let parent = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap())
            & 0x0000_FFFF_FFFF_FFFF;
        let name_len = data[pos + 0x40] as usize;
        let ns = data[pos + 0x41];
        if name_len == 0 || name_len > 255 || ns > 3 || parent >= mft_count {
            pos += 8;
            continue;
        }
        let name_off = pos + 0x42;
        let name_end = name_off + name_len * 2;
        if name_end > data.len() {
            pos += 8;
            continue;
        }
        let units: Vec<u16> = data[name_off..name_end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes(c.try_into().unwrap()))
            .collect();
        if !units
            .iter()
            .all(|&u| (0x20..=0x7E).contains(&u) || u > 0x7F)
        {
            pos += 8;
            continue;
        }
        let Ok(name) = String::from_utf16(&units) else {
            pos += 8;
            continue;
        };
        if name.starts_with('$') || name.contains('/') || name.contains('\\') {
            pos += 8;
            continue;
        }
        // Without a definitive file MFT ref in this soft pattern, record under
        // a synthetic key only if we can match an existing free record name gap
        // later — stash by hashing name into a side table keyed later.
        // Here: if any map entry has empty name matching parent, skip.
        // Prefer attaching when file ref appears 8 bytes before parent (rare).
        if pos >= 8 {
            let maybe_file = u64::from_le_bytes(data[pos - 8..pos].try_into().unwrap())
                & 0x0000_FFFF_FFFF_FFFF;
            if (16..mft_count).contains(&maybe_file) {
                map.entry(maybe_file).or_insert(PathHint {
                    parent,
                    name,
                    source: "logfile",
                });
            }
        }
        pos += 8;
    }
}

fn best_name(rec: &crate::mft::MftRecord) -> Option<String> {
    let mut best: Option<String> = None;
    if let Ok(attrs) = rec.find_attrs(types::FILE_NAME) {
        for a in attrs {
            if let Ok(raw) = rec.resident_data(&a) {
                if let Ok(fnm) = crate::filename::FileNameAttr::parse(raw) {
                    if fnm.name_type == crate::filename::NAME_DOS {
                        continue;
                    }
                    best = Some(fnm.name.clone());
                }
            }
        }
    }
    best
}

/// Apply hints onto the name map used for path reconstruction (fill gaps only).
pub fn apply_hints_to_names(names: &mut HashMap<u64, NameInfo>, hints: &HashMap<u64, PathHint>) {
    for (rec, hint) in hints {
        names.entry(*rec).or_insert(NameInfo {
            parent: hint.parent,
            name: hint.name.clone(),
        });
    }
}

/// Reason suffix when a deleted extract used a journal hint.
pub fn hint_reason_for(rec: u64, hints: &HashMap<u64, PathHint>) -> Option<String> {
    hints.get(&rec).map(|h| format!("name/parent from {}", h.source))
}
