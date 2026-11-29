//! $AttrDef loading and per-attribute conformance checks
//! (spec: layout.h ATTR_DEF, 160 bytes per entry).

use crate::attr::{types, Attribute};
use crate::error::Result;
use crate::mft::MftRecord;
use crate::volume::{NtfsVolume, MFT_ATTRDEF};

pub const ATTRDEF_INDEXABLE: u32 = 0x0000_0002;
pub const ATTRDEF_MULTIPLE: u32 = 0x0000_0004;
pub const ATTRDEF_NOT_ZERO: u32 = 0x0000_0008;
pub const ATTRDEF_INDEXED_UNIQUE: u32 = 0x0000_0010;
pub const ATTRDEF_NAMED_UNIQUE: u32 = 0x0000_0020;
pub const ATTRDEF_RESIDENT: u32 = 0x0000_0040;
pub const ATTRDEF_ALWAYS_LOG: u32 = 0x0000_0080;

#[derive(Debug, Clone)]
pub struct AttrDefEntry {
    pub name: String,
    pub type_id: u32,
    pub collation_rule: u32,
    pub flags: u32,
    pub min_size: u64,
    pub max_size: u64,
}

impl AttrDefEntry {
    /// Only 0x40 (must be resident) is safely enforceable — the spec's own
    /// header marks the remaining flag meanings as "not certain".
    pub fn must_be_resident(&self) -> bool {
        self.flags & ATTRDEF_RESIDENT != 0
    }
}

/// Load all $AttrDef entries (record 4, resident or non-resident $DATA).
pub fn load(vol: &NtfsVolume) -> Result<Vec<AttrDefEntry>> {
    let rec = vol.read_record(MFT_ATTRDEF)?;
    let attr = rec
        .find_attr(types::DATA)?
        .ok_or(crate::error::NtfsError::AttrNotFound {
            attr: types::DATA,
            wanted: "$AttrDef $DATA",
            record: MFT_ATTRDEF,
        })?;
    let blob = vol.read_attr_data_all(&attr)?;
    let mut defs = Vec::new();
    for chunk in blob.chunks_exact(0xA0) {
        // name: 64 UTF-16 code units, zero-padded
        let name_units: Vec<u16> = chunk[0..128]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes(c.try_into().unwrap()))
            .take_while(|&u| u != 0)
            .collect();
        let type_id = u32::from_le_bytes(chunk[0x80..0x84].try_into().unwrap());
        if type_id == 0 {
            continue; // terminator entry ("$UNUSED" or zero padding)
        }
        defs.push(AttrDefEntry {
            name: String::from_utf16(&name_units).unwrap_or_default(),
            type_id,
            collation_rule: u32::from_le_bytes(chunk[0x88..0x8c].try_into().unwrap()),
            flags: u32::from_le_bytes(chunk[0x8c..0x90].try_into().unwrap()),
            min_size: u64::from_le_bytes(chunk[0x90..0x98].try_into().unwrap()),
            max_size: u64::from_le_bytes(chunk[0x98..0xA0].try_into().unwrap()),
        });
    }
    Ok(defs)
}

/// Outcome of validating one attribute against the volume's $AttrDef.
pub fn conformance_issue(defs: &[AttrDefEntry], attr: &Attribute<'_>) -> Option<String> {
    let def = defs.iter().find(|d| d.type_id == attr.type_id)?;
    if attr.non_resident && def.must_be_resident() {
        return Some(format!(
            "$AttrDef requires {} to be resident (flags {:#010x})",
            def.name, def.flags
        ));
    }
    let size = match &attr.data {
        crate::attr::AttrData::NonResident { size, .. } => *size,
        crate::attr::AttrData::Resident(d) => d.len() as u64,
    };
    if def.max_size > 0 && size > def.max_size {
        return Some(format!(
            "{} size {size} exceeds $AttrDef maximum {}",
            def.name, def.max_size
        ));
    }
    check_size_bounds(def, size)
}

fn check_size_bounds(def: &AttrDefEntry, size: u64) -> Option<String> {
    if def.min_size > 0 && size < def.min_size {
        return Some(format!(
            "{} size {size} below $AttrDef minimum {}",
            def.name, def.min_size
        ));
    }
    None
}

/// Report unknown attribute types (not in $AttrDef) for a record.
pub fn unknown_types<'a>(
    defs: &[AttrDefEntry],
    rec: &'a MftRecord,
) -> impl Iterator<Item = (u32, String)> + 'a {
    let known: Vec<u32> = defs.iter().map(|d| d.type_id).collect();
    rec.attributes().flatten().filter_map(move |attr| {
        if attr.type_id >= 0x10 && !known.contains(&attr.type_id) {
            Some((attr.type_id, attr.type_name().to_string()))
        } else {
            None
        }
    })
}
