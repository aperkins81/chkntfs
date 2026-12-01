//! Directory index trees: $INDEX_ROOT, $INDEX_ALLOCATION (INDX blocks), and
//! $INDEX_ENTRY parsing plus B+ tree validation.
//!
//! Spec (layout.h):
//! - INDEX_ROOT (0x90): resident only; type +0, collation_rule +4,
//!   index_block_size +8, clusters_per_index_block +12, INDEX_HEADER +16.
//! - INDEX_HEADER: entries_offset +0, index_length +4, allocated_size +8,
//!   flags +12 (bit 0 LARGE_INDEX).
//! - INDEX_ENTRY: mft_ref +0, length u16 +8, key_length u16 +10,
//!   ie_flags u16 +12 (bit 0 = has child VCN, bit 1 = end marker),
//!   key +16, child VCN at entry end - 8 when node flag set.
//! - INDEX_BLOCK: "INDX" + USA (like FILE records), lsn +8,
//!   index_block_vcn +16, INDEX_HEADER +24.

use crate::attr::{types, AttrData, Attribute};
use crate::error::{NtfsError, Result};
use crate::filename::FileNameAttr;
use crate::mft::MftRecord;
use crate::mst;
use crate::runlist::vcn_to_lcn;
use crate::upcase::UpCase;
use crate::volume::NtfsVolume;
use std::cmp::Ordering;

pub const IE_NODE: u16 = 0x0001;
pub const IE_END: u16 = 0x0002;
pub const IH_LARGE: u32 = 0x0001;

#[derive(Debug, Clone)]
pub struct IndexEntry<'a> {
    pub raw: &'a [u8],
    /// Byte offset of this entry within the containing index.
    pub offset: usize,
    /// Absolute on-disk byte offset of this entry's first byte (for repairs).
    pub disk_offset: u64,
}

impl<'a> IndexEntry<'a> {
    pub fn mft_ref(&self) -> u64 {
        u64::from_le_bytes(self.raw[0..8].try_into().unwrap())
    }
    pub fn record_number(&self) -> u64 {
        self.mft_ref() & 0x0000_FFFF_FFFF_FFFF
    }
    pub fn sequence(&self) -> u16 {
        (self.mft_ref() >> 48) as u16
    }
    pub fn length(&self) -> u16 {
        u16::from_le_bytes(self.raw[8..10].try_into().unwrap())
    }
    pub fn key_length(&self) -> u16 {
        u16::from_le_bytes(self.raw[10..12].try_into().unwrap())
    }
    pub fn flags(&self) -> u16 {
        u16::from_le_bytes(self.raw[12..14].try_into().unwrap())
    }
    pub fn is_end(&self) -> bool {
        self.flags() & IE_END != 0
    }
    pub fn has_child(&self) -> bool {
        self.flags() & IE_NODE != 0
    }
    /// The key as raw bytes (only when not an end entry).
    pub fn key_bytes(&self) -> &'a [u8] {
        let start = 16usize;
        let end = (start + self.key_length() as usize).min(self.raw.len());
        &self.raw[start..end.max(start)]
    }
    pub fn file_name(&self) -> Result<FileNameAttr> {
        FileNameAttr::parse(self.key_bytes())
    }
    /// Child VCN (last 8 bytes of the entry) when the node flag is set.
    pub fn child_vcn(&self) -> Option<u64> {
        if !self.has_child() {
            return None;
        }
        let len = self.length() as usize;
        if len < 8 || len > self.raw.len() {
            return None;
        }
        Some(u64::from_le_bytes(
            self.raw[len - 8..len].try_into().unwrap(),
        ))
    }
}

/// Iterate entries of an index header region (INDEX_ROOT content or a fixed
/// INDX block). Returns entries until (and including) the end marker.
/// `disk_base` is the absolute byte offset where `data` starts on disk.
pub struct EntryIter<'a> {
    data: &'a [u8],
    offset: usize,
    limit: usize,
    disk_base: u64,
}

pub fn entries_in<'a>(
    data: &'a [u8],
    entries_offset: usize,
    index_length: usize,
    disk_base: u64,
) -> EntryIter<'a> {
    EntryIter {
        data,
        offset: entries_offset,
        limit: index_length.min(data.len()),
        disk_base,
    }
}

impl<'a> Iterator for EntryIter<'a> {
    type Item = Result<IndexEntry<'a>>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.offset + 16 > self.limit {
            return None;
        }
        let e = IndexEntry {
            raw: &self.data[self.offset..self.limit],
            offset: self.offset,
            disk_offset: self.disk_base + self.offset as u64,
        };
        let len = e.length() as usize;
        if len < 0x10 || !len.is_multiple_of(8) || self.offset + len > self.limit {
            return Some(Err(NtfsError::Parse(format!(
                "malformed index entry at index offset {:#x} (length {len})",
                self.offset
            ))));
        }
        let was_end = e.is_end();
        self.offset += len;
        // The end marker terminates iteration (its optional child VCN is
        // surfaced through the returned entry itself).
        let _ = was_end;
        Some(Ok(e))
    }
}

/// Parsed $INDEX_ROOT.
pub struct IndexRoot<'a> {
    pub data: &'a [u8],
    pub attr_type: u32,
    pub collation_rule: u32,
    pub index_block_size: u32,
    #[allow(dead_code)] // BPB-style encoding from $INDEX_ROOT header
    pub clusters_per_index_block: i8,
    /// Absolute disk byte offset of `data`.
    pub disk_offset: u64,
}

impl<'a> IndexRoot<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < 32 {
            return Err(NtfsError::Parse("$INDEX_ROOT too short".into()));
        }
        Ok(Self {
            attr_type: u32::from_le_bytes(data[0..4].try_into().unwrap()),
            collation_rule: u32::from_le_bytes(data[4..8].try_into().unwrap()),
            index_block_size: u32::from_le_bytes(data[8..12].try_into().unwrap()),
            clusters_per_index_block: data[12] as i8,
            data,
            disk_offset: 0,
        })
    }
    pub fn header(&self) -> &'a [u8] {
        &self.data[16..]
    }
    pub fn entries_offset(&self) -> usize {
        16 + u32::from_le_bytes(self.header()[0..4].try_into().unwrap()) as usize
    }
    pub fn index_length(&self) -> usize {
        16 + u32::from_le_bytes(self.header()[4..8].try_into().unwrap()) as usize
    }
    #[allow(dead_code)]
    pub fn allocated_size(&self) -> usize {
        u32::from_le_bytes(self.header()[8..12].try_into().unwrap()) as usize
    }
    pub fn flags(&self) -> u32 {
        u16::from_le_bytes(self.header()[12..14].try_into().unwrap()) as u32
    }
    pub fn entries(&self) -> EntryIter<'a> {
        entries_in(self.data, self.entries_offset(), self.index_length(), self.disk_offset)
    }
}

/// Read and fix up one INDX block by VCN. Returns (fixed_up_block, disk_offset).
pub fn read_index_block(
    vol: &NtfsVolume,
    alloc: &Attribute<'_>,
    vcn: u64,
    index_block_size: usize,
) -> Result<(Vec<u8>, u64)> {
    let cluster = vol.bytes_per_cluster() as usize;
    let (lcn, run_off) = vcn_to_lcn(
        match &alloc.data {
            AttrData::NonResident { runlist, .. } => runlist,
            _ => return Err(NtfsError::Parse("index allocation is resident".into())),
        },
        vcn,
    )
    .ok_or(NtfsError::Parse(format!(
        "index block VCN {vcn} not present in $INDEX_ALLOCATION"
    )))?;
    let lcn = lcn
        .ok_or(NtfsError::Parse(format!("index block VCN {vcn} is sparse")))?;
    let byte_off = (lcn + run_off) * cluster as u64;
    let mut buf = vec![0u8; index_block_size];
    vol.disk.read_exact_at(&mut buf, byte_off)?;
    if buf.len() < 4 {
        return Err(NtfsError::Parse(format!(
            "index block VCN {vcn} too small ({}) for magic",
            buf.len()
        )));
    }
    if &buf[0..4] != b"INDX" {
        return Err(NtfsError::Parse(format!(
            "index block VCN {vcn} magic is not INDX ({:?})",
            &buf[0..4]
        )));
    }
    mst::apply_usa_fixups(&mut buf, vol.boot.bytes_per_sector, &format!("INDX vcn {vcn}"))
        .map_err(NtfsError::Parse)?;
    Ok((buf, byte_off))
}

/// Parsed view over a fixed-up INDX block body (after the 24-byte header).
pub struct IndexBlockView<'a> {
    pub raw: &'a [u8],
    /// Absolute disk byte offset of this block.
    pub disk_offset: u64,
}

impl<'a> IndexBlockView<'a> {
    pub fn new(raw: &'a [u8], disk_offset: u64) -> Self {
        Self { raw, disk_offset }
    }
    pub fn block_vcn(&self) -> u64 {
        self.raw
            .get(16..24)
            .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
            .unwrap_or(0)
    }
    pub fn entries_offset(&self) -> usize {
        24 + u32::from_le_bytes(self.raw.get(24..28).map(|s| s.try_into().unwrap()).unwrap_or([0; 4]))
            as usize
    }
    pub fn index_length(&self) -> usize {
        24 + u32::from_le_bytes(self.raw.get(28..32).map(|s| s.try_into().unwrap()).unwrap_or([0; 4]))
            as usize
    }
    pub fn entries(&self) -> EntryIter<'a> {
        entries_in(self.raw, self.entries_offset(), self.index_length(), self.disk_offset)
    }
}

/// Find the $I30 index attributes of a directory across its base and
/// extension records. Directory index attributes are NAMED "$I30".
pub fn i30_of<'a>(records: &'a [MftRecord]) -> Result<Option<(Attribute<'a>, Option<Attribute<'a>>)>> {
    let mut root = None;
    let mut alloc = None;
    for rec in records {
        if root.is_none() {
            root = rec
                .find_attrs(types::INDEX_ROOT)?
                .into_iter()
                .find(|a| a.name == "$I30");
        }
        if alloc.is_none() {
            alloc = rec
                .find_attrs(types::INDEX_ALLOCATION)?
                .into_iter()
                .find(|a| a.name == "$I30");
        }
        // $INDEX_ROOT and $INDEX_ALLOCATION may live in different records
        // (the allocation spills into an extension record); only stop once
        // both are found or every record was visited.
        if root.is_some() && alloc.is_some() {
            break;
        }
    }
    if root.is_none() {
        return Ok(None);
    }
    Ok(Some((root.unwrap(), alloc)))
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub fname: FileNameAttr,
    pub record: u64,
    pub sequence: u16,
    /// Absolute on-disk byte offset of this entry (for Phase C repairs).
    pub disk_offset: u64,
    /// Base MFT record of the directory whose index holds this entry.
    pub dir: u64,
}

impl DirEntry {
    fn from_entry(entry: &IndexEntry<'_>, dir: u64) -> Result<Self> {
        Ok(Self {
            fname: entry.file_name()?,
            record: entry.record_number(),
            sequence: entry.sequence(),
            disk_offset: entry.disk_offset,
            dir,
        })
    }

    /// The 8-byte MFT reference at this entry's start, as currently on disk.
    pub fn mft_ref_bytes(&self) -> Vec<u8> {
        (self.record | ((self.sequence as u64) << 48))
            .to_le_bytes()
            .to_vec()
    }
}

/// Records holding this file's attributes: the base record plus any
/// extension records referenced by $ATTRIBUTE_LIST entries
/// (spec: layout.h ATTR_LIST_ENTRY — type+0, length+4, name_len+6,
/// name_ofs+7, lowest_vcn+8, mft_reference+16).
pub fn file_record_numbers(vol: &NtfsVolume, base: &MftRecord) -> Vec<u64> {
    let mut nums = vec![base.number];
    let attr_list = match base.find_attr(types::ATTRIBUTE_LIST) {
        Ok(Some(a)) => a,
        _ => return nums,
    };
    let blob = match vol.read_attr_data_all(&attr_list) {
        Ok(b) => b,
        Err(_) => return nums,
    };
    let mut pos = 0usize;
    while pos + 24 <= blob.len() {
        let len = u16::from_le_bytes(blob[pos + 4..pos + 6].try_into().unwrap()) as usize;
        if len < 24 || pos + len > blob.len() {
            break;
        }
        let mref = u64::from_le_bytes(blob[pos + 16..pos + 24].try_into().unwrap());
        let rec = mref & 0x0000_FFFF_FFFF_FFFF;
        if !nums.contains(&rec) {
            nums.push(rec);
        }
        pos += len;
    }
    nums
}

/// Walk a directory's B+ tree, emitting each file entry (key FILE_NAME).
/// `records` holds the base MFT record first, followed by any extension
/// records found via $ATTRIBUTE_LIST (large/fragmented directories keep
/// their index attributes in extension records).
/// Reports structural violations through the returned list; never panics on
/// malformed data (bounded by visited set and depth).
pub fn walk_directory_index(
    vol: &NtfsVolume,
    records: &[MftRecord],
    upcase: &UpCase,
    findings: &mut Vec<String>,
) -> Vec<DirEntry> {
    let mut names = Vec::new();
    let dir_number = records[0].number;
    let (root_attr, alloc_attr) = match i30_of(records) {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            findings.push(format!("directory record {dir_number} has no $INDEX_ROOT/$I30"));
            return names;
        }
        Err(e) => {
            findings.push(format!("record {dir_number}: {e}"));
            return names;
        }
    };
    // $INDEX_ROOT is always resident; find the record holding it.
    let root_data = match root_attr.record.resident_data(&root_attr) {
        Ok(d) => d,
        Err(_) => {
            findings.push(format!("record {dir_number}: $INDEX_ROOT is not resident"));
            return names;
        }
    };
    let root = match IndexRoot::parse(root_data) {
        Ok(r) => r,
        Err(e) => {
            findings.push(format!("record {dir_number}: {e}"));
            return names;
        }
    };
    // Absolute disk offset of the INDEX_ROOT content (for Phase C repairs):
    // record offset + attribute header offset + resident content offset.
    let content_ofs =
        u16::from_le_bytes(root_attr.record.raw[root_attr.offset + 20..root_attr.offset + 22].try_into().unwrap()) as usize;
    let mut root = root;
    match vol.record_offset(root_attr.record.number) {
        Ok(rec_off) => {
            root.disk_offset = rec_off + (root_attr.offset + content_ofs) as u64;
        }
        Err(_) => {
            findings.push(format!(
                "record {dir_number}: cannot locate $INDEX_ROOT's record on disk"
            ));
            return names;
        }
    }
    if root.attr_type != types::FILE_NAME {
        findings.push(format!(
            "record {dir_number} $I30 indexes attribute type {:#010x}, not $FILE_NAME",
            root.attr_type
        ));
    }
    if root.collation_rule != 1 && root.attr_type == types::FILE_NAME {
        findings.push(format!(
            "record {dir_number} $I30 collation rule is {}, not COLLATION_FILE_NAME(1)",
            root.collation_rule
        ));
    }

    // Iterate root entries (small index: everything fits here).
    let mut prev_key: Option<FileNameAttr> = None;
    let mut child_vcns: Vec<u64> = Vec::new();
    for entry in root.entries() {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                findings.push(format!("record {} index root: {e}", dir_number));
                return names;
            }
        };
        if let Some(v) = entry.child_vcn() {
            child_vcns.push(v);
        }
        if entry.is_end() {
            break;
        }
        let de = match DirEntry::from_entry(&entry, dir_number) {
            Ok(f) => f,
            Err(e) => {
                findings.push(format!(
                    "record {} index root entry at {:#x}: {e}",
                    dir_number, entry.offset
                ));
                continue;
            }
        };
        check_order(upcase, &mut prev_key, &de.fname, dir_number, entry.offset, findings);
        names.push(de);
    }

    // Large index: walk INDX blocks.
    if root.flags() & IH_LARGE != 0 {
        let alloc = match &alloc_attr {
            Some(a) => a,
            None => {
                findings.push(format!(
                    "record {} $I30 marked LARGE_INDEX but has no $INDEX_ALLOCATION",
                    dir_number
                ));
                return names;
            }
        };
        let block_size = root.index_block_size as usize;
        if !block_size.is_power_of_two() || block_size < 512 {
            findings.push(format!(
                "record {} index block size {block_size} invalid",
                dir_number
            ));
            return names;
        }
        // Index allocation bitmap (named $I30 $BITMAP, possibly in an
        // extension record of the directory).
        let bitmap_bits = records
            .iter()
            .find_map(|rec| {
                rec.find_attrs(types::BITMAP)
                    .ok()
                    .and_then(|v| v.into_iter().find(|a| a.name == "$I30"))
                    .and_then(|a| vol.read_attr_data_all(&a).ok())
            })
            .map(|blob| {
                let mut bits = std::collections::HashSet::new();
                for (i, byte) in blob.iter().enumerate() {
                    for b in 0..8 {
                        if byte & (1 << b) != 0 {
                            bits.insert(i as u64 * 8 + b);
                        }
                    }
                }
                bits
            });

        let mut visited = std::collections::HashSet::new();
        let mut queue = child_vcns;
        let mut depth_guard = 0usize;
        while let Some(vcn) = queue.pop() {
            if !visited.insert(vcn) {
                findings.push(format!(
                    "record {} index: VCN {vcn} referenced more than once",
                    dir_number
                ));
                continue;
            }
            depth_guard += 1;
            if depth_guard > 65536 {
                findings.push(format!(
                    "record {} index walk exceeded 65536 blocks",
                    dir_number
                ));
                break;
            }
            if let Some(bits) = &bitmap_bits {
                if !bits.contains(&vcn) {
                    findings.push(format!(
                        "record {} index: VCN {vcn} referenced but not set in $I30 $BITMAP",
                        dir_number
                    ));
                }
            }
            let (block, block_disk_off) = match read_index_block(vol, alloc, vcn, block_size) {
                Ok(b) => b,
                Err(e) => {
                    findings.push(format!("record {} index block {vcn}: {e}", dir_number));
                    continue;
                }
            };
            let view = IndexBlockView::new(&block, block_disk_off);
            if view.block_vcn() != vcn {
                findings.push(format!(
                    "record {} index block claims VCN {} but referenced as {vcn}",
                    dir_number,
                    view.block_vcn()
                ));
            }
            let mut prev_key: Option<FileNameAttr> = None;
            for entry in view.entries() {
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        findings.push(format!(
                            "record {} index block {vcn}: {e}",
                            dir_number
                        ));
                        break;
                    }
                };
                if let Some(v) = entry.child_vcn() {
                    queue.push(v);
                }
                if entry.is_end() {
                    break;
                }
                let de = match DirEntry::from_entry(&entry, dir_number) {
                    Ok(f) => f,
                    Err(e) => {
                        findings.push(format!(
                            "record {} index block {} entry at {:#x}: {e}",
                            dir_number,
                            vcn,
                            entry.offset
                        ));
                        continue;
                    }
                };
                check_order(
                    upcase,
                    &mut prev_key,
                    &de.fname,
                    dir_number,
                    entry.offset,
                    findings,
                );
                names.push(de);
            }
        }
    } else if let Some(_alloc) = &alloc_attr {
        findings.push(format!(
            "record {} has $INDEX_ALLOCATION but $I30 is marked small",
            dir_number
        ));
    }

    names
}

fn check_order(
    upcase: &UpCase,
    prev_key: &mut Option<FileNameAttr>,
    fname: &FileNameAttr,
    dir: u64,
    entry_offset: usize,
    findings: &mut Vec<String>,
) {
    if let Some(prev) = &prev_key
        && upcase.collate_file_names(prev, fname) == Ordering::Greater
    {
        findings.push(format!(
            "record {} index ordering violation at offset {:#x}: {:?} > {:?}",
            dir, entry_offset, prev.name, fname.name
        ));
    }
    *prev_key = Some(fname.clone());
}

/// Apply the USA transformation for writing a block to disk: save each
/// sector's last two (current, i.e. real data) bytes into the USA and write
/// the USN over them. Inverse of `mst::apply_usa_fixups`. Uses the block's
/// own USA header (usa_ofs/usa_count at +4/+6) and existing USN.
pub fn apply_usa_transform(block: &mut [u8], sector_size: u16) -> Result<()> {
    let sector_size = usize::from(sector_size);
    if sector_size == 0 || block.len() < 8 {
        return Err(NtfsError::Parse("invalid USA header for transform".into()));
    }
    let usa_ofs = u16::from_le_bytes(block[4..6].try_into().unwrap()) as usize;
    let usa_count = u16::from_le_bytes(block[6..8].try_into().unwrap()) as usize;
    if usa_count < 1
        || !block.len().is_multiple_of(sector_size)
        // Each fixup saves one sector tail: count must match the sectors.
        || usa_count > block.len() / sector_size + 1
        || usa_ofs + 2 * usa_count > block.len()
    {
        return Err(NtfsError::Parse("invalid USA header for transform".into()));
    }
    let usn = u16::from_le_bytes(block[usa_ofs..usa_ofs + 2].try_into().unwrap());
    for i in 0..(usa_count - 1) {
        let tail = i * sector_size + sector_size - 2;
        let saved = u16::from_le_bytes(block[tail..tail + 2].try_into().unwrap());
        block[usa_ofs + 2 * (i + 1)..usa_ofs + 2 * (i + 1) + 2].copy_from_slice(&saved.to_le_bytes());
        block[tail..tail + 2].copy_from_slice(&usn.to_le_bytes());
    }
    Ok(())
}

/// Insert an entry into an INDX block's entries region (fixup-applied view).
/// `insert_at` is the block-relative byte offset where the entry belongs;
/// bytes shift right and index_length is updated. Returns the new end offset.
pub fn insert_entry_in_block_view(block: &mut [u8], insert_at: usize, entry: &[u8]) -> Result<usize> {
    if block.len() < 36 {
        return Err(NtfsError::Parse("index block too small".into()));
    }
    let entries_offset = u32::from_le_bytes(block[24..28].try_into().unwrap()) as usize + 24;
    let index_length = u32::from_le_bytes(block[28..32].try_into().unwrap()) as usize;
    let allocated = u32::from_le_bytes(block[32..36].try_into().unwrap()) as usize;
    let end = 24 + index_length;
    if end > block.len() || 24 + allocated > block.len() {
        return Err(NtfsError::Parse("index header fields exceed block".into()));
    }
    if insert_at < entries_offset || insert_at > end {
        return Err(NtfsError::Parse("insert position outside entries region".into()));
    }
    if index_length + entry.len() > allocated {
        return Err(NtfsError::Parse("index block has no room for entry".into()));
    }
    // Shift the tail right.
    block.copy_within(insert_at..end, insert_at + entry.len());
    block[insert_at..insert_at + entry.len()].copy_from_slice(entry);
    let new_index_length = index_length + entry.len();
    block[28..32].copy_from_slice(&(new_index_length as u32).to_le_bytes());
    Ok(24 + new_index_length)
}

/// Remove an entry from an INDX block's entries region (fixup-applied view):
/// bytes shift left, index_length shrinks. The removed bytes are lost from
/// the tail (caller re-serializes with USA transform).
pub fn remove_entry_in_block_view(block: &mut [u8], at: usize, len: usize) -> Result<()> {
    if block.len() < 32 {
        return Err(NtfsError::Parse("index block too small".into()));
    }
    let index_length = u32::from_le_bytes(block[28..32].try_into().unwrap()) as usize;
    let end = 24 + index_length;
    if end > block.len() {
        return Err(NtfsError::Parse("index header fields exceed block".into()));
    }
    // `at` must name a real entry start (at/after the INDEX_HEADER), which
    // also guarantees `len <= index_length` below.
    if at < 24 || at + len > end {
        return Err(NtfsError::Parse("entry to remove outside entries region".into()));
    }
    block.copy_within(at + len..end, at);
    let new_index_length = index_length - len;
    block[28..32].copy_from_slice(&(new_index_length as u32).to_le_bytes());
    Ok(())
}

/// One entry to place in an INDX block: leaf entries omit `child_vcn`;
/// internal (NODE) entries carry the child VCN in the last 8 bytes.
#[derive(Debug, Clone)]
pub struct IndexEntrySpec {
    pub mft_ref: u64,
    pub key: Vec<u8>,
    pub child_vcn: Option<u64>,
}

impl IndexEntrySpec {
    pub fn leaf(mft_ref: u64, key: Vec<u8>) -> Self {
        Self {
            mft_ref,
            key,
            child_vcn: None,
        }
    }
    #[allow(dead_code)] // used by unit tests and callers building NODE specs
    pub fn node(mft_ref: u64, key: Vec<u8>, child_vcn: u64) -> Self {
        Self {
            mft_ref,
            key,
            child_vcn: Some(child_vcn),
        }
    }
    fn encoded_len(&self) -> usize {
        let key_part = 16 + self.key.len();
        let with_child = if self.child_vcn.is_some() {
            key_part + 8
        } else {
            key_part
        };
        (with_child + 7) & !7
    }
}

/// Build a complete INDX leaf block (Phase C: lost-block reconstruction).
/// `entries` are (mft_ref, key_bytes) pairs, MUST already be sorted by
/// COLLATION_FILE_NAME order. USA fixups are applied last so the block
/// reads back cleanly. Layout mirrors libntfs-3g: INDX header at 0,
/// USA at 0x28, INDEX_HEADER at 0x18, entries 8-byte aligned after the USA.
pub fn build_leaf_indx_block(
    vcn: u64,
    block_size: usize,
    sector_size: u16,
    entries: &[(u64, Vec<u8>)],
    usn: u16,
) -> Result<Vec<u8>> {
    let specs: Vec<IndexEntrySpec> = entries
        .iter()
        .map(|(r, k)| IndexEntrySpec::leaf(*r, k.clone()))
        .collect();
    build_indx_block(vcn, block_size, sector_size, &specs, None, usn)
}

/// Build an INDX block (leaf or internal). When `end_child_vcn` is `Some`,
/// the block is marked as a NODE (`IH` flags bit 0) and the end marker
/// carries that child VCN (rightmost subtree).
pub fn build_indx_block(
    vcn: u64,
    block_size: usize,
    sector_size: u16,
    entries: &[IndexEntrySpec],
    end_child_vcn: Option<u64>,
    usn: u16,
) -> Result<Vec<u8>> {
    let sector_size = usize::from(sector_size);
    if block_size < 0x40 || !block_size.is_power_of_two() || !block_size.is_multiple_of(sector_size)
    {
        return Err(NtfsError::Parse(format!("invalid index block size {block_size}")));
    }
    let is_node = end_child_vcn.is_some() || entries.iter().any(|e| e.child_vcn.is_some());
    let usa_count = block_size / sector_size + 1;
    let usa_ofs = 0x28usize;
    let mut first_entry = usa_ofs + 2 * usa_count;
    first_entry = (first_entry + 7) & !7;
    let hdr_len = 0x18usize;

    let mut block = vec![0u8; block_size];
    block[0..4].copy_from_slice(b"INDX");
    block[4..6].copy_from_slice(&(usa_ofs as u16).to_le_bytes());
    block[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
    block[8..16].copy_from_slice(&0u64.to_le_bytes()); // lsn (fresh)
    block[16..24].copy_from_slice(&vcn.to_le_bytes()); // index_block_vcn
    // INDEX_HEADER
    let entries_rel = (first_entry - hdr_len) as u32;
    block[0x18..0x1C].copy_from_slice(&entries_rel.to_le_bytes());
    block[0x20..0x24].copy_from_slice(&((block_size - hdr_len) as u32).to_le_bytes());
    let ih_flags: u32 = if is_node { IH_LARGE } else { 0 }; // bit0 = has children (node)
    // INDEX_HEADER flags: bit 0 = LARGE/node (children present). Reuse IH_LARGE.
    block[0x24..0x28].copy_from_slice(&ih_flags.to_le_bytes());

    let mut pos = first_entry;
    for ent in entries {
        if ent.key.len() > 0xFFFF || ent.key.len() > block_size - 0x40 {
            return Err(NtfsError::Parse("index entry key too large".into()));
        }
        let entry_len = ent.encoded_len();
        if pos + entry_len + 0x10 > block_size {
            return Err(NtfsError::Parse(format!(
                "reconstructed index overflows block (need {entry_len} more bytes at {pos})"
            )));
        }
        block[pos..pos + 8].copy_from_slice(&ent.mft_ref.to_le_bytes());
        block[pos + 8..pos + 10].copy_from_slice(&(entry_len as u16).to_le_bytes());
        block[pos + 10..pos + 12].copy_from_slice(&(ent.key.len() as u16).to_le_bytes());
        let mut flags: u16 = 0;
        if ent.child_vcn.is_some() {
            flags |= IE_NODE;
        }
        block[pos + 12..pos + 14].copy_from_slice(&flags.to_le_bytes());
        block[pos + 16..pos + 16 + ent.key.len()].copy_from_slice(&ent.key);
        if let Some(child) = ent.child_vcn {
            let vcn_at = pos + entry_len - 8;
            block[vcn_at..vcn_at + 8].copy_from_slice(&child.to_le_bytes());
        }
        pos += entry_len;
    }
    // End marker (optionally with child VCN for node blocks).
    let end_len = if end_child_vcn.is_some() { 0x18usize } else { 0x10 };
    if pos + end_len > block_size {
        return Err(NtfsError::Parse("end marker overflows index block".into()));
    }
    block[pos..pos + 8].copy_from_slice(&0u64.to_le_bytes());
    block[pos + 8..pos + 10].copy_from_slice(&(end_len as u16).to_le_bytes());
    let mut end_flags = IE_END;
    if end_child_vcn.is_some() {
        end_flags |= IE_NODE;
    }
    block[pos + 12..pos + 14].copy_from_slice(&end_flags.to_le_bytes());
    if let Some(child) = end_child_vcn {
        block[pos + end_len - 8..pos + end_len].copy_from_slice(&child.to_le_bytes());
    }
    pos += end_len;

    // index_length: everything from INDEX_HEADER to end of entries
    block[0x1C..0x20].copy_from_slice(&((pos - hdr_len) as u32).to_le_bytes());

    // Apply USA: entry 0 = USN, entry i+1 = saved tail bytes of sector i;
    // then write the USN over each sector's last two bytes.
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

/// One leaf entry as owned bytes (mft_ref + key), excluding end markers.
#[derive(Debug, Clone)]
#[allow(dead_code)] // retained for leaf-only callers / unit tests
pub struct OwnedLeafEntry {
    pub mft_ref: u64,
    pub key: Vec<u8>,
    pub raw: Vec<u8>,
}

/// Owned index entry including optional child VCN (for internal nodes).
#[derive(Debug, Clone)]
pub struct OwnedIndexEntry {
    pub mft_ref: u64,
    pub key: Vec<u8>,
    pub child_vcn: Option<u64>,
    #[allow(dead_code)]
    pub raw: Vec<u8>,
}

/// Parse non-end entries from a fixup-applied leaf view.
#[allow(dead_code)] // leaf-only helper; splits use collect_index_entries_with_end_child
pub fn collect_leaf_entries(view: &[u8]) -> Result<Vec<OwnedLeafEntry>> {
    Ok(collect_index_entries(view)?
        .into_iter()
        .map(|e| OwnedLeafEntry {
            mft_ref: e.mft_ref,
            key: e.key,
            raw: e.raw,
        })
        .collect())
}

/// Parse non-end entries (leaf or node) from a fixup-applied INDX view.
/// Also returns the end-marker child VCN when the block is a node.
#[allow(dead_code)]
pub fn collect_index_entries(view: &[u8]) -> Result<Vec<OwnedIndexEntry>> {
    let (entries, _) = collect_index_entries_with_end_child(view)?;
    Ok(entries)
}

/// Like [`collect_index_entries`], but also returns the end-marker child VCN
/// (rightmost subtree) when present.
pub fn collect_index_entries_with_end_child(
    view: &[u8],
) -> Result<(Vec<OwnedIndexEntry>, Option<u64>)> {
    if view.len() < 32 {
        return Err(NtfsError::Parse("index block too small".into()));
    }
    let entries_offset = u32::from_le_bytes(view[24..28].try_into().unwrap()) as usize + 24;
    let index_length = u32::from_le_bytes(view[28..32].try_into().unwrap()) as usize;
    // The header's index_length is corrupt data: clamp to the actual view.
    let end = (24 + index_length).min(view.len());
    let mut out = Vec::new();
    let mut end_child = None;
    let mut pos = entries_offset;
    while pos + 16 <= end {
        let len = u16::from_le_bytes(view[pos + 8..pos + 10].try_into().unwrap()) as usize;
        if len < 16 || pos + len > view.len() {
            return Err(NtfsError::Parse("malformed index entry during split".into()));
        }
        let flags = u16::from_le_bytes(view[pos + 12..pos + 14].try_into().unwrap());
        if flags & IE_END != 0 {
            if flags & IE_NODE != 0 && len >= 8 {
                end_child = Some(u64::from_le_bytes(
                    view[pos + len - 8..pos + len].try_into().unwrap(),
                ));
            }
            break;
        }
        let key_len = u16::from_le_bytes(view[pos + 10..pos + 12].try_into().unwrap()) as usize;
        if 16 + key_len > len {
            // key_length must stay inside the entry (and thus the block).
            return Err(NtfsError::Parse("malformed index entry during split".into()));
        }
        let mft_ref = u64::from_le_bytes(view[pos..pos + 8].try_into().unwrap());
        let key = view[pos + 16..pos + 16 + key_len].to_vec();
        let child_vcn = if flags & IE_NODE != 0 && len >= 8 {
            Some(u64::from_le_bytes(
                view[pos + len - 8..pos + len].try_into().unwrap(),
            ))
        } else {
            None
        };
        out.push(OwnedIndexEntry {
            mft_ref,
            key,
            child_vcn,
            raw: view[pos..pos + len].to_vec(),
        });
        pos += len;
    }
    Ok((out, end_child))
}

/// Encode a NODE entry for promotion into a parent: same key/mft_ref, child =
/// `right_vcn`.
pub fn build_median_node_entry(mft_ref: u64, key: &[u8], right_vcn: u64) -> Vec<u8> {
    let entry_len = (16 + key.len() + 8 + 7) & !7;
    let mut med = vec![0u8; entry_len];
    med[0..8].copy_from_slice(&mft_ref.to_le_bytes());
    med[8..10].copy_from_slice(&(entry_len as u16).to_le_bytes());
    med[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
    med[12..14].copy_from_slice(&IE_NODE.to_le_bytes());
    med[16..16 + key.len()].copy_from_slice(key);
    let vcn_at = entry_len - 8;
    med[vcn_at..vcn_at + 8].copy_from_slice(&right_vcn.to_le_bytes());
    med
}

/// Split a leaf: keep entries[0..median) in `left_view` (cut in place), return
/// the median entry (to promote, with NODE + child_vcn = `right_vcn`), and the
/// right-side entries (median+1..). Requires at least 3 entries.
#[allow(dead_code)] // convenience wrapper over split_index_block
#[allow(clippy::type_complexity)]
pub fn split_leaf_entries(
    left_view: &mut [u8],
    right_vcn: u64,
) -> Result<(Vec<u8> /*median_node_entry*/, Vec<(u64, Vec<u8>)> /*right*/)> {
    let (median, right_specs, _end_child) = split_index_block(left_view, right_vcn)?;
    let right: Vec<(u64, Vec<u8>)> = right_specs
        .into_iter()
        .map(|e| (e.mft_ref, e.key))
        .collect();
    Ok((median, right))
}

/// Split an INDX block (leaf or internal node).
///
/// - Left keeps entries[0..mid); its end-marker child becomes the median's
///   *old* child VCN when splitting a node (the subtree that sorted before
///   the median key), or none for a leaf.
/// - Median is promoted with `child_vcn = right_vcn` (the new right block).
/// - Right keeps entries[mid+1..] plus the original end-marker child VCN.
///
/// Requires at least 3 non-end entries.
pub fn split_index_block(
    left_view: &mut [u8],
    right_vcn: u64,
) -> Result<(Vec<u8>, Vec<IndexEntrySpec>, Option<u64> /*right end_child*/)> {
    let (entries, end_child) = collect_index_entries_with_end_child(left_view)?;
    if entries.len() < 3 {
        return Err(NtfsError::Parse(
            "index block too small to split (need >= 3 entries)".into(),
        ));
    }
    let mid = entries.len() / 2;
    let median = &entries[mid];
    // When splitting a node, the median's own child becomes the left block's
    // end-marker child (keys < median stay left, including that subtree).
    let left_end_child = median.child_vcn;
    let right_specs: Vec<IndexEntrySpec> = entries[mid + 1..]
        .iter()
        .map(|e| IndexEntrySpec {
            mft_ref: e.mft_ref,
            key: e.key.clone(),
            child_vcn: e.child_vcn,
        })
        .collect();
    let med = build_median_node_entry(median.mft_ref, &median.key, right_vcn);

    // Rebuild left half in place: entries[0..mid] + end marker.
    let left_specs: Vec<IndexEntrySpec> = entries[..mid]
        .iter()
        .map(|e| IndexEntrySpec {
            mft_ref: e.mft_ref,
            key: e.key.clone(),
            child_vcn: e.child_vcn,
        })
        .collect();
    let entries_offset = u32::from_le_bytes(left_view[24..28].try_into().unwrap()) as usize + 24;
    let allocated = u32::from_le_bytes(left_view[32..36].try_into().unwrap()) as usize;
    let clear_to = (24 + allocated).min(left_view.len());
    for b in &mut left_view[entries_offset..clear_to] {
        *b = 0;
    }
    let is_node = left_end_child.is_some() || left_specs.iter().any(|e| e.child_vcn.is_some());
    let ih_flags: u32 = if is_node { IH_LARGE } else { 0 };
    left_view[0x24..0x28].copy_from_slice(&ih_flags.to_le_bytes());

    let mut pos = entries_offset;
    for ent in &left_specs {
        let entry_len = ent.encoded_len();
        if pos + entry_len + 0x18 > left_view.len() {
            return Err(NtfsError::Parse("left half overflows index block".into()));
        }
        left_view[pos..pos + 8].copy_from_slice(&ent.mft_ref.to_le_bytes());
        left_view[pos + 8..pos + 10].copy_from_slice(&(entry_len as u16).to_le_bytes());
        left_view[pos + 10..pos + 12].copy_from_slice(&(ent.key.len() as u16).to_le_bytes());
        let mut flags: u16 = 0;
        if ent.child_vcn.is_some() {
            flags |= IE_NODE;
        }
        left_view[pos + 12..pos + 14].copy_from_slice(&flags.to_le_bytes());
        left_view[pos + 16..pos + 16 + ent.key.len()].copy_from_slice(&ent.key);
        if let Some(child) = ent.child_vcn {
            left_view[pos + entry_len - 8..pos + entry_len]
                .copy_from_slice(&child.to_le_bytes());
        }
        pos += entry_len;
    }
    let end_len = if left_end_child.is_some() { 0x18usize } else { 0x10 };
    left_view[pos..pos + 8].fill(0);
    left_view[pos + 8..pos + 10].copy_from_slice(&(end_len as u16).to_le_bytes());
    let mut end_flags = IE_END;
    if left_end_child.is_some() {
        end_flags |= IE_NODE;
    }
    left_view[pos + 12..pos + 14].copy_from_slice(&end_flags.to_le_bytes());
    if let Some(child) = left_end_child {
        left_view[pos + end_len - 8..pos + end_len].copy_from_slice(&child.to_le_bytes());
    }
    pos += end_len;
    left_view[28..32].copy_from_slice(&((pos - 24) as u32).to_le_bytes());

    Ok((med, right_specs, end_child))
}

#[cfg(test)]
mod fuzz_regressions {
    use super::*;

    // Regression (fuzz): INDEX_HEADER index_length beyond the block used to
    // drive entry reads past the slice (range start out of range). With the
    // clamp it scans the real block; a short view must error.
    #[test]
    fn collect_handles_index_length_beyond_block() {
        let mut block = build_leaf_indx_block(0, 4096, 512, &[(1, vec![0u8; 8])], 1).unwrap();
        crate::mst::apply_usa_fixups(&mut block, 512, "t").unwrap();
        block[28..32].copy_from_slice(&0xFFFFu32.to_le_bytes()); // index_length
        // Clamped to the block: still terminates at the end marker.
        assert!(collect_index_entries_with_end_child(&block).is_ok());
        // Truncated view (header reads themselves) must not panic either.
        assert!(collect_index_entries_with_end_child(&block[..16]).is_err());
    }

    // Regression (fuzz): key_length larger than the entry used to slice past
    // the block. Must error instead.
    #[test]
    fn collect_rejects_key_len_beyond_entry() {
        let mut block = build_leaf_indx_block(0, 4096, 512, &[(1, vec![0u8; 8])], 1).unwrap();
        crate::mst::apply_usa_fixups(&mut block, 512, "t").unwrap();
        // Entry at first_entry: set key_length = 0xFFFF (way past entry len).
        let first = u32::from_le_bytes(block[24..28].try_into().unwrap()) as usize + 24;
        block[first + 10..first + 12].copy_from_slice(&0xFFFFu16.to_le_bytes());
        assert!(collect_index_entries_with_end_child(&block).is_err());
    }

    // Regression (fuzz): a USA header claiming more fixups than sectors (or a
    // block shorter than the header fields) used to panic in the transform.
    #[test]
    fn usa_transform_rejects_bad_header() {
        // usa_count 0xFFFF on a 2-sector block: tails would overflow.
        let mut block = vec![0u8; 1024];
        block[4..6].copy_from_slice(&0x28u16.to_le_bytes());
        block[6..8].copy_from_slice(&0xFFFFu16.to_le_bytes());
        assert!(apply_usa_transform(&mut block, 512).is_err());
        // Short block: header reads themselves must not panic.
        let mut tiny = vec![0u8; 4];
        assert!(apply_usa_transform(&mut tiny, 512).is_err());
    }

    // Regression (fuzz): index_length / allocated fields pointing past the
    // block used to panic in insert/remove helpers.
    #[test]
    fn insert_remove_reject_header_past_block() {
        let mut block = vec![0u8; 64];
        block[24..28].copy_from_slice(&0xFFFFu32.to_le_bytes()); // entries_offset
        block[28..32].copy_from_slice(&0xFFFFu32.to_le_bytes()); // index_length
        block[32..36].copy_from_slice(&0xFFFFu32.to_le_bytes()); // allocated
        let entry = [0u8; 16];
        assert!(insert_entry_in_block_view(&mut block, 0, &entry).is_err());
        assert!(remove_entry_in_block_view(&mut block, 0, 8).is_err());
        // Tiny block: header field reads must not panic.
        let mut tiny = vec![0u8; 8];
        assert!(insert_entry_in_block_view(&mut tiny, 0, &entry).is_err());
        assert!(remove_entry_in_block_view(&mut tiny, 0, 8).is_err());
    }

    // Regression (fuzz): removing at offset 0 with a length spanning the
    // header used to underflow `index_length - len`.
    #[test]
    fn remove_rejects_span_into_header() {
        let mut block = vec![0u8; 512];
        block[24..28].copy_from_slice(&16u32.to_le_bytes()); // entries_offset
        block[28..32].copy_from_slice(&64u32.to_le_bytes()); // index_length
        // at = 0, len = 88 (= 24 + index_length): passes the old bound but
        // underflows. Must error.
        assert!(remove_entry_in_block_view(&mut block, 0, 88).is_err());
        // A legal removal still works.
        assert!(remove_entry_in_block_view(&mut block, 40, 16).is_ok());
    }

    // Regression (fuzz): IndexBlockView getters on a short (corrupt) block
    // used to panic; they must degrade to 0 instead.
    #[test]
    fn index_block_view_short_buffer_is_safe() {
        let view = IndexBlockView::new(&[0u8; 10], 0);
        assert_eq!(view.block_vcn(), 0);
        assert_eq!(view.entries_offset(), 24);
        assert_eq!(view.index_length(), 24);
        assert_eq!(view.entries().count(), 0);
    }
}

#[cfg(test)]
mod split_tests {
    use super::*;

    fn fname_key(ch: u8) -> Vec<u8> {
        let mut k = vec![0u8; 0x44];
        k[0x40] = 1;
        k[0x42] = ch;
        k[0x43] = 0;
        k
    }

    #[test]
    fn split_needs_three_entries() {
        let mut block = build_leaf_indx_block(
            0,
            4096,
            512,
            &[
                (1, vec![0u8; 0x42]),
                (2, vec![1u8; 0x42]),
            ],
            1,
        )
        .unwrap();
        crate::mst::apply_usa_fixups(&mut block, 512, "test").unwrap();
        let err = split_leaf_entries(&mut block, 1).unwrap_err();
        assert!(err.to_string().contains("too small"));
    }

    #[test]
    fn split_three_entries_ok() {
        let keys: Vec<(u64, Vec<u8>)> = (0..3u64)
            .map(|i| (10 + i, fname_key(b'a' + i as u8)))
            .collect();
        let mut block = build_leaf_indx_block(0, 4096, 512, &keys, 1).unwrap();
        crate::mst::apply_usa_fixups(&mut block, 512, "test").unwrap();
        let (med, right) = split_leaf_entries(&mut block, 7).unwrap();
        assert_eq!(right.len(), 1);
        assert!(med.len() >= 24);
        let flags = u16::from_le_bytes(med[12..14].try_into().unwrap());
        assert_eq!(flags & IE_NODE, IE_NODE);
        let child = u64::from_le_bytes(med[med.len() - 8..].try_into().unwrap());
        assert_eq!(child, 7);
        assert_eq!(collect_leaf_entries(&block).unwrap().len(), 1);
    }

    #[test]
    fn split_internal_node_routes_children() {
        // Three NODE entries with children 10/20/30; end-marker child = 40.
        let specs = vec![
            IndexEntrySpec::node(1, fname_key(b'a'), 10),
            IndexEntrySpec::node(2, fname_key(b'b'), 20),
            IndexEntrySpec::node(3, fname_key(b'c'), 30),
        ];
        let mut block = build_indx_block(5, 4096, 512, &specs, Some(40), 1).unwrap();
        crate::mst::apply_usa_fixups(&mut block, 512, "node").unwrap();
        let (med, right, right_end) = split_index_block(&mut block, 99).unwrap();
        // Median is 'b'; promoted with child = new right VCN 99.
        let med_child = u64::from_le_bytes(med[med.len() - 8..].try_into().unwrap());
        assert_eq!(med_child, 99);
        // Left keeps 'a'; end-child becomes median's old child (20).
        let (left_ents, left_end) = collect_index_entries_with_end_child(&block).unwrap();
        assert_eq!(left_ents.len(), 1);
        assert_eq!(left_ents[0].child_vcn, Some(10));
        assert_eq!(left_end, Some(20));
        // Right keeps 'c' + original end child 40.
        assert_eq!(right.len(), 1);
        assert_eq!(right[0].child_vcn, Some(30));
        assert_eq!(right_end, Some(40));
    }

    #[test]
    fn build_node_block_roundtrip() {
        let specs = vec![IndexEntrySpec::node(9, fname_key(b'x'), 3)];
        let mut block = build_indx_block(1, 4096, 512, &specs, Some(7), 2).unwrap();
        crate::mst::apply_usa_fixups(&mut block, 512, "rt").unwrap();
        let flags = u32::from_le_bytes(block[0x24..0x28].try_into().unwrap());
        assert_eq!(flags & IH_LARGE, IH_LARGE);
        let (ents, end) = collect_index_entries_with_end_child(&block).unwrap();
        assert_eq!(ents.len(), 1);
        assert_eq!(ents[0].child_vcn, Some(3));
        assert_eq!(end, Some(7));
    }
}
