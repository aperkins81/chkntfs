//! Dependency-free mutation smoke-fuzz harness for chkntfs's binary parsers.
//!
//! Runs under plain stable `cargo test` so every developer and CI runner
//! exercises the parsers against malformed input with zero extra tooling.
//! Each entry point gets `ITERS` deterministic mutations (xorshift64* RNG,
//! fixed seeds — a panic is always reproducible) applied to a corpus of
//! structurally valid inputs synthesized in code (plus read-only slices of
//! the base fixture image when available). Every test asserts "no panic":
//! parse results may be errors, never aborts.
//!
//! Coverage-guided fuzzing with libFuzzer lives in `fuzz/` (cargo-fuzz,
//! nightly); this file is the always-on safety net beneath it.

use chkntfs::attrlist;
use chkntfs::boot::BootSector;
use chkntfs::compress;
use chkntfs::filename::FileNameAttr;
use chkntfs::index;
use chkntfs::logfile;
use chkntfs::mft::MftRecord;
use chkntfs::mst;
use chkntfs::runlist::{self, Run};
use chkntfs::sds;

/// Iterations per parser entry point. ~10k keeps the whole suite well under
/// a minute in debug builds while still exploring thousands of mutations.
/// Override with `CHKNTFS_FUZZ_ITERS=<n>` for longer soak runs.
const ITERS: usize = 10_000;

fn iters() -> usize {
    std::env::var("CHKNTFS_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(ITERS)
}

// ---------------------------------------------------------------------------
// Deterministic RNG (xorshift64*), implemented here to avoid new deps.
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1) // xorshift state must be nonzero
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
    /// Uniform-ish value in `0..n` (n > 0).
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// Apply one random mutation to `buf` (in place): bit flip, byte overwrite,
/// insert, delete, chunk copy, truncate, extend, or block fill.
fn mutate(rng: &mut Rng, buf: &mut Vec<u8>) {
    if buf.is_empty() {
        let n = rng.below(8) + 1;
        for _ in 0..n {
            buf.push(rng.byte());
        }
        return;
    }
    match rng.below(8) {
        0 => {
            let i = rng.below(buf.len());
            buf[i] ^= 1 << (rng.next_u64() % 8);
        }
        1 => {
            let i = rng.below(buf.len());
            buf[i] = rng.byte();
        }
        2 => {
            let i = rng.below(buf.len());
            buf.insert(i, rng.byte());
        }
        3 => {
            let i = rng.below(buf.len());
            buf.remove(i);
        }
        4 => {
            // Copy a chunk from one position to another.
            let n = rng.below(buf.len().min(64)) + 1;
            let at = rng.below(buf.len() - n + 1);
            let src = rng.below(buf.len() - n + 1);
            buf.copy_within(src..src + n, at);
        }
        5 => {
            buf.truncate(rng.below(buf.len() + 1));
        }
        6 => {
            let extra = rng.below(16);
            for _ in 0..extra {
                buf.push(rng.byte());
            }
        }
        _ => {
            // Fill a small block with one random byte.
            let n = rng.below(buf.len().min(32)) + 1;
            let at = rng.below(buf.len() - n + 1);
            let b = rng.byte();
            buf[at..at + n].fill(b);
        }
    }
}

/// Zero-pad `buf` up to the next multiple of `m` (at least `m` bytes), so
/// size-aligned parsers (MFT records, INDX blocks, RSTR pages) reach their
/// fixup code instead of failing the size check on nearly every mutation.
fn pad_to_multiple(buf: &mut Vec<u8>, m: usize) {
    while !buf.len().is_multiple_of(m) || buf.is_empty() {
        buf.push(0);
    }
}

/// One fuzz loop: pick a seed, mutate it (occasionally twice), run `f`.
/// The callback receives the RNG so it can drive derived parsing (random
/// offsets, secondary entry points) without aliasing borrows.
fn fuzz_one<F: FnMut(&mut Rng, &[u8])>(rng: &mut Rng, corpus: &[Vec<u8>], mut f: F) {
    for _ in 0..iters() {
        let mut buf = corpus[(rng.next_u64() as usize) % corpus.len()].clone();
        mutate(rng, &mut buf);
        if rng.next_u64().is_multiple_of(4) {
            mutate(rng, &mut buf); // second-generation mutation
        }
        f(rng, &buf);
    }
}

// ---------------------------------------------------------------------------
// Corpus synthesis: structurally valid inputs built with the crate's own
// encoders (so the corpus tracks the on-disk format definitions).
// ---------------------------------------------------------------------------

fn valid_boot() -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    b[3..11].copy_from_slice(b"NTFS    ");
    b[11..13].copy_from_slice(&512u16.to_le_bytes());
    b[13] = 8; // sectors per cluster
    b[40..48].copy_from_slice(&62500u64.to_le_bytes()); // total sectors
    b[48..56].copy_from_slice(&4u64.to_le_bytes()); // $MFT LCN
    b[56..64].copy_from_slice(&12500u64.to_le_bytes()); // $MFTMirr LCN
    b[64] = 0xF6; // 2^10 MFT records
    b[69] = 1; // 1 cluster index records
    b[72..80].copy_from_slice(&0x1234_5678u64.to_le_bytes()); // serial
    b[510..512].copy_from_slice(&0xAA55u16.to_le_bytes());
    b
}

/// 512-byte FILE record: USA, one resident $DATA attribute, one non-resident
/// $DATA with a small runlist, end marker.
fn valid_mft_record() -> Vec<u8> {
    let mut r = vec![0u8; 512];
    r[0..4].copy_from_slice(b"FILE");
    r[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa_ofs
    r[6..8].copy_from_slice(&2u16.to_le_bytes()); // usa_count
    r[20..22].copy_from_slice(&56u16.to_le_bytes()); // first attr
    r[22..24].copy_from_slice(&0x0001u16.to_le_bytes()); // in use
    r[24..28].copy_from_slice(&420u32.to_le_bytes()); // used size
    r[28..32].copy_from_slice(&512u32.to_le_bytes()); // alloc size
    r[48..50].copy_from_slice(&0x1234u16.to_le_bytes()); // USN
    r[50..52].copy_from_slice(&0xBEEFu16.to_le_bytes()); // fixup for sector 0
    r[510..512].copy_from_slice(&0x1234u16.to_le_bytes()); // sector tail = USN

    // Resident $DATA at 56: header 24 + name "" + content 4 bytes.
    let a = 56usize;
    r[a..a + 4].copy_from_slice(&0x80u32.to_le_bytes()); // $DATA
    r[a + 4..a + 8].copy_from_slice(&0x20u32.to_le_bytes()); // len 32
    r[a + 8] = 0; // resident
    r[a + 9] = 0; // name len 0
    r[a + 10..a + 12].copy_from_slice(&0x18u16.to_le_bytes()); // name ofs
    r[a + 14..a + 16].copy_from_slice(&0u16.to_le_bytes()); // id
    r[a + 16..a + 20].copy_from_slice(&4u32.to_le_bytes()); // content len
    r[a + 20..a + 22].copy_from_slice(&0x18u16.to_le_bytes()); // content ofs
    r[a + 24..a + 28].copy_from_slice(&[1, 2, 3, 4]);

    // Non-resident $DATA at 88: 0x40-byte header + 1-run runlist.
    let b = a + 0x20;
    r[b..b + 4].copy_from_slice(&0x80u32.to_le_bytes());
    r[b + 4..b + 8].copy_from_slice(&0x48u32.to_le_bytes()); // len 0x48
    r[b + 8] = 1; // non-resident
    r[b + 32..b + 34].copy_from_slice(&0x40u16.to_le_bytes()); // runlist ofs
    r[b + 34..b + 36].copy_from_slice(&0u16.to_le_bytes()); // compression unit
    r[b + 40..b + 48].copy_from_slice(&4096u64.to_le_bytes()); // allocated
    r[b + 48..b + 56].copy_from_slice(&4096u64.to_le_bytes()); // size
    r[b + 56..b + 64].copy_from_slice(&4096u64.to_le_bytes()); // initialized
    // runlist at b+0x40: len 1 @ lcn 0x40, terminator.
    r[b + 0x40] = 0x11;
    r[b + 0x41] = 8; // length 8 clusters
    r[b + 0x42] = 0x40; // offset 0x40
    r[b + 0x43] = 0x00; // terminator

    // End marker after the non-resident attribute.
    let e = b + 0x48;
    r[e..e + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    r
}

/// A valid $FILE_NAME key blob (as used for $I30 index entry keys).
fn valid_filename_key() -> Vec<u8> {
    // Fixed 0x42-byte header + name_length * 2 bytes of UTF-16 name.
    let mut k = vec![0u8; 0x42 + 8];
    k[0..8].copy_from_slice(&5u64.to_le_bytes()); // parent ref
    k[0x28..0x30].copy_from_slice(&0x1000u64.to_le_bytes()); // alloc size
    k[0x30..0x38].copy_from_slice(&0x800u64.to_le_bytes()); // data size
    k[0x38..0x3C].copy_from_slice(&0x20u32.to_le_bytes()); // attributes
    k[0x40] = 4; // name length (chars)
    k[0x41] = 1; // windows namespace
    for (i, u) in [0x0066u16, 0x0069, 0x0078, 0x0021].into_iter().enumerate() {
        k[0x42 + i * 2..0x44 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    k
}

/// On-disk (USA-transformed) 4096-byte INDX leaf block with FILE_NAME keys.
fn valid_indx_disk() -> Vec<u8> {
    let key = valid_filename_key();
    let entries = vec![
        (0x0001_0000_0000_0005u64, key.clone()),
        (0x0001_0000_0000_0006u64, key),
    ];
    index::build_leaf_indx_block(0, 4096, 512, &entries, 1).unwrap()
}

/// Resident $INDEX_ROOT content: header + INDEX_HEADER + one entry + end.
fn valid_index_root() -> Vec<u8> {
    let mut d = vec![0u8; 16];
    d[0..4].copy_from_slice(&0x30u32.to_le_bytes()); // indexes $FILE_NAME
    d[4..8].copy_from_slice(&1u32.to_le_bytes()); // collation rule
    d[8..12].copy_from_slice(&4096u32.to_le_bytes()); // block size
    d[12] = 1; // clusters per block
    // INDEX_HEADER at +16: entries_offset 16 (rel), index_length, allocated.
    d.extend_from_slice(&16u32.to_le_bytes()); // entries_offset (rel to +16)
    d.extend_from_slice(&0u32.to_le_bytes()); // index_length (patched below)
    d.extend_from_slice(&0x1000u32.to_le_bytes()); // allocated
    d.extend_from_slice(&0u16.to_le_bytes()); // flags: small index
    d.extend_from_slice(&0u16.to_le_bytes()); // reserved
    // Entry at +32: mft_ref, length, key_length, flags, key.
    let key = valid_filename_key();
    let entry_len = 16 + key.len();
    d.extend_from_slice(&0x0001_0000_0000_0005u64.to_le_bytes());
    d.extend_from_slice(&(entry_len as u16).to_le_bytes());
    d.extend_from_slice(&(key.len() as u16).to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes()); // flags
    d.extend_from_slice(&key);
    // End marker.
    d.extend_from_slice(&0u64.to_le_bytes());
    d.extend_from_slice(&16u16.to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes()); // IE_END
    // index_length = everything from +16 to the end.
    let il = (d.len() - 16) as u32;
    d[20..24].copy_from_slice(&il.to_le_bytes());
    d
}

fn valid_runlist() -> Vec<u8> {
    let runs = vec![
        Run { vcn: 0, lcn: Some(0x40), length: 8 },
        Run { vcn: 8, lcn: None, length: 2 },
        Run { vcn: 10, lcn: Some(0x80), length: 4 },
    ];
    runlist::encode(&runs).unwrap()
}

/// A small valid $SDS stream: one primary entry (sane descriptor) + padding.
fn valid_sds_stream() -> Vec<u8> {
    let mut desc = vec![0u8; 0x60];
    desc[0] = 1; // revision
    desc[2..4].copy_from_slice(&0x8000u16.to_le_bytes()); // self-relative
    desc[4..8].copy_from_slice(&0x14u32.to_le_bytes()); // owner ofs
    desc[8..12].copy_from_slice(&0x24u32.to_le_bytes()); // group ofs
    let len = sds::SDS_HEADER_LEN + desc.len();
    let mut stream = Vec::new();
    let hash = sds::security_hash(&desc);
    stream.extend_from_slice(&hash.to_le_bytes());
    stream.extend_from_slice(&0x100u32.to_le_bytes()); // security_id
    stream.extend_from_slice(&0u64.to_le_bytes()); // offset field == position
    stream.extend_from_slice(&(len as u32).to_le_bytes());
    stream.extend_from_slice(&desc);
    stream.resize(len.next_multiple_of(16), 0);
    stream
}

/// 4096-byte RSTR restart page (USA-protected, restart area v1.1, 1 client).
fn valid_rstr_page() -> Vec<u8> {
    let mut page = vec![0u8; 4096];
    page[0..4].copy_from_slice(b"RSTR");
    page[4..6].copy_from_slice(&0x30u16.to_le_bytes());
    page[6..8].copy_from_slice(&9u16.to_le_bytes()); // 8 sectors + USN
    page[16..20].copy_from_slice(&4096u32.to_le_bytes()); // system page
    page[20..24].copy_from_slice(&4096u32.to_le_bytes()); // log page
    page[24..26].copy_from_slice(&0x40u16.to_le_bytes()); // restart area ofs
    page[26..28].copy_from_slice(&1u16.to_le_bytes()); // minor
    page[28..30].copy_from_slice(&1u16.to_le_bytes()); // major
    page[0x48..0x4A].copy_from_slice(&1u16.to_le_bytes()); // 1 log client
    page[0x30..0x32].copy_from_slice(&7u16.to_le_bytes()); // USN
    for s in 0..8 {
        let tail = s * 512 + 510;
        page[tail..tail + 2].copy_from_slice(&7u16.to_le_bytes());
    }
    page
}

fn valid_attrlist_blob() -> Vec<u8> {
    let entries = vec![
        attrlist::AttrListEntry {
            type_id: 0x10,
            name: String::new(),
            lowest_vcn: 0,
            mft_ref: 5,
            instance: 2,
        },
        attrlist::AttrListEntry {
            type_id: 0x80,
            name: "$I30".into(),
            lowest_vcn: 0,
            mft_ref: 42,
            instance: 7,
        },
    ];
    attrlist::encode_blob(&entries)
}

/// A valid compressed unit: two sub-blocks (literal symbols, then a phrase
/// token), terminated by an end marker.
fn valid_compressed_unit() -> Vec<u8> {
    let mut src = Vec::new();
    // Sub-block 1: tag 0x00 = 8 literal symbols.
    let total1 = 2 + 1 + 8;
    let h1 = ((total1 - 3) as u16) | compress::SB_IS_COMPRESSED;
    src.extend_from_slice(&h1.to_le_bytes());
    src.push(0x00);
    src.extend_from_slice(b"12345678");
    // Sub-block 2: tag 0b100 = 2 symbols then a phrase (back=1, len=5).
    let total2 = 2 + 1 + 2 + 2;
    let h2 = ((total2 - 3) as u16) | compress::SB_IS_COMPRESSED;
    src.extend_from_slice(&h2.to_le_bytes());
    src.push(0b100);
    src.push(b'A');
    src.push(b'B');
    src.extend_from_slice(&2u16.to_le_bytes()); // back 1, len 5
    src.extend_from_slice(&0u16.to_le_bytes()); // end marker
    src
}

/// Read-only seeds from the base fixture image (main checkout): the boot
/// sector and the first MFT records. Returns nothing when absent (CI
/// without fixtures still gets full synthetic coverage).
fn fixture_seeds() -> Vec<Vec<u8>> {
    use std::fs::File;
    use std::io::Read;
    use std::io::Seek;
    use std::io::SeekFrom;
    let path = "/home/mudcrab/code/fixntfs/tests/fixtures/base.img";
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let mut boot_raw = vec![0u8; 512];
    if f.read_exact(&mut boot_raw).is_err() {
        return Vec::new();
    }
    let mut seeds = vec![boot_raw.clone()];
    if let Ok(boot) = BootSector::parse(boot_raw) {
        let off = boot.mft_lcn * boot.bytes_per_cluster();
        if f.seek(SeekFrom::Start(off)).is_ok() {
            let mut rec = vec![0u8; 1024];
            if f.read_exact(&mut rec).is_ok() {
                seeds.push(rec);
            }
        }
    }
    seeds
}

// ---------------------------------------------------------------------------
// Per-target fuzz tests. Each asserts only "does not panic".
// ---------------------------------------------------------------------------

#[test]
fn fuzz_boot_sector() {
    let mut rng = Rng::new(0xB00C_5EED_0000_0001);
    let mut corpus = vec![valid_boot()];
    corpus.extend(fixture_seeds().into_iter().take(1));
    fuzz_one(&mut rng, &corpus, |_rng, buf| {
        if let Ok(boot) = BootSector::parse(buf.to_vec()) {
            let _ = boot.bytes_per_cluster();
            let _ = boot.total_clusters();
            let _ = boot.mft_record_size();
            let _ = boot.index_record_size();
            let _ = boot.backup_boot_offset();
            let _ = boot.oem();
        }
    });
}

#[test]
fn fuzz_mst_fixups() {
    let mut rng = Rng::new(0x0507_0000_0000_0002);
    let corpus = vec![valid_mft_record(), valid_indx_disk(), valid_rstr_page()];
    fuzz_one(&mut rng, &corpus, |rng, buf| {
        let sector = [512u16, 1024, 4096][rng.below(3)];
        let mut b = buf.to_vec();
        pad_to_multiple(&mut b, usize::from(sector));
        let _ = mst::apply_usa_fixups(&mut b, sector, "fuzz");
    });
}

#[test]
fn fuzz_runlist() {
    let mut rng = Rng::new(0x0BAD_CAFE_0000_0003);
    let corpus = vec![valid_runlist()];
    fuzz_one(&mut rng, &corpus, |rng, buf| {
        if let Ok(runs) = runlist::decode(buf) {
            let _ = runlist::total_vcn_length(&runs);
            let _ = runlist::vcn_to_lcn(&runs, rng.next_u64());
            if let Ok(enc) = runlist::encode(&runs) {
                let _ = runlist::decode(&enc); // round-trip must also be safe
            }
        }
    });
}

#[test]
fn fuzz_mft_record_and_attributes() {
    let mut rng = Rng::new(0x0F11_0000_0000_0004);
    let mut corpus = vec![valid_mft_record()];
    corpus.extend(fixture_seeds().into_iter().skip(1));
    fuzz_one(&mut rng, &corpus, |_rng, buf| {
        let mut b = buf.to_vec();
        pad_to_multiple(&mut b, 512);
        if let Ok(rec) = MftRecord::parse(b, 512, 0) {
            let _ = rec.flags();
            let _ = rec.is_in_use();
            let _ = rec.is_directory();
            let _ = rec.used_size();
            let _ = rec.allocated_size();
            let _ = rec.base_record_ref();
            let _ = rec.base_record_number();
            let _ = rec.sequence_number();
            let _ = rec.first_attr_offset();
            for attr in rec.attributes() {
                match attr {
                    Ok(a) => {
                        let _ = a.type_name();
                        let _ = a.is_compressed();
                        let _ = a.is_encrypted();
                        let _ = a.is_sparse();
                        let _ = rec.resident_data(&a);
                    }
                    Err(_) => break,
                }
            }
            let _ = rec.find_attr(0x80);
            let _ = rec.find_attrs(0x30);
        }
    });
}

#[test]
fn fuzz_index_root_and_entries() {
    let mut rng = Rng::new(0x0009_0000_0000_0005);
    let corpus = vec![valid_index_root(), valid_filename_key()];
    fuzz_one(&mut rng, &corpus, |rng, buf| {
        if let Ok(root) = index::IndexRoot::parse(buf) {
            let _ = root.entries_offset();
            let _ = root.index_length();
            let _ = root.flags();
            for entry in root.entries() {
                match entry {
                    Ok(e) => {
                        let _ = e.mft_ref();
                        let _ = e.record_number();
                        let _ = e.sequence();
                        let _ = e.length();
                        let _ = e.key_length();
                        let _ = e.key_bytes();
                        let _ = e.file_name();
                        let _ = e.child_vcn();
                        let _ = e.is_end();
                        let _ = e.has_child();
                    }
                    Err(_) => break,
                }
            }
        }
        // Raw entry iteration with arbitrary header parameters.
        let off = rng.below(buf.len() + 1);
        let len = rng.below(buf.len() + 1);
        for entry in index::entries_in(buf, off, len, 0) {
            if entry.is_err() {
                break;
            }
        }
    });
}

#[test]
fn fuzz_indx_block() {
    let mut rng = Rng::new(0x0011_0000_0000_0006);
    let corpus = vec![valid_indx_disk(), valid_mft_record()];
    fuzz_one(&mut rng, &corpus, |rng, buf| {
        let mut b = buf.to_vec();
        pad_to_multiple(&mut b, 512);
        // Disk form -> fixups -> view parse.
        if mst::apply_usa_fixups(&mut b, 512, "fuzz").is_ok() {
            let view = index::IndexBlockView::new(&b, 0);
            let _ = view.block_vcn();
            let _ = view.entries_offset();
            let _ = view.index_length();
            for entry in view.entries() {
                match entry {
                    Ok(e) => {
                        let _ = e.file_name();
                        let _ = e.child_vcn();
                    }
                    Err(_) => break,
                }
            }
            let _ = index::collect_index_entries_with_end_child(&b);
        }
        // Mutator/repair helpers on already-fixup-applied views.
        let mut v = buf.to_vec();
        pad_to_multiple(&mut v, 512);
        let _ = index::apply_usa_transform(&mut v, 512);
        let insert_at = rng.below(v.len() + 1);
        let entry: Vec<u8> = (0..16 + 8 * rng.below(4)).map(|_| rng.byte()).collect();
        let _ = index::insert_entry_in_block_view(&mut v, insert_at, &entry);
        let at = rng.below(v.len() + 1);
        let len = rng.below(0x40);
        let _ = index::remove_entry_in_block_view(&mut v, at, len);
    });
}

#[test]
fn fuzz_sds_stream() {
    let mut rng = Rng::new(0x0050_0000_0000_0007);
    let corpus = vec![valid_sds_stream()];
    fuzz_one(&mut rng, &corpus, |rng, buf| {
        let scan = sds::scan_sds_stream(buf);
        for (off, entry) in &scan.entries {
            let _ = sds::descriptor_looks_sane(&entry.descriptor);
            let _ = entry.with_recomputed_hash();
            let _ = format!("{off}");
        }
        for p in &scan.problems {
            let _ = p.describe();
        }
        let _ = sds::parse_sii_entry(&buf[..buf.len().min(4)], &buf[..buf.len().min(20)]);
        let _ = sds::patch_quota_entry(buf, rng.next_u64());
        let _ = sds::security_hash(buf);
        let _ = sds::quota_bytes_used(&buf[..buf.len().min(4)], &buf[..buf.len().min(16)]);
        let _ = sds::quota_o_owner(buf, &buf[..buf.len().min(4)]);
    });
}

#[test]
fn fuzz_attrlist() {
    let mut rng = Rng::new(0x0A77_0000_0000_0008);
    let mut corpus = vec![valid_attrlist_blob(), valid_mft_record()];
    corpus.extend(fixture_seeds().into_iter().skip(1));
    fuzz_one(&mut rng, &corpus, |rng, buf| {
        let _ = attrlist::decode_entries(buf);
        let _ = attrlist::list_raw_attrs(buf);
        if buf.len() > 64 {
            let mut b = buf.to_vec();
            let off = rng.below(b.len() - 32);
            let content: Vec<u8> = (0..rng.below(16)).map(|_| rng.byte()).collect();
            let _ = attrlist::grow_resident_attr_content(&mut b, off, &content);
        }
    });
}

#[test]
fn fuzz_compress() {
    let mut rng = Rng::new(0x0C0A_0000_0000_0009);
    let corpus = vec![valid_compressed_unit()];
    fuzz_one(&mut rng, &corpus, |rng, buf| {
        let mut dest = vec![0u8; 2 * compress::NTFS_SB_SIZE];
        let _ = compress::decompress_unit(&mut dest, buf);
        let _ = compress::unit_size_bytes(4096, (rng.next_u64() % 24) as u16);
    });
}

#[test]
fn fuzz_filename() {
    let mut rng = Rng::new(0x0F1E_0000_0000_000A);
    let corpus = vec![valid_filename_key()];
    fuzz_one(&mut rng, &corpus, |_rng, buf| {
        if let Ok(fname) = FileNameAttr::parse(buf) {
            let _ = fname.is_dos_only();
            let _ = fname.name_units.len();
        }
    });
}

#[test]
fn fuzz_logfile_restart_page() {
    let mut rng = Rng::new(0x0105_0000_0000_000B);
    let corpus = vec![valid_rstr_page()];
    fuzz_one(&mut rng, &corpus, |_rng, buf| {
        let mut b = buf.to_vec();
        pad_to_multiple(&mut b, 512);
        let info = logfile::classify_restart_page(&b);
        let _ = format!("{:?}", info.state);
    });
}
