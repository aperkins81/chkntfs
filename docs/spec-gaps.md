# NTFS spec gap analysis and M4 implementation plan

Date: 2026-11-30. Method: structure-by-structure comparison of chkntfs
(currently at commit 9b9017b) against the authoritative NTFS documentation.

## Spec sources used

1. **`/home/mudcrab/code/ntfs-3g-src`** — shallow clone of `tuxera/ntfs-3g@edge`
   (the driver chkntfs interoperates with; its headers are the de-facto spec):
   - `include/ntfs-3g/layout.h` — every on-disk structure with offsets/flags
   - `include/ntfs-3g/logfile.h` — $LogFile restart-page/client structures
   - `include/ntfs-3g/index.h`, `libntfs-3g/{index,dir,collate}.c` — index tree
     executable semantics, `ntfs_index_entry_inconsistent()` invariants
   - `ntfsprogs/ntfsfix.c` — repair semantics (already mined in M2.5)
2. **docs/rea-findings.md** — binary-level evidence from REA+Ghidra.

## Coverage matrix

| # | NTFS structure / invariant | spec anchor | chkntfs status |
|---|---|---|---|
| 1 | Boot sector BPB, OEM, 0xAA55 | `layout.h NTFS_BOOT_SECTOR` | COVERED |
| 2 | Boot sector reserved fields + checksum (offset 0x52) | `bootsect.c` checksum loop | MISSING — fields never validated |
| 3 | Backup boot sector location/match | `ntfsfix.c` fix_boot | COVERED (device-end heuristic) |
| 4 | MFT records: magic, USA fixups, in-use flags | `mst.c`, `mft.c` | COVERED |
| 5 | MFT sequence numbers (stale MFT refs) | `layout.h MFT_REF` | PARTIAL — checked for extension records only, not index entries |
| 6 | Runlists incl. sparse (omitted-offset encoding) | `runlist.c` | COVERED |
| 7 | Resident/non-resident attributes | `attrib.c` | COVERED |
| 8 | `$ATTRIBUTE_LIST` extension streams | `attrlist.c` | MISSING — extension records are scanned but their attr-list runs are not merged into cluster accounting |
| 9 | `$Volume` flags (dirty bit at content+10, mask 0xC03F) | `volume.c` (+ REA decompile) | COVERED |
| 10 | `$MFTMirr` full sync | `ntfsfix.c fix_mftmirr` | COVERED |
| 11 | `$LogFile` state | `logfile.h RESTART_PAGE_HEADER/RESTART_AREA`, `logfile.c` | PARTIAL — magic/0xFF check only; restart area, client table, pending-transaction detection MISSING |
| 12 | `$AttrDef` conformance (allowed types/names/flags per record) | `layout.h ATTR_DEF` | MISSING — never loaded |
| 13 | `$UpCase` collation table | `collate.c`, `unistr.c` | MISSING — required for index key ordering |
| 14 | Cluster accounting vs `$Bitmap` | `bitmap.c`, `lcnalloc.c` | COVERED (referenced vs allocated, leaks, cross-links) |
| 15 | `$STANDARD_INFORMATION` presence/consistency | `layout.h` line 901 | IGNORED |
| 16 | `$FILE_NAME` parent-directory references (orphans) | `layout.h FILE_NAME_ATTR` — `parent_directory` MFT ref at +0 | MISSING — orphan detection not possible yet |
| 17 | Directory index trees: `$INDEX_ROOT` (0x90), `$INDEX_ALLOCATION` INDX blocks, `$INDEX_ENTRY` ordering | `layout.h` lines 2106-2175, `dir.c` invariants | MISSING ENTIRELY — M4 core |
| 18 | Per-directory index bitmap (which INDX blocks exist) | INDEX_ROOT doc block | MISSING |
| 19 | Hard-link counts (record link_count vs number of `$FILE_NAME`s) | `mft.c` | MISSING |
| 20 | Named `$DATA` stream validation vs `$AttrDef` | `attrib.c` | PARTIAL — parsed and accounted; names not validated |
| 21 | `$Secure/$SDS` security stream integrity | `security.c` | MISSING (low priority; chkdsk-only repair) |
| 22 | `$Extend` children: `$UsnJrnl`, quota (`QUOTA_FLAGS`), `$Reparse:$R` index (`REPARSE_INDEX_KEY`) | `layout.h` | MISSING (report presence first) |
| 23 | `$BadClus` full-volume sparse `$Bad` | spec'd omitted-offset run | COVERED |

## M4 implementation plan (derived from gaps)

Order is by dependency, then value; every phase is fixture-gated — new
corruption modes get added to `tests/corrupt.py` + `tests/make_fixtures.sh`
and must pass before the phase is considered done.

### Phase A — foundations (report-only, no risk)

- **A1 `src/upcase.rs`** — load `$UpCase` (MFT record 10, unnamed `$DATA`,
  128KiB UTF-16LE table). Implement `COLLATION_FILE_NAME` comparison with the
  exact semantics of `ntfs_collate()` (`collate.c`): upcased UTF-16 code unit
  compare, then name length. Closes gap 13.
- **A2 `src/attrdef.rs`** — load and parse `$AttrDef` (record 4). In the MFT
  scan, validate each attribute: type known & allowed, name rule, resident
  allowed, sizes within bounds. Closes gaps 12, 20.
- **A3 `src/logfile.rs`** — parse `RESTART_PAGE_HEADER` (magic `RSTR`,
  chkdsk bits, log page size) and `RESTART_AREA` (current LSN, client id
  count) per `logfile.h`. Replace the current 0xFF heuristic: report
  "journal empty" vs "journal holds client records / restart state". Closes
  gap 11.
- **A4 boot hardening** — validate reserved fields (0x0E..0x21 must be zero
  per spec) and verify the boot sector checksum at 0x52. Closes gap 2.

### Phase B — directory graph checks (report-only)

- **B1 orphan candidates** — for every in-use record, read each `$FILE_NAME`
  and resolve `parent_directory` (low 48 bits + sequence). Parent must
  exist, be in use, be a directory, and its sequence must match. Violations
  are "orphan candidates". Closes gap 16.
- **B2 `src/index.rs`** — INDEX_ROOT (resident, type must be
  `COLLATION_FILE_NAME`), INDX block parser reusing the existing USA-fixup
  code from `mft.rs`, `$BITMAP` of the index allocation (gap 18). Walk the
  B+ tree: every child VCN present in bitmap and allocation, entries sorted
  per UpCase collation (A1), no duplicate keys, INDX block
  `index_block_vcn` matches position, sizes within `index_block_size`.
- **B3 cross-check** — every index entry's file reference resolves to an
  in-use record with a matching `$FILE_NAME` pointing back at this
  directory; every in-use file appears in its parent's index; link counts
  (gap 19) match the number of `$FILE_NAME` attributes; sequence numbers in
  index entries match target records (closes gap 5 for index refs).

### Phase C — safe repairs (write path, fixture-gated, `fix --deep`)

- **C1 found.000 reconnection** — build directory-entry insertion (the
  hardest primitive: B-tree insert with node split), then reconnect orphans
  into a `found.000` directory created in the root, chkdsk-style.
- **C2 `$Bitmap` rebuild** — recompute from the verified reference set and
  write back only bits that differ AND whose clusters have exactly one
  owner or zero owners (no double-allocated writes).
- **C3 consistency syncs** — `link_count` repair, `$STANDARD_INFORMATION`
  timestamp repair (chkdsk parity), using libntfs-verified semantics.

### Explicitly out of scope (documented, unchanged)

USN journal, quota, `$SDS` repair, full `$LogFile` transaction replay,
compressed-file index rebuild — Windows-only repair territory.

## Validation gates for each phase

1. New corruption mode in `tests/corrupt.py` exercising exactly the new
   check (e.g. `orphan` = clear parent index entry; `index` = flip a key in
   an INDX block; `attrdef` = unknown attribute type).
2. `tests/make_fixtures.sh` scenario: corrupt → check detects → fix (if
   Phase C) → `ntfs-3g.probe --readwrite` mountable.
3. `cargo test` unit tests for every new parser structure.
4. Real-volume report run on `/dev/sda` (read-only) to shake out edge cases
   on 60GB of real data.
