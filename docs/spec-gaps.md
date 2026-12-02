# NTFS spec gap analysis

Updated after M4 phases A–C, recover R1–R3, enhancements E1–E3,
v0.2.0 recursive index parent splits / INDEX_ROOT conversion / $I30 grow,
v0.3.0 MFT-based deleted-file recovery (`recover --deleted`),
v0.4.0 `$ATTRIBUTE_LIST` spill for overflowing INDEX_ROOT / conversion,
v0.5.0 recover `--carve` + `--deleted-hints`,
v0.6.0 deep view-index prune + `$UsnJrnl` structural reset,
v0.9.0 `$SDS` rebuild / `$SII`+`$SDH` resync + quota reaccounting,
v0.10.0 Win98-style Disk Doctor TUI (`chkntfs tui`, feature `tui`) —
no spec coverage changes; presentation only.

Post-v0.17 claim-check (v0.13 auto rescue, v0.14 hibernation/`--rescan-bad`,
v0.15 TUI auto-rescue, v0.16 partition scan, v0.17 SMART + rescue I/O
escalation): operational/UX features only — no new rows in the NTFS
structure matrix below; intentional non-goals unchanged.

## Spec sources used

1. **`/home/mudcrab/code/ntfs-3g-src`** — `tuxera/ntfs-3g@edge` headers and
   `ntfsprogs/ntfsfix.c` / `libntfs-3g/index.c` / `unistr.c`
2. **docs/rea-findings.md** — REA+Ghidra evidence for dirty-flag / logfile
3. **Arch Wiki NTFS** — operational `ntfs3` dirty-mount + `windows_names`

## Coverage matrix

| # | NTFS structure / invariant | chkntfs status |
|---|---|---|
| 1 | Boot sector BPB, OEM, 0xAA55 | COVERED |
| 2 | Boot reserved fields + checksum 0x52 | COVERED (check + fix) |
| 3 | Backup boot sector | COVERED |
| 4 | MFT magic, USA fixups, in-use | COVERED |
| 5 | MFT sequence numbers (index refs) | COVERED in index cross-check |
| 6 | Runlists incl. sparse + **encode** | COVERED |
| 7 | Resident/non-resident attributes | COVERED |
| 8 | `$ATTRIBUTE_LIST` | COVERED (v0.4.0) — read path + spill of `$INDEX_ALLOCATION`/`$I30` into extension records on INDEX_ROOT grow / conversion; cluster-merge soft cases remain rare |
| 9 | `$Volume` dirty / chkdsk flags | COVERED |
| 10 | `$MFTMirr` sync | COVERED |
| 11 | `$LogFile` restart pages | COVERED (report); full replay OUT OF SCOPE |
| 12 | `$AttrDef` conformance | COVERED |
| 13 | `$UpCase` collation | COVERED |
| 14 | Cluster accounting vs `$Bitmap` | COVERED (+ set-only repair; `fix --deep` splits a doubly referenced cluster: the lowest in-use record keeps it, each later owner gets a byte copy and a rewritten runlist; leaked clusters stay allocated) |
| 15 | `$STANDARD_INFORMATION` | COVERED (presence + timestamp repair) |
| 16 | `$FILE_NAME` parents / orphans | COVERED |
| 17 | Directory index B+ trees | COVERED (check + deep fix incl. recursive splits) |
| 18 | Per-directory `$I30` bitmap | COVERED (check + alloc + grow) |
| 19 | Hard-link counts | COVERED |
| 20 | Named `$DATA` vs `$AttrDef` | PARTIAL — AttrDef checked; ADS recovered |
| 21 | `$Secure/$SDS` repair | COVERED (v0.9.0) — orphan `$SII`/`$SDH` prune (v0.6) + full `$SDS` rebuild: stream rewritten sorted by security hash with ntfs-3g `secure.c` alignment/double-copy rules, hash-mangled entries healed, orphan descriptors dropped, `$SII`/`$SDH` resynced, files with lost descriptors re-pointed to equivalent/inherited ones (descriptor *content* invention stays out of scope) |
| 22 | `$UsnJrnl` / quota / `$Reparse` index | COVERED (v0.6 + v0.9.0) — view walk + prune; `usn-reset` (not content replay); v0.9.0 adds `$Q` usage reaccounting (bytes_used recomputed from the MFT walk) and dangling `$O` owner-id↔SID prune |
| 23 | `$BadClus` sparse `$Bad` | COVERED |
| 24 | Windows-illegal names (`windows_names`) | COVERED (E1 warn) |
| 25 | Index leaf / parent split + root conversion | COVERED (v0.2.0) |
| 26 | Recover ADS + reparse notes | COVERED (E3) |

## Recover coverage (R1–R5)

| phase | capability | status |
|---|---|---|
| R1 | SectorReader / Rescue / Fault + extract + CLI | COVERED |
| R2 | Bootless MFT discovery | COVERED |
| R3 | mft-shred salvage + bad-sector partials | COVERED |
| E3 | Named `$DATA` (`path:stream`) + reparse manifest | COVERED |
| U1 | MFT-based deleted-file recover (`--deleted`) | COVERED (v0.3.0) |
| U2 | Reused-cluster skip / `--deleted-partial` | COVERED (v0.3.0) |
| U3 | `$UsnJrnl`/`$LogFile` hint undeletion (`--deleted-hints`) | COVERED (v0.5.0) |
| R4 | Signature carving without MFT (`--carve`) | COVERED (v0.5.0 contiguous) + fragmented v0.8.0 (`--carve --fragmented` block-scoring reassembly; `carved-frag` / `carved-partial` statuses; contiguous carve unchanged). Without `$Bitmap`, `--fragmented` uses unreferenced in-use runs (`mft-unref`) or a per-header window (`header-window`). Signatures: JPEG, PNG, GIF, PDF, ZIP, ELF, PE, plus OLE, MP4, ID3 MP3, and SQLite (entropy scorer and a header accept rule) |
| R5 | MFT carving / synthetic tree rebuild (`--mft-carve`) when the `$MFT` runlist itself is destroyed | COVERED (v0.7.0) |

## Remaining gaps (intentional)

Held there on purpose. The command freeze and the open rescue lane are
`docs/v1-boundary.md`.

- Full `$LogFile` transaction replay, EFS decrypt, USN content replay,
  `$SDS` descriptor-content invention
- A model inside the tool (generated file bytes, or an agent choosing repairs)

## Validation

1. `cargo test`
2. `tests/make_fixtures.sh` (includes E1–E3, E2b–E2d index-split scenarios)
3. Read-only check/fix dry-run on real devices when permissions allow
