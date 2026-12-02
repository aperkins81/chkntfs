# Out-of-scope status map (README)

Generated from codebase + docs/spec-gaps.md + docs/rea-findings.md.
The v1 freeze (locked commands, non-goals, open rescue lane) is
`docs/v1-boundary.md`. A model inside the tool is a non-goal, same as
writing the source volume during recover.

## 1. Recursive index parent splits / INDEX_ROOT→allocation

**(a) Status / touchpoints**
- **DONE in v0.2.0**: recursive parent splits through internal INDX nodes;
  resident `INDEX_ROOT`→allocation conversion; `$I30` bitmap growth.
- **DONE in v0.4.0**: `$ATTRIBUTE_LIST` spill — when the base MFT record
  cannot grow `INDEX_ROOT` or fit `$INDEX_ALLOCATION`+`$I30`, those attrs
  move into an extension record with a rebuilt `$ATTRIBUTE_LIST`.
- `fix.rs`: `try_found000_leaf_split_insert`, `try_convert_resident_root_insert`,
  `patch_root_record_with_index` (grow + spill).
- `attrlist.rs`: entry encode/decode, `plan_spill_to_extension`,
  `grow_resident_attr_content`.
- `alloc.rs`: `plan_allocate_mft_record`; `plan_new_index_block` / `$I30` grow.

**(b) Done means**: recursive parent splits; promote through internal nodes;
convert small INDEX_ROOT-only dirs to INDEX_ALLOCATION+$I30; grow $I30
bitmap when needed; resident-root→large conversion; ATTRIBUTE_LIST spill
when the base record is full.

**(c) Difficulty/risk**: **High** — B+ tree correctness, MFT record packing,
bitmap/runlist, mountability; corruption risk if wrong.

**(d) Deps**: ATTRIBUTE_LIST spill (spec-gaps #8) covered in v0.4.0.

## 2. Windows-only: USN content replay, full $LogFile replay, EFS decrypt

**(a) Status / touchpoints**
- **$LogFile**: parse/report `logfile.rs` (`inspect`); `check.rs` `check_logfile`;
  **reset only** `fix.rs` `plan_reset_logfile`. Full transaction replay
  explicitly OUT OF SCOPE (spec-gaps #11).
- **USN (v0.6)**: `plan_usn_reset` truncates corrupt `$UsnJrnl:$J` first region
  behind `--deep` (not content replay).
- **Quota (v0.9.0)**: check walks `$Q`/`$O` and compares `bytes_used` against
  per-owner byte totals recomputed from the MFT walk (`quota.usage-mismatch`);
  `fix.rs` `deep_quota_reaccount` rewrites `$Q` `bytes_used` and prunes
  dangling `$O` owner-id↔SID entries.
- **View indexes (v0.6)**: `deep_view_indexes` prunes dangling/mismatched
  `$Reparse`/`$ObjId`/`$Secure` entries (attribute authoritative).
- **$SDS (v0.9.0)**: `src/sds.rs` + `fix.rs` `deep_sds_rebuild` rewrite the
  descriptor stream (ntfs-3g `secure.c` 16-byte entry alignment, 256 KiB
  double-copy rules), resync `$SII`/`$SDH` (resident roots or index-block
  trees), heal hash-mangled entries, drop orphan descriptors, and re-point
  files whose descriptor was lost to equivalent/inherited descriptors
  (SI security_id). Descriptor *content* invention remains out of scope.
- **EFS**: recover skips via `RecoverStatus::Encrypted` (still OOS).

**(b) Done means**: structural USN reset, view-index prune, full `$SDS`
rebuild/resync, quota reaccounting (covered); true $LogFile redo/undo
replay and EFS decrypt remain non-goals (see `docs/v1-boundary.md`).

**(c) Difficulty/risk**: **Very high** (replay, EFS crypto/keys); structural
USN/view prune **medium**. Reset≠replay; do not conflate.

**(d) Deps**: Replay independent of index splits; EFS independent.
Replay conflicts philosophically with reset-empty strategy.

## 3. Signature carving (PhotoRec-style) — R4

**(a) Status / touchpoints**
- **DONE in v0.5.0**: `recover --carve` scans free clusters (`$Bitmap` when
  available) for JPEG/PNG/GIF/PDF/ZIP/ELF/PE; emits under `carved/` with
  status `carved`. Contiguous runs only (no block-scoring reassembly).
- **Fragmented DONE in v0.8.0**: `recover --carve --fragmented` adds
  PhotoRec-style block-scoring reassembly — per-signature `block_score`
  (JPEG entropy + marker walk, PNG chunk-CRC continuation, ZIP local-header
  continuation) and `validate_final` gates, greedy beam search (width 4)
  over ordered `$Bitmap` free runs with a contiguity tie-break, per-file
  cluster budget (`--fragmented-budget`, default 256). New statuses
  `carved-frag` / `carved-partial`. When `$Bitmap` is absent, the beam uses
  clusters no in-use run references (`mft-unref`), or a per-header window
  when those runs do not decode (`header-window`).
- **Signatures**: JPEG, PNG, GIF, PDF, ZIP, ELF, PE, plus OLE, MP4, ID3 MP3,
  and SQLite. The four later types use the entropy scorer and a header
  accept rule (no footer).
- `recover/carve.rs`; wired at end of `extract_all`.

**(b) Done means**: cluster/signature scan without usable MFT; emit carved
files + manifest; coexist with R1–R3 (covered for contiguous + fragmented
carve).

**(c) Difficulty/risk**: **Medium–high** (false positives, fragmentation);
lower FS-corruption risk (read-only).

**(d) Deps**: Builds on `SectorReader`/rescue; independent of fix/index.

## 4. Deleted-file undeletion

**(a) Status / touchpoints**
- **DONE in v0.3.0 (MFT-based)**: `recover --deleted` walks free MFT
  records; extracts under `deleted/` when clusters are still free in
  `$Bitmap` (resident `$DATA` always eligible). `--deleted-partial`
  extracts reused clusters as `partial`. Manifest status `deleted`.
- **DONE in v0.5.0**: `--deleted-hints` parses `$UsnJrnl:$J` (shared
  `recover/usn.rs`) and soft-scans `$LogFile` for name/parent hints;
  fills gaps in path reconstruction only (never overrides reused-cluster skip).
- `$LogFile` remains inspect/reset only for *fix*; recover stays RO.

**(b) Done means**: MFT-based free-record recover with meticulous bitmap
gate (covered); journal/USN hints for names/parents (covered).

**(c) Difficulty/risk**: **Medium** for MFT path (bitmap reuse checks);
journal hints **Medium–high** (heuristic logfile scan).

**(d) Deps**: Soft know-how from #2 USN/LogFile; must stay RO (#5).

## 5. Writing to source volume during recovery

**(a) Status / touchpoints**
- **Intentionally enforced RO**: README Recovery; recover CLI; writes only
  to `--output`. Contrast: `fix --yes` is the only source writer.

**(b) Done means** (if ever): deliberate in-place recovery writes with
safety rails — currently a **hard non-goal**, not a missing feature.

**(c) Difficulty/risk**: **Extreme** product/safety risk; flips trust model.

**(d) Deps**: Would undermine #3/#4 RO guarantees.

## 6. MFT carving / synthetic tree rebuild (R5)

**(a) Status / touchpoints**
- **DONE in v0.7.0**: `recover --mft-carve` — full-device scan for FILE
  records + INDX blocks, record numbers recovered from the
  `(record, sequence)` reference web (`$FILE_NAME` parents,
  `$INDEX_ROOT`/INDX entries, `$ATTRIBUTE_LIST`/base refs), synthetic
  `mft-<offset>/` ids for unmatched records, `lost+found/` fallback,
  extraction via the existing read paths (manifest status `mft-carved`).
- `recover/mftcarve.rs`; wired in `recover/extract.rs::run_recover_disk`
  (normal MFT-discovery failures now suggest `--mft-carve` / `--carve`).

**(b) Done means**: named, structured recovery in the worst case — the
`$MFT` runlist itself destroyed; stale duplicate copies deduped by content
hash, preferring higher sequence numbers; summary prints real vs. synthetic
numbering statistics.

**(c) Difficulty/risk**: **High** (numbering recovery is heuristic; stale
copies can mislead) — mitigated by tiered matching + ambiguity fallback to
synthetic ids; read-only, so source-corruption risk is nil.

**(d) Deps**: Independent of #2 LogFile replay (carving reads raw records,
not the journal); builds on #3/#4 reader + manifest infrastructure; stays
within #5's RO guarantee.

## Cross-deps summary

```
#1 index parent splits ──DONE──► $I30 bitmap grow / alloc (v0.2.0)
#1 ATTRIBUTE_LIST spill ──DONE──► extension records (v0.4.0)
#2 LogFile replay ──≠── reset (plan_reset_logfile)
#2 $SDS rebuild + quota reaccount ──DONE──► sds.rs / deep_sds_rebuild / deep_quota_reaccount (v0.9.0)
#2 EFS ──touches──► recover encrypted skip path
#3 R4 carve ──DONE──► recover --carve (v0.5.0) + --fragmented reassembly (v0.8.0)
#4 MFT undelete ──DONE──► recover --deleted / --deleted-partial (v0.3.0)
#4 journal hints ──DONE──► --deleted-hints (v0.5.0); RO ──► #5
#5 source writes in recover ──forbidden──► keeps #3/#4 safe
#6 R5 mft-carve ──DONE──► recover --mft-carve (v0.7.0); independent of #2 replay; RO ──► #5
```
