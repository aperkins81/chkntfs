# Feature roadmap: v0.7.0 – v0.9.0

Plan for the next three big features, chosen from the remaining spec/recovery
gaps. Sequencing rationale:

1. **v0.7.0 — MFT carving / tree rebuild (R5)**: core mission (worst-case
   recovery), read-only, builds on R2/R3 infrastructure.
2. **v0.8.0 — Fragmented carving with block-scoring reassembly (R6)**:
   extends R4; reuses v0.7.0's whole-disk scan helpers.
3. **v0.9.0 — `$SDS` rebuild + quota accounting (E4)**: fix-side writer,
   highest risk, closes the last PARTIAL spec row (#21).

---

## v0.7.0 — MFT carving / synthetic tree rebuild (R5)

### Problem

`recover` currently requires *some* usable `$MFT`: R1–R3 handle a destroyed
boot sector and partially shredded MFT. When the `$MFT` runlist itself is
destroyed (both copies of the boot pointers gone *and* MFT clusters damaged),
`extract_all` cannot run and the only fallback is contiguous signature
carving — which loses all names and structure.

### Goal

`recover --mft-carve`: scan the raw device for FILE records, rebuild a
synthetic file graph, and extract with names — without any usable `$MFT`.

### Design

New module `src/recover/mftcarve.rs`, staged:

- **Phase A — record scan.** Stream the whole device in cluster windows
  (skip clusters proven to hold non-MFT data when `$Bitmap` is readable:
  allocated-and-non-MFT clusters first, then free clusters). Validate each
  "FILE" magic hit with the existing `mst.rs` fixup path: USA offset/count
  sanity, attrs offset in range, fixup application success. This reuses the
  candidate-validation approach from `discovery.rs`.
- **Phase B — numbering recovery (the hard part).** Carved records carry a
  sequence number (MFT header offset 16) but *not* their own record number
  (that is positional). Recover numbers by reference: every carved record's
  `$FILE_NAME` parent refs and every `$INDEX_ROOT`/INDX entry contains
  `(record_no, seq)` pairs. Build a reference map and bind each carved
  record to the record number whose sequence matches. Ambiguous or
  unmatched records get synthetic IDs emitted as `mft-<offset>/`. Stale
  duplicate copies (defrag residue) dedupe by content hash, preferring
  higher sequence numbers.
- **Phase C — graph rebuild.** Parent refs to records we don't have →
  `lost+found/` (mirrors `found.000` adoption naming from fix). Hard-link
  counts from `$FILE_NAME` count fields; name collisions suffixed.
- **Phase D — extraction.** Reuse `extract.rs` read paths over the synthetic
  record map; manifest status `mft-carved` with a reduced-confidence note
  (records may be stale). ADS and reparse notes flow through unchanged (E3).

### CLI / UX

- `recover <dev> --mft-carve [--output DIR]`
- When normal recover fails MFT discovery, the error message *suggests*
  `--mft-carve` (and `--carve`).
- Manifest gains `mft-carved` status; summary prints reference-match stats
  (how many records got real numbers vs synthetic).

### Risks

- False positives from stale MFT copies → dedupe + sequence preference.
- Huge-device scan cost → phase A is I/O-bound sequential reads; sampling
  cap like `discovery.rs` is NOT acceptable here (records anywhere), so
  document expected runtime; keep the scan allocator-friendly.

### Tests / fixtures

- `corrupt.py`: new fixture mode that shreds `$MFT` data runs after imaging.
- Unit tests: numbering recovery from a synthetic reference web; stale-copy
  dedupe; `lost+found` fallback.
- Integration: carve a known fixture, compare extracted tree to source.

### Docs

- README "Recovery" table: add R5 row. `spec-gaps.md` recovery matrix: R5.
- `out-of-scope-status.md`: cross-deps note (R5 independent of #2 replay).

---

## v0.8.0 — Fragmented carving with block-scoring reassembly (R6)

### Problem

R4 carve is contiguous-only (documented gap: "no block-scoring reassembly").
Fragmented photos/archives are missed.

### Goal

`recover --carve --fragmented`: PhotoRec-style block-scoring reassembly.

### Design

- Extend `Sig` in `carve.rs` with two hooks:
  - `block_score(buf, ctx) -> f32` — per-cluster plausibility (JPEG entropy +
  marker walk, PNG chunk CRC continuation, ZIP local-header continuation).
  - `validate_final(data) -> bool` — whole-file acceptance gate (PNG CRC walk,
  JPEG EOI reached, ZIP EOCD + central directory match).
- Greedy best-first chaining with a small beam (default 4): from the header
  cluster, extend over free-cluster candidates (bitmap free runs first),
  keep the highest-scoring chain, stop at footer hit or score collapse.
- Tie-break toward physically contiguous clusters (PhotoRec heuristic).
- Beam miss → emit what validated so far as status `carved-partial`.
- `$Bitmap` absent → fall back to contiguous carve (documented limitation;
  all-clusters beam search is too slow / false-positive prone).

### CLI / UX

- `recover --carve --fragmented`; contiguous behavior unchanged by default.
- Manifest statuses `carved` (contiguous), `carved-frag` (reassembled),
  `carved-partial`.

### Risks

- False-positive chains → `validate_final` gate + beam cap.
- Runtime on fragmented-dense volumes → free-run-first ordering, per-file
  cluster budget (default cap, `--fragmented-budget` override).

### Tests / fixtures

- Fixture generator writes a JPEG split across two discontiguous free runs
  (via `populate_pop.sh`-style pre-fragmentation), then deletes it.
- Unit tests for each validator; beam behavior under adversarial scores.

### Docs

- `spec-gaps.md` R4 row: contiguous → COVERED + fragmented (v0.8.0).
- README carve bullet updated; `out-of-scope-status.md` #3 marked DONE.

---

## v0.9.0 — `$SDS` rebuild, `$SII`/`$SDH` resync, quota accounting (E4)

### Problem

Spec row #21 PARTIAL: v0.6 prunes orphan `$SII`/`$SDH` entries but cannot
rebuild a corrupted `$SDS`; quota `$Q` is checked but usage is never
recomputed. Closes the last structural gap in the fix surface.

### Goal

`fix --deep` gains `sds-rebuild` and `quota-reaccount` repair classes.

### Design

- **Check additions** (`check.rs`): `$SDS` entry hash/SecId consistency vs
  `$SII`; descriptor referenced by no file (orphan); `$Q` usage vs actual
  per-owner byte totals from the MFT walk.
- **`$SDS` rebuild** (`fix.rs` + new `sds.rs`): collect live SecIds from
  every file's `$STANDARD_INFORMATION` during the walk; rewrite `$SDS`
  sorted by security hash with valid offsets (32-bit offset wraparound
  handled); rebuild `$SII` (id→offset) and `$SDH` (hash→id) B+ trees using
  the existing index-block planning machinery from the found.000 adoption
  work; files whose descriptor was lost get re-pointed to an equivalent
  descriptor (same content hash) or, failing that, a fresh inherited
  descriptor, with their `$STANDARD_INFORMATION` SecId updated via the
  existing write-plan path.
- **Quota reaccount**: rewrite `$Q` entries from actual usage; `$O`
  owner-id↔SID map repaired for dangling owners (prune, as v0.6).
- All writes go through the byte-precise plan-preview machinery; never
  shrinks/remaps metadata outside the planned regions.

### Risks

- Highest of the three: this is a `fix --yes` writer touching every file's
  SecId potentially. Mitigation: dry-run plan preview is mandatory output;
  refuse rebuild when the MFT walk itself reports hard errors (consistent
  with the dirty-flag discipline).
- `$SDS` append-only semantics and the well-known 32 KiB alignment / offset
  reuse rules must be validated against ntfs-3g `secure.c` (spec source #1).

### Tests / fixtures

- `corrupt.py`: mangle `$SDS` hash field; simulate orphan descriptors;
  bogus `$Q` usage counts.
- End-to-end: fixture mounts read-only under `ntfs3` after fix (when CI
  kernel allows) — same validation style as the index-split tiers.

### Docs

- `spec-gaps.md` rows #21 + quota → COVERED (v0.9.0); README fix table rows.
- `out-of-scope-status.md` #2 updated: only LogFile replay + EFS remain OOS.

---

## Cross-cutting commitments (every release)

- `cargo build` / `cargo test` with **zero warnings** (workspace rule).
- `tests/make_fixtures.sh` + `corrupt.py` extended per feature; all fixtures
  reproducible from a plain image.
- README coverage table, `spec-gaps.md` matrix, and man page (`chkntfs.1`)
  updated in the same commit as the feature.
- Read-only guarantees for recover preserved; all fix writes planned and
  previewed before `--yes`.

## Validation checklist per release

1. `cargo build && cargo test` (zero warnings)
2. `tests/make_fixtures.sh` full suite green
3. Dry-run `check` on the new fixtures shows the new finding classes
4. Dry-run `fix` (no `--yes`) on fix-side fixtures shows byte-precise plans
5. Real-device smoke test where permissions allow
