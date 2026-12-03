# Roadmap

## Completed features

| version | feature | status |
|---|---|---|
| v0.6.0 | deep view-index prune (`$SII`/`$SDH`/`$Reparse`/`$ObjId` orphans) + `$UsnJrnl` structural reset (`fix --deep`) | DONE |
| v0.7.0 | MFT carving / synthetic tree rebuild — `recover --mft-carve` for a destroyed `$MFT` runlist (R5) | DONE |
| v0.8.0 | fragmented carving — `recover --carve --fragmented` block-scoring reassembly, `carved-frag`/`carved-partial` (R6) | DONE |
| v0.9.0 | `$SDS` rebuild + `$SII`/`$SDH` resync + quota reaccount (`fix --deep`) — closes spec row #21 (E4) | DONE |
| v0.10.0 | Win98-style Disk Doctor TUI (`chkntfs tui`) + headless `ProgressSink` event plumbing (P1–P5) | DONE |
| v0.11.0 | hardening: CI workflow, mutational parser smoke-fuzz, docs audit, E2e spill fixture fix | DONE |
| v0.12.0 | dying-drive rescue: `chkntfs image` + mapfile, adaptive I/O, resumable recover sessions, TUI image/ETA/tree | DONE |
| v0.12.1 | patch: image-resume map/dest size validation, adaptive I/O wired into `image` (timeout/skip CLI flags), recover/mft-carve stop + TUI session resume; non-tui zero-warning fix; man page image synopsis | DONE |
| v0.13.0 | one-command auto rescue: `chkntfs rescue` (probe → image → recover) + `recover --auto-fallback` | DONE |
| v0.14.0 | hibernation/Fast Startup detection + dirty-clear refusal; `fix --deep --rescan-bad` for stale `$BadClus` | DONE |
| v0.15.0 | TUI auto-rescue (`A`) + DIRTY/HIBER header flags | DONE |
| v0.16.0 | whole-disk partition scan + `recover --partition-scan` multi-volume | DONE |
| v0.17.0 | SMART health via smartctl + rescue I/O escalation on worsening image | DONE |
| v0.18.0 | polish: classified I/O errors, single-frame TUI, cooperative stop, cargo-fuzz targets | DONE |
| v0.19.0 | signature-carve resume from the last scanned cluster | DONE |
| v0.20.0 | cross-link split; bitmap-less fragmented carve; OLE/MP4/MP3/SQLite signatures; `recover --map` gaps; fixed VHD payload | DONE |
| v0.20.1 | align `info`, `check`, `recover`, `fix`, and `rescue` output columns | DONE |

---

## v0.18.0 — polish & hygiene (shipped)

No new user-facing capability; reliability / docs / code-hygiene gate after
the v0.13–v0.17 feature dump. Goal: product map matches master tip
claim-by-claim, and leftover merge debris is gone.

1. **Docs audit (this round)** — claim-check README, man page, `spec-gaps.md`,
   `out-of-scope-status.md`, and `ntfs-problems-research.md` against shipped
   v0.13–v0.17; fill man-page gaps for partition-scan / SMART / rescue
   escalation; rewrite research Verdict (all 10 problems COVERED).
2. **TUI discovery dedupe (this round)** — delete the private duplicate
   `discover_ntfs_candidates` in `src/tui/mod.rs`; call
   `crate::rescue::discover_ntfs_candidates`.
3. **Dead helper removal (this round)** — delete unused `run_image_phase`
   (stale `#[allow(dead_code)]` claiming "upcoming TUI auto-rescue").
4. **Merged-branch cleanup (this round)** — delete leftover merged feature
   branches (`feat/frag-carve`, `feat/mft-carve`, `feat/sds-rebuild`,
   `feat/tui-fix-viz`, `feat/tui-recover`).
5. **`#[allow(dead_code)]` triage (this round)** — deleted unused helpers
   (`error_rate`, `_fd`, `_unused`, `is_sparse`, unused MFT size accessors,
   dead `carve_clusters` wrapper, unused `IndexPathFrame.vcn`); moved
   test-only APIs behind `#[cfg(test)]` (`RecordingSink`, index leaf helpers,
   NullSink carve/mft-carve wrappers); remaining allows are present-tense
   (parsed NTFS fields, well-known constants, planner diagnostics,
   `RescueReader` test/library layer).
6. **cargo-fuzz target expansion (done this round)** — optional developer
   fuzz targets in `fuzz/` (not in CI; needs clang + libFuzzer) for `mst`,
   `runlist`, `boot`, `mft`, `index`, `sds`, `logfile`, `attrlist`,
   `compress`. Build with `cargo build --bins` inside `fuzz/` (needs
   `clang`); run `./target/debug/<target> -runs=N`. Coverage-guided
   mutation needs nightly. The always-on net remains `tests/fuzz_smoke.rs`.
7. **Error-path sweep (done this round)** — shared `src/ioerr.rs`
   classifier (`classify_io_error`, errno-first, `IoClass` enum) wired into
   the TUI device-error surface and every rescue site: ENOSPC destination
   full aborts imaging with a resumable map, ENODEV/ENXIO device-gone is
   distinct from EIO/stalls across reader/probe/partscan/imaging, EPERM
   gains the sudo hint, smartctl failures (missing/permission/failed/
   unparseable) each report distinctly. Regression tests per class.

Done when: zero docs drift vs tip, zero merged leftover branches, allow-list
triaged (**done**), error-path sweep shipped (item 7 **done**), and fuzz
targets landed (item 6 **done** — `fuzz/`, not in CI).

---

## v0.19.0 — carve resume (shipped)

A stopped `recover --carve` continues from the last scanned cluster.
The next LCN and per-signature counters live in `session.json`; a re-run
does not re-read the prefix. Spec: `docs/v019-carve-resume-plan.md`.

---

## Cross-linked clusters

`fix --deep` separates a cluster referenced by more than one in-use file.
The lowest MFT record keeps the LCN. Each later owner gets a byte copy in a
freshly allocated cluster, a rewritten runlist, and a `$Bitmap` bit for the
copy. The split is skipped when a run extends past the volume, a shared
cluster is listed in `$BadClus`, or an owner is compressed, encrypted, or
sparse. Shipped in v0.20.0.

---

## v0.20.0 — rescue expansion (shipped)

Check and fix stay frozen. This release ships `fix --deep` cross-link
separation and four rescue additions: fragmented carve without `$Bitmap`,
OLE/MP4/MP3/SQLite signatures, `recover --map` gaps, and fixed VHD payloads.
The command list and non-goals are in `docs/v1-boundary.md`. Spec:
`docs/rescue-expand-plan.md`. Fixture baseline on this tip: 28 scenarios,
66 PASS, 0 FAIL.

---

## v0.13.0 — one-command auto rescue (shipped)

`chkntfs rescue [DEVICE] --output DIR` — zero-decision recovery for old
drives: auto device pick, probe-driven image-or-not, auto mft-carve /
signature-carve fallback, fully resumable, no prompts. Spec:
`docs/rescue-auto-plan.md`.

Design records for the shipped phases live in `docs/tui-plan.md` and
`docs/out-of-scope-status.md`; spec coverage in `docs/spec-gaps.md`.

---

## v0.12.0 — dying-drive rescue (shipped)

TUI-first recovery for failing HDDs: clone with a resumable map before
NTFS-aware extract hammers the platter.

1. **`chkntfs image`** — multi-pass skim / forward / reverse / sector-retry
   with text mapfile (`finished` / `nontried` / `bad`); ProgressSink events.
2. **Adaptive rescue I/O** — timeouts, consecutive-bad skip-ahead, sector
   demotion (`--rescue` + `--io-timeout-ms` / `--skip-after` / `--skip-bytes`).
3. **Resumable recover** — `session.json` + manifest append/skip;
   `--force-restart` to wipe progress.
4. **TUI** — `G` image into `output/disk.img`, `Z` zoom, ETA ticker,
   hash/dry toggles, `V` recovered-tree browser, map overlay; D/R/M prefer
   a completed image when present.

---

## v0.11.0 — hardening & polish (shipped)

No new user-facing capability; reliability gate before v0.12.

### 1. Integration-suite baseline re-run on merged master

- Re-run `tests/make_fixtures.sh` end-to-end on the merged master tip (the
  per-branch runs validated each feature in isolation; the merge result has
  never had a single clean baseline recorded).
- Record the passing baseline (fixture list + test count) in the release
  notes so future regressions are a diff against a known-good state, not a
  debate.
- Fix any fixture/test flakiness or cross-feature interference found.
- **DONE (this release)**: the first clean full-suite baseline uncovered a
  latent fixture-drift failure: scenario E2e (`INDEX_ROOT` conversion with
  `$ATTRIBUTE_LIST` spill) had declined with "base rebuild overflow" in
  this environment since v0.4.0 — the hand-built spill kept every base
  attr in the base record, so a genuinely full record could never convert,
  and `check`'s `i30_of()` never scanned extension records for a spilled
  `$INDEX_ALLOCATION`. Both fixed; E2e now exercises the spill end-to-end
  (post-fix check clean, mounts read-write under ntfs-3g) and the full
  suite passes on merged master.

### 2. Parser fuzzing

Every hand-written binary parser is a panic risk on hostile/corrupt input —
exactly the input chkntfs exists for. Two layers:

- **Dependency-free mutational smoke harness under `cargo test`**: a unit
  test that takes the fixture corpus plus synthetic well-formed structures,
  applies deterministic byte mutations (truncation, bit flips, magic
  corruption, absurd offset/length fields, fixup-count overflow), and feeds
  every mutated buffer to the parsers. Gate: no panics, no unwinding past
  error returns. Runs on every `cargo test`, no new dependencies.
- **Optional cargo-fuzz targets** (not in CI; developer tool): `fuzz/`
  holds libFuzzer bins for `mst`, `runlist`, `boot`, `mft`, `index`
  (INDX/INDEX_ROOT), `sds`, `logfile`, `attrlist`, `compress`. Landed in
  the v0.18 polish round. Findings from either layer become **regression
  tests + a fix in the same commit**; panics found are fixed, not filtered.
- Fix all found panics before release; each fix ships with a minimized
  regression input in the test suite.

### 3. CI workflow

- `cargo build` (default features) **and** `cargo build --no-default-features`
  (guards the `tui` feature boundary).
- `cargo clippy --all-targets -- -D warnings` (zero-warnings rule, enforced).
- `cargo test`.
- `tests/make_fixtures.sh` full suite (needs `mkntfs`/`ntfs-3g.probe`;
  best-effort per runner availability, documented in the workflow).

### 4. Docs audit

- README coverage tables, `spec-gaps.md` matrix, `out-of-scope-status.md`,
  and man page (`chkntfs.1`) verified claim-by-claim against the code.
- This roadmap kept consistent with reality after every merged change.

### 5. Release hygiene

- Version bump + tag on a clean, zero-warning, fully-green tree only.
- Release notes list: parser fixes from fuzzing, baseline test count, any
  behavior changes (expected: none user-visible).
- Man page, AUR packaging notes, and `PACKAGING.md` checked against the
  shipped CLI surface.

---

## Cross-cutting commitments (every release)

- `cargo build` / `cargo test` with **zero warnings** (workspace rule);
  `cargo clippy --all-targets -- -D warnings` green.
- `tests/make_fixtures.sh` + `corrupt.py` extended per change; all fixtures
  reproducible from a plain image.
- README coverage table, `spec-gaps.md` matrix, and man page (`chkntfs.1`)
  updated in the same commit as the change.
- Read-only guarantees for recover preserved; all fix writes planned and
  previewed before `--yes`.

## Validation checklist per release

1. `cargo build && cargo test` (zero warnings)
2. `cargo build --no-default-features` (tui feature boundary intact)
3. `cargo clippy --all-targets -- -D warnings` (zero warnings)
4. `tests/make_fixtures.sh` full suite green
5. Dry-run `check` on the fixtures shows the expected finding classes
6. Dry-run `fix` (no `--yes`) on fix-side fixtures shows byte-precise plans
7. Mutational smoke harness green (no parser panics)
8. Real-device smoke test where permissions allow
