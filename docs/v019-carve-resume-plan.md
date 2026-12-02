# v0.19.0 — resume signature carve from the last cluster

Executable spec. One feature. Do not bump the version, do not push, do not
touch `dist/aur/` or `PACKAGING.md` (an unpushed `pkgrel` commit may already
be on master; leave it alone).

## Why this and not something else

`docs/roadmap.md` has no open item after v0.18.0. `docs/spec-gaps.md` lists
the remaining NTFS gaps as intentional non-goals (`$LogFile` replay, EFS
decrypt, USN content replay, `$SDS` content invention). `docs/ntfs-problems-research.md`
marks all 10 real-world problems COVERED.

The gap that is **not** intentional is the promise made by the v0.18 stop
fix. `src/recover/carve.rs` tells the user a stopped carve can be resumed,
but a re-run still reads every cluster from LCN 1. `emit_carved` only skips
files whose deterministic relative path is already in the manifest
(`already_done`, around the `resumed-skipped` stat). On a multi-terabyte
disk that is another full sequential read — the same scan that made the TUI
look frozen. Resume must skip the bytes already scanned.

## Current behavior (do not re-derive this)

- Scan loop: `carve_clusters_with` in `src/recover/carve.rs`, `lcn` starts
  at 1. Stop is a relaxed `AtomicBool` checked once per cluster and during
  the fragmented free-list build. On stop it `eprintln`s and `break`s, then
  returns the count carved so far. The manifest is finished by the caller
  in `src/recover/extract.rs` (`extract_all`) and `src/recover/mftcarve.rs`.
- `RecoverSession` (`src/recover/session.rs`, `SESSION_VERSION = 1`) stores
  `last_phase` via `record_phase`. There is no cluster cursor. New fields
  must use `#[serde(default)]` so existing `session.json` files still load.
  Do not bump `SESSION_VERSION` unless a test proves old files fail.
- Per-signature counters in `emit_carved` start at 0 every run. Names are
  `carved/<sig>/NNNNN.<ext>`. That numbering is only correct if the scan
  sees signatures in the same order. Skipping ahead without restoring the
  counters will name a new file `00001` and then skip it because `00001`
  already exists.

## Behavior to implement

1. When a carve stops, persist the next LCN to scan (the `lcn` at the
   `break`) on the session, plus the per-signature counters at that moment.
2. When a carve finishes the volume (`lcn` reached `total_clusters`), clear
   the cursor and the counters.
3. On the next carve in a **resumed** session (same source size and options
   fingerprint — `session::begin` already enforces that), start `lcn` at the
   saved cursor and initialize counters from the saved values. Do not read
   clusters before the cursor.
4. No saved cursor (fresh session, `--force-restart`, dry-run, or a caller
   that never wrote a session) keeps today's full scan from LCN 1 with
   counters at 0.
5. A stop during the fragmented candidate-pool build, before any cluster
   read, stores no cursor (or cursor 1, which is the same as absent).
6. The TUI / CLI message stays honest: resuming does not re-read the
   already-scanned prefix. One ticker or `eprintln` line should include the
   resume LCN when a cursor is used.

Out of scope: new signatures, `$LogFile` replay, changing carve algorithms,
in-place writes to the source, a version bump.

## Suggested shape

Keep the cursor next to the session, not in a new file.

- Add `carve_resume_lcn: Option<u64>` and `carve_counters: Vec<u64>` (or a
  small map keyed by signature name) to `RecoverSession`, both
  `#[serde(default)]`.
- Add `record_carve_cursor(opts, lcn, counters)` and `clear_carve_cursor(opts)`
  beside `record_phase`. No-op when there is no session file (same rule as
  `record_phase`: dry-run and library callers that skipped `begin`).
- `carve_clusters_with` takes the resume point and initial counters, or
  reads them itself through `opts`. Prefer passing them in so unit tests
  do not need a real session file for the scan-skip assertion, and have
  the extract / mft-carve callers load the session.
- Counters passed into `emit_carved` must be the restored array, not a
  fresh `[0; SIGS.len()]`.

Do not skip `already_done`. It remains the safety net when the cursor is
missing and the scan restarts from LCN 1.

## Tests

Add them next to the existing carve stop tests in `src/recover/carve.rs`
and the session round-trip tests in `src/recover/session.rs`.

1. **Scan skip.** Stop mid-volume (the existing `StopOnProgress` pattern).
   Second `carve_clusters_with` with the saved cursor performs zero
   `read_exact_at` calls below that LCN (count them on a `SectorReader`
   wrapper) and still carves a signature planted past the cursor.
2. **Numbering.** After that second run the new file is `00002`, not a
   second `00001`. The first file's bytes are unchanged.
3. **Completion clears the cursor.** A scan that reaches the end leaves
   the session field empty, so the following run starts at LCN 1 again.
4. **Old session JSON.** A `session.json` without the new fields
   deserializes and behaves as "no cursor".

## Docs in the same change

- `docs/roadmap.md`: one completed-table row is **not** required (no
  version bump). Add a short `## v0.19.0 — carve resume (in progress)`
  section that points at this file, or mark it shipped if the work lands
  in full. Do not rewrite the v0.18 section.
- `README.md`: one sentence on `recover --carve` that a stopped scan
  continues from the last cluster instead of re-reading the prefix.
- `docs/spec-gaps.md`: no new matrix row. This is not a new NTFS structure.

## Rules

- `cargo build`, `cargo test`, `cargo build --no-default-features`, and
  `cargo clippy --all-targets -- -D warnings` (both feature sets) stay at
  zero warnings.
- Commit on a branch `feat/carve-resume` if you use a worktree; otherwise
  commit on the current branch only when the tests above are green.
- No push. No `Cargo.toml` version change. No AUR / `pkgrel` edits.

## Done when

A stopped carve followed by a re-run does not read clusters before the
saved LCN, assigns the next carved file the next number, clears the cursor
on a completed scan, still loads a pre-v0.19 `session.json`, and the four
commands above are clean.
