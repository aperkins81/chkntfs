# v0.13.0 — one-command auto rescue for ancient drives

Goal: recovering data from an old/failing NTFS drive should be **one
command with zero decisions**. The user plugs in the drive and runs:

```
chkntfs rescue /dev/sdX1 --output ~/rescued
# or, with exactly one NTFS candidate on the bus:
chkntfs rescue --output ~/rescued
```

chkntfs decides *everything* else: whether to image first, how
aggressively to read, which recover modes to run, and in what fallback
order. No prompts at any point. Never writes to the source drive.

## UX principles

1. **Auto over ask.** No interactive questions, no confirmation gates.
   The only required argument is the output directory (never guess where
   hundreds of GB land).
2. **Safety over cleverness.** If no device is given and more than one
   NTFS candidate exists, list the candidates and exit non-zero —
   imaging/recovering the wrong ancient drive wastes its remaining life.
3. **Most-precious-data-first ordering.** Named live tree → deleted MFT
   records (+ hints) → signature carve. Every stage is resumable, so a
   Ctrl-C keeps partial results and a re-run continues.
4. **Quiet confidence.** One concise progress line per stage; at the end
   a summary block (files by status, bad-sector total, stage timings)
   plus next-step hints *only* for stages that did not complete.

## Pipeline (new `src/rescue/mod.rs`)

```
rescue DEVICE --output DIR
  ├─ 1. probe & classify the drive (src/rescue/probe.rs)
  │     reads: boot sector, $MFT first sectors, 8 scattered samples,
  │             1 MiB sequential tail — all through a short-timeout reader
  │     classify: Stable | Degraded | Dying
  │       Stable    → 0 errors, no timeout trips       → skip imaging
  │       Degraded  → any recovered-after-retry sector → image (gentle adaptive)
  │       Dying     → any hard error / >2 timeout trips → image (aggressive)
  ├─ 2. (if imaged) chkntfs image → output/disk.img + output/disk.map
  │     Dying defaults: --io-timeout-ms 2000 --skip-after 2 --skip-bytes 131072
  │     Degraded defaults: 5000 / 4 / 65536 (current defaults)
  ├─ 3. recover from image (or source when Stable), resume-aware:
  │     recover opts: deleted + deleted_hints + hash, rescue reader when
  │     reading the raw source, auto_fallback = true
  └─ 4. summary
```

- Stage state goes in the existing `session.json` (`session::record_phase`
  with phases `image`, `recover`); re-running the same command resumes:
  mapfile continues imaging, manifest skips recovered files. The
  `image`→`recover` hand-off prefers `output/disk.img` exactly like the
  TUI's `recover_source_prefers_existing_image` rule (size must match).
- Probe results are *also* recorded (one line in session.json via a new
  `probe` field) so a resume does not re-probe a drive that is already
  imaged.
- Never invokes `fix`, never mounts, never writes to source.

## Recover auto-fallback (extract.rs, `auto_fallback`)

`RecoverOptions` grows `auto_fallback: bool` (default false; CLI flag
`recover --auto-fallback` exposes it for power users).

- When the normal MFT-walk path fails discovery **and** `auto_fallback`
  is set, automatically re-run as mft-carve (same code path as
  `--mft-carve`) instead of printing the "run again with --mft-carve"
  hint. Log one line: `MFT unusable — falling back to MFT carving`.
- After the tree pass (normal or mft-carved), when `auto_fallback` is
  set, run the signature carve (`carve`, contiguous — no `--fragmented`)
  automatically so unlinked files are still captured.
- Fallback behavior must be **resume-stable**: the session fingerprint
  treats `auto_fallback` runs as the union of their effective modes, so
  `rescue` resume never rejects its own session. Simplest correct rule:
  include `auto_fallback` in `fingerprint()` as the literal mode set it
  expands to (`deleted+hints+carve`), documented in the function.

## Deliverables & acceptance

- `chkntfs rescue` subcommand; `chkntfs recover --auto-fallback` flag.
- Man page `rescue` section + README row/example; roadmap row.
- Tests (unit, fixture-based):
  - probe classifier: synthetic readers → Stable/Degraded/Dying matrix.
  - auto-fallback: an mft-shredded fixture recovered via
    `--auto-fallback` produces the same manifest statuses as an
    explicit `--mft-carve` run (scenario R3a fixture is reusable).
  - pipeline resume: interrupted `rescue` re-run completes without
    re-imaging (map reused, no duplicate manifest entries).
- Gates: `cargo build` / `cargo test` / `--no-default-features` /
  `clippy --all-targets -- -D warnings` zero warnings on every branch;
  full `tests/make_fixtures.sh` green after merge.

## Branch split (parallel agents, additive-union merges)

- `feat/recover-auto-fallback` — extract.rs + session fingerprint +
  `recover --auto-fallback` flag + tests. Does NOT touch `src/rescue/`.
- `feat/rescue-pipeline` — new `src/rescue/` (mod + probe), device
  auto-pick (promote the TUI's `discover_ntfs_candidates` scan into a
  tui-independent helper in `src/rescue/mod.rs`), `rescue` subcommand,
  docs. Does NOT reference `auto_fallback` — merge wires that one line.
- Expected conflicts: `main.rs` (additive), README/man/roadmap (additive).
- TUI integration (a one-key auto-rescue) is explicitly **out of scope**
  for v0.13; this is the headless zero-interaction path.
