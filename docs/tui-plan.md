# v0.10 plan — TUI: Win98-style defrag console + keyboard-first recovery

> **Status: shipped.** All phases P1–P5 landed and shipped in **v0.10.0**
> (`chkntfs tui`, cargo feature `tui`, default on). This document is the
> design record — see the README TUI section for the shipped surface.

Next major feature after the v0.7–v0.9 branches land (the recovery console
surfaces their flags, so this builds on the merged result).

## Design answer up front: no menus

Everything lives on one screen at all times — Win98 Defrag style. Every
option is a single-key toggle shown in an action bar; every grid color is
explained in a legend that never disappears; a one-line ticker shows what
the program is *doing* right now (reading / writing / fixing / carving /
investigating). No nested dialogs, no hidden `?` help, no mouse required.

## Screen layout (single pane, fixed regions)

```
 chkntfs — Disk Doctor                                    drive 1 of 3
┌─ /dev/sdb · NTFS · 2.0 TB · DIRTY ───────────[Tab] next drive─┐
│ ▓▓▓▓░░░▓▓▓▒▒▒▓▓▓▓░░░░▓▓▓▓▓▓░░░░░▓▓▓▓▓▓▓▓▓▓▓░░░░░▓▓▓▓        │
│ ▓▓░░░░▓▓▓▓▓▓▓▓▓▓▓▒▒▒▓░░░▓▓▓▓▓░░░░░▓▓▓▓▓░░░░▓▓▓▓▓▓▓▓        │  cluster map
│ ... (grid fills most of the screen) ...                     │
├─ Legend ────────────────────────────────────────────────────┤
│ ▓ allocated   ░ free        ▒ reading now   █ writing/fixing │
│ ◆ bad sector  ▲ fixed       ♥ recovered     ● carved hit    │
├─ Actions ───────────────────────────────────────────────────┤
│ [C]heck   f[I]x --yes   [D] recover deleted   ca[R]ve       │
│ [M]ft-carve  [Q]uota...   [S]top   [T]oggles   [O]utput dir  │
├─ Toggles (1=on · 0=off) ────────────────────────────────────┤
│ rescue:1  deep:0  frag:1  hints:1  partial:0  budget:4096    │
├─ reading cluster 84,213,376 · 3 bad sectors · ETA 12:04 ────┤
└──────────────────────────────────────────────────────────────┘
```

- Toggle row is the equivalent of every CLI flag; pressing `T`-row keys flips
  them live; the current value sits right next to each name.
- Ticker line doubles as progress + live stats (phases, error counts, ETA).

## Grid semantics

- One cell = a *bucket* of clusters (auto-scaled so the whole volume maps to
  the visible grid; Win98 did the same). Cell state = worst/most-recent
  event in its bucket, per a fixed precedence: writing > bad > reading >
  fixed > recovered > carved > allocated > free.
- Palette is the retro 16-color set; allocated/free in two blues, reading
  flashes bright, writing yellow, bad red, fixed green, recovered magenta,
  carved cyan. States are also distinguished by glyph so it works on
  monochrome terminals (`░ ▒ ▓ █ ◆ ▲ ♥ ●`).

## Keyboard map (all single-key, all visible on screen)

| Key | Action |
|---|---|
| `Tab` / `B` | next/previous drive (spins a re-scan of geometry) |
| `C` | run `check` (read-only) over current drive |
| `I` | run `fix` — dry-run plan shown in ticker; `I` again confirms `--yes` |
| `D` / `R` / `M` | launch recover with deleted / carve(+frag) / mft-carve |
| `G` | image current drive → `output/disk.img` + `disk.map` (v0.12) |
| `A` | auto-rescue: probe → optional image → recover (v0.15; prefers completed image; S non-interruptible) |
| `1`..`8` | flip toggles (rescue, deep, frag, hints, partial, budget, hash, dry) |
| `O` | set output directory (one-line inline prompt, no dialog) |
| `P` | pause/resume between phases (never mid-write — see abort rules) |
| `S` | stop current op at the next safe point |
| `Z` | grid zoom: cycle bucket size (per-cluster ↔ coarse) |
| `L` | toggle log pane expansion (last 200 lines, scrollable) |
| `V` | browse recovered output tree (manifest status glyphs); `Enter` detail |

## The rusty-metal-HDD recovery console

The `G` → `D`/`R`/`M` path is the headline use case: old drives with bad
sectors (v0.12).

- **Image first**: `G` runs multi-pass `chkntfs image` into the output dir;
  map overlay paints finished/bad ranges; ticker shows rate + ETA.
- **Rescue is default-on in recover mode**: red `◆` cells accumulate where
  reads fail; adaptive skip-ahead / timeouts apply under `--rescue`.
- After imaging completes (no `nontried` left), `D`/`R`/`M` prefer
  `output/disk.img` over the live device (`src: image` in the header).
- Per-op stats strip: sectors read, read errors, partial files, recovered
  bytes, ETA, manifest path. `V` walks the recovered tree with status glyphs.
- Recommended flow:
  `Tab` (pick drive) → `O` (output dir) → `G` (image) → `D`/`R`/`M`.

## Engineering plan

- **Phase P1 — progress events (headless-first).** ✅ DONE in v0.10.0 —
  `src/events.rs` `ProgressSink` / `ProgressEvent`; wired through
  check → fix → recover; CLI keeps `NullSink`.
- **Phase P2 — TUI shell.** ✅ DONE — `chkntfs tui`, `src/tui/` behind cargo
  feature `tui` (default on); grid, legend, actions, toggles, keymap.
- **Phase P3 — fix visualization + safe abort.** ✅ DONE — `I` dry-run →
  `I`/`Y` apply; yellow Writing cells; stop between write batches;
  fault-injection test in `fix.rs`.
- **Phase P4 — recovery console.** ✅ DONE — `D`/`R`/`M` via
  `run_recover_disk_with` + toggles; `V` manifest pager; rescue default-on.
- **Phase P5 — polish.** ✅ DONE — Win98 palette/glyphs/title, man page +
  README TUI section, release v0.10.0.

## Tests

- Bucket aggregation math + state precedence: unit tests.
- Renderer snapshot tests at fixed 80×24 against a scripted event stream.
- `ProgressSink` conformance: headless `NullSink` run produces byte-identical
  manifest/plan output to today's CLI (guards the refactor).
- Safe-abort: fault-injection test proving no partial write batch.

## Risks / notes

- The events refactor touches every core module — do it on master *after*
  the three feature branches merge, not in parallel (they all touch the
  same recover/fix cores).
- ratatui/crossterm is the only notable new dependency; feature-gated.
- Terminal flicker on huge grids: render diffs only (ratatui does this).
- Not in scope: mouse support, themes, Windows.
