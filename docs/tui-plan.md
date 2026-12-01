# v0.10 plan — TUI: Win98-style defrag console + keyboard-first recovery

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
| `1`..`9`, `0` | flip toggles (rescue, deep, frag, hints, partial, budget…) |
| `O` | set output directory (one-line inline prompt, no dialog) |
| `P` | pause/resume between phases (never mid-write — see abort rules) |
| `S` | stop current op at the next safe point |
| `G` | grid zoom: cycle bucket size (per-cluster ↔ coarse) |
| `L` | toggle log pane expansion (last 200 lines, scrollable) |
| `V` | after a recover: view manifest; `Enter` browse recovered tree |

## The rusty-metal-HDD recovery console

The `D`/`R`/`M` recover screens are the headline use case: old drives with
bad sectors.

- **Rescue is default-on in recover mode**: red `◆` cells accumulate where
  reads fail; retry storms are visible (cell pulses); `SectorReader`'s
  `UnreadableRange` tracking feeds the grid directly, so you *watch* the
  drive die and know exactly which regions were unreadable.
- Per-op stats strip: sectors read, read errors, partial files, recovered
  bytes, manifest path. After completion, `V` browses the manifest and
  recovered tree with a simple pager.
- Recommended flow for a dying drive is one keypress sequence:
  `Tab` (pick drive) → `O` (output dir) → `D` (deleted recover) and/or
  `R`/`M` — the toggles row already shows rescue:1, hints:1, frag:1.

## Engineering plan

- **Phase P1 — progress events (headless-first).** New `src/events.rs`:
  `ProgressSink` trait + `ProgressEvent { PhaseStart/ClusterRead{range}/
  FixWrite{plan}/Bad{range}/Recovered{..}/Carved{..}/Stats }`. Wire through
  check → fix → recover cores. CLI keeps a `NullSink` (or quiet bar) so
  headless behavior and performance are unchanged. This is the refactor
  that makes the TUI possible; land it before any rendering.
- **Phase P2 — TUI shell.** New `chkntfs tui` subcommand, `src/tui/` module.
  ratatui + crossterm deps behind a cargo feature `tui` (default on, so
  AUR/package builds can opt out and keep the dep tree lean). Drive list,
  grid renderer + bucket aggregation math, legend/action bars, keymap.
- **Phase P3 — fix visualization + safe abort.** Write-plan events render
  yellow; `I` confirm flow mirrors dry-run → `--yes`. Abort rule: `S`/`P`
  take effect only *between* planned write batches — an in-flight write
  batch always completes; message states this explicitly.
- **Phase P4 — recovery console.** Recover screens, rescue grid, manifest
  browser, all flags surfaced as toggles.
- **Phase P5 — polish.** Win98 aesthetic pass (palette, glyphs, title),
  man page `chkntfs.1` TUI section, README screenshots section.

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
