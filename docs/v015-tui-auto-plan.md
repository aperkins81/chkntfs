# v0.15.0 — TUI auto rescue + status flags

## A. `feat/tui-auto-rescue`
- Key `A` in `src/tui/mod.rs` runs `rescue::run_rescue_on` for the selected
  drive into `app.output` (background thread + ProgressSink like G/D/R/M).
- Progress ticker: "auto-rescue: probe|image|recover …"; on completion show
  the rescue summary line in the ticker / log pane.
- Prefer existing completed image the same way D/R/M already do.
- Do not block the UI event loop; cooperative `S` stop should set the same
  AtomicBool pattern other ops use if rescue gains stop support; otherwise
  document that A is non-interruptible for v0.15.
- Tests: key dispatch unit test that `A` schedules the op (mock/stub ok).
- Docs: `docs/tui-plan.md` key table + README TUI keys.

## B. `feat/tui-flags-display`
- Header shows compact flags when known: `HIBER` (from hiber detect if
  v0.14 merged), `DIRTY`, and bad-cluster count if cheap to read.
- If hiber module absent at branch time, show DIRTY only and leave a
  `HIBER` hook behind `#[cfg]` or a soft call that returns None.
- Sync `docs/tui-plan.md` header mockup.

## Rules
Zero warnings, commit to branch, no push, no version bump, no roadmap edit.
