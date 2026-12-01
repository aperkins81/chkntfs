# v0.17.0 — drive-health awareness

## A. `feat/health-probe` — `src/health.rs`
- Best-effort SMART via external `smartctl` (no Cargo dependency).
  `health::probe(path) -> Option<DriveHealth { model, reallocated, pending,
  temperature, overall: Good|Caution|Bad|Unknown }>`.
- If `smartctl` missing or fails → `None` (never an error for callers).
- Surface in `info` (extra lines), `check` (warning if Caution/Bad), TUI
  header when available.
- Unit tests parse a canned smartctl JSON/text fixture.

## B. `feat/rescue-health-escalation`
- During `rescue` imaging, track error-rate over recent windows; if the
  rate worsens, escalate AdaptiveOptions (lower timeout / raise skip) once.
- Summary includes health delta when SMART is available at start+end.
- Tests: synthetic error-rate escalation unit test (no real SMART needed).

## Rules
Zero warnings, commit to branch, no push, no version bump.
`smartctl` is optional — package as optdepends in AUR notes only at release.
