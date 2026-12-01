# v0.14.0 — hibernation safety + post-clone bad-cluster rescan

## 1. Hibernation detection (`feat/hibernation-safety`)

**Problem:** Windows Fast Startup / hibernation leaves the volume dirty and
`hiberfil.sys` present. Clearing the dirty flag from Linux (or deleting
hiberfil) can lose the hibernated session. chkntfs currently has no detection.

**Done means:**
- New `src/hiber.rs`: detect hibernation markers on a volume:
  - `$Volume` / boot dirty alone is not enough.
  - Look for root file named `hiberfil.sys` (case-insensitive via `$UpCase`)
    whose `$DATA` starts with the Windows hibernation magic (`HIBR` / `hibr`
    / `WAKE` variants used by Fast Startup). Treat presence of a non-empty
    `hiberfil.sys` as hibernated when the volume is also dirty; if the magic
    is unreadable, still warn when the file exists and the volume is dirty.
- `check`: emit a warning finding (e.g. `volume.hibernated`) explaining that
  Windows should be fully shut down (`powercfg /h off`) before Linux writes.
- `fix` / `plan_clear_dirty`: refuse to plan dirty-clear when hibernated
  (hard error / skipped plan item with a clear message). Other fixes may
  still plan; dirty-clear specifically is blocked. `--force` may override
  with an explicit note.
- Tests: synthetic volume / unit tests for magic detection; fixture or
  in-memory check path asserting the warning and the fix refusal.
- Docs: README + man page one-liner; do not bump version.

## 2. Bad-cluster rescan (`feat/badclus-rescan`)

**Problem:** After cloning a dying drive to healthy media, `$BadClus` /
`$Bad` may still list stale bad clusters (chkdsk `/b` analog).

**Done means:**
- `fix --deep --rescan-bad`: rebuild `$BadClus:$Bad` from an actual
  read-pass over currently-listed bad ranges (and optionally a light
  free-space sample). Clusters that now read clean are removed from `$Bad`;
  still-failing ones stay. Sparse `$Bad` runlist rewritten via existing
  runlist encode helpers.
- CLI: `--rescan-bad` requires `--deep`.
- Fixture: image with a planted stale bad-list entry that reads clean →
  plan removes it; after `--yes` check is clean.
- Docs: README + man; no version bump.

## Branch rules
- Zero warnings on all five gates.
- Commit to branch, no push, no Cargo.toml version bump.
- Expected merge conflicts: `main.rs`, README, man, roadmap (additive).
