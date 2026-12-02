# v1 feature boundary

The commands below are the product. Check and fix do not gain new repair
classes. Rescue may still grow, as more ways to copy bytes off an old or
dying disk. Version stays 0.19.0 until the polish queue at the bottom is
green. No release tag before that.

## Locked surface

| command | role |
|---|---|
| `info` | geometry and metadata, read-only; whole-disk images with no boot at LBA 0 list NTFS volumes |
| `check` | consistency report, read-only, non-zero exit on errors, `--json` |
| `fix` | dry-run unless `--yes`; `--deep` for the repairs in the README fix table, including cross-link separation |
| `recover` | extract to `--output`, read-only on the source |
| `image` | multi-pass image with a resumable mapfile, read-only on the source |
| `rescue` | probe, then image when the drive looks unhealthy, then recover |
| `tui` | the same jobs from the Disk Doctor console |

`recover` already includes deleted-file extraction (`--deleted`,
`--deleted-partial`, `--deleted-hints`), signature carve (`--carve`, resume
from the last cluster, `--fragmented`), `--mft-carve`, `--auto-fallback`,
`--partition-scan`, and adaptive I/O (`--rescue` with timeout and skip).
`fix` already includes dirty-flag clear (refused when hibernation markers
or other errors remain), `$MFTMirr` sync, `$LogFile` reset, boot restore,
index repair, `$SDS` rebuild, quota reaccount, set-only `$Bitmap` repair,
`$BadClus` rescan, and cross-link separation.

Cross-link separation is part of this surface. The version stays 0.19.0
until a later release commit.

Every fix write is a planned before/after byte range. `fix` without `--yes`
writes nothing. `recover`, `image`, and `rescue` never write the source.

## Non-goals

These stay out. They are not a backlog.

- Full `$LogFile` redo/undo replay. Resetting an empty or junk journal is in.
- EFS decryption.
- USN journal content replay. The structural `$UsnJrnl:$J` reset is in.
- Inventing `$SDS` security-descriptor content. Re-pointing a file at an
  existing or inherited descriptor is in.
- Writing the source volume during `recover`, `image`, or `rescue`.
- A model inside the tool: no generated file bytes, no agent choosing
  repairs, no AI integration.

## Open lane: rescue

More ways to get files off an old or dying disk are in scope, provided they
stay read-only on the source and every output byte comes from a sector that
was read or is recorded as a gap.

That means harder imaging, another container once the NTFS layer cannot
explain the bytes, and tighter resume behavior. It does not mean a new
`fix --yes` repair, and it does not mean a model. New rescue behavior needs
a fixture and a README/man-page line in the same change. Check and fix stay
as frozen above.

## Polish queue

Closed 2026-12-03. The roadmap release checklist still applies to the next
version bump.

1. Cross-link split is in `chkntfs.1` and spec-gaps row 14, with the code
   and scenario X. This change commits it. The version stays 0.19.0.
2. `tests/make_fixtures.sh` on this tree: 28 scenarios, 66 PASS, 0 FAIL.
   Scenario X passed. E2b passes as a skip (no NODE INDX on that fixture).
   V6 passes as a skip (no `$UsnJrnl` on that fixture).
3. README lists `image`. README out-of-scope, `docs/spec-gaps.md`,
   `docs/out-of-scope-status.md`, and `chkntfs.1` match the locked surface,
   including the model non-goal.

A later release commit may bump the version. Until that tag, no new check
or fix feature.
