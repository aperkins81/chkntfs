# v0.16.0 — whole-disk partition-less recovery

## A. `feat/partition-scan` — `src/recover/partscan.rs`
- Scan a raw whole-disk device/image for NTFS boot sectors (OEM `NTFS    `
  + 0xAA55) and matching backup boot sectors (`BootSector::backup_boot_offset`
  logic relative to each candidate).
- Emit `Vec<VolumeCandidate { offset, size, serial, boot_score }>` deduped by
  (size, serial) preferring higher boot_score (primary+backup agree).
- Library API `scan_ntfs_volumes(reader)`; unit tests with a synthetic image
  containing two planted boots.

## B. `feat/multi-volume-recover`
- When `recover` / `rescue` is pointed at a whole disk with no mountable
  single volume at LBA 0, auto-run partscan and recover each candidate into
  `output/vol-<n>/` with its own manifest/session.
- CLI: `--partition-scan` flag on recover (default on for rescue when boot
  at 0 fails); `--vol N` to select one.
- Docs: README + man.

## Rules
Zero warnings, commit to branch, no push, no version bump.
Builds on R2 bootless discovery patterns in `src/recover/discovery.rs`.
