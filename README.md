# chkntfs

A Linux-native NTFS consistency checker and repair tool, written in Rust.

Born out of a real situation: an NTFS disk that Linux refuses to mount, a
`ntfsfix` that silently clears flags without telling you anything, and the
usual advice "plug it into Windows and run chkdsk". chkntfs does what
`ntfsfix` should have done — shows you exactly what is wrong with the volume,
and fixes the safe, well-understood problems itself.

```
Usage: chkntfs <COMMAND>

Commands:
  info    Show volume geometry and metadata (read-only)
  check   Run consistency checks (read-only)
  fix     Repair problems found on the volume
```

## What it checks

- Boot sector sanity, primary vs. backup boot sector comparison
- `$Volume` flags: dirty bit, chkdsk-requested bit, hibernation residue
- `$MFT` vs. `$MFTMirr` for every record the mirror can hold
- `$LogFile` state (empty / cleared / pending transactions)
- Full MFT walk: record health (magic, update-sequence fixups), in-use
  accounting, extension-record back-references
- Cluster accounting: every cluster referenced by every file's runlist vs.
  the `$Bitmap` — leaked clusters, cross-linked clusters
- `$MFT`'s own `$BITMAP` vs. record in-use flags

`check` exits non-zero when errors are found, prints severities, and speaks
JSON (`--json`).

## What it fixes

| repair | notes |
|---|---|
| clear dirty flag | the "Windows was hibernated / fast startup" flag that makes the Linux `ntfs3` driver refuse the volume |
| sync `$MFTMirr` | copies divergent records from `$MFT`, byte-for-byte, like chkdsk.exe does |
| reset `$LogFile` | only when the journal is not already empty |
| restore boot sector | primary destroyed -> recover from backup (and vice versa) |

Safety properties:

- `fix` is a **dry-run by default**; pass `--yes` to write
- every write is planned byte-precisely and displayed before it happens
- refuses to clear the dirty flag while other structural errors remain
  (unless you insist with `--force`) — those genuinely need Windows chkdsk
- opens the device read-only for everything except `fix --yes`

## Why the fix semantics are trustworthy

The repair logic was cross-verified by reverse-engineering the actual
binaries it replaces: REA (github.com/morluto/rea) + Ghidra decompiled
`ntfs_volume_write_flags` and `ntfs_logfile_reset` from the installed
`libntfs-3g.so.91`, confirming the flags location/mask and journal-reset
behavior, against upstream `ntfsprogs/ntfsfix.c`. Details, including what
plain `ntfsfix` really does (hint: it *sets* the dirty flag to schedule
Windows chkdsk), are in [docs/rea-findings.md](docs/rea-findings.md).

## Build and test

```sh
cargo build --release
./target/release/chkntfs info /dev/sdX
sudo ./target/release/chkntfs check /dev/sdX
sudo ./target/release/chkntfs fix /dev/sdX          # dry-run, prints plan
sudo ./target/release/chkntfs fix /dev/sdX --yes    # apply
```

The test suite builds deliberately-corrupted NTFS images with `mkntfs` and
verifies repairs with `ntfs-3g.probe`:

```sh
tests/make_fixtures.sh    # builds fixtures, corrupts them, runs check/fix/probe
cargo test
```

## Out of scope (for now)

- Orphan reconnection into a `found.000` directory, `$Bitmap` rebuild from
  scratch, directory index (B-tree) repair — the chkdsk deep end, tracked as
  milestone M4.
- Windows-only structures: USN journal repair, quota repair, full `$LogFile`
  transaction replay.

## License

MIT.
