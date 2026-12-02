# chkntfs

A Linux-native NTFS consistency checker and repair tool, written in Rust.

Born out of a real situation: an NTFS disk that Linux refuses to mount, a
`ntfsfix` that silently clears flags without telling you anything, and the
usual advice "plug it into Windows and run chkdsk". chkntfs does what
`ntfsfix` should have done — shows you exactly what is wrong with the volume,
and fixes the safe, well-understood problems itself.

> **Warning — you use this software at your own risk.** Repairing or
> recovering filesystems can destroy data. Always keep backups and run a
> dry-run before `fix --yes`. The author is **not responsible** for any
> data loss, damage, or other consequences of using chkntfs.

```
Usage: chkntfs <COMMAND>

Commands:
  info     Show volume geometry and metadata (read-only)
  check    Run consistency checks (read-only)
  fix      Repair problems found on the volume
  recover  Extract files from an unmountable volume (read-only on source)
  image    Clone a failing drive to an image with a resumable mapfile (read-only on source)
  rescue   Probe → (optional) image → recover in one shot (read-only on source)
  tui      Win98-style Disk Doctor console (cluster map + keyboard recovery)
```

## What it checks

- Boot sector sanity, reserved fields, checksum, primary vs. backup comparison
- `$Volume` flags: dirty bit, chkdsk-requested bit, hibernation residue
- `$MFT` vs. `$MFTMirr` for every record the mirror can hold
- `$LogFile` state via real restart-page parsing: cleared / clean /
  pending transactions
- Full MFT walk: record health (magic, update-sequence fixups), in-use
  accounting, extension-record back-references, `$ATTRIBUTE_LIST`
  resolution for fragmented records
- `$UpCase` collation table and `$AttrDef` per-attribute conformance
- Cluster accounting: every cluster referenced by every file's runlist vs.
  the `$Bitmap` — leaked clusters, cross-linked clusters
- `$MFT`'s own `$BITMAP` vs. record in-use flags
- Directory graph: `$FILE_NAME` parent references (orphan detection),
  `$INDEX_ROOT`/INDX B+ tree walks (ordering, index bitmaps, reachability),
  filename↔MFT cross-checks, MFT sequence numbers, hard-link counts
- `$STANDARD_INFORMATION` presence and timestamp sanity
- View indexes: `$Secure` `$SDH`/`$SII` (with security-id cross-checks),
  `$ObjId` `$O`, `$Quota` `$Q`, `$Reparse` `$R` per-index collation
- `$Secure:$SDS` descriptor stream: entry hash/offset/second-copy validation,
  orphan descriptors, `$SII` ↔ `$SDS` data agreement
- `$Quota $Q` usage vs. per-owner byte totals recomputed from the MFT walk
- USN change journal reporting; extended attribute (`$EA`) chain validation
- Compressed file data: compression units are actually decompressed and
  verified (libntfs-3g `ntfs_decompress` port)
- Windows-illegal names (`filename.windows-illegal` warnings): forbidden
  chars, trailing `.`/` `, reserved `CON`/`PRN`/`COM1`–`9`/`LPT1`–`9` —
  same rules as the Arch Wiki / ntfs-3g `windows_names` mount option

`check` exits non-zero when errors are found, prints severities, and speaks
JSON (`--json`).

If the kernel `ntfs3` driver refuses a volume with `volume is dirty and
"force" flag is not set`, run `chkntfs fix <dev> --yes` (after a dry-run)
rather than mounting with `force`. When `hiberfil.sys` is present (Windows
hibernation / Fast Startup), `check` emits `volume.hibernated` and `fix`
refuses to plan clear-dirty until you fully shut down Windows (`powercfg /h off`);
`--force` overrides with a loud warning.

## What it fixes

| repair | notes |
|---|---|
| clear dirty flag | the dirty bit that makes Linux `ntfs3` refuse the volume; blocked when `hiberfil.sys` hibernation markers are detected unless `--force` |
| sync `$MFTMirr` | copies divergent records from `$MFT`, byte-for-byte, like chkdsk.exe does |
| reset `$LogFile` | only when the journal is not already empty |
| restore boot sector | primary destroyed -> recover from backup (and vice versa) |
| fix boot checksum | Windows-style checksum at 0x52, primary + backup |
| reconstruct lost index blocks | rebuild a directory's lost INDX block from the children that still claim it, USA fixups applied |
| insert/replace index entries | missing entries inserted at the collation-correct leaf position; corrupted keys replaced; dangling crash-garbage entries removed |
| complete interrupted renames | sync index entry ↔ `$FILE_NAME` parent both directions |
| found.000 adoption | genuine orphans (invalid parent, no entry anywhere) get a new `found.000` directory in the root |
| index leaf / parent split | when a leaf (or internal node) is full, allocate a new index VCN, split, and cascade the median up through parent INDX blocks into `INDEX_ROOT`; grows `$I30` bitmap when needed |
| `INDEX_ROOT` → allocation | convert a resident-only directory to a LARGE index (`$INDEX_ALLOCATION` + `$I30` bitmap) so inserts fit |
| `$ATTRIBUTE_LIST` spill | when the base MFT record has no room, move `$INDEX_ALLOCATION` / `$I30` into an extension record and insert `$ATTRIBUTE_LIST` so INDEX_ROOT growth and conversion can proceed; if the base record is genuinely full, oversized movable attributes move to the extension record too |
| view-index prune | `--deep`: drop dangling/mismatched `$Reparse`/`$ObjId`/`$Secure` view-index entries; attribute side wins on mismatch |
| `$UsnJrnl` reset | `--deep`: truncate/reset corrupt `$UsnJrnl:$J` header region (not content replay) |
| `$SDS` rebuild | `--deep`: rewrite `$Secure:$SDS` sorted by security hash with valid offsets (ntfs-3g `secure.c` 16-byte alignment + 256 KiB double-copy rules), heal hash-mangled entries, drop orphan descriptors, and resync `$SII`/`$SDH` (resident roots or index-block trees); files whose descriptor was lost are re-pointed to an equivalent/inherited descriptor via their `$STANDARD_INFORMATION` security_id |
| quota reaccount | `--deep`: recompute `$Quota $Q` `bytes_used` per owner from the MFT walk and prune dangling `$O` owner-id↔SID map entries |
| `$Bitmap` repair | set-only: marks referenced-but-unallocated clusters, never frees |
| separate cross-linked clusters | `--deep`: the lowest in-use MFT record keeps a shared cluster; each later owner gets a byte copy in a newly allocated cluster and a rewritten runlist |
| `$BadClus` rescan | `--deep --rescan-bad`: re-read clusters listed in `$BadClus:$Bad` and drop ones that now read clean (chkdsk `/b` after cloning to healthy media) |
| link counts | MFT record link count repaired to match `$FILE_NAME` count |
| `$STANDARD_INFORMATION` timestamps | zeroed times restored from `$FILE_NAME` (chkdsk parity) |

Deep repairs live behind `fix --deep`; everything is dry-run by default and
`--yes` is required to write.

Safety properties:

- `fix` is a **dry-run by default**; pass `--yes` to write
- every write is planned byte-precisely and displayed before it happens
- refuses to clear the dirty flag while other structural errors remain
  (unless you insist with `--force`) — those genuinely need Windows chkdsk
- refuses to clear the dirty flag when hibernation/`hiberfil.sys` is detected
  (override with `--force` only after a full Windows shutdown)
- opens the device read-only for everything except `fix --yes`

## Recovery

When a volume will not mount and `fix` cannot make it mountable, `recover`
pulls files **out** — always read-only on the source, writing only to
`--output`:

```sh
chkntfs recover /dev/sdX --output /tmp/recovered
chkntfs recover broken.img --output /tmp/out --rescue --hash
chkntfs recover broken.img --output /tmp/out --dry-run   # list only
chkntfs recover broken.img --output /tmp/out --deleted   # also undelete free MFT records
chkntfs recover broken.img --output /tmp/out --carve     # signature-carve free clusters
chkntfs recover broken.img --output /tmp/out --carve --fragmented   # also reassemble fragmented files
chkntfs recover broken.img --output /tmp/out --deleted-hints
chkntfs recover broken.img --output /tmp/out --mft-carve  # $MFT runlist itself destroyed
```

| capability | notes |
|---|---|
| boot present | walks the MFT, rebuilds paths from `$FILE_NAME` parents |
| boot destroyed | bootless MFT discovery (FILE scan + self-validating cluster size via `$MFT` runlist) |
| `--rescue` | on I/O error, sector demotion + zero-fill (ntfsclone-style); optional `--io-timeout-ms` / `--skip-after` / `--skip-bytes` adaptive skip-ahead; mark file `partial` |
| `--map FILE` | `bad` and `nontried` ranges in an image mapfile are unreadable gaps (zero-filled, status `partial`), not bytes read from the image |
| shredded MFT | extracts every file whose records still parse; others appear in the JSONL manifest |
| destroyed `$MFT` runlist | `--mft-carve`: full-device FILE/INDX record scan, record numbers recovered from the `(record, sequence)` reference web, synthetic `mft-<offset>/` ids for unmatched records, `lost+found/` fallback (whole-device sequential scan, so expect throughput-bound runtime) |
| lost+found | cycles / missing parents land under `lost+found/` with sanitized names |
| named streams (ADS) | extracted as `path:stream`; `stream` field in the manifest |
| reparse / junctions | noted in the manifest (tag decoded); targets are not followed |

| encrypted streams | skipped with an `encrypted` manifest note (out of scope) |
| `--deleted` | free MFT records under `deleted/`; only when all data clusters are still free in `$Bitmap` (resident `$DATA` always eligible); status `deleted` |
| `--deleted-partial` | implies `--deleted`; extract even if clusters were reused (status `partial`, reason `clusters reused`) |
| `--deleted-hints` | implies `--deleted`; merge `$UsnJrnl` / `$LogFile` name/parent hints into path reconstruction |
| `--carve` | free-cluster signature scan (JPEG/PNG/GIF/PDF/ZIP/ELF/PE, plus OLE/MP4/MP3/SQLite) into `carved/`; status `carved`. OLE, MP4, ID3 MP3, and SQLite are accepted by a header rule (sector shift, ftyp atom size, syncsafe size, or page size) rather than a footer. A stopped scan continues from the last cluster instead of re-reading the prefix |
| `--carve --fragmented` | PhotoRec-style block-scoring reassembly of files split across discontiguous free clusters. Uses `$Bitmap` when it is readable; otherwise clusters no in-use run references (`mft-unref`), or a per-header window of `--fragmented-budget` clusters when those runs do not decode (`header-window`). Statuses `carved-frag` (reassembled) and `carved-partial` (best-effort when no chain fully validates); `--fragmented-budget N` caps clusters per file (default 256) |
| `--auto-fallback` | zero-decision mode: on MFT discovery failure automatically fall back to `--mft-carve`, then signature-carve free clusters (contiguous only) after the tree pass; resume-stable (session fingerprint = mode union) |
| `--partition-scan` | whole-disk multi-volume recover into `output/vol-N/` (explicit flag; does not auto-steal bootless R2 paths); `--vol N` recovers only volume index N (0-based) |

**Partition scan.** `chkntfs info` on a whole-disk image with no boot at LBA 0
lists NTFS volume candidates (offset/size/serial/score). Use
`recover --partition-scan [--vol N]` to extract and recover each volume.
A fixed VHD (`conectix` footer, disk type 2, original size plus 512 equals the file size) is read by `info`, `recover`, and `rescue` as that payload, so partition scan and bootless MFT discovery ignore the footer, and a dynamic or differencing VHD stays a raw image.

For a dying drive, **image first** and recover from the copy. `image` is
ddrescue-style: skim → forward/reverse → sector retry, tracked in a resumable
text mapfile (`finished` / `nontried` / `bad`). Re-run the same command to
resume or retry bad ranges:

```sh
chkntfs image /dev/sdX rescue.img --map rescue.map
chkntfs image /dev/sdX rescue.img --map rescue.map --io-timeout-ms 3000   # adaptive
chkntfs recover rescue.img --output /tmp/recovered
```
Adaptive timeouts / skip-ahead apply to `image` the same way as `recover --rescue`.
A missing destination with a valid map keeps bad marks and re-copies finished ranges.

**One-shot rescue.** `rescue` probes the drive (Stable / Degraded / Dying), images
into `output/disk.img` + `disk.map` when needed, then recovers with deleted +
hints + hash (rescue reader when reading the raw source). When that image is
the recover source, its mapfile is passed through so `bad` and `nontried`
ranges stay gaps. Re-run to resume.
Best-effort SMART health via external `smartctl` is probed at start/end when
available; if the imaging pass shows a worsening error rate, recover I/O is
tightened automatically.

```sh
chkntfs rescue /dev/sdX1 --output ~/rescued
chkntfs rescue --output ~/rescued          # auto-pick when exactly one candidate
```

**Drive health.** `info` / `check` also surface best-effort SMART via external
`smartctl` (optional; skipped silently when missing).

A JSONL manifest (`recover-manifest.jsonl`) records path, MFT record, size,
status (`ok` / `deleted` / `carved` / `carved-frag` / `carved-partial` / `mft-carved` / `partial` / `failed` / `skipped` / `encrypted`), optional
stream name, SHA-256, and unreadable byte ranges.

**Resumable sessions.** `recover` also writes `session.json` (source, source
size, an options fingerprint, timestamps, last phase) into `--output`. Re-running
the same command after an interruption keeps the manifest (append mode) and
skips files already recovered (`ok` / `partial` / `deleted` / `carved*` /
`mft-carved`); `failed` / `skipped` / `encrypted` entries are retried. If the
options or source size differ from the original run it refuses with a clear
error; pass `--force-restart` to discard prior progress. `--dry-run` never
touches session state. (The TUI always starts fresh.)

## TUI — Disk Doctor (`chkntfs tui`)

Win98-defrag-style single screen: cluster map, permanent legend, action bar,
toggle row, and ticker. No menus; every option is a visible single-key shortcut.

```sh
sudo chkntfs tui /dev/sda1   # real disks need root (or disk-group) access
chkntfs tui                  # discover /dev/sd* / nvme* partitions
chkntfs tui ./broken.img     # file images work without sudo
cargo build --no-default-features   # build without the optional tui feature
```

Permission denied on open no longer exits the TUI: the ticker shows a
`sudo chkntfs tui …` hint and you can quit with `Q`.

| Key | Action |
|---|---|
| `Tab` / `B` | next / previous drive |
| `C` | check (paints the cluster map live) |
| `I` | fix dry-run plan; `I` / `Y` again applies (`--yes`) |
| `G` | image drive → `output/disk.img` + `disk.map` (prefer for dying HDDs) |
| `A` | auto-rescue: probe → optional image → recover (prefers completed image) |
| `D` / `R` / `M` | recover deleted / carve(+frag) / mft-carve (uses image when complete) |
| `1`–`8` | toggles: rescue, deep, frag, hints, partial, budget, hash, dry |
| `O` | cycle output directory |
| `S` / `P` | stop / pause (stop during image/recover/carve; pause between fix batches) |
| `V` | browse recovered tree (manifest status); `Enter` detail |
| `Z` / `L` / `Q` | zoom grid / log pane / quit |

Legend glyphs (also work on monochrome terminals): `▓` allocated, `░` free,
`▒` reading, `█` writing, `◆` bad, `▲` fixed, `♥` recovered, `●` carved.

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
./target/release/chkntfs recover /dev/sdX --output /tmp/out --dry-run
sudo ./target/release/chkntfs tui /dev/sdX          # Disk Doctor console
```

The test suite builds deliberately-corrupted NTFS images with `mkntfs` and
verifies repairs with `ntfs-3g.probe`, plus recover scenarios (byte-identical
extract, boot-shred, mft-shred, rescue):

```sh
tests/populate_pop.sh     # build populated fixture + sha256 manifest
tests/make_fixtures.sh    # builds fixtures, corrupts them, runs check/fix/recover
cargo test
```

Hacking / quality gates: `cargo clippy --all-targets -- -D warnings` must
be clean (zero-warnings rule) and the full `tests/make_fixtures.sh` fixture
suite must pass before any change lands. Parser fuzzing has two layers: `cargo test` runs `tests/fuzz_smoke.rs`
(no extra deps, this is the CI gate). `fuzz/` holds libFuzzer targets for
the same parsers and is not part of CI. They build on stable (needs
`clang`); coverage-guided mutation needs a nightly compiler.

```sh
cd fuzz && cargo build --bins
./target/debug/mft -runs=10000
```

## Out of scope (for now)

The locked command list and the rescue lane that is still allowed to grow
are in [docs/v1-boundary.md](docs/v1-boundary.md).

- Full `$LogFile` redo/undo transaction replay (reset ≠ replay).
- EFS decryption; USN journal content rewrite (structural reset/prune only).
- Inventing `$SDS` descriptor *content* — the v0.9.0 rebuild re-points files
  with lost descriptors to equivalent/inherited descriptors and never
  fabricates ACLs.
- Writing anything to the source volume during recovery.
- A model inside the tool: generated file bytes, or an agent choosing repairs.

## Packaging (AUR)

See [PACKAGING.md](PACKAGING.md) for Arch/AUR/`optdepends` notes. A sample
PKGBUILD lives in [dist/aur/PKGBUILD](dist/aur/PKGBUILD).

## Disclaimer

chkntfs is provided **as is**, without warranty of any kind. The author is
not responsible for data loss, corruption, or damage resulting from its use.
Back up important volumes before running `fix --yes`.

## License

MIT — see [LICENSE](LICENSE).
