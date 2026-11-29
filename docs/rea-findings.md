# ntfsfix repair semantics — REA reverse-engineering findings

Ground truth for chkntfs's fix engine, gathered 2026-11-30 from the binaries
actually installed on this machine:

- `rea` (github.com/morluto/rea) 6.10.1 + Ghidra 12.2 (cachyos-extra-v3)
- `/usr/bin/ntfsfix` 2026.9.28 (stripped ELF x86-64 PIE, links `libntfs-3g.so.91`)
- `/usr/lib/libntfs-3g.so.91`
- Cross-checked against upstream source: `tuxera/ntfs-3g` branch `edge`,
  `ntfsprogs/ntfsfix.c`

## 1. Dirty flag (`ntfsfix -d`)

**REA evidence — decompiled `ntfs_volume_write_flags` (libntfs-3g, volume.c):**

```c
ntfs_attr_lookup(0x70 /* $VOLUME_INFORMATION */, &AT_UNNAMED, ...);
...
lVar5 = attr_start + *(ushort *)(attr + 0x14);        // resident value offset
*(ushort *)(lVar5 + 10) = param_2 & 0xc03f;            // flags at content+10
ntfs_inode_mark_dirty(...); ntfs_inode_sync(...);      // full record writeback
```

Conclusions:

- The 16-bit volume flags live at `$VOLUME_INFORMATION` content offset **+10**
  (after 8 reserved bytes + 1 major + 1 minor). chkntfs uses exactly this
  (`fix.rs`, `flags_ofs = attr.offset + content_ofs + 10`). VERIFIED.
- `VOLUME_IS_DIRTY = 0x0001` — inside libntfs's writable mask `0xC03F`.
- libntfs refuses a **non-resident** `$VOLUME_INFORMATION`; chkntfs now
  mirrors that refusal.
- libntfs writes flags through a full inode sync (MFT record rewrite with
  fixup handling). chkntfs's 2-byte in-place patch is equivalent for sector
  *body* bytes — the flags never overlap a fixup tail at any sane record
  layout, and the update-sequence array is left untouched.

**Upstream source (ntfsfix.c) — which flags change when:**

- plain `ntfsfix` (no `-d`): **sets** `VOLUME_IS_DIRTY` — the tool schedules a
  Windows chkdsk on purpose ("Set chkdsk flag, i.e. mark the partition dirty
  so chkdsk will run and fix it for us").
- `ntfsfix -d`: clears `VOLUME_IS_DIRTY` only ("However clear the flag if
  requested to do so, at this stage mounting was successful").

chkntfs's `fix` follows the `-d` semantics (clear), and — unlike ntfsfix —
refuses to clear the dirty flag when other Error-severity findings exist,
unless `--force` is passed. That is strictly safer than ntfsfix.

## 2. $MFTMirr sync (`fix_mftmirr`)

**Upstream source + binary strings:**

- ntfsfix's inventory shows `fix_mftmirr`, `fix_startup`, `fix_mount`,
  `try_fix_boot`, `fix_upcase`, `fix_self_located_mft`, `empty_journal`.
- `fix_mftmirr` compares **all** records up to `vol->mftmirr_size` (the
  $MFTMirr $DATA size / record size), not just the first four: "Since 2017,
  Windows 10 does not mirror to full $MFTMirr when using big clusters ...
  Nevertheless chkdsk.exe mirrors it fully, so we do similarly."

chkntfs's `sync-mftmirr` compares the same full set and copies divergent
records byte-for-byte from $MFT. VERIFIED equivalent. Note: because clearing
the dirty flag also modifies $MFT record 3 ($Volume), chkntfs re-reads the
source records at apply time (live-source writes) so the mirror never
receives a pre-clear stale copy — a bug class ntfsfix avoids by mounting the
filesystem and re-writing records through libntfs.

## 3. $LogFile reset (`empty_journal`)

**REA evidence — decompiled `ntfs_logfile_reset` (volume.c) and
`ntfs_empty_logfile` (logfile.c):**

```c
// ntfs_logfile_reset: open inode 2, open $DATA (0x80), then:
if (ntfs_empty_logfile(attr)) ...
// ntfs_empty_logfile: refuses resident $DATA, delegates to the fill helper
```

- The reset only touches the journal, requiring a non-resident $DATA.
- An *empty* journal reads as all `0xFF` (observed on both a fresh `mkntfs`
  image and the real "sixtygig" volume; mkntfs formats $LogFile the same
  way). chkntfs's check treats all-0xFF/all-0x00 as "cleared", and fix only
  rewrites pages that differ from 0xFF — no needless 64MB rewrite on a
  volume whose journal is already empty.

## 4. Boot sector (`try_fix_boot` / `fix_startup`)

Upstream: chkdsk never changes the sector count; ntfsfix checks the
alternate (backup) boot sector and, when usable, rewrites the primary from
it. chkntfs implements the same recovery in the reverse-damage direction as
well (restore backup from primary), and recovers a destroyed primary from
the backup (validated on a corrupted test image with `ntfs-3g.probe`).

## 5. Validation performed here

| scenario | result |
|---|---|
| fresh mkntfs image | check fully green (441/441 cluster accounting exact) |
| image + dirty flag + corrupted $MFTMirr record 3 | fix clears dirty, re-syncs mirror, post-fix check green |
| same image, `ntfs-3g.probe --readwrite` | MOUNTABLE after fix (refused before) |
| image + destroyed primary boot sector | fix restores from backup, MOUNTABLE |
| real `/dev/sda` ("sixtygig", 60 GB) read-only check | single error: dirty flag; everything else consistent (8,846,992/8,846,992 clusters, mirror in sync, journal empty) |

## REA setup notes (this machine)

- MCP registered for Cursor in `~/.cursor/mcp.json` (restart Cursor to use
  REA tools in-chat). CLI: `npx -y rea-agents <command>`.
- Ghidra engine: `/opt/ghidra` (REA auto-detected `GHIDRA_INSTALL_DIR`,
  `JAVA_HOME=/usr/lib/jvm/java-27-openjdk`).
- Hopper engine not installed: its packaged build conflicts with
  CachyOS's `zlib-ng-compat`; Ghidra covers everything we needed.
- ntfsfix itself is stripped; symbol names found by REA (fix_mount etc.)
  are `.rodata` `__func__` strings. The exported `libntfs-3g.so.91` symbols
  decompile cleanly — analyze the library, not the wrapper.
