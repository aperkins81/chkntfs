# Top-10 NTFS problems (online research) → chkntfs answers

Researched 2026-12-01 via Microsoft Learn, Arch Wiki, ntfs-3g manpages,
CGSecurity (TestDisk), AskUbuntu/SuperUser, and data-recovery vendors.
Sources: chkdsk reference, "Troubleshoot Data Corruption and Disk Errors",
"Disk space problems on NTFS volumes", ArchWiki NTFS, ntfsfix(8),
mount.ntfs-3g(8), cgsecurity.org NTFS boot/MFT repair, recovery-vendor
guides for "file or directory is corrupted and unreadable" / RAW drives.

| # | Problem (real-world frequency order) | Standard answer online | chkntfs today | Solution / gap |
|---|---|---|---|---|
| 1 | Dirty volume: ntfs3 refuses mount ("volume is dirty and force flag is not set"), Windows schedules chkdsk | `ntfsfix --clear-dirty` or `chkdsk /f` | **COVERED** — `check` reports dirty state; `fix` repairs + clears via planned, previewed writes | none |
| 2 | Hibernated Windows / Fast Startup → ntfs-3g forces RO or refuses RW mount; naive users delete hiberfil.sys and lose sessions | boot Windows fully; `powercfg /h off`; `remove_hiberfile` (dangerous) | **GAP** — no hibernation detection anywhere | **NEW: detect hibernated volumes in `check` (warn + explain), refuse `fix` dirty-clear on them.** Cheap, high-value, prevents a classic data-loss footgun |
| 3 | RAW volume ("does not contain a recognized file system") after unsafe unplug/power cut — usually boot sector, not lost data | don't format; image first; recovery tool | **COVERED** — boot sector check+fix from backup boot sector (#1–3); recover works bootless (R2) | none |
| 4 | MFT corruption (records 0–3 zeroed/FF'd) → chkdsk "unable to determine version", size wrong | TestDisk Repair MFT from $MFTMirr; manual record rebuild (obscure) | **COVERED** — $MFTMirr sync check+fix (#10); `recover --mft-carve` rebuilds the tree from raw FILE records when the runlist is destroyed (R5) | none |
| 5 | Both $MFT and $MFTMirr damaged → TestDisk gives up; commercial tools | GetDataBack/DMDE/Zero Assumption | **COVERED** — `--mft-carve` reference-web numbering + `lost+found`, exactly the tier those tools sell | none |
| 6 | "File or directory is corrupted and unreadable" — damaged B+ tree index / parent entries | recover first, then `chkdsk /f` | **COVERED** — index check + deep fix: leaf/internal splits, INDEX_ROOT conversion, $I30 grow, ATTRIBUTE_LIST spill (#8,17,25) — the deepest open-source index repair | none |
| 7 | Failing drive: bad sectors, clicks, disconnects; every read worsens it | image/clone first (ddrescue-style), recover from image, never chkdsk first | **COVERED** — `chkntfs image` + mapfile, adaptive I/O, rescue recover, partials; v0.13 `rescue` (in progress) makes it one command | v0.13 auto rescue closes the UX gap |
| 8 | Phantom disk full / wrong free space — $Bitmap/cluster accounting corruption | `chkdsk /f` ("errors in the volume bitmap") | **COVERED** — cluster accounting check + set-only repair (#14); quota reaccount (v0.9) | none |
| 9 | chkdsk itself destroying data: orphan records deleted, .CHK fragments in FOUND.000, repair before recovery | vendor advice: "recover before repair" | **COVERED by design** — `fix` plans byte-precise and previews before `--yes`; `recover` is strictly read-only on source | none |
| 10 | Accidental deletion / format → need undelete or signature carving | PhotoRec/Recuva-style tools | **COVERED** — `recover --deleted` (+ `--deleted-hints` journal names), `--carve` contiguous, `--carve --fragmented` block-scoring reassembly (R4/R6, U1–U3) | none |

## Notable non-problems / adjacent findings

- **Stale bad-sector list after cloning** (`ntfsfix --clear-bad-sectors`): chkntfs
  covers `$BadClus`/`$Bad` structure (#23); a dedicated "post-clone bad-cluster
  rescan" (chkdsk `/b` equivalent) is a possible small future `fix --deep` item.
- **$LogFile interrupted transactions**: chkntfs reports + structurally resets;
  full redo/undo replay stays out of scope (matches ntfs-3g's own caution that
  `recover` clearing the logfile "may cause inconsistencies").
- **Kernel driver landscape (2026)**: ArchWiki/BLFS note NTFS3 in-kernel RW
  driver preferred post-7.1, ntfs-3g kept for utilities — validates chkntfs's
  niche: a userspace check/fix/recover that works when nothing mounts at all.

## Verdict

chkntfs already covers 8/10 of the most-reported NTFS failure modes,
including two (deep index repair, MFT-carve) that otherwise need commercial
tools. The two real gaps found:

1. **Hibernated-volume detection** (problem #2) — proposed as the next
   post-v0.13 feature: `check` warns + explains, `fix` refuses to clear a
   dirty flag on a hibernated volume (hiberfil.sys present + resume flag).
2. **One-command UX for failing drives** (problem #7) — already in flight
   as v0.13 `chkntfs rescue` (two parallel branches).
