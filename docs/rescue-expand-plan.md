# Rescue expansion plan

Execute this on one branch, in order. Do not push. Do not bump the version.
Do not add a `fix` repair, a check finding, or a model. `docs/v1-boundary.md`
still applies: `recover` / `image` / `rescue` stay read-only on the source,
and every output byte comes from a sector that was read or is recorded as a
gap.

Shared rules for every phase:

- One commit per phase, on the current branch, only when that phase is green.
- `cargo build`, `cargo test`, `cargo build --no-default-features`, and
  `cargo clippy --all-targets -- -D warnings` are zero-warning. Run clippy
  for the default features and again with `--no-default-features`.
- New rescue behavior gets a README sentence and a `chkntfs.1` sentence in
  the same commit.
- Do not reformat unrelated files. `cargo fmt` on this repo is not clean.
- `SIGS` in `src/recover/carve.rs` is append-only. `session.json`
  `carve_counters` is positional. Reordering or inserting in the middle
  renumbers files on resume.
- Do not edit `dist/aur/` or `PACKAGING.md`.

Stop at the first phase whose tests fail and fix that phase. Do not start
the next phase on a red tree.

## Phase 1 — fragmented carve without `$Bitmap`

Today `carve_clusters_with` sets `frag_active` only when a bitmap exists.
Otherwise it prints `note: $Bitmap unavailable; --fragmented falls back to
contiguous carve` and the beam never runs (`src/recover/carve.rs`, the
`frag_active` block). That is the wrong outcome on a disk whose bitmap
attribute is the damaged part.

When `$Bitmap` is present, keep the current free-list and beam unchanged.

When `$Bitmap` is absent and `--fragmented` is set, build the candidate
pool in this order:

1. If in-use MFT records still decode, the pool is every LCN from 1 up to
   `total_clusters` that is not referenced by an in-use non-resident run.
   Walk records the same way `check_cluster_accounting` collects
   `used_ranges` (`src/check.rs`). Skip out-of-range runs instead of
   aborting the carve. An empty referenced set means the MFT walk found
   nothing: do not treat the whole disk as free. Fall through to step 2.
2. If there is no referenced set, do not allocate a volume-sized candidate
   list. The contiguous header scan still runs. For each header, the beam
   may look only at the next `fragmented_budget` clusters after that header
   (default 256, already clamped to 1..=65536). Clusters before the header
   are not candidates.

`validate_final` stays the acceptance gate. Keep the existing
`carved-frag` and `carved-partial` statuses. Do not add a status. Replace
the fallback note with a note that says which pool was used (`mft-unref`
or `header-window`).

Resume: a stop during the pool build still must not move
`carve_resume_lcn`. A stop during the cluster scan still records the cursor
the way the contiguous path does. Counters stay aligned with `SIGS`.

Tests, in `carve.rs`, no mkntfs required:

- Bitmap `None`, two in-use runs covering everything except a 3-cluster
  split JPEG. `--fragmented` reassembles it (`carved-frag`) and does not
  read the referenced clusters as carve candidates.
- Bitmap `None` and no decodable MFT runs. A JPEG whose second cluster is
  10 clusters past the header is not reassembled when the budget is 4, and
  is reassembled when the budget covers that gap.
- Bitmap present. The existing fragmented test still passes and does not
  print the new note.

Done when those three tests pass and the old fragmented fixture scenario
in `tests/make_fixtures.sh` (R6) still passes.

## Phase 2 — more carve signatures

Append to `SIGS`. Do not reorder the existing seven (jpeg, png, gif, pdf,
zip, elf, pe). `match_sig` stays longest-prefix at offset 0. Add
`header_at: usize` (0 for every current signature) so a signature can match
at a fixed offset. Offset-0 matches win over offset-4 matches.

| name | ext | match | max_len | accept |
|---|---|---|---|---|
| `ole` | `ole` | `D0 CF 11 E0 A1 B1 1A E1` at 0 | 32 MiB | little-endian sector shift at offset 0x1E is 9 or 12 |
| `mp4` | `mp4` | bytes 4..8 are `ftyp`, and bytes 8..12 are one of `isom`, `mp42`, `avc1`, `qt  ` | 64 MiB | the first atom size is at least 8 and not larger than `max_len` |
| `mp3` | `mp3` | `ID3` at 0, and the next two version bytes are not `0xFF` | 16 MiB | the four size bytes at offset 6 are syncsafe (no high bit) |
| `sqlite` | `sqlite` | `SQLite format 3\0` at 0 | 64 MiB | page size at offset 16 is a power of two from 512 to 65536 |

Scorer for all four is the existing entropy scorer. Validator is the accept
rule above, not `Footer`. No bare MP3 frame sync (`FF FB` / `FF F3`): that
matches random data. No extra ZIP brands. Office Open XML is already a zip.

A saved `carve_counters` shorter than `SIGS` still means the new slots
start at 0. Add a session test that loads a 7-long counter list and checks
the four new slots are 0. A carve unit test plants one header per new
signature in a free cluster and expects `00001.ole`, `00001.mp4`,
`00001.mp3`, and `00001.sqlite`.

`--fragmented` for these four uses the entropy scorer plus `validate_final`.
Do not write JPEG-style parsers for them.

README `--carve` row and the man page `--carve` paragraph list the four
new types next to the existing seven.

Done when the unit tests pass, an old 7-counter session still resumes, and
R4 in `tests/make_fixtures.sh` still finds the planted JPEG as `00001`.

## Phase 3 — image map gaps during recover

`image` records `finished` / `nontried` / `bad` in the mapfile. Recovering
that image today reads the zero-filled bad ranges as real bytes, because
the image file itself reads successfully. `SectorReader::take_unreadable`
already records live I/O gaps. This phase makes a map hole the same kind
of gap.

`MapFile::ranges` is `#[cfg(any(feature = "tui", test))]`. Do not call it
from the recover path. Add `MapFile::status_at(&self, offset: u64) -> Status`
with no feature gate. A byte past `size` is `Nontried`.

New `recover` flag `--map PATH`. It is optional. Do not auto-load a
sibling `disk.map`. When it is set:

- Load the map with `MapFile::load`. A missing or unreadable map is an
  error, not a silent full read.
- Wrap the source `SectorReader`. A read that overlaps `Bad` or `Nontried`
  zero-fills those bytes and records one `UnreadableRange` per overlapping
  extent, then returns success for the rest of the buffer. `Finished` bytes
  are read from the image. Device-gone errors still propagate.
- Extract and carve both go through that wrapper, so a carved file that
  crosses a bad range is the existing partial path (`unreadable` on the
  manifest, reason already used for zero-filled sectors). Do not emit those
  zeros as a clean `carved` file.

`rescue` already knows the map path it just wrote. Pass it into the recover
hand-off when the image was used. A recover that was pointed at a raw
device with no `--map` is unchanged.

Tests:

- Unit: a reader over a buffer, map marks bytes 100..200 `bad`. A read of
  0..300 returns the real prefix and suffix, zeros in the middle, and one
  unreadable range covering 100..200.
- Unit: `nontried` is the same as `bad` for this purpose. `finished` is a
  normal read.
- `cargo build --no-default-features` still typechecks the new method.

README and the man page: one sentence on `recover --map`. No `image` format
change.

Done when those tests pass and a recover without `--map` does not look for
a mapfile.

## Phase 4 — fixed VHD payload

A fixed VHD is the disk image plus a 512-byte `conectix` footer. NTFS starts
at the front of the payload. Dynamic and differencing VHDs are not in this
phase.

Detect only when all of these hold:

- File size is at least 512 and the last 512 bytes start with `conectix`.
- Disk type at footer offset 0x3C is the fixed-disk value 2 (big-endian
  u32). Confirm the offset against the VHD spec footer, not against a
  guess, before coding it.
- The recorded original size plus 512 equals the file size.

On a match, `info`, `recover`, and `rescue` use payload length
`file_size - 512`. Print one note: `note: fixed VHD footer ignored (N bytes of payload)`.
Partition scan and bootless MFT discovery run on that payload, not on the
footer.

Disk type 3 (dynamic) or 4 (differencing): print
`note: dynamic or differencing VHD is not read` and continue with the file
as a raw image, which will fail the NTFS probe the way it does today. Do
not parse a block allocation table. VHDX and VMDK are unchanged.

Tests:

- Append a minimal valid fixed footer to a tiny NTFS image that already
  contains one file. `info` reports the NTFS volume. `recover` extracts
  that file byte-identical. The footer is not part of the payload size.
- A footer with disk type 3 prints the note and does not shrink the size.

README and the man page: one sentence. No new command.

Done when those two tests pass.

## Out of this plan

- Any new `fix --yes` behavior, including AttrDef enforcement.
- `$LogFile` replay, EFS decrypt, USN content replay, invented `$SDS` bytes.
- A model, a ranker, or an agent choosing repairs.
- Reordering `SIGS`, bare MP3 frame sync, dynamic VHD, VHDX, VMDK.
- A volume-sized beam search when both the bitmap and the MFT are gone.
- Version bump, tag, AUR checksums, push.
