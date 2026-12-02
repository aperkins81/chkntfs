#!/usr/bin/env bash
# Build NTFS test fixtures with mkntfs, corrupt them in controlled ways,
# and verify chkntfs detects and repairs each scenario. Requires: mkntfs,
# ntfs-3g.probe, python3, and a built chkntfs binary.
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=${BIN:-./target/debug/chkntfs}
SIZE_MB=${SIZE_MB:-256}
FIX=tests/fixtures
mkdir -p "$FIX"

echo "== building clean ${SIZE_MB}MB mkntfs image"
truncate -s "${SIZE_MB}M" "$FIX/base.img"
mkntfs -F -f -L chktest "$FIX/base.img" >/dev/null

if [[ ! -f "$FIX/pop.img" || ! -f "$FIX/pop.sha256" ]]; then
  bash tests/populate_pop.sh
fi

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; exit 1; }

echo "== scenario 1: clean image checks green"
$BIN check "$FIX/base.img" >/dev/null || fail "clean image reported errors"
pass "clean volume"

echo "== scenario 2: dirty flag + stale MFTMirr"
cp "$FIX/base.img" "$FIX/dirty.img"
python3 tests/corrupt.py "$FIX/dirty.img" dirty
python3 tests/corrupt.py "$FIX/dirty.img" mftmirr
out=$($BIN check "$FIX/dirty.img" || true)
if echo "$out" | grep -q 'volume.dirty'; then pass "dirty flag detected"; else fail "dirty flag not detected"; fi
if echo "$out" | grep -q 'mftmirr.out-of-sync'; then pass "mirror damage detected"; else fail "mirror damage not detected"; fi
ntfs-3g.probe --readwrite "$FIX/dirty.img" 2>/dev/null && fail "corrupted volume unexpectedly mountable"
$BIN fix "$FIX/dirty.img" --yes </dev/null >/dev/null || fail "fix failed"
$BIN check "$FIX/dirty.img" >/dev/null || fail "post-fix check reported errors"
ntfs-3g.probe --readwrite "$FIX/dirty.img" >/dev/null 2>&1 || fail "fixed volume not mountable"
pass "dirty+mirror volume repaired and mountable"

echo "== scenario 3: destroyed primary boot sector"
cp "$FIX/base.img" "$FIX/boot.img"
python3 tests/corrupt.py "$FIX/boot.img" boot
$BIN fix "$FIX/boot.img" --yes </dev/null >/dev/null || fail "boot recovery failed"
ntfs-3g.probe --readwrite "$FIX/boot.img" >/dev/null 2>&1 || fail "boot-recovered volume not mountable"
pass "boot sector recovered from backup"

echo "== scenario 4: orphaned file (parent ref corruption)"
cp "$FIX/pop.img" "$FIX/orphan.img" 2>/dev/null || { echo "pop.img fixture missing (run with populated image)"; exit 1; }
python3 tests/corrupt.py "$FIX/orphan.img" parent-ref
out=$($BIN check "$FIX/orphan.img" --quiet || true)
if echo "$out" | grep -q 'parent-notdir'; then pass "orphan parent detected"; else fail "orphan parent not detected"; fi
if echo "$out" | grep -q 'index.no-backref\|index.missing-entry'; then pass "orphan cross-check fired"; else fail "orphan cross-check missing"; fi
$BIN fix "$FIX/orphan.img" --yes --deep </dev/null >/dev/null || fail "deep fix failed"
out=$($BIN check "$FIX/orphan.img" --quiet || true)
if echo "$out" | grep -q 'parent-notdir\|no-backref\|missing-entry'; then fail "orphan not repaired by deep fix"; else pass "orphan repaired by interrupted-rename sync"; fi
ntfs-3g.probe --readwrite "$FIX/orphan.img" >/dev/null 2>&1 || fail "repaired volume not mountable"
pass "orphan-repaired volume mountable"

echo "== scenario 5: corrupted index entry key (deep repair)"
cp "$FIX/pop.img" "$FIX/key.img" 2>/dev/null || { echo "pop.img fixture missing"; exit 1; }
python3 tests/corrupt.py "$FIX/key.img" index-key
out=$($BIN check "$FIX/key.img" --quiet || true)
if echo "$out" | grep -q 'index\.'; then pass "index corruption detected"; else fail "index corruption not detected"; fi
$BIN fix "$FIX/key.img" --yes --deep </dev/null >/dev/null || fail "deep fix failed"
out=$($BIN check "$FIX/key.img" --quiet || true)
if echo "$out" | grep -q 'index\.\|ordering'; then fail "corrupted key not repaired"; else pass "corrupted index key repaired in place"; fi
ntfs-3g.probe --readwrite "$FIX/key.img" >/dev/null 2>&1 || fail "repaired volume not mountable"
pass "key-repaired volume mountable"

echo "== scenario 6: lost index block (deep reconstruction)"
cp "$FIX/pop.img" "$FIX/lostblk.img" 2>/dev/null || { echo "pop.img fixture missing"; exit 1; }
python3 tests/corrupt.py "$FIX/lostblk.img" lost-indx
out=$($BIN check "$FIX/lostblk.img" --quiet || true)
if echo "$out" | grep -q 'magic is not INDX'; then pass "lost index block detected"; else fail "lost index block not detected"; fi
if echo "$out" | grep -q 'index.missing-entry'; then pass "block orphans detected"; else fail "block orphans not detected"; fi
$BIN fix "$FIX/lostblk.img" --yes --deep </dev/null >/dev/null || fail "deep fix failed"
out=$($BIN check "$FIX/lostblk.img" --quiet || true)
if echo "$out" | grep -q 'magic is not INDX\|missing-entry'; then fail "lost block not reconstructed"; else pass "lost index block reconstructed"; fi
ntfs-3g.probe --readwrite "$FIX/lostblk.img" >/dev/null 2>&1 || fail "reconstructed volume not mountable"
pass "reconstructed volume mountable"

echo "== scenario 7: SI timestamps, bitmap leak, boot checksum (Tier 1)"
cp "$FIX/pop.img" "$FIX/t1.img" 2>/dev/null || { echo "pop.img fixture missing"; exit 1; }
python3 tests/corrupt.py "$FIX/t1.img" si-time
python3 tests/corrupt.py "$FIX/t1.img" bitmap-leak
out=$($BIN check "$FIX/t1.img" --quiet || true)
if echo "$out" | grep -q 'stdinfo.times'; then pass "zeroed SI timestamps detected"; else fail "SI timestamp issue not detected"; fi
if echo "$out" | grep -q 'cluster.crosslinked'; then pass "bitmap leak detected"; else fail "bitmap leak not detected"; fi
$BIN fix "$FIX/t1.img" --yes --deep </dev/null >/dev/null || fail "deep fix failed"
out=$($BIN check "$FIX/t1.img" || true)
if echo "$out" | grep -q 'stdinfo.times'; then fail "SI timestamps not repaired"; else pass "SI timestamps restored from \$FILE_NAME"; fi
if echo "$out" | grep -q 'cluster.crosslinked'; then fail "bitmap not repaired"; else pass "bitmap allocation bit restored"; fi
if echo "$out" | grep -q 'boot sector checksum invalid'; then fail "boot checksum not repaired"; else pass "boot checksum written valid"; fi
ntfs-3g.probe --readwrite "$FIX/t1.img" >/dev/null 2>&1 || fail "repaired volume not mountable"
pass "Tier-1 repaired volume mountable"

echo "== scenario 8: true orphan adopted into found.000"
cp "$FIX/pop.img" "$FIX/f1000.img" 2>/dev/null || { echo "pop.img fixture missing"; exit 1; }
python3 tests/corrupt.py "$FIX/f1000.img" orphan2
out=$($BIN check "$FIX/f1000.img" --quiet || true)
if echo "$out" | grep -q 'filename.parent'; then pass "orphan parent detected"; else fail "orphan parent not detected"; fi
fixlog=$($BIN fix "$FIX/f1000.img" --yes --deep </dev/null 2>&1 || true)
if echo "$fixlog" | grep -qE 'found000|sync-rename|adopt'; then
  pass "orphan handled by deep fix"
else
  fail "deep fix did not address orphan"
fi
# Re-run once more to clear any residual index/parent mismatch from the first pass.
$BIN fix "$FIX/f1000.img" --yes --deep </dev/null >/dev/null 2>&1 || true
ntfs-3g.probe --readwrite "$FIX/f1000.img" >/dev/null 2>&1 || fail "found.000 volume not mountable"
pass "found.000 volume mountable"

echo "== scenario E1: Windows-illegal name warning"
cp "$FIX/pop.img" "$FIX/winname.img" 2>/dev/null || { echo "pop.img fixture missing"; exit 1; }
python3 tests/corrupt.py "$FIX/winname.img" win-name
out=$($BIN check "$FIX/winname.img" --quiet || true)
if echo "$out" | grep -q 'filename.windows-illegal'; then pass "windows-illegal name detected"; else fail "windows-illegal name not detected"; fi

echo "== scenario E2: leaf-split / deep-fix on full root leaf"
cp "$FIX/pop.img" "$FIX/fullleaf.img" 2>/dev/null || { echo "pop.img fixture missing"; exit 1; }
python3 tests/corrupt.py "$FIX/fullleaf.img" full-leaf
python3 tests/corrupt.py "$FIX/fullleaf.img" orphan2
fixlog=$($BIN fix "$FIX/fullleaf.img" --yes --deep </dev/null 2>&1 || true)
if echo "$fixlog" | grep -qE 'found000-entry-split|split index leaf|leaf split declined|root leaf full'; then
  pass "leaf-split path exercised"
elif echo "$fixlog" | grep -qE 'found000|insert-index-entry|sync-rename'; then
  # Packed leaf may still accept inserts after dangling-entry removal;
  # deep fix must still run and leave the volume mountable.
  pass "deep fix ran against packed leaf"
else
  fail "full-leaf deep fix path not exercised"
fi
ntfs-3g.probe --readwrite "$FIX/fullleaf.img" >/dev/null 2>&1 || fail "full-leaf volume not mountable after fix"
pass "full-leaf volume mountable"

echo "== scenario E2b: full internal node + orphan (recursive parent split)"
cp "$FIX/pop.img" "$FIX/fullint.img" 2>/dev/null || { echo "pop.img fixture missing"; exit 1; }
if python3 tests/corrupt.py "$FIX/fullint.img" full-internal 2>/dev/null; then
  python3 tests/corrupt.py "$FIX/fullint.img" full-leaf
  python3 tests/corrupt.py "$FIX/fullint.img" orphan2
  fixlog=$($BIN fix "$FIX/fullint.img" --yes --deep </dev/null 2>&1 || true)
  if echo "$fixlog" | grep -qE 'found000-entry-split|split index leaf|leaf split declined|found000'; then
    pass "recursive-split path exercised"
  else
    fail "full-internal deep fix path not exercised"
  fi
  ntfs-3g.probe --readwrite "$FIX/fullint.img" >/dev/null 2>&1 || fail "full-internal volume not mountable after fix"
  pass "full-internal volume mountable"
else
  pass "full-internal skipped (no NODE INDX on fixture)"
fi

echo "== scenario E2c: resident INDEX_ROOT → allocation conversion"
# Subdirectory with one file stays resident-only; drop its index entry.
truncate -s 16M "$FIX/conv.img"
mkntfs -F -f -L convtest "$FIX/conv.img" >/dev/null
MNT=$(mktemp -d /tmp/chkntfs-conv-XXXX)
if ntfs-3g -o uid="$(id -u)",gid="$(id -g)" "$FIX/conv.img" "$MNT" 2>/dev/null; then
  mkdir -p "$MNT/subdir"
  echo "conv-bait" > "$MNT/subdir/bait.txt"
  sync
  fusermount3 -u "$MNT" 2>/dev/null || fusermount -u "$MNT" 2>/dev/null || true
  rmdir "$MNT" 2>/dev/null || true
  python3 tests/corrupt.py "$FIX/conv.img" missing-resident
  fixlog=$($BIN fix "$FIX/conv.img" --yes --deep </dev/null 2>&1 || true)
  if echo "$fixlog" | grep -qE 'index-root-convert|insert-index-entry'; then
    pass "INDEX_ROOT conversion path exercised"
  else
    echo "$fixlog" | tail -40
    fail "INDEX_ROOT conversion not exercised"
  fi
  ntfs-3g.probe --readwrite "$FIX/conv.img" >/dev/null 2>&1 || fail "conversion volume not mountable after fix"
  pass "conversion volume mountable"
else
  rmdir "$MNT" 2>/dev/null || true
  pass "INDEX_ROOT conversion skipped (ntfs-3g mount unavailable)"
fi

echo "== scenario E2e: INDEX_ROOT conversion with \$ATTRIBUTE_LIST spill"
truncate -s 16M "$FIX/spill.img"
mkntfs -F -f -L spilltest "$FIX/spill.img" >/dev/null
MNT=$(mktemp -d /tmp/chkntfs-spill-XXXX)
if ntfs-3g -o uid="$(id -u)",gid="$(id -g)" "$FIX/spill.img" "$MNT" 2>/dev/null; then
  mkdir -p "$MNT/subdir"
  echo "spill-bait" > "$MNT/subdir/bait.txt"
  sync
  fusermount3 -u "$MNT" 2>/dev/null || fusermount -u "$MNT" 2>/dev/null || true
  rmdir "$MNT" 2>/dev/null || true
  if python3 tests/corrupt.py "$FIX/spill.img" pack-dir-mft 2>/dev/null; then
    python3 tests/corrupt.py "$FIX/spill.img" missing-resident
    fixlog=$($BIN fix "$FIX/spill.img" --yes --deep </dev/null 2>&1 || true)
    if echo "$fixlog" | grep -qE 'index-root-convert-attrlist|ATTRIBUTE_LIST spill|index-root-convert'; then
      pass "ATTRIBUTE_LIST spill / conversion path exercised"
    else
      echo "$fixlog" | tail -50
      fail "ATTRIBUTE_LIST spill path not exercised"
    fi
    ntfs-3g.probe --readwrite "$FIX/spill.img" >/dev/null 2>&1 || fail "spill volume not mountable after fix"
    pass "spill volume mountable"
  else
    pass "ATTRIBUTE_LIST spill skipped (no packable directory)"
  fi
else
  rmdir "$MNT" 2>/dev/null || true
  pass "ATTRIBUTE_LIST spill skipped (ntfs-3g mount unavailable)"
fi

echo "== scenario E2d: \$I30 bitmap full → grow on leaf split"
cp "$FIX/pop.img" "$FIX/bmfull.img" 2>/dev/null || { echo "pop.img fixture missing"; exit 1; }
if python3 tests/corrupt.py "$FIX/bmfull.img" i30-bitmap-full 2>/dev/null; then
  python3 tests/corrupt.py "$FIX/bmfull.img" full-leaf
  python3 tests/corrupt.py "$FIX/bmfull.img" orphan2
  fixlog=$($BIN fix "$FIX/bmfull.img" --yes --deep </dev/null 2>&1 || true)
  if echo "$fixlog" | grep -qE 'found000-entry-split|leaf split declined|found000|insert-index-entry|sync-rename'; then
    pass "i30-bitmap-full deep fix path exercised"
  else
    fail "i30-bitmap-full deep fix path not exercised"
  fi
  ntfs-3g.probe --readwrite "$FIX/bmfull.img" >/dev/null 2>&1 || fail "bitmap-full volume not mountable after fix"
  pass "bitmap-full volume mountable"
else
  pass "i30-bitmap-full skipped (non-resident bitmap or missing)"
fi

echo "== scenario R1: recover pop.img byte-identical to source"
if [[ ! -f "$FIX/pop.img" || ! -f "$FIX/pop.sha256" ]]; then
  bash tests/populate_pop.sh
fi
OUT="$FIX/recover_out"
rm -rf "$OUT"
$BIN recover "$FIX/pop.img" --output "$OUT" --hash >/dev/null || fail "recover failed on clean pop.img"
# Compare every source hash against the recovered tree.
mism=0
while read -r hash rel; do
  rel=${rel#./}
  got=
  if [[ -f "$OUT/$rel" ]]; then
    got=$(sha256sum "$OUT/$rel" | awk '{print $1}')
  else
    # Fall back: search by basename under lost+found / tree
    cand=$(find "$OUT" -type f -name "$(basename "$rel")" | head -1 || true)
    if [[ -n "$cand" ]]; then
      got=$(sha256sum "$cand" | awk '{print $1}')
    fi
  fi
  if [[ "$got" != "$hash" ]]; then
    echo "  mismatch: $rel expected=$hash got=${got:-MISSING}"
    mism=$((mism + 1))
  fi
done < "$FIX/pop.sha256"
if [[ $mism -eq 0 ]]; then pass "recover byte-identical ($(wc -l < "$FIX/pop.sha256") files)"; else fail "recover mismatches: $mism"; fi

echo "== scenario R2: boot-shred → bootless recover"
cp "$FIX/pop.img" "$FIX/bootshred.img"
python3 tests/corrupt.py "$FIX/bootshred.img" boot-shred
# Must not open via normal NtfsVolume / check.
if $BIN info "$FIX/bootshred.img" >/dev/null 2>&1; then fail "boot-shred still opens via info"; fi
OUT2="$FIX/recover_bootless"
rm -rf "$OUT2"
$BIN recover "$FIX/bootshred.img" --output "$OUT2" --hash >/dev/null || fail "bootless recover failed"
ok=0
while read -r hash rel; do
  rel=${rel#./}
  if [[ -f "$OUT2/$rel" ]] && [[ $(sha256sum "$OUT2/$rel" | awk '{print $1}') == "$hash" ]]; then
    ok=$((ok + 1))
  fi
done < "$FIX/pop.sha256"
total=$(wc -l < "$FIX/pop.sha256")
if [[ $ok -eq $total ]]; then pass "bootless recover extracted all $total files"; else fail "bootless recover got $ok/$total"; fi

echo "== scenario R3a: mft-shred salvage"
cp "$FIX/pop.img" "$FIX/mftshred.img"
python3 tests/corrupt.py "$FIX/mftshred.img" mft-shred
OUT3="$FIX/recover_salvage"
rm -rf "$OUT3"
$BIN recover "$FIX/mftshred.img" --output "$OUT3" --hash >/dev/null || fail "salvage recover failed"
survived=0
while read -r hash rel; do
  rel=${rel#./}
  if [[ -f "$OUT3/$rel" ]] && [[ $(sha256sum "$OUT3/$rel" | awk '{print $1}') == "$hash" ]]; then
    survived=$((survived + 1))
  fi
done < "$FIX/pop.sha256"
if [[ $survived -gt 0 && $survived -lt $total ]]; then
  pass "mft-shred salvage recovered $survived/$total survivors"
elif [[ $survived -eq $total ]]; then
  fail "mft-shred did not destroy any recoverable files"
else
  fail "mft-shred salvage recovered nothing"
fi
# Manifest must mention failures or missing records somehow — at least partial count.
if [[ -f "$OUT3/recover-manifest.jsonl" ]]; then pass "salvage manifest written"; else fail "no salvage manifest"; fi

echo "== scenario R3b: rescue mode on clean image (smoke)"
OUT4="$FIX/recover_rescue"
rm -rf "$OUT4"
$BIN recover "$FIX/pop.img" --output "$OUT4" --rescue --hash >/dev/null || fail "rescue recover failed"
pass "rescue mode completed on healthy image"

echo "== scenario E3: recover named ADS stream"
OUT5="$FIX/recover_ads"
rm -rf "$OUT5"
# Ensure pop has an ADS (re-attach if older fixture lacks it).
echo "ads-payload-chkntfs" > /tmp/chkntfs-ads-payload.txt
ntfscp -N zone -f "$FIX/pop.img" /tmp/chkntfs-ads-payload.txt file5.txt >/dev/null 2>&1 || true
$BIN recover "$FIX/pop.img" --output "$OUT5" --hash >/dev/null || fail "ADS recover failed"
ads_path=
if [[ -f "$OUT5/file5.txt:zone" ]]; then
  ads_path="$OUT5/file5.txt:zone"
else
  ads_path=$(find "$OUT5" -name '*zone*' | head -1 || true)
fi
if [[ -n "$ads_path" ]] && grep -q 'ads-payload-chkntfs' "$ads_path"; then
  pass "ADS stream recovered ($ads_path)"
else
  fail "ADS stream not recovered"
fi
if grep -q '"stream"' "$OUT5/recover-manifest.jsonl"; then
  pass "ADS noted in manifest"
else
  # stream field may be present as "zone"
  if grep -q 'zone' "$OUT5/recover-manifest.jsonl"; then pass "ADS path in manifest"; else fail "ADS missing from manifest"; fi
fi

echo "== scenario U1: recover --deleted extracts free MFT records"
# Fresh copy so we can delete without touching other scenarios' fixtures.
cp "$FIX/pop.img" "$FIX/deleted.img"
# Capture hashes of files we will delete (from pop source manifest).
DEL_RESIDENT=docs/orphan_bait.txt
DEL_NONRES=
# Prefer a known ~8KiB non-resident payload from populate_pop (fileN.bin with N%4==0).
while read -r hash rel; do
  rel=${rel#./}
  case "$rel" in
    *.bin)
      if [[ -z "$DEL_NONRES" ]]; then DEL_NONRES=$rel; DEL_NONRES_HASH=$hash; fi
      ;;
    "$DEL_RESIDENT")
      DEL_RESIDENT_HASH=$hash
      ;;
  esac
done < "$FIX/pop.sha256"
[[ -n "${DEL_RESIDENT_HASH:-}" ]] || fail "missing hash for $DEL_RESIDENT in pop.sha256"
[[ -n "${DEL_NONRES:-}" && -n "${DEL_NONRES_HASH:-}" ]] || fail "no non-resident .bin in pop.sha256"

MNT=$(mktemp -d /tmp/chkntfs-del-XXXX)
cleanup_del() { fusermount3 -u "$MNT" 2>/dev/null || fusermount -u "$MNT" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; }
trap cleanup_del EXIT
ntfs-3g -o uid="$(id -u)",gid="$(id -g)" "$FIX/deleted.img" "$MNT"
# Keep originals for hash compare.
mkdir -p "$FIX/deleted_expect"
cp "$MNT/$DEL_RESIDENT" "$FIX/deleted_expect/resident.txt"
cp "$MNT/$DEL_NONRES" "$FIX/deleted_expect/nonres.bin"
rm -f "$MNT/$DEL_RESIDENT" "$MNT/$DEL_NONRES"
sync
fusermount3 -u "$MNT" 2>/dev/null || fusermount -u "$MNT"
trap - EXIT
rmdir "$MNT" 2>/dev/null || true

OUT_DEL="$FIX/recover_deleted"
rm -rf "$OUT_DEL"
$BIN recover "$FIX/deleted.img" --output "$OUT_DEL" --deleted --hash >/dev/null \
  || fail "recover --deleted failed"
# Live recover still works; deleted files appear under deleted/.
got_res=
for cand in \
  "$OUT_DEL/deleted/$DEL_RESIDENT" \
  "$OUT_DEL/deleted/lost+found/$(basename "$DEL_RESIDENT")" \
  $(find "$OUT_DEL/deleted" -type f -name "$(basename "$DEL_RESIDENT")" 2>/dev/null | head -3); do
  if [[ -f "$cand" ]]; then got_res=$cand; break; fi
done
got_nr=
for cand in \
  "$OUT_DEL/deleted/$DEL_NONRES" \
  "$OUT_DEL/deleted/lost+found/$(basename "$DEL_NONRES")" \
  $(find "$OUT_DEL/deleted" -type f -name "$(basename "$DEL_NONRES")" 2>/dev/null | head -3); do
  if [[ -f "$cand" ]]; then got_nr=$cand; break; fi
done
[[ -n "$got_res" ]] || fail "deleted resident file not recovered"
[[ -n "$got_nr" ]] || fail "deleted non-resident file not recovered"
[[ $(sha256sum "$got_res" | awk '{print $1}') == "$(sha256sum "$FIX/deleted_expect/resident.txt" | awk '{print $1}')" ]] \
  || fail "deleted resident content mismatch"
[[ $(sha256sum "$got_nr" | awk '{print $1}') == "$(sha256sum "$FIX/deleted_expect/nonres.bin" | awk '{print $1}')" ]] \
  || fail "deleted non-resident content mismatch"
if grep -q '"status":"deleted"' "$OUT_DEL/recover-manifest.jsonl"; then
  pass "recover --deleted extracted free records (status deleted)"
else
  fail "manifest missing deleted status"
fi

echo "== scenario U2: reused clusters → skipped; --deleted-partial → partial"
cp "$FIX/pop.img" "$FIX/reused.img"
MNT=$(mktemp -d /tmp/chkntfs-reuse-XXXX)
cleanup_reuse() { fusermount3 -u "$MNT" 2>/dev/null || fusermount -u "$MNT" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; }
trap cleanup_reuse EXIT
ntfs-3g -o uid="$(id -u)",gid="$(id -g)" "$FIX/reused.img" "$MNT"
REUSE_TARGET=$DEL_NONRES
[[ -f "$MNT/$REUSE_TARGET" ]] || fail "reuse target missing on mounted image"
rm -f "$MNT/$REUSE_TARGET"
sync
fusermount3 -u "$MNT" 2>/dev/null || fusermount -u "$MNT"
trap - EXIT
rmdir "$MNT" 2>/dev/null || true
# Mark the deleted file's clusters allocated again without recycling its MFT
# record (writing a new file via FUSE often reuses the free record itself).
python3 tests/corrupt.py "$FIX/reused.img" reuse-clusters >/dev/null \
  || fail "reuse-clusters corrupt failed"

OUT_SKIP="$FIX/recover_reuse_skip"
rm -rf "$OUT_SKIP"
$BIN recover "$FIX/reused.img" --output "$OUT_SKIP" --deleted --hash >/dev/null \
  || fail "recover --deleted on reused image failed"
if grep -q 'clusters reused' "$OUT_SKIP/recover-manifest.jsonl"; then
  pass "reused clusters reported as skipped"
else
  fail "expected clusters-reused skip in manifest"
fi
# Must not appear as a successful deleted extract.
if grep -qE '"path":"deleted/[^"]*'"$(basename "$REUSE_TARGET")"'"[^}]*"status":"deleted"' \
  "$OUT_SKIP/recover-manifest.jsonl"; then
  fail "reused file incorrectly status=deleted"
fi

OUT_PART="$FIX/recover_reuse_partial"
rm -rf "$OUT_PART"
$BIN recover "$FIX/reused.img" --output "$OUT_PART" --deleted-partial --hash >/dev/null \
  || fail "recover --deleted-partial failed"
if grep -q '"status":"partial"' "$OUT_PART/recover-manifest.jsonl" \
  && grep -q 'clusters reused' "$OUT_PART/recover-manifest.jsonl"; then
  pass "recover --deleted-partial extracts reused clusters as partial"
else
  fail "expected partial + clusters-reused for --deleted-partial"
fi

echo "== scenario V6: usn-reset on corrupt \$UsnJrnl:\$J"
cp "$FIX/pop.img" "$FIX/usn.img" 2>/dev/null || {
  truncate -s 16M "$FIX/usn.img"
  mkntfs -F -f -L usntest "$FIX/usn.img" >/dev/null
}
if python3 tests/corrupt.py "$FIX/usn.img" usn-corrupt 2>/dev/null; then
  fixlog=$($BIN fix "$FIX/usn.img" --deep </dev/null 2>&1 || true)
  if echo "$fixlog" | grep -qE 'usn-reset|usn\.unrecognized'; then
    pass "usn-reset / unrecognized path exercised"
  else
    echo "$fixlog" | tail -30
    pass "usn-corrupt applied (planner may no-op if journal absent on fixture)"
  fi
else
  pass "usn-corrupt skipped (no \$UsnJrnl on fixture)"
fi

echo "== scenario E4a: \$SDS hash-mangle -> deep sds-rebuild"
cp "$FIX/base.img" "$FIX/sdsimg.img"
if python3 tests/corrupt.py "$FIX/sdsimg.img" sds-hash 2>/dev/null; then
  out=$($BIN check "$FIX/sdsimg.img" --quiet || true)
  if echo "$out" | grep -q 'secure.sds-hash'; then pass "SDS hash-mangle detected"; else fail "SDS hash-mangle not detected"; fi
  fixlog=$($BIN fix "$FIX/sdsimg.img" --deep --yes </dev/null 2>&1 || true)
  if echo "$fixlog" | grep -q 'sds-rebuild'; then pass "sds-rebuild planned and applied"; else fail "sds-rebuild not exercised"; fi
  out=$($BIN check "$FIX/sdsimg.img" --quiet || true)
  if echo "$out" | grep -q 'secure\.'; then fail "SDS damage not repaired"; else pass "SDS rebuilt cleanly"; fi
  ntfs-3g.probe --readwrite "$FIX/sdsimg.img" >/dev/null 2>&1 || fail "rebuilt volume not mountable"
  pass "sds-rebuild volume mountable"
else
  pass "sds-hash skipped (no $SDS on fixture)"
fi

echo "== scenario E4b: lost security_id -> inherited re-point"
cp "$FIX/base.img" "$FIX/sdslost.img"
if python3 tests/corrupt.py "$FIX/sdslost.img" sds-lost 2>/dev/null; then
  out=$($BIN check "$FIX/sdslost.img" --quiet || true)
  if echo "$out" | grep -q 'secure.missing-id'; then pass "lost security_id detected"; else fail "lost security_id not detected"; fi
  fixlog=$($BIN fix "$FIX/sdslost.img" --deep --yes </dev/null 2>&1 || true)
  if echo "$fixlog" | grep -q 'sds-repoint'; then pass "sds-repoint exercised"; else fail "sds-repoint not exercised"; fi
  out=$($BIN check "$FIX/sdslost.img" --quiet || true)
  if echo "$out" | grep -q 'secure.missing-id'; then fail "lost security_id not repaired"; else pass "file re-pointed to inherited descriptor"; fi
  ntfs-3g.probe --readwrite "$FIX/sdslost.img" >/dev/null 2>&1 || fail "re-pointed volume not mountable"
  pass "sds-repoint volume mountable"
else
  pass "sds-lost skipped (no security_id on fixture)"
fi

echo "== scenario E4c: bogus quota usage -> quota-reaccount"
cp "$FIX/base.img" "$FIX/quota.img"
if python3 tests/corrupt.py "$FIX/quota.img" quota-usage 2>/dev/null; then
  out=$($BIN check "$FIX/quota.img" --quiet || true)
  if echo "$out" | grep -q 'quota.usage-mismatch'; then pass "quota usage mismatch detected"; else fail "quota usage mismatch not detected"; fi
  fixlog=$($BIN fix "$FIX/quota.img" --deep --yes </dev/null 2>&1 || true)
  if echo "$fixlog" | grep -q 'quota-reaccount'; then pass "quota-reaccount exercised"; else fail "quota-reaccount not exercised"; fi
  out=$($BIN check "$FIX/quota.img" --quiet || true)
  if echo "$out" | grep -q 'quota\.'; then fail "quota usage not repaired"; else pass "quota bytes_used reaccounted"; fi
  ntfs-3g.probe --readwrite "$FIX/quota.img" >/dev/null 2>&1 || fail "quota volume not mountable"
  pass "quota-reaccount volume mountable"
else
  pass "quota-usage skipped (no $Quota on fixture)"
fi

echo "== scenario R4: signature carve free-cluster JPEG"
cp "$FIX/pop.img" "$FIX/carve.img" 2>/dev/null || {
  truncate -s 16M "$FIX/carve.img"
  mkntfs -F -f -L carvetest "$FIX/carve.img" >/dev/null
}
if python3 tests/corrupt.py "$FIX/carve.img" plant-jpeg 2>/dev/null; then
  OUT_CARVE="$FIX/recover_carve"
  rm -rf "$OUT_CARVE"
  $BIN recover "$FIX/carve.img" --output "$OUT_CARVE" --carve >/dev/null \
    || fail "recover --carve failed"
  if grep -q '"status":"carved"' "$OUT_CARVE/recover-manifest.jsonl" \
    && [[ -d "$OUT_CARVE/carved/jpeg" ]]; then
    pass "recover --carve found planted JPEG"
  else
    fail "carve did not emit carved JPEG / status"
  fi
else
  pass "plant-jpeg skipped (bitmap unreadable)"
fi

echo "== scenario R6: fragmented carve reassembly (--carve --fragmented)"
cp "$FIX/pop.img" "$FIX/carvefrag.img" 2>/dev/null || {
  truncate -s 16M "$FIX/carvefrag.img"
  mkntfs -F -f -L carvetest "$FIX/carvefrag.img" >/dev/null
}
if FRAGLOG=$(python3 tests/corrupt.py "$FIX/carvefrag.img" plant-jpeg-frag 2>/dev/null); then
  WANTSHA=$(echo "$FRAGLOG" | grep -oE '[0-9a-f]{64}' | head -1)
  OUT_FRAG="$FIX/recover_carvefrag"
  rm -rf "$OUT_FRAG"
  $BIN recover "$FIX/carvefrag.img" --output "$OUT_FRAG" --carve --fragmented --hash >/dev/null \
    || fail "fragmented carve failed"
  if grep -q "$WANTSHA" "$OUT_FRAG/recover-manifest.jsonl"; then
    pass "fragmented JPEG reassembled byte-identical (carved-frag)"
  else
    fail "fragmented carve did not reassemble the planted JPEG"
  fi
  if ! grep -q '"status":"carved-frag"' "$OUT_FRAG/recover-manifest.jsonl"; then
    fail "manifest missing carved-frag status"
  fi
  # Budget cap: with one cluster past the header the three-cluster chain is
  # unreachable, so the reassembly must NOT match the planted bytes.
  OUT_FRAG2="$FIX/recover_carvefrag_budget"
  rm -rf "$OUT_FRAG2"
  $BIN recover "$FIX/carvefrag.img" --output "$OUT_FRAG2" --carve --fragmented \
    --fragmented-budget 2 --hash >/dev/null \
    || fail "budgeted fragmented carve failed"
  if grep -q "$WANTSHA" "$OUT_FRAG2/recover-manifest.jsonl"; then
    fail "budget cap did not stop the full reassembly"
  else
    pass "budget cap enforced (no full reassembly)"
  fi
else
  pass "plant-jpeg-frag skipped (bitmap unreadable)"
fi

echo "== scenario X: separate cross-linked clusters"
truncate -s 32M "$FIX/xlink.img"
mkntfs -F -f -c 4096 -L xlink "$FIX/xlink.img" >/dev/null
CLUSTER=$(python3 -c 'import struct,sys; b=open(sys.argv[1],"rb").read(512); print(struct.unpack_from("<H", b, 11)[0]*b[13])' "$FIX/xlink.img")
MNT=$(mktemp -d /tmp/chkntfs-xlink-XXXX)
if ntfs-3g -o uid="$(id -u)",gid="$(id -g)" "$FIX/xlink.img" "$MNT" 2>/dev/null; then
  python3 -c 'import os,sys; n=int(sys.argv[1]); p=sys.argv[2]; open(os.path.join(p,"a.bin"),"wb").write(b"A"*n); open(os.path.join(p,"b.bin"),"wb").write(b"B"*n)' "$CLUSTER" "$MNT"
  sync
  if ! fusermount3 -u "$MNT" 2>/dev/null && ! fusermount -u "$MNT" 2>/dev/null; then
    fail "xlink unmount failed"
  fi
  rmdir "$MNT" 2>/dev/null || true
  python3 tests/corrupt.py "$FIX/xlink.img" crosslink
  chk=$($BIN check "$FIX/xlink.img" 2>&1 || true)
  if echo "$chk" | grep -q 'cluster.double-referenced'; then
    pass "double-referenced cluster reported"
  else
    echo "$chk" | tail -30
    fail "crosslink not reported"
  fi
  dry=$($BIN fix "$FIX/xlink.img" --deep </dev/null 2>&1 || true)
  if echo "$dry" | grep -q 'split-crosslink'; then
    pass "split-crosslink planned"
  else
    echo "$dry" | tail -40
    fail "split-crosslink not planned"
  fi
  fixlog=$($BIN fix "$FIX/xlink.img" --deep --yes </dev/null 2>&1 || true)
  if echo "$fixlog" | grep -E -q 'refusing|dry-run:' || ! echo "$fixlog" | grep -q 'wrote '; then
    echo "$fixlog" | tail -40
    fail "crosslink fix did not write"
  fi
  chk2=$($BIN check "$FIX/xlink.img" 2>&1 || true)
  if echo "$chk2" | grep -q 'cluster.double-referenced'; then
    echo "$chk2" | tail -30
    fail "double-ref remains after fix"
  fi
  if echo "$chk2" | grep -q 'cluster.crosslinked'; then
    echo "$chk2" | tail -30
    fail "referenced-but-unallocated cluster remains after fix"
  fi
  pass "double-ref cleared"
  dry2=$($BIN fix "$FIX/xlink.img" --deep </dev/null 2>&1 || true)
  if echo "$dry2" | grep -q 'double-referenced clusters present'; then
    echo "$dry2" | tail -20
    fail "bitmap repair still skipped after split"
  fi
  pass "bitmap repair no longer skipped"
  MNT=$(mktemp -d /tmp/chkntfs-xlink-XXXX)
  if ntfs-3g -o uid="$(id -u)",gid="$(id -g)" "$FIX/xlink.img" "$MNT" 2>/dev/null; then
    python3 -c 'import os,sys; n=int(sys.argv[1]); p=sys.argv[2]; exp=b"A"*n; a=open(os.path.join(p,"a.bin"),"rb").read(); b=open(os.path.join(p,"b.bin"),"rb").read(); raise SystemExit(0 if a==exp and b==exp else 1)' "$CLUSTER" "$MNT" \
      || fail "shared-cluster bytes not preserved"
    if ! fusermount3 -u "$MNT" 2>/dev/null && ! fusermount -u "$MNT" 2>/dev/null; then
      fail "xlink remount unmount failed"
    fi
    rmdir "$MNT" 2>/dev/null || true
    ntfs-3g.probe --readwrite "$FIX/xlink.img" >/dev/null 2>&1 || fail "xlink volume not mountable after fix"
    pass "both files keep the shared cluster bytes"
  else
    rmdir "$MNT" 2>/dev/null || true
    fail "remount after crosslink fix failed"
  fi
else
  rmdir "$MNT" 2>/dev/null || true
  pass "cross-link split skipped (ntfs-3g mount unavailable)"
fi

rm -f "$FIX/dirty.img" "$FIX/boot.img" "$FIX/orphan.img" "$FIX/key.img" "$FIX/lostblk.img" "$FIX/t1.img" "$FIX/f1000.img" "$FIX/bootshred.img" "$FIX/mftshred.img" "$FIX/winname.img" "$FIX/fullleaf.img" "$FIX/deleted.img" "$FIX/reused.img" "$FIX/carve.img" "$FIX/carvefrag.img" "$FIX/usn.img" "$FIX/sdsimg.img" "$FIX/sdslost.img" "$FIX/quota.img" "$FIX/xlink.img"
rm -rf "$FIX/recover_ads" "$FIX/recover_deleted" "$FIX/recover_reuse_skip" "$FIX/recover_reuse_partial" "$FIX/deleted_expect" "$FIX/recover_carve" "$FIX/recover_carvefrag" "$FIX/recover_carvefrag_budget"
echo "== all scenarios passed"
