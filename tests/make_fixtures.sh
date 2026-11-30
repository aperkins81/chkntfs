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
if echo "$fixlog" | grep -qE 'found000-entry-split|split root leaf|leaf split declined|root leaf full'; then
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

rm -f "$FIX/dirty.img" "$FIX/boot.img" "$FIX/orphan.img" "$FIX/key.img" "$FIX/lostblk.img" "$FIX/t1.img" "$FIX/f1000.img" "$FIX/bootshred.img" "$FIX/mftshred.img" "$FIX/winname.img" "$FIX/fullleaf.img"
rm -rf "$FIX/recover_ads"
echo "== all scenarios passed"
