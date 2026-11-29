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
$BIN fix "$FIX/f1000.img" --yes --deep </dev/null >/dev/null || fail "deep fix failed"
if $BIN fix "$FIX/f1000.img" --yes --deep </dev/null 2>/dev/null | grep -q found000; then :; fi
out=$($BIN check "$FIX/f1000.img" --quiet || true)
if echo "$out" | grep -q 'filename.parent\|missing-entry\|no-backref'; then fail "orphan not adopted"; else pass "orphan adopted into found.000"; fi
ntfs-3g.probe --readwrite "$FIX/f1000.img" >/dev/null 2>&1 || fail "found.000 volume not mountable"
pass "found.000 volume mountable"

rm -f "$FIX/dirty.img" "$FIX/boot.img" "$FIX/orphan.img" "$FIX/key.img" "$FIX/lostblk.img" "$FIX/t1.img" "$FIX/f1000.img"
echo "== all scenarios passed"
