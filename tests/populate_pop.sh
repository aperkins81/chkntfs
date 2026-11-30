#!/usr/bin/env bash
# Build tests/fixtures/pop.img with a known tree of files and a sha256
# manifest of the source content for recover byte-comparison tests.
set -euo pipefail
cd "$(dirname "$0")/.."

FIX=tests/fixtures
SRC="$FIX/pop_src"
SIZE_MB=${SIZE_MB:-64}
mkdir -p "$FIX" "$SRC"

echo "== building ${SIZE_MB}MB populated NTFS image"
truncate -s "${SIZE_MB}M" "$FIX/pop.img"
mkntfs -F -f -L poptest "$FIX/pop.img" >/dev/null

rm -rf "$SRC"
mkdir -p "$SRC"/{docs,photos,music,deep/nested/path,bin}

# 72 regular files with deterministic content (6 dirs × 12).
n=0
for dir in . docs photos music deep/nested/path bin; do
  for i in $(seq 1 12); do
    n=$((n + 1))
    # Mix of small (resident) and larger (non-resident) payloads.
    if (( i % 4 == 0 )); then
      # ~8 KiB
      python3 -c 'import sys; n='"$n"'; i='"$i"'; sys.stdout.buffer.write(bytes([(i*n+k)%256 for k in range(8192)]))' \
        > "$SRC/$dir/file${n}.bin"
    elif (( i % 4 == 1 )); then
      printf 'hello from file %d in %s\n' "$n" "$dir" > "$SRC/$dir/file${n}.txt"
    else
      # ~1.5 KiB of printable text
      python3 -c "print(('line-%d-' % $n) * 80)" > "$SRC/$dir/note${n}.txt"
    fi
  done
done

# Extra named files the other scenarios look for (push past 72 if needed).
echo "file5 content" > "$SRC/file5.txt"
echo "orphan bait" > "$SRC/docs/orphan_bait.txt"
n=$((n + 2))

echo "== copying $n files into pop.img via FUSE"
MNT=$(mktemp -d /tmp/chkntfs-pop-XXXX)
cleanup() { fusermount3 -u "$MNT" 2>/dev/null || fusermount -u "$MNT" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; }
trap cleanup EXIT

ntfs-3g -o uid="$(id -u)",gid="$(id -g)",streams_interface=windows "$FIX/pop.img" "$MNT"
cp -a "$SRC"/. "$MNT"/
# Named $DATA stream (ADS) for recover E3.
echo "ads-payload-chkntfs" > "$MNT/file5.txt:zone"
sync
fusermount3 -u "$MNT" 2>/dev/null || fusermount -u "$MNT"
trap - EXIT
rmdir "$MNT" 2>/dev/null || true

# Ensure ADS exists even if FUSE streams_interface was unavailable.
echo "ads-payload-chkntfs" > /tmp/chkntfs-ads-payload.txt
ntfscp -N zone -f "$FIX/pop.img" /tmp/chkntfs-ads-payload.txt file5.txt \
  || echo "note: ADS attach skipped (ntfscp -N failed)"
echo "ads-payload-chkntfs" > "$FIX/ads_zone.expected"

echo "== writing sha256 manifest of source files"
(
  cd "$SRC"
  find . -type f | sort | xargs sha256sum
) > "$FIX/pop.sha256"

echo "pop.img ready: $(find "$SRC" -type f | wc -l) files, hashes in $FIX/pop.sha256"
