#!/usr/bin/env python3
"""Corrupt an NTFS image in controlled ways for chkntfs testing.

Usage: corrupt.py <image> <mode>
Modes:
  dirty        - set the volume dirty flag (simulates unclean Windows shutdown)
  clean-dirty  - clear the dirty flag (inverse helper)
  mftmirr      - flip a byte in $MFTMirr record 3 (stale mirror)
  boot         - destroy the primary boot sector
  boot-shred   - destroy primary + backup boot (forces bootless recover)
  mft-run-shred - shred record 0's $MFT $DATA runlist + zero the boot MFT
                 LCN pointers (forces recover --mft-carve; R5)
  mft-shred    - zero random mid-range user MFT records (salvage test)
  win-name     - rewrite a user $FILE_NAME to contain a Windows-illegal ':'
  full-leaf    - shrink root leaf allocated_size to index_length (forces split)
  full-internal- shrink first NODE INDX allocated_size (forces parent split)
  i30-bitmap-full - set every bit in root $I30 bitmap (forces bitmap grow on split)
  orphan-resident - found.000-class orphan against a resident-only INDEX_ROOT
  missing-resident - drop a child's entry from a resident-only subdirectory
  pack-dir-mft - pad a resident-only directory MFT record so INDEX_ALLOCATION
                 + $I30 cannot fit (forces $ATTRIBUTE_LIST spill on convert)
  plant-jpeg   - write a tiny JPEG into a free cluster (for recover --carve)
  plant-jpeg-frag - write a JPEG split across three discontiguous free
                 clusters (for recover --carve --fragmented)
  usn-corrupt  - smash $UsnJrnl:$J header so fix --deep plans usn-reset
  reuse-clusters - mark free-record non-resident data LCNs allocated in $Bitmap
  sds-hash     - mangle the stored hash of the first $SDS descriptor
  sds-lost     - point a user file's SI security_id at a nonexistent id
  quota-usage  - write a bogus bytes_used into the first user $Quota $Q entry
  crosslink    - point b.bin's only cluster at a.bin's cluster
"""
import hashlib
import random
import struct
import sys

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u64(b, o): return struct.unpack_from("<Q", b, o)[0]

def decode_runlist(data):
    """Decode NTFS data runs → list of (lcn_or_None, length)."""
    runs = []
    pos = 0
    lcn = 0
    while pos < len(data):
        header = data[pos]
        if header == 0:
            break
        lsz, osz = header & 0x0F, header >> 4
        pos += 1
        if lsz == 0 or pos + lsz + osz > len(data):
            break
        length = 0
        for i in range(lsz):
            length |= data[pos + i] << (8 * i)
        pos += lsz
        if osz == 0:
            runs.append((None, length))
            continue
        delta = 0
        for i in range(osz):
            delta |= data[pos + i] << (8 * i)
        bits = osz * 8
        if bits < 128 and delta & (1 << (bits - 1)):
            delta |= -1 << bits
        pos += osz
        if delta == -1:
            runs.append((None, length))
        else:
            lcn += delta
            runs.append((lcn, length))
    return runs

def fix_usa(raw, bps):
    """Apply update-sequence array so attribute bytes are readable."""
    usa_off = u16(raw, 4)
    usa_count = u16(raw, 6)
    if usa_off == 0 or usa_count < 2:
        return raw
    out = bytearray(raw)
    for i in range(1, usa_count):
        sector_end = i * bps
        if sector_end < 2 or sector_end > len(out):
            break
        src = usa_off + i * 2
        out[sector_end - 2:sector_end] = out[src:src + 2]
    return out

def restore_usa(raw, bps):
    """Inverse of fix_usa: save current sector tails and write the USN back."""
    out = bytearray(raw)
    usa_off = u16(out, 4)
    usa_count = u16(out, 6)
    if usa_off == 0 or usa_count < 2:
        return out
    usn = u16(out, usa_off)
    for i in range(1, usa_count):
        tail = i * bps - 2
        if tail < 0 or tail + 2 > len(out) or usa_off + 2 * i + 2 > len(out):
            break
        struct.pack_into("<H", out, usa_off + 2 * i, u16(out, tail))
        struct.pack_into("<H", out, tail, usn)
    return out

def _signed_fits(delta, nbytes):
    bits = nbytes * 8
    limit = 1 << (bits - 1)
    return -limit <= delta < limit

def encode_runs(runs):
    """Encode absolute (lcn_or_None, length) runs, including the terminator."""
    out = bytearray()
    prev = 0
    for lcn, length in runs:
        len_size = 1
        while len_size < 8 and length >= (1 << (8 * len_size)):
            len_size += 1
        if lcn is None:
            off_size = 0
            delta = 0
        else:
            delta = lcn - prev
            prev = lcn
            off_size = 1
            while off_size < 8 and not _signed_fits(delta, off_size):
                off_size += 1
        out.append((off_size << 4) | len_size)
        for i in range(len_size):
            out.append((length >> (8 * i)) & 0xFF)
        if off_size:
            for i in range(off_size):
                out.append((delta >> (8 * i)) & 0xFF)
    out.append(0)
    return bytes(out)

def iter_attrs(rec):
    off = u16(rec, 20)
    while off + 16 <= len(rec):
        t = struct.unpack_from("<I", rec, off)[0]
        ln = struct.unpack_from("<I", rec, off + 4)[0]
        if t in (0xFFFFFFFF, 0) or ln < 16 or off + ln > len(rec):
            break
        yield t, off, ln
        off += ln

def record_filenames(rec):
    names = []
    for t, off, ln in iter_attrs(rec):
        if t != 0x30 or rec[off + 8] != 0:
            continue
        coff = u16(rec, off + 20)
        base = off + coff
        if base + 0x42 > len(rec):
            continue
        nlen = rec[base + 0x40]
        start = base + 0x42
        end = start + nlen * 2
        if nlen == 0 or end > off + ln or end > len(rec):
            continue
        names.append(bytes(rec[start:end]))
    return names

def single_cluster_data(rec, cluster):
    """Unnamed non-resident $DATA of exactly one cluster → (attr_off, lcn)."""
    for t, off, ln in iter_attrs(rec):
        if t != 0x80 or rec[off + 8] == 0 or rec[off + 9] != 0 or ln < 0x40:
            continue
        if struct.unpack_from("<Q", rec, off + 0x30)[0] != cluster:
            continue
        rl_ofs = u16(rec, off + 0x20)
        if rl_ofs < 0x40 or rl_ofs >= ln:
            continue
        runs = decode_runlist(bytes(rec[off + rl_ofs:off + ln]))
        if len(runs) == 1 and runs[0][0] is not None and runs[0][1] == 1:
            return off, runs[0][0]
    return None

def main():
    img_path, mode = sys.argv[1], sys.argv[2]
    with open(img_path, "r+b") as f:
        f.seek(0)
        boot = f.read(512)
        bps = u16(boot, 11)
        spc = boot[13]
        cluster = bps * spc
        mft_lcn = u64(boot, 48)
        mftmirr_lcn = u64(boot, 56)
        cpmr = struct.unpack_from("<b", boot, 64)[0]
        rec_size = cluster * cpmr if cpmr >= 0 else 1 << -cpmr
        rec0_off = mft_lcn * cluster
        f.seek(rec0_off)
        rec0 = f.read(rec_size)

        if mode in ("dirty", "clean-dirty"):
            # record 3 = $Volume
            f.seek(rec0_off + 3 * rec_size)
            rec3 = bytearray(f.read(rec_size))
            # walk attributes to find $VOLUME_INFORMATION (0x70)
            off = u16(rec3, 20)
            while off + 16 <= rec_size:
                t = struct.unpack_from("<I", rec3, off)[0]
                ln = struct.unpack_from("<I", rec3, off + 4)[0]
                if t in (0xFFFFFFFF, 0):
                    raise SystemExit("$VOLUME_INFORMATION not found")
                if t == 0x70:
                    coff = u16(rec3, off + 20)
                    flags_off = off + coff + 10
                    flags = u16(rec3, flags_off)
                    if mode == "dirty":
                        flags |= 0x0001
                    else:
                        flags &= ~0x0001
                    struct.pack_into("<H", rec3, flags_off, flags)
                    f.seek(rec0_off + 3 * rec_size)
                    f.write(rec3)
                    print(f"dirty flag {'set' if mode == 'dirty' else 'cleared'} (flags now {flags:#06x})")
                    return
                off += ln

        elif mode == "mftmirr":
            # flip a byte in mirrored record 3's copy inside $MFTMirr
            f.seek(rec0_off + 3 * rec_size)
            mft_rec3 = f.read(rec_size)
            mirr_off = mftmirr_lcn * cluster
            f.seek(mirr_off + 3 * rec_size)
            cur = bytearray(f.read(rec_size))
            cur[100] ^= 0xFF  # corrupt some attribute byte
            f.seek(mirr_off + 3 * rec_size)
            f.write(cur)
            print(f"$MFTMirr record 3 corrupted at byte {mirr_off + 3*rec_size + 100}")
            return

        elif mode == "boot":
            f.seek(0)
            f.write(b"\x00" * 512)
            print("primary boot sector destroyed")
            return

        elif mode == "mft-run-shred":
            # R5 fixture: destroy record 0's $MFT $DATA runlist (the MFT
            # becomes unlocatable via metadata) and zero the boot sector's
            # $MFT/$MFTMirr LCN pointers. The MFT records themselves stay
            # intact, so only recover --mft-carve can rebuild the tree.
            rec0 = bytearray(rec0)
            off = u16(rec0, 20)
            while off + 16 <= rec_size:
                t = struct.unpack_from("<I", rec0, off)[0]
                ln = struct.unpack_from("<I", rec0, off + 4)[0]
                if t in (0xFFFFFFFF, 0):
                    raise SystemExit("$MFT $DATA (non-resident) not found")
                if t == 0x80 and rec0[off + 8] != 0:
                    run_ofs = u16(rec0, off + 32)
                    for i in range(off + run_ofs, off + ln):
                        rec0[i] = 0
                    f.seek(rec0_off)
                    f.write(rec0)
                    f.seek(0)
                    boot = bytearray(f.read(512))
                    struct.pack_into("<Q", boot, 48, 0)   # mft_lcn
                    struct.pack_into("<Q", boot, 56, 0)   # mft_mirr_lcn
                    f.seek(0)
                    f.write(boot)
                    print("$MFT $DATA runlist shredded; boot MFT LCNs zeroed")
                    return
                off += ln
            raise SystemExit("no non-resident $DATA in record 0")

        elif mode == "parent-ref":
            # Flip the first user file's $FILE_NAME parent to record 0 ($MFT),
            # which is not a directory: creates an orphan + missing-entry pair.
            for n in range(16, 2048):
                f.seek(rec0_off + n * rec_size)
                rec = bytearray(f.read(rec_size))
                if rec[0:4] != b"FILE" or not (rec[22] & 0x01):
                    continue
                off = u16(rec, 20)
                while off + 16 <= rec_size:
                    t = struct.unpack_from("<I", rec, off)[0]
                    ln = struct.unpack_from("<I", rec, off + 4)[0]
                    if t in (0xFFFFFFFF, 0):
                        break
                    if t == 0x30:  # $FILE_NAME
                        coff = u16(rec, off + 20)
                        # parent ref at off+coff, low 48 bits: set to record 0
                        struct.pack_into("<Q", rec, off + coff, 0x0000)
                        f.seek(rec0_off + n * rec_size)
                        f.write(rec)
                        print(f"record {n}: $FILE_NAME parent flipped to record 0 (orphan)")
                        return
                    off += ln
            raise SystemExit("no $FILE_NAME found to corrupt")

        elif mode == "index-key":
            # Corrupt a name byte in the first real (non-END) index entry
            # key of the first INDX block found after the MFT.
            f.seek(0)
            img = bytearray(f.read())
            pos = img.find(b"INDX", rec0_off + 16 * rec_size)  # after MFT records
            if pos < 0:
                raise SystemExit("no INDX block found")
            entries_off = struct.unpack_from("<I", img, pos + 24)[0]
            # entries_offset is counted from the INDEX_HEADER (block+24)
            entry = pos + 24 + entries_off
            while entry + 16 <= len(img):
                ln = struct.unpack_from("<H", img, entry + 8)[0]
                key_len = struct.unpack_from("<H", img, entry + 10)[0]
                flags = struct.unpack_from("<H", img, entry + 12)[0]
                if ln < 0x10:
                    raise SystemExit("malformed index entry while walking")
                if not (flags & 0x0002) and key_len >= 0x44:
                    # name is at key (entry+16) + 0x42; flip one byte in the
                    # sector body (never a USA tail at these offsets)
                    img[entry + 16 + 0x42] ^= 0xFF
                    f.seek(0)
                    f.write(img)
                    print(f"INDX block at byte {pos}: entry at {entry} key name corrupted")
                    return
                entry += ln
            raise SystemExit("no index entry with a FILE_NAME key found")

        elif mode == "lost-indx":
            # Destroy the first INDX block that contains a real entry
            # (simulates a lost index block after a crash: 0xA5 filler).
            f.seek(0)
            img = bytearray(f.read())
            pos = img.find(b"INDX", rec0_off + 16 * rec_size)
            while pos >= 0:
                entries_off = struct.unpack_from("<I", img, pos + 24)[0]
                entry = pos + 24 + entries_off
                ln = struct.unpack_from("<H", img, entry + 8)[0]
                key_len = struct.unpack_from("<H", img, entry + 10)[0]
                flags = struct.unpack_from("<H", img, entry + 12)[0]
                if not (flags & 0x0002) and key_len >= 0x44:
                    alloc = struct.unpack_from("<I", img, pos + 0x20)[0]
                    bs = alloc + 0x18
                    for i in range(pos, pos + bs):
                        img[i] = 0xA5
                    f.seek(0)
                    f.write(img)
                    print(f"INDX block at byte {pos} ({bs} bytes) destroyed (0xA5 filler)")
                    return
                pos = img.find(b"INDX", pos + 1)
            raise SystemExit("no INDX block with a real entry found")

        elif mode == "si-time":
            # Zero the $STANDARD_INFORMATION timestamps of the first user
            # file (simulates interrupted write; chkdsk restores from $FILE_NAME).
            for n in range(16, 2048):
                f.seek(rec0_off + n * rec_size)
                rec = bytearray(f.read(rec_size))
                if rec[0:4] != b"FILE" or not (rec[22] & 0x01):
                    continue
                off = u16(rec, 20)
                while off + 16 <= rec_size:
                    t = struct.unpack_from("<I", rec, off)[0]
                    ln = struct.unpack_from("<I", rec, off + 4)[0]
                    if t in (0xFFFFFFFF, 0):
                        break
                    if t == 0x10:  # $STANDARD_INFORMATION
                        coff = u16(rec, off + 20)
                        for i in range(32):
                            rec[off + coff + i] = 0
                        f.seek(rec0_off + n * rec_size)
                        f.write(rec)
                        print(f"record {n}: $STANDARD_INFORMATION timestamps zeroed")
                        return
                    off += ln
            raise SystemExit("no $STANDARD_INFORMATION found to corrupt")

        elif mode == "bitmap-leak":
            # Clear the first set bit of $Bitmap (cluster 0, used by $Boot):
            # the cluster stays referenced by files but becomes unallocated.
            f.seek(rec0_off + 6 * rec_size)
            rec6 = bytearray(f.read(rec_size))
            off = u16(rec6, 20)
            while off + 16 <= rec_size:
                t = struct.unpack_from("<I", rec6, off)[0]
                ln = struct.unpack_from("<I", rec6, off + 4)[0]
                if t in (0xFFFFFFFF, 0):
                    raise SystemExit("$Bitmap $DATA not found")
                if t == 0x80 and rec6[off + 9] == 0 and rec6[off + 8] != 0:
                    # non-resident unnamed $DATA: decode first run
                    rofs = struct.unpack_from("<H", rec6, off + 32)[0]
                    hdr = rec6[off + rofs]
                    lsz, osz = hdr & 0x0F, hdr >> 4
                    length = 0
                    for i in range(lsz):
                        length |= rec6[off + rofs + 1 + i] << (8 * i)
                    lcn = 0
                    for i in range(osz):
                        lcn |= rec6[off + rofs + 1 + lsz + i] << (8 * i)
                    byte_off = lcn * cluster
                    f.seek(byte_off)
                    b = bytearray(f.read(1))
                    b[0] &= 0xFE  # clear bit 0 (cluster 0)
                    f.seek(byte_off)
                    f.write(b)
                    print(f"$Bitmap cluster-0 allocation bit cleared at byte {byte_off}")
                    return
                off += ln
            raise SystemExit("bitmap run not decoded")

        elif mode == "orphan2":
            # Create a true found.000-class orphan: the entry for "file5.txt"
            # loses both its name and its target (mft_ref -> record 0), and
            # the file's $FILE_NAME parent points at a free record.
            f.seek(rec0_off + 5 * 1024)  # placeholder; real offsets computed below
            f.seek(0)
            img = bytearray(f.read())
            pos = img.find(b"INDX", rec0_off + 16 * rec_size)
            victim_entry = None
            victim_name = "file5.txt".encode("utf-16-le")
            while pos >= 0:
                entries_off = struct.unpack_from("<I", img, pos + 24)[0]
                entry = pos + 24 + entries_off
                while True:
                    ln = struct.unpack_from("<H", img, entry + 8)[0]
                    key_len = struct.unpack_from("<H", img, entry + 10)[0]
                    flags = struct.unpack_from("<H", img, entry + 12)[0]
                    if ln < 0x10:
                        break
                    if not (flags & 0x0002) and key_len >= 0x42:
                        name_len = img[entry + 16 + 0x40]
                        if img[entry + 16 + 0x42:entry + 16 + 0x42 + name_len * 2] == victim_name:
                            victim_entry = entry
                            break
                    entry += ln
                if victim_entry:
                    break
                pos = img.find(b"INDX", pos + 1)
            if not victim_entry:
                raise SystemExit("entry for file5.txt not found")
            e = victim_entry
            # Point the index entry at record 0 (dangling) without touching
            # sector-tail bytes so the INDX USA stays valid. Combined with the
            # $FILE_NAME parent flip below, this is a found.000-class orphan.
            struct.pack_into("<Q", img, e, 0)
            # Find file5.txt's record via its $FILE_NAME across the MFT.
            for n in range(16, 2048):
                off = rec0_off + n * rec_size
                if img[off:off + 4] != b"FILE" or not (img[off + 22] & 0x01):
                    continue
                aoff = u16(img, off + 20 - rec0_off + rec0_off) if False else struct.unpack_from("<H", img, off + 20)[0]
                p = off + aoff
                while p + 16 <= off + rec_size:
                    t = struct.unpack_from("<I", img, p)[0]
                    ln = struct.unpack_from("<I", img, p + 4)[0]
                    if t in (0xFFFFFFFF, 0):
                        break
                    if t == 0x30:  # $FILE_NAME
                        coff = struct.unpack_from("<H", img, p + 20)[0]
                        name_len = img[p + coff + 0x40]
                        if img[p + coff + 0x42:p + coff + 0x42 + name_len * 2] == victim_name:
                            struct.pack_into("<Q", img, p + coff, 600)
                            f.seek(0)
                            f.write(img)
                            print(f"record {n} + its index entry orphaned (found.000 class)")
                            return
                    p += ln
            raise SystemExit("file5.txt record not found")

        elif mode == "full-leaf":
            # Find the first INDX leaf of the root and set allocated_size ==
            # index_length so the next insert must split.
            f.seek(0)
            img = bytearray(f.read())
            # Root $INDEX_ALLOCATION typically starts after system files.
            pos = img.find(b"INDX", rec0_off)
            found = False
            while pos >= 0 and pos + 0x28 < len(img):
                # INDEX_HEADER at +0x18: entries_off, index_length, allocated, flags
                index_length = struct.unpack_from("<I", img, pos + 0x1C)[0]
                allocated = struct.unpack_from("<I", img, pos + 0x20)[0]
                flags = struct.unpack_from("<I", img, pos + 0x24)[0]
                # Leaf nodes have flags bit0 clear in INDEX_HEADER ih_flags (u8 at +0x24).
                if (flags & 1) == 0 and allocated > index_length >= 0x20:
                    struct.pack_into("<I", img, pos + 0x20, index_length)
                    found = True
                    print(f"INDX at {pos}: allocated_size shrunk {allocated} -> {index_length}")
                    break
                pos = img.find(b"INDX", pos + 1)
            if not found:
                raise SystemExit("no leaf INDX found to shrink")
            f.seek(0)
            f.write(img)
            return

        elif mode == "win-name":
            # Plant a Win32-illegal ':' inside a POSIX/Win32 $FILE_NAME so
            # chkntfs check emits filename.windows-illegal.
            for n in range(16, 512):
                off = rec0_off + n * rec_size
                f.seek(off)
                rec = bytearray(f.read(rec_size))
                if rec[0:4] != b"FILE" or not (rec[0x16] & 0x01) or (rec[0x16] & 0x02):
                    continue
                aoff = u16(rec, 0x14)
                p = aoff
                while p + 16 <= rec_size:
                    t = struct.unpack_from("<I", rec, p)[0]
                    ln = struct.unpack_from("<I", rec, p + 4)[0]
                    if t in (0xFFFFFFFF, 0) or ln < 16:
                        break
                    if t == 0x30 and rec[p + 8] == 0:  # resident $FILE_NAME
                        coff = u16(rec, p + 20)
                        name_type = rec[p + coff + 0x41]
                        name_len = rec[p + coff + 0x40]
                        if name_type == 0x02 or name_len < 1:  # skip DOS-only
                            p += ln
                            continue
                        # Replace first UTF-16 code unit with ':'.
                        name_off = p + coff + 0x42
                        rec[name_off] = ord(":")
                        rec[name_off + 1] = 0
                        f.seek(off)
                        f.write(rec)
                        print(f"record {n}: $FILE_NAME first char set to ':' (windows-illegal)")
                        return
                    p += ln
            raise SystemExit("no suitable $FILE_NAME for win-name")

        elif mode == "boot-shred":
            # Destroy primary boot, the NTFS backup sector, and any trailing
            # boot copies in file slack past total_sectors (mkntfs images often
            # have an extra sector).
            total_sectors = u64(boot, 0x28)
            bak_off = (total_sectors - 1) * bps
            f.seek(0, 2)
            file_size = f.tell()
            f.seek(0)
            f.write(b"\x00" * 512)
            f.seek(512)
            f.write(b"\x00" * 512)
            f.seek(bak_off)
            f.write(b"\x00" * 512)
            # Wipe every trailing 512-byte sector that still looks like a boot.
            off = max(bak_off, file_size - 8 * 512)
            while off + 512 <= file_size:
                f.seek(off)
                sec = f.read(512)
                if sec[3:11] == b"NTFS    " or off >= bak_off:
                    f.seek(off)
                    f.write(b"\x00" * 512)
                off += 512
            # Wrong-geometry traps: plant fake OEM labels with nonsense geometry.
            for trap in (4096, 8192, max(0, bak_off - 4096)):
                if trap <= 0 or trap + 512 >= bak_off:
                    continue
                fake = bytearray(b"\x00" * 512)
                fake[3:11] = b"NTFS    "
                struct.pack_into("<H", fake, 11, 512)
                fake[13] = 1  # 512-byte clusters — wrong
                struct.pack_into("<Q", fake, 0x28, total_sectors)
                struct.pack_into("<Q", fake, 0x30, 999999)  # nonsense MFT LCN
                struct.pack_into("<H", fake, 510, 0xAA55)
                f.seek(trap)
                f.write(fake)
            print(f"primary + backup boot shredded (backup was at {bak_off})")
            return

        elif mode == "mft-shred":
            # Zero a handful of in-use user MFT records so salvage must skip them.
            rng = random.Random(42)
            shredded = []
            for n in range(16, 256):
                off = rec0_off + n * rec_size
                f.seek(off)
                rec = bytearray(f.read(rec_size))
                if rec[0:4] != b"FILE":
                    continue
                flags = u16(rec, 0x16)
                if not (flags & 0x0001):
                    continue
                if flags & 0x0002:
                    continue  # skip directories
                if rng.random() < 0.15:
                    f.seek(off)
                    f.write(b"\x00" * rec_size)
                    shredded.append(n)
                if len(shredded) >= 8:
                    break
            print(f"shredded MFT records: {shredded}")
            return

        elif mode == "full-internal":
            # Shrink the first NODE (non-leaf) INDX block so a median promotion
            # into it must split the parent.
            f.seek(0)
            img = bytearray(f.read())
            pos = img.find(b"INDX", rec0_off)
            found = False
            while pos >= 0 and pos + 0x28 < len(img):
                index_length = struct.unpack_from("<I", img, pos + 0x1C)[0]
                allocated = struct.unpack_from("<I", img, pos + 0x20)[0]
                flags = struct.unpack_from("<I", img, pos + 0x24)[0]
                if (flags & 1) != 0 and allocated > index_length >= 0x20:
                    struct.pack_into("<I", img, pos + 0x20, index_length)
                    found = True
                    print(f"NODE INDX at {pos}: allocated_size shrunk {allocated} -> {index_length}")
                    break
                pos = img.find(b"INDX", pos + 1)
            if not found:
                raise SystemExit("no NODE INDX found to shrink")
            f.seek(0)
            f.write(img)
            return

        elif mode == "i30-bitmap-full":
            # Fill every bit of the root directory's $I30 $BITMAP so the next
            # index-block allocation must grow the bitmap.
            def apply_usa(rec):
                usa_ofs = u16(rec, 4)
                usa_count = u16(rec, 6)
                for i in range(usa_count - 1):
                    tail = (i + 1) * bps - 2
                    saved = u16(rec, usa_ofs + 2 * (i + 1))
                    struct.pack_into("<H", rec, tail, saved)
                return rec

            def write_usa(rec):
                usa_ofs = u16(rec, 4)
                usa_count = u16(rec, 6)
                usn = u16(rec, usa_ofs)
                for i in range(usa_count - 1):
                    tail = (i + 1) * bps - 2
                    saved = u16(rec, tail)
                    struct.pack_into("<H", rec, usa_ofs + 2 * (i + 1), saved)
                    struct.pack_into("<H", rec, tail, usn)
                return rec

            root_off = rec0_off + 5 * rec_size
            f.seek(root_off)
            rec = apply_usa(bytearray(f.read(rec_size)))
            if rec[0:4] != b"FILE":
                raise SystemExit("root record not FILE")
            aoff = u16(rec, 0x14)
            p = aoff
            patched = False
            while p + 16 <= rec_size:
                t = struct.unpack_from("<I", rec, p)[0]
                ln = struct.unpack_from("<I", rec, p + 4)[0]
                if t in (0xFFFFFFFF, 0) or ln < 16:
                    break
                name_len = rec[p + 9]
                name_ofs = u16(rec, p + 10)
                name = rec[p + name_ofs:p + name_ofs + name_len * 2]
                if t == 0xB0 and name == "$I30".encode("utf-16-le"):
                    if rec[p + 8] != 0:
                        raise SystemExit("$I30 bitmap is non-resident; fixture expects resident")
                    coff = u16(rec, p + 20)
                    clen = struct.unpack_from("<I", rec, p + 16)[0]
                    for i in range(clen):
                        rec[p + coff + i] = 0xFF
                    patched = True
                    print(f"root $I30 bitmap ({clen} bytes) filled with 0xFF")
                    break
                p += ln
            if not patched:
                raise SystemExit("root $I30 $BITMAP not found")
            write_usa(rec)
            f.seek(root_off)
            f.write(rec)
            return

        elif mode == "orphan-resident":
            # found.000-class orphan for a resident-only INDEX_ROOT: flip the
            # first user file's parent to record 0 and remove its name from the
            # root's resident index so no live entry remains.
            def apply_usa(rec):
                usa_ofs = u16(rec, 4)
                usa_count = u16(rec, 6)
                for i in range(usa_count - 1):
                    tail = (i + 1) * bps - 2
                    saved = u16(rec, usa_ofs + 2 * (i + 1))
                    struct.pack_into("<H", rec, tail, saved)
                return rec

            def write_usa(rec):
                usa_ofs = u16(rec, 4)
                usa_count = u16(rec, 6)
                usn = u16(rec, usa_ofs)
                for i in range(usa_count - 1):
                    tail = (i + 1) * bps - 2
                    saved = u16(rec, tail)
                    struct.pack_into("<H", rec, usa_ofs + 2 * (i + 1), saved)
                    struct.pack_into("<H", rec, tail, usn)
                return rec

            f.seek(0)
            img = bytearray(f.read())
            victim = None
            victim_name = None
            victim_off = None
            for n in range(16, 512):
                off = rec0_off + n * rec_size
                if img[off:off + 4] != b"FILE" or not (img[off + 0x16] & 0x01):
                    continue
                if img[off + 0x16] & 0x02:
                    continue
                rec = apply_usa(bytearray(img[off:off + rec_size]))
                aoff = struct.unpack_from("<H", rec, 20)[0]
                p = aoff
                while p + 16 <= rec_size:
                    t = struct.unpack_from("<I", rec, p)[0]
                    ln = struct.unpack_from("<I", rec, p + 4)[0]
                    if t in (0xFFFFFFFF, 0) or ln < 16:
                        break
                    if t == 0x30 and rec[p + 8] == 0:
                        coff = struct.unpack_from("<H", rec, p + 20)[0]
                        name_len = rec[p + coff + 0x40]
                        victim_name = bytes(rec[p + coff + 0x42:p + coff + 0x42 + name_len * 2])
                        struct.pack_into("<Q", rec, p + coff, 0)  # parent = 0
                        write_usa(rec)
                        img[off:off + rec_size] = rec
                        victim = n
                        victim_off = off
                        break
                    p += ln
                if victim is not None:
                    break
            if victim is None:
                raise SystemExit("no user file for orphan-resident")
            # Strip matching entry from root record 5's resident INDEX_ROOT.
            root_off = rec0_off + 5 * rec_size
            rec = apply_usa(bytearray(img[root_off:root_off + rec_size]))
            aoff = struct.unpack_from("<H", rec, 20)[0]
            p = aoff
            removed = False
            while p + 16 <= rec_size:
                t = struct.unpack_from("<I", rec, p)[0]
                ln = struct.unpack_from("<I", rec, p + 4)[0]
                if t in (0xFFFFFFFF, 0) or ln < 16:
                    break
                name_len = rec[p + 9]
                name_ofs = u16(rec, p + 10)
                name = rec[p + name_ofs:p + name_ofs + name_len * 2]
                if t == 0x90 and name == "$I30".encode("utf-16-le") and rec[p + 8] == 0:
                    # Reject LARGE_INDEX roots — this mode is resident-only.
                    coff = u16(rec, p + 20)
                    ih = p + coff + 16
                    flags = struct.unpack_from("<H", rec, ih + 12)[0]
                    if flags & 1:
                        raise SystemExit("root INDEX_ROOT is LARGE; not resident-only")
                    entries_rel = struct.unpack_from("<I", rec, ih)[0]
                    index_length = struct.unpack_from("<I", rec, ih + 4)[0]
                    entries_start = ih + entries_rel
                    entries_end = ih + index_length
                    pos = entries_start
                    while pos + 16 <= entries_end:
                        eln = struct.unpack_from("<H", rec, pos + 8)[0]
                        klen = struct.unpack_from("<H", rec, pos + 10)[0]
                        eflags = struct.unpack_from("<H", rec, pos + 12)[0]
                        if eln < 16:
                            break
                        if not (eflags & 0x0002) and klen >= 0x42:
                            nlen = rec[pos + 16 + 0x40]
                            if rec[pos + 16 + 0x42:pos + 16 + 0x42 + nlen * 2] == victim_name:
                                tail = pos + eln
                                rec[pos:entries_end - eln] = rec[tail:entries_end]
                                struct.pack_into("<I", rec, ih + 4, index_length - eln)
                                for i in range(entries_end - eln, entries_end):
                                    rec[i] = 0
                                removed = True
                                break
                        if eflags & 0x0002:
                            break
                        pos += eln
                    break
                p += ln
            if not removed:
                raise SystemExit("could not remove resident INDEX_ROOT entry")
            write_usa(rec)
            img[root_off:root_off + rec_size] = rec
            f.seek(0)
            f.write(img)
            print(f"record {victim} (off {victim_off}): orphaned against resident INDEX_ROOT")
            return

        elif mode == "missing-resident":
            # Remove one child's index entry from a resident-only subdirectory
            # (not the root), leaving $FILE_NAME parent intact → triggers
            # INDEX_ROOT→allocation conversion on insert.
            def apply_usa(rec):
                usa_ofs = u16(rec, 4)
                usa_count = u16(rec, 6)
                for i in range(usa_count - 1):
                    tail = (i + 1) * bps - 2
                    saved = u16(rec, usa_ofs + 2 * (i + 1))
                    struct.pack_into("<H", rec, tail, saved)
                return rec

            def write_usa(rec):
                usa_ofs = u16(rec, 4)
                usa_count = u16(rec, 6)
                usn = u16(rec, usa_ofs)
                for i in range(usa_count - 1):
                    tail = (i + 1) * bps - 2
                    saved = u16(rec, tail)
                    struct.pack_into("<H", rec, usa_ofs + 2 * (i + 1), saved)
                    struct.pack_into("<H", rec, tail, usn)
                return rec

            f.seek(0)
            img = bytearray(f.read())
            # Find a non-root directory with resident (non-LARGE) $INDEX_ROOT.
            for n in range(16, 512):
                off = rec0_off + n * rec_size
                if img[off:off + 4] != b"FILE" or not (img[off + 0x16] & 0x03) == 0x03:
                    continue
                rec = apply_usa(bytearray(img[off:off + rec_size]))
                aoff = struct.unpack_from("<H", rec, 20)[0]
                p = aoff
                ir_attr = None
                while p + 16 <= rec_size:
                    t = struct.unpack_from("<I", rec, p)[0]
                    ln = struct.unpack_from("<I", rec, p + 4)[0]
                    if t in (0xFFFFFFFF, 0) or ln < 16:
                        break
                    name_len = rec[p + 9]
                    name_ofs = u16(rec, p + 10)
                    name = rec[p + name_ofs:p + name_ofs + name_len * 2]
                    if t == 0x90 and name == "$I30".encode("utf-16-le") and rec[p + 8] == 0:
                        coff = u16(rec, p + 20)
                        ih = p + coff + 16
                        flags = struct.unpack_from("<H", rec, ih + 12)[0]
                        if flags & 1:
                            break  # LARGE — skip
                        ir_attr = (p, coff, ih)
                        break
                    p += ln
                if ir_attr is None:
                    continue
                _p, _coff, ih = ir_attr
                entries_rel = struct.unpack_from("<I", rec, ih)[0]
                index_length = struct.unpack_from("<I", rec, ih + 4)[0]
                entries_start = ih + entries_rel
                entries_end = ih + index_length
                pos = entries_start
                while pos + 16 <= entries_end:
                    eln = struct.unpack_from("<H", rec, pos + 8)[0]
                    klen = struct.unpack_from("<H", rec, pos + 10)[0]
                    eflags = struct.unpack_from("<H", rec, pos + 12)[0]
                    if eln < 16:
                        break
                    if not (eflags & 0x0002) and klen >= 0x42:
                        # Skip . and .. (name_len 1, name '.' / '..')
                        nlen = rec[pos + 16 + 0x40]
                        name_bytes = rec[pos + 16 + 0x42:pos + 16 + 0x42 + nlen * 2]
                        if name_bytes in (b".\x00", b".\x00.\x00"):
                            pos += eln
                            continue
                        # Remove this entry.
                        tail = pos + eln
                        rec[pos:entries_end - eln] = rec[tail:entries_end]
                        struct.pack_into("<I", rec, ih + 4, index_length - eln)
                        for i in range(entries_end - eln, entries_end):
                            rec[i] = 0
                        write_usa(rec)
                        img[off:off + rec_size] = rec
                        f.seek(0)
                        f.write(img)
                        print(f"directory record {n}: removed resident index entry for child")
                        return
                    if eflags & 0x0002:
                        break
                    pos += eln
            raise SystemExit("no resident-only subdirectory with a removable child entry")

        elif mode == "reuse-clusters":
            # Simulate cluster reuse without recycling the free MFT record:
            # find free records with non-resident $DATA and set those LCNs
            # allocated again in volume $Bitmap.
            f.seek(0)
            img = bytearray(f.read())
            # Locate $Bitmap $DATA first run for on-disk byte offsets.
            rec6 = fix_usa(img[rec0_off + 6 * rec_size:rec0_off + 7 * rec_size], bps)
            bm_lcn = None
            off = u16(rec6, 20)
            while off + 16 <= rec_size:
                t = struct.unpack_from("<I", rec6, off)[0]
                ln = struct.unpack_from("<I", rec6, off + 4)[0]
                if t in (0xFFFFFFFF, 0) or ln < 16:
                    break
                if t == 0x80 and rec6[off + 9] == 0:
                    # non-resident unnamed $DATA
                    nonres = rec6[off + 8] & 0x01
                    if nonres:
                        rofs = u16(rec6, off + 32)
                        runs = decode_runlist(rec6[off + rofs:])
                        for lcn, length in runs:
                            if lcn is not None and length > 0:
                                bm_lcn = lcn
                                break
                if bm_lcn is not None:
                    break
                off += ln
            if bm_lcn is None:
                raise SystemExit("$Bitmap runlist not found")

            def set_bitmap_bit(lcn_bit):
                byte_i = lcn_bit // 8
                bit = lcn_bit % 8
                # Assume $Bitmap content is contiguous from first run for the
                # small fixture volumes used in tests (64MB → ~2KB bitmap).
                disk_off = bm_lcn * cluster + byte_i
                img[disk_off] = img[disk_off] | (1 << bit)

            marked = 0
            records = 0
            # Prefer reading $MFT runlist; fall back to contiguous assumption.
            rec0u = fix_usa(img[rec0_off:rec0_off + rec_size], bps)
            mft_runs = [(mft_lcn, 10**9)]  # fallback: huge contiguous
            aoff = u16(rec0u, 20)
            p = aoff
            while p + 16 <= rec_size:
                t = struct.unpack_from("<I", rec0u, p)[0]
                ln = struct.unpack_from("<I", rec0u, p + 4)[0]
                if t in (0xFFFFFFFF, 0) or ln < 16:
                    break
                if t == 0x80 and rec0u[p + 9] == 0 and (rec0u[p + 8] & 0x01):
                    rofs = u16(rec0u, p + 32)
                    mft_runs = [(l, length) for l, length in decode_runlist(rec0u[p + rofs:]) if l is not None]
                    break
                p += ln

            def record_offset(n):
                byte_off = n * rec_size
                vcn = byte_off // cluster
                within = byte_off % cluster
                walked = 0
                for lcn, length in mft_runs:
                    if vcn < walked + length:
                        return (lcn + (vcn - walked)) * cluster + within
                    walked += length
                return None

            # Estimate record count from runlist length.
            total_mft_clusters = sum(length for _, length in mft_runs)
            count = (total_mft_clusters * cluster) // rec_size
            for n in range(16, min(count, 4096)):
                roff = record_offset(n)
                if roff is None:
                    continue
                raw = img[roff:roff + rec_size]
                if raw[0:4] != b"FILE":
                    continue
                rec = fix_usa(raw, bps)
                flags = u16(rec, 22)
                if flags & 0x01:  # still in use
                    continue
                if flags & 0x02:  # directory
                    continue
                aoff = u16(rec, 20)
                p = aoff
                found_data = False
                while p + 16 <= rec_size:
                    t = struct.unpack_from("<I", rec, p)[0]
                    ln = struct.unpack_from("<I", rec, p + 4)[0]
                    if t in (0xFFFFFFFF, 0) or ln < 16:
                        break
                    if t == 0x80 and rec[p + 9] == 0 and (rec[p + 8] & 0x01):
                        rofs = u16(rec, p + 32)
                        for lcn, length in decode_runlist(rec[p + rofs:]):
                            if lcn is None:
                                continue
                            for i in range(length):
                                set_bitmap_bit(lcn + i)
                                marked += 1
                        found_data = True
                    p += max(ln, 1)
                if found_data:
                    records += 1
            if marked == 0:
                raise SystemExit("no free non-resident records to mark reused")
            f.seek(0)
            f.write(img)
            print(f"marked {marked} clusters allocated across {records} free record(s)")
            return

        elif mode == "pack-dir-mft":
            # Pack a resident-only directory's MFT record with a large named
            # resident $DATA so converting to LARGE index must spill via
            # $ATTRIBUTE_LIST (INDEX_ALLOCATION + $I30 will not fit in-base).
            def apply_usa(rec):
                usa_ofs = u16(rec, 4)
                usa_count = u16(rec, 6)
                for i in range(usa_count - 1):
                    tail = (i + 1) * bps - 2
                    saved = u16(rec, usa_ofs + 2 * (i + 1))
                    struct.pack_into("<H", rec, tail, saved)
                return rec

            def write_usa(rec):
                usa_ofs = u16(rec, 4)
                usa_count = u16(rec, 6)
                usn = u16(rec, usa_ofs)
                for i in range(usa_count - 1):
                    tail = (i + 1) * bps - 2
                    saved = u16(rec, tail)
                    struct.pack_into("<H", rec, usa_ofs + 2 * (i + 1), saved)
                    struct.pack_into("<H", rec, tail, usn)
                return rec

            f.seek(0)
            img = bytearray(f.read())
            target = None
            for n in range(16, 512):
                off = rec0_off + n * rec_size
                if img[off:off + 4] != b"FILE" or not (img[off + 0x16] & 0x03) == 0x03:
                    continue
                rec = apply_usa(bytearray(img[off:off + rec_size]))
                aoff = struct.unpack_from("<H", rec, 20)[0]
                p = aoff
                ir_attr = None
                attr_end = aoff
                while p + 16 <= rec_size:
                    t = struct.unpack_from("<I", rec, p)[0]
                    ln = struct.unpack_from("<I", rec, p + 4)[0]
                    if t in (0xFFFFFFFF, 0) or ln < 16:
                        attr_end = p
                        break
                    name_len = rec[p + 9]
                    name_ofs = u16(rec, p + 10)
                    name = rec[p + name_ofs:p + name_ofs + name_len * 2]
                    if t == 0x90 and name == "$I30".encode("utf-16-le") and rec[p + 8] == 0:
                        coff = u16(rec, p + 20)
                        ih = p + coff + 16
                        flags = struct.unpack_from("<H", rec, ih + 12)[0]
                        if flags & 1:
                            ir_attr = None
                            break
                        ir_attr = True
                    p += ln
                    attr_end = p
                if not ir_attr:
                    continue
                # Leave ~32 bytes free — too small for INDEX_ALLOCATION+$I30.
                free = rec_size - attr_end - 4
                if free < 96:
                    continue
                # Build resident $DATA "pad": keep only 32 bytes free after it.
                pad_room = free - 32
                name = "pad"
                name_units = name.encode("utf-16-le")
                name_ofs = 24
                content_ofs = (name_ofs + len(name_units) + 7) & ~7
                # attr_len = content_ofs + content_len, 8-aligned; fit in pad_room.
                content_len = pad_room - content_ofs
                content_len = content_len - (content_len % 8)
                if content_len < 8:
                    continue
                attr_len = (content_ofs + content_len + 7) & ~7
                if attr_end + attr_len + 4 > rec_size:
                    continue
                next_id = u16(rec, 40)
                attr = bytearray(attr_len)
                struct.pack_into("<I", attr, 0, 0x80)  # $DATA
                struct.pack_into("<I", attr, 4, attr_len)
                attr[8] = 0  # resident
                attr[9] = len(name_units) // 2
                struct.pack_into("<H", attr, 10, name_ofs)
                struct.pack_into("<H", attr, 14, next_id)
                struct.pack_into("<I", attr, 16, content_len)
                struct.pack_into("<H", attr, 20, content_ofs)
                attr[name_ofs:name_ofs + len(name_units)] = name_units
                # content left zero
                rec[attr_end:attr_end + attr_len] = attr
                end = attr_end + attr_len
                struct.pack_into("<I", rec, end, 0xFFFFFFFF)
                struct.pack_into("<I", rec, 24, (end + 4 + 7) & ~7)
                struct.pack_into("<H", rec, 40, next_id + 1)
                write_usa(rec)
                img[off:off + rec_size] = rec
                target = (n, off, attr_len, free - attr_len)
                break
            if target is None:
                raise SystemExit("no packable resident-only directory found")
            f.seek(0)
            f.write(img)
            n, off, alen, left = target
            print(f"packed dir record {n} (off {off}): pad attr {alen} bytes, ~{left} free")
            return

        elif mode == "plant-jpeg":
            # Write a minimal JPEG (SOI..EOI) into the first free data cluster.
            def apply_usa(rec):
                usa_ofs = u16(rec, 4)
                usa_count = u16(rec, 6)
                for i in range(usa_count - 1):
                    tail = (i + 1) * bps - 2
                    saved = u16(rec, usa_ofs + 2 * (i + 1))
                    struct.pack_into("<H", rec, tail, saved)
                return rec

            f.seek(0)
            img = bytearray(f.read())
            # $Bitmap is MFT record 6.
            off6 = rec0_off + 6 * rec_size
            rec = apply_usa(bytearray(img[off6:off6 + rec_size]))
            aoff = u16(rec, 20)
            p = aoff
            bits = None
            data_runs_lcn0 = None
            while p + 16 <= rec_size:
                t = struct.unpack_from("<I", rec, p)[0]
                ln = struct.unpack_from("<I", rec, p + 4)[0]
                if t in (0xFFFFFFFF, 0) or ln < 16:
                    break
                if t == 0x80 and rec[p + 9] == 0:
                    if rec[p + 8] == 0:
                        coff = u16(rec, p + 20)
                        clen = struct.unpack_from("<I", rec, p + 16)[0]
                        bits = bytes(rec[p + coff:p + coff + clen])
                    else:
                        rofs = u16(rec, p + 32)
                        runs = decode_runlist(rec[p + rofs:p + ln])
                        if runs and runs[0][0] is not None:
                            data_runs_lcn0 = runs[0][0]
                p += max(ln, 1)
            if bits is None and data_runs_lcn0 is not None:
                boff = data_runs_lcn0 * cluster
                bits = bytes(img[boff:boff + cluster])
            if not bits:
                raise SystemExit("could not read $Bitmap for plant-jpeg")
            free_lcn = None
            for lcn in range(1, min(len(bits) * 8, 100000)):
                if bits[lcn // 8] & (1 << (lcn % 8)) == 0:
                    free_lcn = lcn
                    break
            if free_lcn is None:
                raise SystemExit("no free cluster for plant-jpeg")
            jpeg = bytes([0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00]) + bytes([0] * 64) + bytes([0xFF, 0xD9])
            payload = jpeg + b"\x00" * 16
            off = free_lcn * cluster
            img[off:off + len(payload)] = payload
            f.seek(0)
            f.write(img)
            print(f"planted JPEG at LCN {free_lcn} (byte {off}, {len(payload)} bytes)")
            return

        elif mode == "plant-jpeg-frag":
            # Write a JPEG split across three pairwise-discontiguous free
            # clusters (header | entropy | entropy+EOI) so recover
            # --carve --fragmented must reassemble it by block scoring.
            def apply_usa(rec):
                usa_ofs = u16(rec, 4)
                usa_count = u16(rec, 6)
                for i in range(usa_count - 1):
                    tail = (i + 1) * bps - 2
                    saved = u16(rec, usa_ofs + 2 * (i + 1))
                    struct.pack_into("<H", rec, tail, saved)
                return rec

            f.seek(0)
            img = bytearray(f.read())
            off6 = rec0_off + 6 * rec_size
            rec = apply_usa(bytearray(img[off6:off6 + rec_size]))
            aoff = u16(rec, 20)
            p = aoff
            bits = None
            data_runs_lcn0 = None
            while p + 16 <= rec_size:
                t = struct.unpack_from("<I", rec, p)[0]
                ln = struct.unpack_from("<I", rec, p + 4)[0]
                if t in (0xFFFFFFFF, 0) or ln < 16:
                    break
                if t == 0x80 and rec[p + 9] == 0:
                    if rec[p + 8] == 0:
                        coff = u16(rec, p + 20)
                        clen = struct.unpack_from("<I", rec, p + 16)[0]
                        bits = bytes(rec[p + coff:p + coff + clen])
                    else:
                        rofs = u16(rec, p + 32)
                        runs = decode_runlist(rec[p + rofs:p + ln])
                        if runs and runs[0][0] is not None:
                            data_runs_lcn0 = runs[0][0]
                p += max(ln, 1)
            if bits is None and data_runs_lcn0 is not None:
                boff = data_runs_lcn0 * cluster
                bits = bytes(img[boff:boff + cluster])
            if not bits:
                raise SystemExit("could not read $Bitmap for plant-jpeg-frag")
            free = [lcn for lcn in range(1, min(len(bits) * 8, 100000))
                    if bits[lcn // 8] & (1 << (lcn % 8)) == 0]
            a = free[0]
            b = next((l for l in free if l >= a + 2), None)
            c = next((l for l in free if l >= b + 2), None) if b else None
            if c is None:
                raise SystemExit("not enough discontiguous free clusters")
            rng = random.Random(1234)
            hdr = bytes([0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00]) + bytes([0] * 64)
            # Entropy filler avoids 0xFF so no false JPEG EOI markers appear.
            mid = bytes((rng.getrandbits(8) % 255)
                        for _ in range(2 * cluster + 96 - len(hdr) - 2))
            jpeg = hdr + mid + bytes([0xFF, 0xD9])
            parts = [jpeg[:cluster], jpeg[cluster:2 * cluster], jpeg[2 * cluster:]]
            for lcn, part in zip((a, b, c), parts):
                off = lcn * cluster
                img[off:off + len(part)] = part
            f.seek(0)
            f.write(img)
            print(f"planted fragmented JPEG at LCNs {a},{b},{c} (cluster size {cluster})")
            print("sha256 " + hashlib.sha256(jpeg).hexdigest())
            return

        elif mode == "usn-corrupt":
            # Locate $UsnJrnl by name and overwrite the first 64 bytes of $J.
            def apply_usa(rec):
                usa_ofs = u16(rec, 4)
                usa_count = u16(rec, 6)
                for i in range(usa_count - 1):
                    tail = (i + 1) * bps - 2
                    saved = u16(rec, usa_ofs + 2 * (i + 1))
                    struct.pack_into("<H", rec, tail, saved)
                return rec

            f.seek(0)
            img = bytearray(f.read())
            target = None
            for n in range(16, 512):
                off = rec0_off + n * rec_size
                if img[off:off + 4] != b"FILE":
                    continue
                rec = apply_usa(bytearray(img[off:off + rec_size]))
                if not (rec[0x16] & 0x01):
                    continue
                aoff = u16(rec, 20)
                p = aoff
                named_usn = False
                j_attr = None
                while p + 16 <= rec_size:
                    t = struct.unpack_from("<I", rec, p)[0]
                    ln = struct.unpack_from("<I", rec, p + 4)[0]
                    if t in (0xFFFFFFFF, 0) or ln < 16:
                        break
                    name_len = rec[p + 9]
                    name_ofs = u16(rec, p + 10)
                    name = rec[p + name_ofs:p + name_ofs + name_len * 2]
                    if t == 0x30 and name_len and rec[p + 8] == 0:
                        coff = u16(rec, p + 20)
                        clen = struct.unpack_from("<I", rec, p + 16)[0]
                        # FILE_NAME content: name at +0x42
                        fn = rec[p + coff:p + coff + clen]
                        if len(fn) >= 0x42:
                            nlen = fn[0x40]
                            nm = fn[0x42:0x42 + nlen * 2]
                            if nm == "$UsnJrnl".encode("utf-16-le"):
                                named_usn = True
                    if t == 0x80 and name == "$J".encode("utf-16-le"):
                        j_attr = (p, ln)
                    p += max(ln, 1)
                if named_usn and j_attr is not None:
                    jp, jln = j_attr
                    if rec[jp + 8] == 0:
                        coff = u16(rec, jp + 20)
                        # resident $J — rare
                        disk = off + jp + coff
                    else:
                        rofs = u16(rec, jp + 32)
                        runs = decode_runlist(rec[jp + rofs:jp + jln])
                        if not runs or runs[0][0] is None:
                            continue
                        disk = runs[0][0] * cluster
                    img[disk:disk + 64] = b"\xA5" * 64
                    target = (n, disk)
                    break
            if target is None:
                raise SystemExit("no $UsnJrnl:$J found to corrupt")
            f.seek(0)
            f.write(img)
            print(f"corrupted $UsnJrnl:$J header at record {target[0]} byte {target[1]}")
            return

        elif mode == "sds-hash":
            # Mangle the stored hash field of the first $SDS descriptor:
            # check reports secure.sds-hash; fix --deep rebuilds $SDS and
            # recomputes the hash (ntfs_security_hash fold).
            secure = None
            for n in range(0, 64):
                off = rec0_off + n * rec_size
                f.seek(off)
                rec = bytearray(f.read(rec_size))
                if rec[0:4] != b"FILE" or not (u16(rec, 22) & 1):
                    continue
                aoff = u16(rec, 20)
                p = aoff
                while p + 16 <= rec_size:
                    t = struct.unpack_from("<I", rec, p)[0]
                    ln = struct.unpack_from("<I", rec, p + 4)[0]
                    if t in (0xFFFFFFFF, 0) or ln < 16:
                        break
                    if t == 0x30 and rec[p + 8] == 0:
                        coff = u16(rec, p + 20)
                        clen = struct.unpack_from("<I", rec, p + 16)[0]
                        if clen >= 0x42:
                            nlen = rec[p + coff + 0x40]
                            nm = rec[p + coff + 0x42:p + coff + 0x42 + nlen * 2]
                            if nm == "$Secure".encode("utf-16-le"):
                                secure = rec
                                break
                    p += ln
                if secure is not None:
                    break
            if secure is None:
                raise SystemExit("$Secure not found")
            aoff = u16(secure, 20)
            p = aoff
            lcn = None
            while p + 16 <= rec_size:
                t = struct.unpack_from("<I", secure, p)[0]
                ln = struct.unpack_from("<I", secure, p + 4)[0]
                if t in (0xFFFFFFFF, 0) or ln < 16:
                    break
                nl = secure[p + 9]
                no = u16(secure, p + 10)
                name = secure[p + no:p + no + nl * 2].decode("utf-16-le") if nl else ""
                if t == 0x80 and name == "$SDS" and (secure[p + 8] & 1):
                    rofs = u16(secure, p + 32)
                    runs = decode_runlist(secure[p + rofs:p + ln])
                    if runs and runs[0][0] is not None:
                        lcn = runs[0][0]
                    break
                p += ln
            if lcn is None:
                raise SystemExit("$SDS stream not found or not non-resident")
            f.seek(lcn * cluster)
            f.write(b"\xDE\xAD\xBE\xEF")
            print(f"$SDS first descriptor hash mangled at byte {lcn * cluster}")
            return

        elif mode == "sds-lost":
            # Point the first user file's SI security_id at a nonexistent id:
            # its descriptor is "lost"; deep fix re-points the file to the
            # inherited (parent chain) descriptor.
            for n in range(16, 2048):
                off = rec0_off + n * rec_size
                f.seek(off)
                rec = bytearray(f.read(rec_size))
                if rec[0:4] != b"FILE" or not (rec[22] & 0x01) or (rec[22] & 0x02):
                    continue
                aoff = u16(rec, 20)
                p = aoff
                while p + 16 <= rec_size:
                    t = struct.unpack_from("<I", rec, p)[0]
                    ln = struct.unpack_from("<I", rec, p + 4)[0]
                    if t in (0xFFFFFFFF, 0) or ln < 16:
                        break
                    if t == 0x10:  # $STANDARD_INFORMATION
                        coff = u16(rec, p + 20)
                        old_id = struct.unpack_from("<I", rec, p + coff + 52)[0]
                        if old_id == 0:
                            p += ln
                            continue
                        new_id = 0x29A if old_id != 0x29A else 0x29B
                        # SI content sits well inside the first sector body
                        # (never a USA tail), so patch bytes directly.
                        struct.pack_into("<I", rec, p + coff + 52, new_id)
                        f.seek(off)
                        f.write(rec)
                        print(f"record {n}: SI security_id {old_id} -> bogus {new_id} (descriptor lost)")
                        return
                    p += ln
            raise SystemExit("no user file with a security_id found")

        elif mode == "quota-usage":
            # Write a bogus bytes_used into the first user $Quota $Q entry
            # (owner >= 0x100); check reports quota.usage-mismatch and deep
            # fix rewrites it from the actual per-owner usage.
            quota = None
            off = None
            for n in range(0, 512):
                off = rec0_off + n * rec_size
                f.seek(off)
                rec = bytearray(f.read(rec_size))
                if rec[0:4] != b"FILE" or not (u16(rec, 22) & 1):
                    continue
                aoff = u16(rec, 20)
                p = aoff
                while p + 16 <= rec_size:
                    t = struct.unpack_from("<I", rec, p)[0]
                    ln = struct.unpack_from("<I", rec, p + 4)[0]
                    if t in (0xFFFFFFFF, 0) or ln < 16:
                        break
                    if t == 0x30 and rec[p + 8] == 0:
                        coff = u16(rec, p + 20)
                        clen = struct.unpack_from("<I", rec, p + 16)[0]
                        if clen >= 0x42:
                            nlen = rec[p + coff + 0x40]
                            nm = rec[p + coff + 0x42:p + coff + 0x42 + nlen * 2]
                            if nm == "$Quota".encode("utf-16-le"):
                                quota = rec
                                break
                    p += ln
                if quota is not None:
                    break
            if quota is None:
                raise SystemExit("$Quota not found")
            aoff = u16(quota, 20)
            p = aoff
            patched = False
            while p + 16 <= rec_size:
                t = struct.unpack_from("<I", quota, p)[0]
                ln = struct.unpack_from("<I", quota, p + 4)[0]
                if t in (0xFFFFFFFF, 0) or ln < 16:
                    break
                nl = quota[p + 9]
                no = u16(quota, p + 10)
                name = quota[p + no:p + no + nl * 2].decode("utf-16-le") if nl else ""
                if t == 0x90 and name == "$Q" and quota[p + 8] == 0:
                    coff = u16(quota, p + 20)
                    ih = p + coff + 16
                    entries_rel = struct.unpack_from("<I", quota, ih)[0]
                    index_length = struct.unpack_from("<I", quota, ih + 4)[0]
                    pos = ih + entries_rel
                    end = ih + index_length
                    while pos + 16 <= end:
                        eln = struct.unpack_from("<H", quota, pos + 8)[0]
                        klen = struct.unpack_from("<H", quota, pos + 10)[0]
                        eflags = struct.unpack_from("<H", quota, pos + 12)[0]
                        if eln < 16:
                            break
                        if not (eflags & 0x0002) and klen >= 4:
                            owner = struct.unpack_from("<I", quota, pos + 16)[0]
                            if owner >= 0x100:
                                struct.pack_into("<Q", quota, pos + 16 + klen + 8, 0xDEADBEEF)
                                patched = True
                                break
                        if eflags & 0x0002:
                            break
                        pos += eln
                    break
                p += ln
            if not patched:
                raise SystemExit("no user $Quota $Q entry found")
            f.seek(off)
            f.write(quota)
            print("bogus bytes_used (0xDEADBEEF) planted in the first user $Quota $Q entry")
            return

        elif mode == "crosslink":
            # Point b.bin's single data cluster at a.bin's cluster. Both
            # in-use files then reference one LCN; the cluster still holds
            # a.bin's bytes. MFT is assumed contiguous, as mkntfs lays it out.
            want = {
                "a.bin".encode("utf-16-le"): None,
                "b.bin".encode("utf-16-le"): None,
            }
            img_size = f.seek(0, 2)
            for n in range(24, 4096):
                off = rec0_off + n * rec_size
                if off + rec_size > img_size:
                    break
                f.seek(off)
                raw = bytearray(f.read(rec_size))
                if raw[0:4] != b"FILE":
                    continue
                flags = u16(raw, 22)
                if not (flags & 0x01) or (flags & 0x02):
                    continue
                logical = bytearray(fix_usa(raw, bps))
                names = record_filenames(logical)
                for name in want:
                    if name in names:
                        data = single_cluster_data(logical, cluster)
                        if data is None:
                            raise SystemExit(f"{name!r} is not a one-cluster non-resident file")
                        want[name] = (n, off, logical, data[0], data[1])
            missing = [n for n, found in want.items() if found is None]
            if missing:
                raise SystemExit(f"crosslink files not found: {missing!r}")
            a = want["a.bin".encode("utf-16-le")]
            b = want["b.bin".encode("utf-16-le")]
            if a[4] == b[4]:
                raise SystemExit("a.bin and b.bin already share a cluster")
            logical = b[2]
            attr_off = b[3]
            ln = struct.unpack_from("<I", logical, attr_off + 4)[0]
            rl_ofs = u16(logical, attr_off + 0x20)
            room = ln - rl_ofs
            encoded = encode_runs([(a[4], 1)])
            if len(encoded) > room:
                raise SystemExit(f"crosslink runlist does not fit ({len(encoded)} > {room})")
            start = attr_off + rl_ofs
            logical[start:start + room] = b"\x00" * room
            logical[start:start + len(encoded)] = encoded
            on_disk = restore_usa(logical, bps)
            f.seek(b[1])
            f.write(on_disk)
            print(f"crosslinked record {b[0]} LCN {b[4]} -> record {a[0]} LCN {a[4]}")
            return

        raise SystemExit(f"unknown mode {mode}")

if __name__ == "__main__":
    main()