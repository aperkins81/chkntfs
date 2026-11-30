#!/usr/bin/env python3
"""Corrupt an NTFS image in controlled ways for chkntfs testing.

Usage: corrupt.py <image> <mode>
Modes:
  dirty        - set the volume dirty flag (simulates unclean Windows shutdown)
  clean-dirty  - clear the dirty flag (inverse helper)
  mftmirr      - flip a byte in $MFTMirr record 3 (stale mirror)
  boot         - destroy the primary boot sector
  boot-shred   - destroy primary + backup boot (forces bootless recover)
  mft-shred    - zero random mid-range user MFT records (salvage test)
  win-name     - rewrite a user $FILE_NAME to contain a Windows-illegal ':'
  full-leaf    - shrink root leaf allocated_size to index_length (forces split)
"""
import random
import struct
import sys

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u64(b, o): return struct.unpack_from("<Q", b, o)[0]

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

        raise SystemExit(f"unknown mode {mode}")

if __name__ == "__main__":
    main()
