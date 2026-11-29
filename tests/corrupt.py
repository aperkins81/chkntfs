#!/usr/bin/env python3
"""Corrupt an NTFS image in controlled ways for chkntfs testing.

Usage: corrupt.py <image> <mode>
Modes:
  dirty        - set the volume dirty flag (simulates unclean Windows shutdown)
  clean-dirty  - clear the dirty flag (inverse helper)
  mftmirr      - flip a byte in $MFTMirr record 3 (stale mirror)
  boot         - destroy the primary boot sector
"""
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

        raise SystemExit(f"unknown mode {mode}")

if __name__ == "__main__":
    main()
