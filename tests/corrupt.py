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

        raise SystemExit(f"unknown mode {mode}")

if __name__ == "__main__":
    main()
