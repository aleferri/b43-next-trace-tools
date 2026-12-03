#!/usr/bin/env python3
"""Append the efw_monitor_dbg blob to a Broadcom firmware image and hook it in.

Three words of the image change:

  +0x00  the reset word brcmfmac copies to tcm+0 and the core runs first:
         re-aimed at our trampoline, which sets up debug and then continues
         to the firmware's real entry.
  +0x2c  Prefetch Abort entry of the vector table the firmware's startup
         copies to address 0 (from image +0x20). Both tables are patched,
         since they are identical and only one is live.
  +0x30  Data Abort entry of the same.

Everything else is appended past the end of the image: the blob, then a
zeroed ring buffer. Nothing in the original image moves.

  ./patch_fw.py in.bin out.bin --d11 0x18001000
"""
import argparse, struct, sys

RAMBASE = 0x200000
P_WATCH_BASE, P_WATCH_CTRL, P_RING, P_RING_MASK = 4, 8, 12, 16
P_ORIG_DABT, P_ORIG_PABT, P_FW_ENTRY = 20, 24, 28
RING_HDR = 16
REC = 16


def read_offsets(path):
    """Entry points, as tracer/build.sh wrote them next to the blob, so the
    blob and this script cannot drift apart."""
    try:
        text = open(path).read()
    except OSError:
        sys.exit("cannot read %s: rebuild the blob with tracer/build.sh" % path)
    off = dict(l.split("=", 1) for l in text.split() if "=" in l)
    try:
        return {k: int(off[k], 0) for k in ("tramp", "dabt", "pabt")}
    except KeyError as e:
        sys.exit("%s has no entry for %s" % (path, e))


def bw_encode(frm, to):
    """Thumb-2 B.W (T4) placed at frm, branching to to."""
    off = to - (frm + 4)
    if off & 1 or not -(1 << 24) <= off < (1 << 24):
        sys.exit("branch %#x -> %#x out of range" % (frm, to))
    s = (off >> 24) & 1
    j1 = (~(off >> 23) ^ s) & 1
    j2 = (~(off >> 22) ^ s) & 1
    hw1 = 0xF000 | (s << 10) | ((off >> 12) & 0x3FF)
    hw2 = 0x9000 | (j1 << 13) | (j2 << 11) | ((off >> 1) & 0x7FF)
    return hw1 | (hw2 << 16)


def bw_decode(word, at):
    """Target of a Thumb-2 B.W word executing at @at."""
    hw1, hw2 = word & 0xFFFF, word >> 16
    if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xD000) != 0x9000:
        sys.exit("word %#010x at %#x is not a B.W" % (word, at))
    s = (hw1 >> 10) & 1
    j1, j2 = (hw2 >> 13) & 1, (hw2 >> 11) & 1
    i1, i2 = (~(j1 ^ s)) & 1, (~(j2 ^ s)) & 1
    off = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
    if s:
        off -= 1 << 25
    return at + 4 + off


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("infile")
    ap.add_argument("outfile")
    ap.add_argument("--blob", default="../tracer/tracer.bin")
    ap.add_argument("--offsets", default=None,
                    help="default: the blob's path with .offsets instead of .bin")
    ap.add_argument("--d11", type=lambda x: int(x, 0), default=0x18001000,
                    help="d11 core register base from the EROM (default 0x18001000)")
    ap.add_argument("--mask-bits", type=int, default=12,
                    help="watch 2^N bytes from --d11 (default 12, a 4 KiB window)")
    ap.add_argument("--records", type=int, default=8192,
                    help="ring capacity in records, a power of two (default 8192)")
    ap.add_argument("--rambase", type=lambda x: int(x, 0), default=RAMBASE)
    a = ap.parse_args()

    if a.records & (a.records - 1):
        sys.exit("--records must be a power of two")
    if not 3 <= a.mask_bits <= 31:
        sys.exit("--mask-bits must be 3..31")
    if a.d11 & ((1 << a.mask_bits) - 1):
        sys.exit("--d11 must be aligned to the watched size")

    off = read_offsets(a.offsets or a.blob.rsplit(".", 1)[0] + ".offsets")
    fw = bytearray(open(a.infile, "rb").read())
    blob = bytearray(open(a.blob, "rb").read())
    if struct.unpack_from("<I", blob)[0] != 0x4D574645:
        sys.exit("blob does not start with the 'EFWM' parameter block")

    orig_reset = struct.unpack_from("<I", fw, 0)[0]
    fw_entry = bw_decode(orig_reset, 0)
    orig_pabt = bw_decode(struct.unpack_from("<I", fw, 0x2C)[0], 0x0C)
    orig_dabt = bw_decode(struct.unpack_from("<I", fw, 0x30)[0], 0x10)

    # Our region starts on the first 4 KiB boundary past the image.
    base_off = (len(fw) + 0xFFF) & ~0xFFF
    base = a.rambase + base_off
    ring = base + ((len(blob) + 0xF) & ~0xF)
    total = ring - a.rambase + RING_HDR + a.records * REC

    struct.pack_into("<I", blob, P_WATCH_BASE, a.d11)
    # DBGWCR0: E, PAC=0b11 (any mode), LSC=0b11 (load or store), BAS=0xff,
    # MASK = how many low address bits to ignore.
    struct.pack_into("<I", blob, P_WATCH_CTRL,
                     1 | (3 << 1) | (3 << 3) | (0xFF << 5) | (a.mask_bits << 24))
    struct.pack_into("<I", blob, P_RING, ring)
    struct.pack_into("<I", blob, P_RING_MASK, a.records - 1)
    struct.pack_into("<I", blob, P_ORIG_DABT, orig_dabt | 1)
    struct.pack_into("<I", blob, P_ORIG_PABT, orig_pabt | 1)
    struct.pack_into("<I", blob, P_FW_ENTRY, fw_entry | 1)

    fw.extend(b"\x00" * (base_off - len(fw)))
    fw.extend(blob)
    fw.extend(b"\x00" * (total - len(fw)))

    # The reset word runs at address 0; the vector entries at 0x0c and 0x10.
    struct.pack_into("<I", fw, 0x00, bw_encode(0x00, base + off["tramp"]))
    for voff in (0x0C, 0x2C):
        struct.pack_into("<I", fw, voff, bw_encode(0x0C, base + off["pabt"]))
    for voff in (0x10, 0x30):
        struct.pack_into("<I", fw, voff, bw_encode(0x10, base + off["dabt"]))

    open(a.outfile, "wb").write(fw)

    print("firmware entry      %#010x" % fw_entry)
    print("original dabt/pabt  %#010x / %#010x" % (orig_dabt, orig_pabt))
    print("tracer base         %#010x  (trampoline %#010x)" % (base, base + off["tramp"]))
    print("ring                %#010x  %d records, %d KiB" %
          (ring, a.records, (RING_HDR + a.records * REC) // 1024))
    print("watching            %#010x + %#x" % (a.d11, 1 << a.mask_bits))
    print("image               %d -> %d bytes" % (base_off, len(fw)))
    print()
    print("insmod efw_monitor_dbg ring=%#x records=%d" % (ring, a.records))


if __name__ == "__main__":
    main()
