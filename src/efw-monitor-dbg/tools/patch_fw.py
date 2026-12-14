#!/usr/bin/env python3
"""Add the efw_monitor_dbg tracer to a Broadcom CA7 firmware image.

The tracer and the ring header are appended past the end of the image; the
records follow them in RAM, outside the file. The firmware is told about it by
moving the start of its heap: the literal that hnd_arena_init receives as the
heap base is raised from X to past the ring, so nothing of the firmware ever
lands there.

Words of the image that change:

  +0x00               the reset word, re-aimed at the tracer's trampoline
  +0x0c/+0x10         Prefetch / Data Abort of both vector tables (the one at
  +0x2c/+0x30         +0x20 is the one the startup copies to address 0)
  heap literal        X -> past the ring

The heap literal is per image. Known images are recognised by their FWID; for
another one, find the word with --heap-literal (file offset of the literal
loaded into r0 just before the call to hnd_arena_init).

  ./patch_fw.py brcmfmac4366c-pcie.bin traced.bin --d11 0x18001000
"""
import argparse, os, re, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
RAMBASE = 0x200000
MAGIC = 0x324D4645
RING_HDR = 48
REC = 20

# FWID: (file offset of the heap-base literal, its value)
KNOWN = {
    "01-d2cbb8fd": (0xE6F34, 0x311984),   # 4366c0 10.28.2 (r769115), linux-firmware
    "01-ec09f002": (0xD5174, 0x2FFCF4),   # 4366c0 10.10.122.309 (r673690), dhd, Askey RTV1907
}


def read_offsets(path):
    try:
        text = open(path).read()
    except OSError:
        sys.exit("cannot read %s: rebuild the blob with tracer/build.sh" % path)
    off = dict(l.split("=", 1) for l in text.split() if "=" in l)
    need = ("tramp", "dabt", "pabt", "p_watch", "p_watch_end", "p_ring",
            "p_ring_mask", "p_orig_dabt", "p_orig_pabt", "p_fw_entry",
            "p_skip_sel", "p_block")
    try:
        return {k: int(off[k], 0) for k in need}
    except KeyError as e:
        sys.exit("%s has no entry for %s: rebuild with tracer/build.sh" % (path, e))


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


def window(s):
    """BASE[:BITS] for --watch, BITS defaulting to 12."""
    base, _, bits = s.partition(":")
    return int(base, 0), int(bits, 0) if bits else 12


def word(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def heap_literal(fw, rambase, override):
    end = rambase + len(fw)
    if override is not None:
        off = override
        if not 0 <= off <= len(fw) - 4:
            sys.exit("--heap-literal %#x is outside the image" % off)
        x = word(fw, off)
        if not end - 0x10000 <= x <= end:
            sys.exit("word at %#x is %#x, not an address near the image end %#x"
                     % (off, x, end))
        return off, x
    m = re.search(rb"FWID: ([0-9a-f]+-[0-9a-f]+)", fw)
    fwid = m.group(1).decode() if m else None
    if fwid not in KNOWN:
        sys.exit("image FWID %s is not a known one: give --heap-literal" % fwid)
    off, x = KNOWN[fwid]
    if word(fw, off) != x:
        sys.exit("FWID %s, but the word at %#x is %#x, not %#x"
                 % (fwid, off, word(fw, off), x))
    return off, x


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("infile")
    ap.add_argument("outfile")
    ap.add_argument("--blob", default=os.path.join(HERE, "..", "tracer", "tracer.bin"))
    ap.add_argument("--offsets", default=None,
                    help="default: the blob's path with .offsets instead of .bin")
    ap.add_argument("--d11", type=lambda x: int(x, 0), default=0x18001000,
                    help="d11 core register base from the EROM (default 0x18001000)")
    ap.add_argument("--mask-bits", type=int, default=12,
                    help="watch 2^N bytes from --d11 (default 12, a 4 KiB window)")
    ap.add_argument("--watch", type=window, action="append", default=[],
                    metavar="BASE[:BITS]",
                    help="watch 2^BITS more bytes from BASE (default BITS 12); "
                         "repeat for each window, as many as the tracer has "
                         "watchpoints besides d11's")
    ap.add_argument("--records", type=int, default=8192,
                    help="ring capacity in records, a power of two (default 8192)")
    ap.add_argument("--skip-sel", type=lambda x: int(x, 0), action="append",
                    default=[], metavar="SEL",
                    help="do not record the d11 object window's data port "
                         "(0x164-0x167) while d11+0x160 selects SEL; repeat "
                         "for each. 0 and 8 are the ucode memories of the PSM "
                         "and the PSM-X, whose words the image holds")
    ap.add_argument("--block", type=lambda x: int(x, 0), default=0,
                    metavar="POLLS",
                    help="on a full ring, poll the host's tail up to POLLS "
                         "times, with interrupts masked, before dropping "
                         "(default 0: drop at once)")
    ap.add_argument("--rambase", type=lambda x: int(x, 0), default=RAMBASE)
    ap.add_argument("--heap-literal", type=lambda x: int(x, 0), default=None,
                    help="file offset of the heap-base literal, for an image "
                         "this script does not know")
    a = ap.parse_args()

    if a.records < 16 or a.records & (a.records - 1):
        sys.exit("--records must be a power of two, at least 16")
    skip_sel = 0
    for sel in a.skip_sel:
        if not 0 <= sel <= 31:
            sys.exit("--skip-sel %d: selects are 0..31" % sel)
        skip_sel |= 1 << sel
    if not 0 <= a.block <= 0xFFFFFFFF:
        sys.exit("--block must fit in 32 bits")
    watches = [(a.d11, a.mask_bits)] + a.watch
    for wbase, bits in watches:
        if not 3 <= bits <= 31:
            sys.exit("window %#x: size bits must be 3..31" % wbase)
        if wbase & ((1 << bits) - 1):
            sys.exit("window %#x is not aligned to its size 2^%d" % (wbase, bits))

    off = read_offsets(a.offsets or os.path.splitext(a.blob)[0] + ".offsets")
    slots = (off["p_watch_end"] - off["p_watch"]) // 8
    if len(watches) > slots:
        sys.exit("%d windows, but the tracer has %d watchpoints" % (len(watches), slots))
    fw = bytearray(open(a.infile, "rb").read())
    blob = bytearray(open(a.blob, "rb").read())
    if word(blob, 0) != MAGIC:
        sys.exit("blob does not start with the 'EFM2' parameter block")
    if struct.pack("<I", MAGIC) in fw or struct.pack("<I", 0x4D574645) in fw:
        sys.exit("%s already carries the tracer: patch the original" % a.infile)
    if fw[0x00:0x20] != fw[0x20:0x40]:
        sys.exit("the two vector tables at +0x00 and +0x20 differ: unknown layout")

    lit_off, x = heap_literal(fw, a.rambase, a.heap_literal)
    fw_entry = bw_decode(word(fw, 0x00), 0x00)
    orig_pabt = bw_decode(word(fw, 0x2C), 0x0C)
    orig_dabt = bw_decode(word(fw, 0x30), 0x10)

    # Past the file, which keeps its post-link trailer, then the ring.
    base = (a.rambase + len(fw) + 0x3F) & ~0x3F
    ring = (base + len(blob) + 0x1F) & ~0x1F
    heap = (ring + RING_HDR + a.records * REC + 0xF) & ~0xF

    if fw[0x6C:0x70] == b"RAMS":
        top = a.rambase + word(fw, 0x70)
        if heap >= top:
            sys.exit("ring ends at %#x, past the top of RAM %#x" % (heap, top))
        heap_left = "%d KiB left to the heap below the top of RAM %#x" % ((top - heap) // 1024, top)
    else:
        heap_left = "RAM size not in the image, check the heap still fits"

    def put(sym, val):
        struct.pack_into("<I", blob, off[sym], val)

    # DBGWCRn: E, PAC=0b11 (any mode), LSC=0b11 (load or store), BAS=0xff,
    # MASK = how many low address bits to ignore. Slots left out stay 0, off.
    for i, (wbase, bits) in enumerate(watches):
        wcr = 1 | (3 << 1) | (3 << 3) | (0xFF << 5) | (bits << 24)
        struct.pack_into("<II", blob, off["p_watch"] + 8 * i, wbase, wcr)
    put("p_ring", ring)
    put("p_ring_mask", a.records - 1)
    put("p_orig_dabt", orig_dabt | 1)
    put("p_orig_pabt", orig_pabt | 1)
    put("p_fw_entry", fw_entry | 1)
    put("p_skip_sel", skip_sel)
    put("p_block", a.block)

    orig_len = len(fw)
    fw.extend(b"\x00" * (base - a.rambase - len(fw)))
    fw.extend(blob)
    fw.extend(b"\x00" * (ring + RING_HDR - a.rambase - len(fw)))

    struct.pack_into("<I", fw, lit_off, heap)
    struct.pack_into("<I", fw, 0x00, bw_encode(0x00, base + off["tramp"]))
    for voff in (0x0C, 0x2C):
        struct.pack_into("<I", fw, voff, bw_encode(0x0C, base + off["pabt"]))
    for voff in (0x10, 0x30):
        struct.pack_into("<I", fw, voff, bw_encode(0x10, base + off["dabt"]))

    open(a.outfile, "wb").write(fw)

    print("firmware entry      %#010x" % fw_entry)
    print("original dabt/pabt  %#010x / %#010x" % (orig_dabt, orig_pabt))
    print("tracer              %#010x  (trampoline %#010x)" % (base, base + off["tramp"]))
    print("ring                %#010x  %d records, %d KiB" %
          (ring, a.records, (RING_HDR + a.records * REC) // 1024))
    print("heap start          %#010x -> %#010x  (literal at +%#x); %s"
          % (x, heap, lit_off, heap_left))
    for wbase, bits in watches:
        print("watching            %#010x + %#x" % (wbase, 1 << bits))
    if a.skip_sel:
        print("skipping            d11+0x164 with select %s"
              % ", ".join(str(s) for s in sorted(set(a.skip_sel))))
    print("full ring           %s" % ("poll up to %d times" % a.block
                                      if a.block else "drop"))
    print("image               %d -> %d bytes" % (orig_len, len(fw)))
    print()
    print("insmod efw_monitor_dbg ring=%#x d11=%#x" % (ring, a.d11))


if __name__ == "__main__":
    main()
