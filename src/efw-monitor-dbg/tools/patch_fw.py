#!/usr/bin/env python3
"""Add the efw_monitor_dbg tracer to a Broadcom CA7 firmware image.

The tracer and the ring header are appended past the end of the image; the
records follow them in RAM, outside the file. The firmware is told about it by
moving the start of its heap: the literal that hnd_arena_init receives as the
heap base is raised from X to past the ring, so nothing of the firmware ever
lands there.

Words of the image that change:

  +0x00               the reset word, re-aimed at the tracer's trampoline
                      (left stock with --entry-literal: the live table on
                      the A20 is at RAM +0x200000, where the reset word is
                      already consumed before the entry stub runs and a
                      branch there stops the firmware before host sync)
  +0x0c/+0x10         Prefetch / Data Abort of both vector tables (the one at
  +0x2c/+0x30         +0x20 is the one the startup copies to address 0)
  entry literal       (with --entry-literal) the literal a startup stub
                      branches through -> the trampoline; its original
                      target becomes the trampoline's return address
  heap literal        X -> past the ring

The heap literal is per image. Known images are recognised by their FWID; for
another one, find the word with --heap-literal (file offset of the literal
loaded into r0 just before the call to hnd_arena_init).

  ./patch_fw.py brcmfmac4366c-pcie.bin traced.bin --d11 0x18001000

--override changes the value that a load gives the firmware, for example
radio register 0x87f (select d11+0x3d8, data d11+0x3da) read 40 higher:

  --override addr=d11+0x3da,sel=d11+0x3d8,selmask=0xffff,selval=0x87f,add=40,bits=16

--txd records the d11 transmit descriptors the firmware posts, and --txd-copy
the TX header and the masked 802.11 header of each frame.
"""
import argparse, os, re, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
RAMBASE = 0x200000
MAGIC = 0x334D4645       # 'EFM3'
RING_HDR = 52
REC = 20
TXD_BUF = 192           # tracer.S's S_BUF
TXD_HDR = 128           # the 802.11 header's offset: 4-byte offload header + 124-byte TX header
TXD_FLEN = 14           # the TX header's frame length, in that buffer

# FWID: (file offset of the heap-base literal, its value)
KNOWN = {
    "01-d2cbb8fd": (0xE6F34, 0x311984),   # 4366c0 10.28.2 (r769115), linux-firmware
    "01-ec09f002": (0xD5174, 0x2FFCF4),   # 4366c0 10.10.122.309 (r673690), dhd, Askey RTV1907
    # Found by value search and run checks, 2026-12-22 (README, "Where it lives in RAM").
    "01-9cc0c14d": (0xE4E78, 0x30FCA8),   # 4366c0 10.10.122.20 (r683106), dhd.ko of Asus Merlin 386.14_2
    "01-1a78d673": (0x10624C, 0x331B54),  # 4366c0 10.10.131.116 (r811008), Zyxel DX5401-B0
}


def read_offsets(path):
    try:
        text = open(path).read()
    except OSError:
        sys.exit("cannot read %s: rebuild the blob with tracer/build.sh" % path)
    off = dict(l.split("=", 1) for l in text.split() if "=" in l)
    need = ("tramp", "dabt", "pabt", "p_watch", "p_watch_end", "p_ring",
            "p_ring_mask", "p_orig_dabt", "p_orig_pabt", "p_fw_entry",
            "p_skip_sel", "p_block", "p_ovr", "p_ovr_end", "p_txd", "p_txd_max",
            "p_txd_bytes", "p_txd_hdr", "p_txd_flen", "p_txd_lim", "p_ram_lo",
            "p_ram_hi", "p_stack_top", "stack_top")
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


def override(spec, d11):
    """--override key=value,...: the rule words, as tracer.S's O_* lay them
    out (addr, sel, selmask, selval, keep, add, or), and a description."""
    def num(v):
        if v.startswith("d11+"):
            return d11 + int(v[4:], 0)
        return int(v, 0)

    try:
        kv = dict(item.split("=", 1) for item in spec.split(","))
        kv = {k: num(v) for k, v in kv.items()}
    except ValueError:
        sys.exit("--override %s: give key=value pairs, separated by commas" % spec)
    unknown = set(kv) - {"addr", "sel", "selmask", "selval", "set", "mask",
                         "add", "bits"}
    if unknown:
        sys.exit("--override %s: unknown key %s" % (spec, ", ".join(sorted(unknown))))
    if "addr" not in kv or ("set" in kv) == ("add" in kv):
        sys.exit("--override %s: needs addr= and one of set= or add=" % spec)
    if ("selval" in kv or "selmask" in kv) and "sel" not in kv:
        sys.exit("--override %s: selval= and selmask= need sel=" % spec)
    if "mask" in kv and "set" not in kv:
        sys.exit("--override %s: mask= goes with set=" % spec)
    bits = kv.get("bits", 32)
    if bits not in (8, 16, 32):
        sys.exit("--override %s: bits= is 8, 16 or 32" % spec)
    width = (1 << bits) - 1
    sel = kv.get("sel", 0)
    selmask = kv.get("selmask", 0xFFFFFFFF) if sel else 0
    selval = kv.get("selval", 0) if sel else 0
    if selval & ~selmask:
        sys.exit("--override %s: selval has bits outside selmask" % spec)
    if "add" in kv:
        keep, add, orr = width, kv["add"] & 0xFFFFFFFF, 0
        what = "add %d" % kv["add"]
    else:
        mask = kv.get("mask", width)
        if kv["set"] & ~mask or mask & ~width:
            sys.exit("--override %s: set= and mask= must fit in mask and bits" % spec)
        keep, add, orr = width & ~mask, 0, kv["set"]
        what = "set %#x" % kv["set"] + (" in %#x" % mask if mask != width else "")
    when = " while [%#010x] & %#x == %#x" % (sel, selmask, selval) if sel else ""
    desc = "%#010x%s: %s, %d bits" % (kv["addr"], when, what, bits)
    return (kv["addr"], sel, selmask, selval, keep, add, orr), desc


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
    # Some builds write "FWID 01-..." without the colon.
    m = re.search(rb"FWID:? ([0-9a-f]+-[0-9a-f]+)", fw)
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
    ap.add_argument("--override", action="append", default=[], metavar="SPEC",
                    help="change the value a load from addr= gives the "
                         "firmware; SPEC is key=value pairs, separated by "
                         "commas: addr=, sel= with selval= and selmask= "
                         "(default 0xffffffff; 0xffff for a halfword "
                         "select), then add=K, or set=V with mask=M, and "
                         "bits= (8, 16 or 32, default 32), the load's size. "
                         "Addresses may be d11+OFF. Repeat for each rule; "
                         "the first that matches applies")
    ap.add_argument("--txd", action="store_true",
                    help="record the d11 transmit and AQM descriptors that "
                         "each TXINDEX store posts")
    ap.add_argument("--txd-max", type=lambda x: int(x, 0), default=256,
                    help="descriptors recorded per TXINDEX store, at most "
                         "(default 256)")
    ap.add_argument("--txd-copy", type=lambda x: int(x, 0), default=0,
                    metavar="BYTES",
                    help="with --txd: copy the first BYTES (at most %d) of "
                         "each frame's first buffer: the %d-byte TX header, "
                         "then the 802.11 header with its addresses as 0, "
                         "nothing after it" % (TXD_BUF, TXD_HDR))
    ap.add_argument("--rambase", type=lambda x: int(x, 0), default=RAMBASE)
    ap.add_argument("--heap-literal", type=lambda x: int(x, 0), default=None,
                    help="file offset of the heap-base literal, for an image "
                         "this script does not know")
    ap.add_argument("--entry-literal", type=lambda x: int(x, 0), default=None,
                    metavar="OFF",
                    help="file offset of a literal the startup branches "
                         "through instead of the reset vector, for images "
                         "whose entry bypasses address 0 (e.g. 0xd0 on the "
                         "A20): redirect it to the trampoline and continue at "
                         "its original target")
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
    if not 1 <= a.txd_max <= 4096:
        sys.exit("--txd-max is 1 to 4096")
    if a.txd_copy and not a.txd:
        sys.exit("--txd-copy needs --txd")
    if not 0 <= a.txd_copy <= TXD_BUF:
        sys.exit("--txd-copy is 0 to %d" % TXD_BUF)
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
    rules = [override(spec, a.d11) for spec in a.override]
    if len(rules) > (off["p_ovr_end"] - off["p_ovr"]) // 32:
        sys.exit("%d overrides, but the tracer has room for %d"
                 % (len(rules), (off["p_ovr_end"] - off["p_ovr"]) // 32))
    for (addr, sel, *_), desc in rules:
        for x in (addr, sel) if sel else (addr,):
            if not any(wb <= x < wb + (1 << bits) for wb, bits in watches):
                sys.exit("--override %s: %#x is in no watched window" % (desc, x))
    fw = bytearray(open(a.infile, "rb").read())
    blob = bytearray(open(a.blob, "rb").read())
    if word(blob, 0) != MAGIC:
        sys.exit("blob does not start with the 'EFM3' parameter block")
    if any(struct.pack("<I", m) in fw for m in (MAGIC, 0x324D4645, 0x4D574645)):
        sys.exit("%s already carries the tracer: patch the original" % a.infile)
    if fw[0x00:0x20] != fw[0x20:0x40]:
        sys.exit("the two vector tables at +0x00 and +0x20 differ: unknown layout")

    lit_off, x = heap_literal(fw, a.rambase, a.heap_literal)
    fw_entry = bw_decode(word(fw, 0x00), 0x00)
    entry_lit = a.entry_literal
    if entry_lit is not None:
        if not 0 <= entry_lit <= len(fw) - 4:
            sys.exit("--entry-literal %#x is outside the image" % entry_lit)
        if entry_lit == lit_off:
            sys.exit("--entry-literal %#x is the heap literal" % entry_lit)
        fw_entry = word(fw, entry_lit)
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
        if a.txd:
            sys.exit("--txd: the image does not say where RAM ends")

    def put(sym, val):
        struct.pack_into("<I", blob, off[sym], val)

    # DBGWCRn: E, PAC=0b11 (any mode), LSC=0b11 (load or store), BAS=0xff,
    # MASK = how many low address bits to ignore. Slots left out stay 0, off.
    for i, (wbase, bits) in enumerate(watches):
        wcr = 1 | (3 << 1) | (3 << 3) | (0xFF << 5) | (bits << 24)
        struct.pack_into("<II", blob, off["p_watch"] + 8 * i, wbase, wcr)
    put("p_ring", ring)
    put("p_ring_mask", a.records - 1)
    put("p_stack_top", base + off["stack_top"])
    put("p_orig_dabt", orig_dabt | 1)
    put("p_orig_pabt", orig_pabt | 1)
    put("p_fw_entry", fw_entry | 1)
    put("p_skip_sel", skip_sel)
    put("p_block", a.block)
    for i, (words, _) in enumerate(rules):
        struct.pack_into("<7I", blob, off["p_ovr"] + 32 * i, *words)
    if a.txd:
        put("p_txd", 1 | (2 if a.txd_copy else 0))
        put("p_txd_max", a.txd_max)
        put("p_txd_bytes", a.txd_copy)
        put("p_txd_hdr", TXD_HDR)
        put("p_txd_flen", TXD_FLEN)
        put("p_txd_lim", max(a.txd_copy, TXD_HDR + 2))
        put("p_ram_lo", a.rambase)
        put("p_ram_hi", top)

    orig_len = len(fw)
    fw.extend(b"\x00" * (base - a.rambase - len(fw)))
    fw.extend(blob)
    fw.extend(b"\x00" * (ring + RING_HDR - a.rambase - len(fw)))

    struct.pack_into("<I", fw, lit_off, heap)
    if entry_lit is not None:
        struct.pack_into("<I", fw, entry_lit, (base + off["tramp"]) | 1)
    else:
        struct.pack_into("<I", fw, 0x00, bw_encode(0x00, base + off["tramp"]))
    for voff in (0x0C, 0x2C):
        struct.pack_into("<I", fw, voff, bw_encode(0x0C, base + off["pabt"]))
    for voff in (0x10, 0x30):
        struct.pack_into("<I", fw, voff, bw_encode(0x10, base + off["dabt"]))

    open(a.outfile, "wb").write(fw)

    print("firmware entry      %#010x%s" %
          (fw_entry, " via literal +%#x" % entry_lit if entry_lit is not None else ""))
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
    for i, (_, desc) in enumerate(rules):
        print("override %d          %s" % (i, desc))
    if a.txd:
        print("DMA                 descriptors, at most %d per TXINDEX store; %s"
              % (a.txd_max, "frame copies of %d bytes" % a.txd_copy
                 if a.txd_copy else "no frame copies"))
    print("image               %d -> %d bytes" % (orig_len, len(fw)))
    print()
    print("insmod efw_monitor_dbg ring=%#x d11=%#x" % (ring, a.d11))


if __name__ == "__main__":
    main()
