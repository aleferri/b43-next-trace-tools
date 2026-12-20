#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Make a tracing copy of the vendor wl.ko / hnd.ko for wlmmio.ko.

    wlmmio_patch.py IN.ko OUT.ko --module-id N [--reference ORIG.ko] [--sites out.tsv]

Every access mmioscan.py finds (readX: load + "dsb sy", writeX: "dsb st" +
store, and the barrier-less ones it adds) is replaced by a branch to a stub
appended to its section (.text or .text.unlikely):

    stub:   sub   sp, sp, #8            @ return slot + pad
            push  {r0-r12, lr}          @ frame[0..13]
            add   r1, pc, #0            @ r1 = &desc
            b     common
    desc:   .word insn, (site + 4) - desc, id

    common: mov   r0, sp                @ frame
            mrs   r4, apsr
            mov   r5, sp
            bic   sp, sp, #7
            mov   r2, r4
            ldr   ip, =wlmmio_emulate
            blx   ip                    @ emulates insn, logs, sets frame[14]
            mov   sp, r5
            msr   APSR_nzcvqg, r4
            pop   {r0-r12, lr}
            ldr   pc, [sp], #8          @ back to site + 4

The access itself is done by wlmmio_emulate() at the same program point, so
the barriers around it (left in place) keep their meaning. The original word
is kept in the descriptor, so the decode is checked on both sides.

The module's bcm419_ioremap / iounmap imports are pointed at wlmmio_ioremap /
wlmmio_iounmap (same ABI: u64 phys in r0:r1, size in r2), which record each
mapping so a record carries the physical address; wl's osl_pci_write_config
import (exported by hnd, it moves a BAR window) at wlmmio_pci_write_config,
which logs and calls hnd's.

ELF edits (relocatable ARM, REL): .text, .rel.text, .symtab and .strtab are
re-emitted at the end of the file with their headers updated; the other
sections and all existing symbol indices and offsets stay as they were.
"""
import argparse
import hashlib
import os
import struct

import armelf
import mmioscan

R_ARM_ABS32 = 2
PATCH_SECTIONS = (".text", ".text.unlikely")
STUB = 0x1C            # 4 insns + 12-byte descriptor
COMMON = [
    0xE1A0000D,        # mov   r0, sp
    0xE10F4000,        # mrs   r4, apsr
    0xE1A0500D,        # mov   r5, sp
    0xE3CDD007,        # bic   sp, sp, #7
    0xE1A02004,        # mov   r2, r4
    0xE59FC014,        # ldr   ip, [pc, #0x14]   -> +0x30
    0xE12FFF3C,        # blx   ip
    0xE1A0D005,        # mov   sp, r5
    0xE12CF004,        # msr   APSR_nzcvqg, r4
    0xE8BD5FFF,        # pop   {r0-r12, lr}
    0xE49DF008,        # ldr   pc, [sp], #8
    0xE320F000,        # nop (pad)
    0x00000000,        # .word wlmmio_emulate   (R_ARM_ABS32)
]
COMMON_LIT = 0x30


def b_insn(frm, to, link=False):
    off = to - (frm + 8)
    assert off % 4 == 0 and -(1 << 25) <= off < (1 << 25), (frm, to)
    return (0xEB000000 if link else 0xEA000000) | ((off >> 2) & 0xFFFFFF)


class Elf32:
    """Just enough of an ELF32 relocatable for in-place section moves."""

    def __init__(self, data):
        self.d = bytearray(data)
        assert self.d[:4] == b"\x7fELF" and self.d[4] == 1 and self.d[5] == 1
        (self.shoff,) = struct.unpack_from("<I", self.d, 0x20)
        self.shentsize, self.shnum, self.shstrndx = struct.unpack_from("<HHH", self.d, 0x2E)
        self.sh = [list(struct.unpack_from("<10I", self.d, self.shoff + i * self.shentsize))
                   for i in range(self.shnum)]
        so = self.sh[self.shstrndx][4]
        self.names = []
        for s in self.sh:
            e = self.d.index(b"\0", so + s[0])
            self.names.append(self.d[so + s[0]:e].decode())

    def idx(self, name):
        return self.names.index(name)

    def content(self, i):
        s = self.sh[i]
        return bytes(self.d[s[4]:s[4] + s[5]])

    def replace(self, i, payload):
        """Re-emit section i at the end of the file."""
        align = max(1, self.sh[i][8])
        self.d.extend(b"\0" * (-len(self.d) % align))
        self.sh[i][4] = len(self.d)
        self.sh[i][5] = len(payload)
        self.d.extend(payload)

    def finish(self):
        for i, s in enumerate(self.sh):
            struct.pack_into("<10I", self.d, self.shoff + i * self.shentsize, *s)
        return bytes(self.d)


def prepared_words(path, ref):
    """Offsets per code section whose words differ from the reference blob."""
    if not ref:
        return {}
    a, b = armelf.Module(path), armelf.Module(ref)
    out = {}
    for sec in mmioscan.CODE_SECTIONS:
        if sec in a.secs and sec in b.secs:
            x, y = a.data(sec), b.data(sec)
            out[sec] = {o for o in range(0, min(len(x), len(y)), 4) if x[o:o + 4] != y[o:o + 4]}
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inp")
    ap.add_argument("out")
    ap.add_argument("--module-id", type=int, required=True, help="0 = wl, 1 = hnd (top byte of a site id)")
    ap.add_argument("--reference", help="the module before any other edit: words that differ from it are not patched")
    ap.add_argument("--sites", help="write the site table here")
    a = ap.parse_args()

    mod = armelf.Module(a.inp)
    data = open(a.inp, "rb").read()
    allsites, stats = mmioscan.scan_module(mod, prepared_words(a.inp, a.reference))
    sites = [s for s in allsites if s["patchable"] and s["sec"] in PATCH_SECTIONS]
    skipped = [s for s in allsites if s not in sites]

    elf = Elf32(data)
    si = elf.idx(".symtab")
    stri = elf.sh[si][6]
    assert elf.sh[si][9] == 16
    rows = []
    texts = {}
    commons = {}
    for sec in PATCH_SECTIONS:
        if sec not in elf.names:
            continue
        ti = elf.idx(sec)
        text = bytearray(elf.content(ti))
        base = (len(text) + 7) & ~7
        text.extend(b"\0" * (base - len(text)))
        common = base
        for w in COMMON:
            text.extend(struct.pack("<I", w))
        stubs = len(text)
        mine = [x for x in sites if x["sec"] == sec]
        for k, s in enumerate(mine):
            n = len(rows)
            st = stubs + k * STUB
            desc = st + 0x10
            site = s["off"]
            assert struct.unpack_from("<I", text, site)[0] == s["word"]
            sid = (a.module_id << 24) | n
            text.extend(struct.pack("<4I", 0xE24DD008, 0xE92D5FFF, 0xE28F1000, b_insn(st + 0xC, common)))
            text.extend(struct.pack("<IiI", s["word"], (site + 4) - desc, sid))
            struct.pack_into("<I", text, site, b_insn(site, st))
            rows.append((sid, site, s))
        texts[ti] = (base, text)
        commons[elf.names.index(".rel" + sec)] = common

    # symbols: wlmmio_emulate, wlmmio_ioremap, wlmmio_iounmap (global, undefined)
    strtab = bytearray(elf.content(stri))
    symtab = bytearray(elf.content(si))
    def add_und(name):
        enc = name.encode() + b"\0"
        assert enc not in strtab
        idx = len(symtab) // 16
        symtab.extend(struct.pack("<IIIBBH", len(strtab), 0, 0, 0x10, 0, 0))
        strtab.extend(enc)
        return idx

    def sym_index(name):
        so = elf.sh[stri][4]
        for i in range(len(symtab) // 16):
            nm, val, size, info, oth, shn = struct.unpack_from("<IIIBBH", symtab, i * 16)
            e = strtab.index(b"\0", nm)
            if strtab[nm:e].decode() == name and shn == 0:
                return i
        return None

    emu = add_und("wlmmio_emulate")
    redirect = {}
    for old, new in (("bcm419_ioremap", "wlmmio_ioremap"), ("iounmap", "wlmmio_iounmap"),
                     ("osl_pci_write_config", "wlmmio_pci_write_config")):
        oi = sym_index(old)
        if oi is not None:
            redirect[oi] = add_und(new)

    nredir = 0
    for i, s in enumerate(elf.sh):
        if s[1] != 9:          # SHT_REL
            continue
        assert s[6] == si
        buf = bytearray(elf.content(i))
        changed = i in commons
        if i in commons:
            assert s[7] in texts
            buf.extend(struct.pack("<II", commons[i] + COMMON_LIT, (emu << 8) | R_ARM_ABS32))
        for k in range(0, len(buf), 8):
            off, info = struct.unpack_from("<II", buf, k)
            if (info >> 8) in redirect:
                struct.pack_into("<II", buf, k, off, (redirect[info >> 8] << 8) | (info & 0xFF))
                nredir += 1
                changed = True
        if changed:
            elf.replace(i, bytes(buf))
    for ti, (base, text) in texts.items():
        elf.replace(ti, bytes(text))
    elf.replace(stri, bytes(strtab))
    elf.replace(si, bytes(symtab))
    out = elf.finish()
    with open(a.out, "wb") as f:
        f.write(out)

    if a.sites:
        name = os.path.basename(a.inp)
        with open(a.sites, "w") as f:
            f.write("id\tmodule\toffset\twhere\tkind\twidth\tinsn\tword\tsource\n")
            for sid, site, s in rows:
                f.write(f"{sid:#010x}\t{name}\t{site:#x}\t{s['where']}\t{s['kind']}\t{s['width']}\t"
                        f"{s['text']}\t{s['word']:#010x}\t{s.get('source') or ('fw-copy' if s.get('bulk') else 'barrier')}\n")
    kinds = {}
    for _, _, s in rows:
        k = (s.get("source", "fw-copy") + " " if s.get("bulk") or s.get("source") else "") + s["kind"] + str(8 * s["width"])
        kinds[k] = kinds.get(k, 0) + 1
    print(f"{a.inp} -> {a.out}: {len(rows)} sites patched {dict(sorted(kinds.items()))}, "
          f"{nredir} ioremap/iounmap/pci-config relocations redirected, "
          f"{len(skipped)} sites not patched ({sorted({x['sec'] + ':' + x.get('why', 'rt') for x in skipped})}), "
          + ", ".join(f"{elf.names[t]} {b:#x} -> {len(x):#x}" for t, (b, x) in texts.items())
          + f" bytes, sha256 {hashlib.sha256(out).hexdigest()}")


if __name__ == "__main__":
    main()
