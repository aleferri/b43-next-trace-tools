#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Find the inline register accesses (Linux ARM readX/writeX) in wl.ko / hnd.ko.

The BCA builds of wl and hnd for ARM have no register accessor functions to
hook (no osl_readl/osl_writel imports): R_REG/W_REG are the kernel's
readb/w/l and writeb/w/l, which on ARMv7 compile to:

  readX(c)     ldr{,h,b} Rt, [Rn{, #imm | , Rm{, shift}}] ; dsb sy
  writeX(v,c)  dsb st ; <address arithmetic> ; str{,h,b} Rt, [Rn{, ...}]

A read site is a load followed by "dsb sy", or up to READ_LOOKBACK - 1
instructions before it; a write site is the first store after a "dsb st"
that is not to the stack (within WRITE_WINDOW instructions; calls such as
__aeabi_uidiv may sit in between, a jump or a return may not). Two kinds of
access carry no barrier and are added apart: the stores of the functions that
copy a firmware image into a core memory (bulk_sites), and the loads and
stores through the pointer an ioremap() call just returned (mapped_sites).
Forms the emulator does not handle (sp or pc as a register, LDRD, LDM/STM,
writeback onto Rt) and words with a relocation are reported, not patched.

usage: mmioscan.py MODULE.ko [...] [--tsv out.tsv] [--top N]
"""
import argparse
import bisect
import re
import struct
from collections import Counter

from capstone import arm as A

import armelf

WRITE_WINDOW = 40
READ_LOOKBACK = 4
CODE_SECTIONS = (".text", ".text.unlikely", ".init.text", ".exit.text")
LOADS = {"ldr": 4, "ldrh": 2, "ldrb": 1}
STORES = {"str": 4, "strh": 2, "strb": 1}
CONDS = ("", "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi",
         "ls", "ge", "lt", "gt", "le", "al")


def base_mnem(insn):
    m = insn.mnemonic
    for b in ("ldrsh", "ldrsb", "ldrh", "ldrb", "ldrd", "ldr", "strh", "strb",
              "strd", "str"):
        if m.startswith(b) and m[len(b):] in CONDS:
            return b
    return m


def is_dsb(insn, kind):
    return insn is not None and insn.mnemonic == "dsb" and insn.op_str == kind


def decode_word(w):
    """Independent decode of an A32 single load/store.

    Returns dict(kind, width, rt, rn, rm, regoff, add, imm, shtype, shimm, cond,
    index) with index "offset" ([Rn, off]), "pre" ([Rn, off]!) or "post"
    ([Rn], off), or None when the form is not one the tracer emulates (the C
    side, wlmmio_insn.h, decodes the same fields from the same word)."""
    cond = w >> 28
    if cond == 0xF:
        return None
    if (w & 0x0C000000) == 0x04000000:          # LDR/STR/LDRB/STRB
        regoff = bool(w & (1 << 25))
        if regoff and (w & (1 << 4)):
            return None                         # media instructions
        p, u, b, wb, l = [(w >> s) & 1 for s in (24, 23, 22, 21, 20)]
        width = 1 if b else 4
        imm = w & 0xFFF
        shtype, shimm = (w >> 5) & 3, (w >> 7) & 0x1F
    elif (w & 0x0E000090) == 0x00000090 and (w & 0x60) == 0x20:  # LDRH/STRH
        p, u, wb, l = [(w >> s) & 1 for s in (24, 23, 21, 20)]
        regoff = not (w & (1 << 22))
        if regoff and (w & 0xF00):
            return None
        width = 2
        imm = ((w >> 4) & 0xF0) | (w & 0xF)
        shtype = shimm = 0
    else:
        return None
    if not p and wb:
        return None                             # LDRT/STRT
    index = "offset" if p and not wb else ("pre" if p else "post")
    rn, rt, rm = (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xF
    if rn in (13, 15) or rt in (13, 15) or (regoff and rm in (13, 15)):
        return None
    if index != "offset" and (rn == rt or (regoff and rm == rn)):
        return None                             # UNPREDICTABLE with writeback
    return dict(kind="R" if l else "W", width=width, rt=rt, rn=rn, rm=rm,
                regoff=regoff, add=bool(u), imm=0 if regoff else imm,
                shtype=shtype, shimm=shimm, cond=cond, index=index)


def code_ranges(mod, sec):
    """[start, end) ranges of A32 code in a section, from the mapping symbols."""
    size = mod.secs[sec]["sh_size"]
    ms = mod.mapsyms.get(sec, [(0, "a")])
    out = []
    for i, (off, kind) in enumerate(ms):
        end = ms[i + 1][0] if i + 1 < len(ms) else size
        if kind == "a" and end > off:
            out.append((off, end))
    return out


def scan_section(mod, sec, patched_words=frozenset()):
    """Yield site dicts and fill a Counter of what was seen."""
    stats = Counter()
    sites = []
    md = armelf.cs()
    data = mod.data(sec)
    relocs = mod.relocs.get(sec, {})
    for start, end in code_ranges(mod, sec):
        insns = []
        for off in range(start, end, 4):
            got = list(md.disasm(data[off:off + 4], off))
            insns.append((off, got[0] if got else None))
        for i, (off, insn) in enumerate(insns):
            if insn is None:
                continue
            if is_dsb(insn, "sy"):
                stats["dsb sy"] += 1
            if is_dsb(insn, "st"):
                stats["dsb st"] += 1
            cand = None
            m = base_mnem(insn)
            if m in LOADS or m in ("ldrsh", "ldrsb", "ldrd"):
                if i + 1 < len(insns) and is_dsb(insns[i + 1][1], "sy"):
                    cand = off
            if is_dsb(insn, "sy") and i and base_mnem(insns[i - 1][1] or insn) not in LOADS:
                # the compiler may schedule up to READ_LOOKBACK - 1 unrelated
                # instructions between the load and its barrier
                for j in range(i - 2, max(-1, i - 1 - READ_LOOKBACK), -1):
                    o2, n2 = insns[j]
                    if n2 is None:
                        break
                    m2 = base_mnem(n2)
                    if m2 in STORES or m2 in ("b", "bl", "blx", "bx") or m2.startswith(("ldm", "stm", "pop", "push")):
                        break
                    if m2 in LOADS:
                        mem = [x for x in n2.operands if x.type == A.ARM_OP_MEM]
                        if mem and mem[0].mem.base not in (A.ARM_REG_SP, A.ARM_REG_PC):
                            cand = o2
                            stats["dsb sy: load a few insns before"] += 1
                        break
            if is_dsb(insn, "st"):
                for j in range(i + 1, min(i + 1 + WRITE_WINDOW, len(insns))):
                    o2, n2 = insns[j]
                    if n2 is None:
                        break
                    m2 = base_mnem(n2)
                    if m2 in STORES or m2 in ("strd",) or m2.startswith(("stm", "push")):
                        ops = n2.operands
                        if m2.startswith("push") or (len(ops) > 1 and ops[-1].type == A.ARM_OP_MEM
                                                      and ops[-1].mem.base == A.ARM_REG_SP):
                            stats["dsb st: stack store skipped"] += 1
                            continue           # a spill or a local, not the register
                        cand = o2
                        break
                    if m2 in ("b", "bx") or m2.startswith("pop") or \
                            m2.startswith("ldm") or n2.op_str.split(",")[0] == "pc":
                        stats["dsb st: branch before store"] += 1
                        break
                else:
                    stats["dsb st: no store in window"] += 1
            if cand is None:
                continue
            w = struct.unpack_from("<I", data, cand)[0]
            d = decode_word(w)
            ins = insn if cand == off else next(n for o, n in insns if o == cand)
            site = dict(sec=sec, off=cand, word=w, where=mod.where(sec, cand),
                        text=f"{ins.mnemonic} {ins.op_str}")
            if d is None:
                site["patchable"] = False
                site["why"] = "form"
                stats[f"unpatchable form: {base_mnem(ins)}"] += 1
            elif cand in relocs or cand in patched_words:
                site["patchable"] = False
                site["why"] = "reloc/prepared"
                stats["unpatchable: relocated or prepared word"] += 1
            else:
                site.update(d)
                site["patchable"] = True
                stats[f"{d['kind']}{d['width'] * 8}"] += 1
            sites.append(site)
    # a store can follow two "dsb st" (rare): keep one entry per offset
    uniq = {s["off"]: s for s in sites}
    return [uniq[k] for k in sorted(uniq)], stats


# Firmware images are copied into core memories with plain stores (no
# barrier): e.g. wlc_vasip_download_fw "str lr, [ip, r2, lsl #2]" and
# "str ip, [r2], #4". The functions that reference an image symbol are found
# by relocation; every store of theirs that is not to the stack is a site.
FW_IMAGE = re.compile(r"^(d11ucodex?_|d11smac_(instr|data)_|d11mlo_(instr|data)_|"
                      r"phydsp_.*_fw$|vasip_.*_fw$|d11smc|d11wareng)")


def function_starts(mod, sec=".text"):
    """Function starts from the symbols and the .ARM.exidx entries (which also
    cover the static functions that have no symbol)."""
    starts = {s.value for s in mod.functions(sec)}
    exsec = ".ARM.exidx" + ("" if sec == ".text" else sec)
    for off, r in mod.relocs.get(exsec, {}).items():
        if off % 8 == 0 and r.tname() == "PREL31" and r.sym.sec == sec:
            a = mod.word(exsec, off) & 0x7FFFFFFF
            starts.add(a - 0x80000000 if a & 0x40000000 else a)
    return sorted(starts)


def fw_functions(mod, sec=".text"):
    """{(start, end): image names} of the functions that reference a firmware image."""
    starts = function_starts(mod, sec)
    size = mod.secs[sec]["sh_size"]
    out = {}
    for off, r in mod.relocs.get(sec, {}).items():
        if r.tname() in ("MOVW", "ABS32") and r.sym.type == "STT_OBJECT" and FW_IMAGE.match(r.sym.name):
            i = bisect.bisect_right(starts, off) - 1
            rng = (starts[i], starts[i + 1] if i + 1 < len(starts) else size)
            out.setdefault(rng, set()).add(r.sym.name)
    return out


def bulk_sites(mod, have, patched_words=frozenset(), sec=".text"):
    """Non-stack stores of the firmware download functions not already in `have`."""
    md = armelf.cs()
    data = mod.data(sec)
    relocs = mod.relocs.get(sec, {})
    sites, stats = [], Counter()
    for (a, b), names in sorted(fw_functions(mod, sec).items()):
        for off in range(a, b, 4):
            if off in have or not mod.is_code(sec, off):
                continue
            got = list(md.disasm(data[off:off + 4], off))
            if not got:
                continue
            n = got[0]
            m = base_mnem(n)
            if m not in STORES:
                continue
            mem = [o for o in n.operands if o.type == A.ARM_OP_MEM]
            if not mem or mem[0].mem.base == A.ARM_REG_SP:
                continue
            w = struct.unpack_from("<I", data, off)[0]
            d = decode_word(w)
            site = dict(sec=sec, off=off, word=w, where=mod.where(sec, off),
                        text=f"{n.mnemonic} {n.op_str}", bulk=True)
            if d is None or off in relocs or off in patched_words:
                site["patchable"] = False
                site["why"] = "bulk form" if d is None else "reloc/prepared"
                stats["bulk unpatchable"] += 1
            else:
                site.update(d)
                site["patchable"] = True
                stats[f"bulk W{8 * d['width']}"] += 1
            sites.append(site)
    return sites, stats


IOREMAP = ("bcm419_ioremap", "ioremap", "ioremap_nocache")
IOREMAP_WINDOW = 24


def mapped_sites(mod, have, patched_words=frozenset(), sec=".text"):
    """Loads/stores through the pointer an ioremap() call just returned.

    hnd's si_backplane_access maps 4 bytes, does one conditional plain
    ldr/str through r0 (no barrier) and unmaps: follow r0 (and plain register
    copies of it) from each ioremap call until a call, a jump or the
    register is overwritten."""
    md = armelf.cs()
    data = mod.data(sec)
    relocs = mod.relocs.get(sec, {})
    sites, stats = [], Counter()
    size = mod.secs[sec]["sh_size"]
    for call, r in sorted(relocs.items()):
        if r.tname() != "CALL" or r.sym.name not in IOREMAP:
            continue
        work = [(call + 4, frozenset({A.ARM_REG_R0}))]
        seen = set()
        steps = 0
        while work and steps < 4 * IOREMAP_WINDOW:
            off, tracked = work.pop()
            while tracked and steps < 4 * IOREMAP_WINDOW and 0 <= off < size and (off, tracked) not in seen:
                seen.add((off, tracked))
                steps += 1
                if not mod.is_code(sec, off):
                    break
                got = list(md.disasm(data[off:off + 4], off))
                if not got:
                    break
                n = got[0]
                m = base_mnem(n)
                if n.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
                    break
                if n.id == A.ARM_INS_B:
                    tgt = n.operands[0].imm
                    if n.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                        off = tgt
                        continue
                    work.append((tgt, tracked))
                    off += 4
                    continue
                if n.id == A.ARM_INS_BX or m.startswith("pop") or m.startswith("ldm"):
                    break
                if (m in LOADS or m in STORES) and off not in have:
                    mem = [o for o in n.operands if o.type == A.ARM_OP_MEM]
                    if mem and mem[0].mem.base in tracked:
                        w = struct.unpack_from("<I", data, off)[0]
                        d = decode_word(w)
                        site = dict(sec=sec, off=off, word=w, where=mod.where(sec, off),
                                    text=f"{n.mnemonic} {n.op_str}", source="mapped")
                        if d is None or off in relocs or off in patched_words:
                            site["patchable"] = False
                            site["why"] = "mapped form"
                            stats["mapped unpatchable"] += 1
                        else:
                            site.update(d)
                            site["patchable"] = True
                            stats[f"mapped {d['kind']}{8 * d['width']}"] += 1
                        sites.append(site)
                        have = have | {off}
                _, written = n.regs_access()
                if m == "mov" and len(n.operands) == 2 and n.operands[1].type == A.ARM_OP_REG \
                        and n.operands[1].reg in tracked:
                    tracked = tracked | {n.operands[0].reg}
                elif n.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                    tracked = tracked - set(written)
                off += 4
    return sites, stats


def scan_module(mod, patched=None, bulk=True):
    """All sites of a module; patched = {sec: set(offsets changed vs the reference)}."""
    allsites, tot = [], Counter()
    for sec in CODE_SECTIONS:
        if sec in mod.secs:
            pw = (patched or {}).get(sec, frozenset())
            s, st = scan_section(mod, sec, pw)
            if bulk and sec == ".text":
                b, bst = bulk_sites(mod, {x["off"] for x in s}, pw, sec)
                s = s + b
                st.update(bst)
                mp, mst = mapped_sites(mod, {x["off"] for x in s}, pw, sec)
                s = sorted(s + mp, key=lambda x: x["off"])
                st.update(mst)
            allsites += s
            tot.update(st)
    return allsites, tot


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("modules", nargs="+")
    ap.add_argument("--tsv")
    ap.add_argument("--top", type=int, default=40)
    a = ap.parse_args()
    out = open(a.tsv, "w") if a.tsv else None
    if out:
        out.write("module\tsection\toffset\twhere\tkind\twidth\tinsn\tpatchable\n")
    for path in a.modules:
        mod = armelf.Module(path)
        name = path.rsplit("/", 1)[-1]
        sites, tot = scan_module(mod)
        print(f"== {name}: {len(sites)} sites, "
              f"{sum(s['patchable'] for s in sites)} patchable")
        for k in sorted(tot):
            print(f"  {k:40s} {tot[k]}")
        per = Counter()
        kinds = {}
        for s in sites:
            fn = s["where"].split("+")[0]
            per[fn] += 1
            kinds.setdefault(fn, Counter())[s.get("kind", "?")] += 1
            if out:
                out.write(f"{name}\t{s['sec']}\t{s['off']:#x}\t{s['where']}\t"
                          f"{s.get('kind', '?')}\t{s.get('width', 0)}\t{s['text']}\t"
                          f"{int(s['patchable'])}\n")
        print(f"  functions with sites: {len(per)}; top {a.top}:")
        for fn, n in per.most_common(a.top):
            print(f"    {n:5d}  R={kinds[fn]['R']:4d} W={kinds[fn]['W']:4d}  {fn}")
    if out:
        out.close()


if __name__ == "__main__":
    main()
