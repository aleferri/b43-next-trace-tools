#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate test vectors for test_insn.c from every patchable site of a module:
register values are random, the expected address comes from capstone's operand
decode (base, index, shift, displacement, subtract), not from the bit fields.

    test_insn.py MODULE.ko [SEED] | ./test_insn
"""
import random
import struct
import sys

from capstone import arm as A

import armelf
import mmioscan

REGN = {getattr(A, f"ARM_REG_R{i}"): i for i in range(13)}
REGN[A.ARM_REG_LR] = 14
random.seed(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
mod = armelf.Module(sys.argv[1])
md = armelf.cs()
for s in mmioscan.scan_module(mod)[0]:
    if not s["patchable"]:
        continue
    n = next(md.disasm(struct.pack("<I", s["word"]), 0))
    memi = next(i for i, o in enumerate(n.operands) if o.type == A.ARM_OP_MEM)
    op = n.operands[memi]
    m = op.mem
    post = len(n.operands) > memi + 1      # [Rn], off: the offset is a separate operand
    for _ in range(4):
        regs = [random.getrandbits(32) for _ in range(15)]
        regs[13] = 0
        psr = random.getrandbits(4) << 28
        base = regs[REGN[m.base]]
        if post:
            po = n.operands[memi + 1]
            if po.type == A.ARM_OP_IMM:
                off = po.imm
                moved = (base - off if po.subtracted else base + off) & 0xFFFFFFFF
            else:
                v = regs[REGN[po.reg]]
                k = po.shift.value
                off = (v << k) & 0xFFFFFFFF if po.shift.type == A.ARM_SFT_LSL else v
                moved = (base - off if po.subtracted else base + off) & 0xFFFFFFFF
            va, newb = base, moved
        elif m.index:
            v = regs[REGN[m.index]]
            t, k = op.shift.type, op.shift.value
            if t in (0, A.ARM_SFT_INVALID) or k == 0 and t == A.ARM_SFT_LSL:
                off = v
            elif t == A.ARM_SFT_LSL:
                off = (v << k) & 0xFFFFFFFF
            elif t == A.ARM_SFT_LSR:
                off = v >> k
            elif t == A.ARM_SFT_ASR:
                off = (v - (1 << 32) if v >> 31 else v) >> k & 0xFFFFFFFF
            elif t == A.ARM_SFT_ROR:
                off = ((v >> k) | (v << (32 - k))) & 0xFFFFFFFF
            elif t == A.ARM_SFT_RRX:
                off = (v >> 1) | (((psr >> 29) & 1) << 31)
            else:
                raise SystemExit(f"shift {t}")
            va = (base - off if m.scale == -1 else base + off) & 0xFFFFFFFF
            newb = va
        else:
            va = (base + m.disp) & 0xFFFFFFFF
            newb = va
        width = {"": 4, "b": 1, "h": 2}[mmioscan.base_mnem(n)[3:]]
        load = int(n.mnemonic.startswith("ldr"))
        rt = REGN[n.operands[0].reg]
        wb = int(n.writeback)
        print(f"{s['word']:08x} {psr:08x} " + " ".join(f"{r:08x}" for r in regs) +
              f" {va:08x} {width} {load} {rt} {wb} {newb if wb else 0:08x}")
