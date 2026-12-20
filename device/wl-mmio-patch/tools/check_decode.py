#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Cross-check mmioscan.decode_word (the fields the C emulator decodes) against
capstone for every patchable site of a module.

    check_decode.py MODULE.ko
"""
import struct
import sys

from capstone import arm as A

import armelf
import mmioscan

REG = {i: getattr(A, f"ARM_REG_R{i}") for i in range(13)}
REG[13], REG[14], REG[15] = A.ARM_REG_SP, A.ARM_REG_LR, A.ARM_REG_PC
SH = {A.ARM_SFT_LSL: 0, A.ARM_SFT_LSR: 1, A.ARM_SFT_ASR: 2, A.ARM_SFT_ROR: 3, A.ARM_SFT_RRX: 3}

mod = armelf.Module(sys.argv[1])
sites, _ = mmioscan.scan_module(mod)
md = armelf.cs()
bad = 0
for s in sites:
    if not s["patchable"]:
        continue
    n = next(md.disasm(struct.pack("<I", s["word"]), s["off"]))
    ops = n.operands
    memi = next(i for i, o in enumerate(ops) if o.type == A.ARM_OP_MEM)
    m = ops[memi].mem
    if s["index"] == "post":
        ok = REG[s["rt"]] == ops[0].reg and REG[s["rn"]] == m.base and n.writeback
        if not ok:
            bad += 1
            print("MISMATCH", s["where"], n.mnemonic, n.op_str)
        continue
    ok = REG[s["rt"]] == ops[0].reg and REG[s["rn"]] == m.base
    ok &= s["kind"] == ("R" if n.mnemonic.startswith("ldr") else "W")
    ok &= (s["index"] == "pre") == bool(n.writeback)
    ok &= s["width"] == {"": 4, "b": 1, "h": 2}[mmioscan.base_mnem(n)[3:]]
    if s["regoff"]:
        ok &= REG[s["rm"]] == m.index and (m.scale == -1) == (not s["add"])
        st, sv = ops[memi].shift.type, ops[memi].shift.value
        ok &= (sv == 0 and s["shimm"] == 0 and s["shtype"] == 0) or (SH.get(st) == s["shtype"] and (sv == s["shimm"] or st == A.ARM_SFT_RRX))
    else:
        ok &= m.index == 0 and (m.disp == (s["imm"] if s["add"] else -s["imm"]) or (s["imm"] == 0 and m.disp == 0))
    if not ok:
        bad += 1
        print("MISMATCH", s["where"], f"{s['word']:#010x}", n.mnemonic, n.op_str, s)
print(f"{sys.argv[1]}: {sum(x['patchable'] for x in sites)} sites checked, {bad} mismatches")
