#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Run tracer.bin's tramp, dabt and pabt under unicorn, access by access.

CP14/CP15 moves are intercepted: DFSR/IFSR read as a debug event, DFAR as the
access's address, the debug registers' writes are kept in a dict. Each access
is a Thumb STR/LDR at a code address; dabt runs with LR = access + 8, then
pabt with LR = breakpoint + 4 and the registers as the access left them.

    tracer/emu_test.py [tracer.bin [tracer.offsets]]
"""
import os
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import *

HERE = os.path.dirname(os.path.abspath(__file__))
BLOB = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "tracer.bin")
OFF = sys.argv[2] if len(sys.argv) > 2 else os.path.splitext(BLOB)[0] + ".offsets"
OFF = dict(l.split("=") for l in open(OFF).read().split())
OFF = {k: int(v, 0) for k, v in OFF.items()}

BASE, RING, CODE, STACK = 0x300000, 0x310000, 0x200000, 0x380000
D11 = 0x18001000
REC = 20
HDR = 48

uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
uc.mem_map(0x200000, 0x200000)
blob = open(BLOB, "rb").read()
uc.mem_write(BASE, blob)
state = {"dfar": 0, "dbg": {}}


def p32(addr, v):
    uc.mem_write(addr, struct.pack("<I", v & 0xffffffff))


def r32(addr):
    return struct.unpack("<I", uc.mem_read(addr, 4))[0]


def hook(uc, addr, size, _):
    if size != 4:
        return
    hw1, hw2 = struct.unpack("<HH", uc.mem_read(addr, 4))
    if (hw1 & 0xff00) != 0xee00 or not (hw2 & 0x10):
        return
    cp = (hw2 >> 8) & 0xf
    if cp not in (14, 15):
        return
    load = hw1 & 0x10
    opc1, crn = (hw1 >> 5) & 7, hw1 & 0xf
    rt, opc2, crm = hw2 >> 12, (hw2 >> 5) & 7, hw2 & 0xf
    key = (cp, opc1, crn, crm, opc2)
    reg = UC_ARM_REG_R0 + rt
    if load:
        v = {(15, 0, 5, 0, 0): 2, (15, 0, 5, 0, 1): 2,
             (15, 0, 6, 0, 0): state["dfar"],
             (14, 0, 0, 2, 2): state["dbg"].get((14, 0, 0, 2, 2), 0),
             (14, 0, 7, 14, 6): 0xaf}.get(key, 0)
        uc.reg_write(reg, v)
    else:
        state["dbg"][key] = uc.reg_read(reg)
    uc.reg_write(UC_ARM_REG_PC, (addr + 4) | 1)


uc.hook_add(UC_HOOK_CODE, hook)


def setup(skip_sel, block, records):
    for k, v in (("p_ring", RING), ("p_ring_mask", records - 1),
                 ("p_fw_entry", CODE | 1), ("p_skip_sel", skip_sel),
                 ("p_block", block)):
        p32(BASE + OFF[k], v)
    p32(BASE + OFF["p_watch"], D11)
    p32(BASE + OFF["p_watch"] + 4, 0x0c0001ff)
    uc.mem_write(RING, b"\xee" * (HDR + records * REC))
    uc.reg_write(UC_ARM_REG_CPSR, 0x13 | 0x20 | 0xc0)
    uc.emu_start(BASE + OFF["tramp"] | 1, CODE)
    assert r32(RING) == 0x324d4645, hex(r32(RING))


def access(code, insn, addr, regs):
    """One Thumb-16 access insn at code; regs: the registers after it."""
    uc.mem_write(code, struct.pack("<H", insn))
    uc.mem_write(code + 2, struct.pack("<H", 0xbf00))
    state["dfar"] = addr
    # Data Abort taken from SVC, Thumb, interrupts enabled
    uc.reg_write(UC_ARM_REG_CPSR, 0x17 | 0xc0)
    uc.reg_write(UC_ARM_REG_SPSR, 0x13 | 0x20)
    uc.reg_write(UC_ARM_REG_SP, STACK)
    uc.reg_write(UC_ARM_REG_LR, code + 8)
    uc.emu_start(BASE + OFF["dabt"] | 1, code)
    bp = state["dbg"][(14, 0, 0, 0, 4)]
    assert bp == (code + 2) & ~3, (hex(bp), hex(code))
    spsr = uc.reg_read(UC_ARM_REG_CPSR)
    # the access ran; now the breakpoint's Prefetch Abort
    for i, v in enumerate(regs):
        uc.reg_write(UC_ARM_REG_R0 + i, v)
    uc.reg_write(UC_ARM_REG_SPSR, spsr)
    uc.reg_write(UC_ARM_REG_CPSR, 0x17 | 0xc0)
    uc.reg_write(UC_ARM_REG_SP, STACK)
    uc.reg_write(UC_ARM_REG_LR, code + 2 + 4)
    uc.emu_start(BASE + OFF["pabt"] | 1, code + 2)


def ring():
    head, tail, dropped = r32(RING + 4), r32(RING + 8), r32(RING + 12)
    hdr = [r32(RING + o) for o in range(0, HDR, 4)]
    return head, tail, dropped, hdr


def records(frm, to, n):
    return [struct.unpack("<5I", uc.mem_read(RING + HDR + (i % n) * REC, REC))
            for i in range(frm, to)]


STR = lambda rt, rn: 0x6000 | (rn << 3) | rt     # STR Rt, [Rn]
LDR = lambda rt, rn: 0x6800 | (rn << 3) | rt     # LDR Rt, [Rn]


def regs(**kw):
    r = [0] * 13
    for k, v in kw.items():
        r[int(k[1:])] = v
    return r


ok = True


def check(name, cond):
    global ok
    print(("PASS " if cond else "FAIL ") + name)
    ok &= bool(cond)


# 1. Plain records, then a ucode upload skipped, then a select outside the mask
setup(skip_sel=(1 << 0) | (1 << 8), block=0, records=16)
c = CODE + 0x100
access(c, STR(1, 0), D11 + 0x120, regs(r0=D11 + 0x120, r1=0x400))
access(c + 0x10, STR(1, 0), D11 + 0x160, regs(r0=D11 + 0x160, r1=0x03000000))
for i in range(5):
    access(c + 0x20, STR(1, 0), D11 + 0x164, regs(r0=D11 + 0x164, r1=i))
access(c + 0x30, LDR(1, 0), D11 + 0x166, regs(r0=D11 + 0x166, r1=0x55))
access(c + 0x10, STR(1, 0), D11 + 0x160, regs(r0=D11 + 0x160, r1=0x00010000))
access(c + 0x20, STR(1, 0), D11 + 0x164, regs(r0=D11 + 0x164, r1=0x1234))
head, tail, dropped, hdr = ring()
rs = records(0, head, 16)
check("records: 0x120, 0x160 (UCM), gap, 0x160 (SHM), 0x164", head == 5 and
      [r[0] == 0xffffffff or r[1] for r in rs] ==
      [D11 + 0x120, D11 + 0x160, True, D11 + 0x160, D11 + 0x164])
check("gap: 0 dropped, 6 skipped, select 0x03000000",
      rs[2][:4] == (0xffffffff, 0, 6, 0x03000000))
check("values recorded", rs[0][2] == 0x400 and rs[4][2] == 0x1234)
check("header: skipped 6, dropped 0", hdr[8] == 6 and dropped == 0)
check("record PC is the access, Thumb", rs[0][0] == (c | 1))

# 2. A full ring without waiting: drops, then a gap where they happened
setup(skip_sel=0, block=0, records=16)
for i in range(20):
    access(c, STR(1, 0), D11 + 0x3fc, regs(r0=D11 + 0x3fc, r1=i))
head, tail, dropped, hdr = ring()
check("16 kept, 4 dropped", head == 16 and dropped == 4)
p32(RING + 8, 8)                      # the host drained 8
for i in range(20, 22):
    access(c, STR(1, 0), D11 + 0x3fc, regs(r0=D11 + 0x3fc, r1=i))
head, tail, dropped, hdr = ring()
rs = records(8, head, 16)
check("then a gap of 4 at seq 16 and values 20, 21",
      head == 19 and rs[8][:3] == (0xffffffff, 4, 0) and
      rs[9][2] == 20 and rs[10][2] == 21)

# 3. One free slot and a gap pending: still a drop (the gap needs two)
setup(skip_sel=0, block=0, records=16)
for i in range(17):
    access(c, STR(1, 0), D11 + 0x3fc, regs(r0=D11 + 0x3fc, r1=i))
p32(RING + 8, 1)
access(c, STR(1, 0), D11 + 0x3fc, regs(r0=D11 + 0x3fc, r1=99))
head, tail, dropped, hdr = ring()
check("one slot, gap pending: dropped, head unchanged", head == 16 and dropped == 2)

# 4. Waiting: the host frees the ring while the tracer polls
setup(skip_sel=0, block=1000, records=16)
for i in range(16):
    access(c, STR(1, 0), D11 + 0x3fc, regs(r0=D11 + 0x3fc, r1=i))
polls = {"n": 0}


def drain(uc, addr, size, _):
    if r32(RING + 4) == 16 and r32(RING + 8) == 0:
        polls["n"] += 1
        if polls["n"] == 50:
            p32(RING + 8, 4)


h = uc.hook_add(UC_HOOK_CODE, drain)
access(c, STR(1, 0), D11 + 0x3fc, regs(r0=D11 + 0x3fc, r1=16))
uc.hook_del(h)
head, tail, dropped, hdr = ring()
check("waited, then stored: none dropped", head == 17 and dropped == 0 and
      records(16, 17, 16)[0][2] == 16)
check("waits 1, waitmax > 0", hdr[9] == 1 and 0 < hdr[10] <= 1000)

# 5. Waiting with nobody draining: gives up after p_block polls
setup(skip_sel=0, block=50, records=16)
for i in range(17):
    access(c, STR(1, 0), D11 + 0x3fc, regs(r0=D11 + 0x3fc, r1=i))
head, tail, dropped, hdr = ring()
check("gave up: 1 dropped, waitmax 50", dropped == 1 and hdr[10] == 50)

# 6. The return: IRQ/FIQ masks of the interrupted code restored
check("CPSR after pabt is SVC, Thumb, interrupts as before",
      uc.reg_read(UC_ARM_REG_CPSR) & 0xff == 0x13 | 0x20)

sys.exit(0 if ok else 1)
