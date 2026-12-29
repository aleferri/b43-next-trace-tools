#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Run tracer.bin's tramp, dabt and pabt under unicorn, access by access.

CP14/CP15 moves are intercepted: DFSR/IFSR read as a debug event, DFAR as the
access's address, the debug registers' writes are kept in a dict. Each access
is a Thumb-16, Thumb-32 or ARM load or store at a code address; dabt runs with
LR = access + 8, then pabt with LR = breakpoint + 4 and the registers as the
access left them. The registers after pabt are what the firmware resumes with.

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

BASE = int(os.environ.get("TRACER_BASE", "0x300000"), 0)
RING, CODE, STACK = 0x310000, 0x200000, 0x380000
D11 = 0x18001000
REC = 20
HDR = 52                    # EFM3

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


def setup(skip_sel, block, records, rules=(), txd=0, txd_copy=0):
    for k, v in (("p_ring", RING), ("p_ring_mask", records - 1),
                 ("p_fw_entry", CODE | 1), ("p_skip_sel", skip_sel),
                 ("p_block", block), ("p_txd", txd),
                 ("p_txd_max", 16), ("p_txd_bytes", txd_copy),
                 ("p_txd_hdr", 128), ("p_txd_flen", 14),
                 ("p_txd_lim", max(txd_copy, 130)),
                 ("p_ram_lo", 0x200000), ("p_ram_hi", 0x400000),
                 ("p_stack_top", BASE + OFF["stack_top"])):
        p32(BASE + OFF[k], v)
    # rules: (addr, sel, selmask, selval, keep, add, or); the latch is tramp's
    uc.mem_write(BASE + OFF["p_ovr"], bytes(OFF["p_ovr_end"] - OFF["p_ovr"]))
    for i, r in enumerate(rules):
        uc.mem_write(BASE + OFF["p_ovr"] + 32 * i, struct.pack("<7I", *r))
    p32(BASE + OFF["p_watch"], D11)
    p32(BASE + OFF["p_watch"] + 4, 0x0c0001ff)
    uc.mem_write(RING, b"\xee" * (HDR + records * REC))
    uc.reg_write(UC_ARM_REG_CPSR, 0x13 | 0x20 | 0xc0)
    uc.emu_start(BASE + OFF["tramp"] | 1, CODE)
    assert r32(RING) == 0x334d4645, hex(r32(RING))


def access(code, insn, addr, regs, arm=False):
    """One access insn at code: Thumb-16 if it fits in 16 bits, Thumb-32 as
    hw1 | hw2 << 16, ARM with arm=True; regs: the registers after it. Returns
    r0-r12 as the firmware resumes with them."""
    if arm:
        uc.mem_write(code, struct.pack("<II", insn, 0xe320f000))
        nxt, spsr_t = code + 4, 0
    elif insn > 0xffff:
        uc.mem_write(code, struct.pack("<IH", insn, 0xbf00))
        nxt, spsr_t = code + 4, 0x20
    else:
        uc.mem_write(code, struct.pack("<HH", insn, 0xbf00))
        nxt, spsr_t = code + 2, 0x20
    state["dfar"] = addr
    # Data Abort taken from SVC, interrupts enabled
    uc.reg_write(UC_ARM_REG_CPSR, 0x17 | 0xc0)
    uc.reg_write(UC_ARM_REG_SPSR, 0x13 | spsr_t)
    uc.reg_write(UC_ARM_REG_SP, 0xdead0000)  # entries must re-establish SP_abt
    uc.reg_write(UC_ARM_REG_LR, code + 8)
    uc.emu_start(BASE + OFF["dabt"] | 1, code)
    bp = state["dbg"][(14, 0, 0, 0, 4)]
    assert bp == nxt & ~3, (hex(bp), hex(code))
    spsr = uc.reg_read(UC_ARM_REG_CPSR)
    # the access ran; now the breakpoint's Prefetch Abort
    for i, v in enumerate(regs):
        uc.reg_write(UC_ARM_REG_R0 + i, v)
    uc.reg_write(UC_ARM_REG_SPSR, spsr)
    uc.reg_write(UC_ARM_REG_CPSR, 0x17 | 0xc0)
    uc.reg_write(UC_ARM_REG_SP, 0xdead0000)  # entries must re-establish SP_abt
    uc.reg_write(UC_ARM_REG_LR, nxt + 4)
    uc.emu_start(BASE + OFF["pabt"] | 1, nxt)
    return [uc.reg_read(UC_ARM_REG_R0 + i) for i in range(13)]


def ring():
    head, tail, dropped = r32(RING + 4), r32(RING + 8), r32(RING + 12)
    hdr = [r32(RING + o) for o in range(0, HDR, 4)]
    return head, tail, dropped, hdr


def records(frm, to, n):
    return [struct.unpack("<5I", uc.mem_read(RING + HDR + (i % n) * REC, REC))
            for i in range(frm, to)]


STR = lambda rt, rn: 0x6000 | (rn << 3) | rt     # STR Rt, [Rn]
LDR = lambda rt, rn: 0x6800 | (rn << 3) | rt     # LDR Rt, [Rn]
STRH = lambda rt, rn: 0x8000 | (rn << 3) | rt    # STRH Rt, [Rn]
LDRH = lambda rt, rn: 0x8800 | (rn << 3) | rt    # LDRH Rt, [Rn]
LDRB_R = lambda rt, rn, rm: 0x5c00 | (rm << 6) | (rn << 3) | rt  # LDRB Rt, [Rn, Rm]
STRB_R = lambda rt, rn, rm: 0x5400 | (rm << 6) | (rn << 3) | rt  # STRB Rt, [Rn, Rm]
LDRH_W = 0x13daf8b3      # ldrh.w r1, [r3, #0x3da], as the firmware's radio read
STRH_W = 0x23d8f8a3      # strh.w r2, [r3, #0x3d8]
LDRH_A = 0xe1d010b0      # ARM ldrh r1, [r0]
STRH_A = 0xe1c010b0      # ARM strh r1, [r0]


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

# 7. Overrides: the RC calibration's radio reads (select at d11+0x3d8, data
# at d11+0x3da), a rule without a select, and the loads/stores they must miss
OVR = 0xfffffffe
RA, RD = D11 + 0x3d8, D11 + 0x3da
rules = [(RD, RA, 0xffff, 0x87f, 0xffff, -40 & 0xffffffff, 0),  # 0x87f: add -40
         (RD, RA, 0xffff, 0x87e, 0, 0, 0x1234),           # 0x87e: set 0x1234
         (D11 + 0x400, 0, 0, 0, 0xffff00ff, 0, 0x5a00),   # bits 15:8 = 0x5a
         (D11 + 0x3dc, RA, 0xffff, 0, 0, 0, 0xdead)]      # select 0
setup(skip_sel=0, block=0, records=64, rules=rules)
c = CODE + 0x200
r = access(c + 0x30, LDRH(1, 0), D11 + 0x3dc, regs(r0=D11 + 0x3dc, r1=0x66))
check("no select seen yet: a rule for select 0 does not match", r[1] == 0x66)
r = access(c, STRH(1, 0), RA, regs(r0=RA, r1=0xabcd087d))
check("store of a select: register unchanged", r[1] == 0xabcd087d)
r = access(c + 0x10, LDRH(1, 0), RD, regs(r0=RD, r1=0x0001))
check("select 0x87d matches no rule: load unchanged", r[1] == 0x0001)
access(c, STRH(1, 0), RA, regs(r0=RA, r1=0xffff087f))
r = access(c + 0x10, LDRH(1, 0), RD, regs(r0=RD, r1=0x17d2))
check("select 0x87f (high bits masked): load 0x17d2 -> 0x17aa", r[1] == 0x17aa)
r = access(c + 0x20, STRH(1, 0), RD, regs(r0=RD, r1=0x5555))
check("store to the matched address: register unchanged", r[1] == 0x5555)
r = access(c + 0x30, LDRH(1, 0), D11 + 0x3dc, regs(r0=D11 + 0x3dc, r1=0x77))
check("load from another address: unchanged", r[1] == 0x77)
r = access(c + 0x40, LDRH_W, RD, regs(r1=0x0010, r3=D11))
check("Thumb-32 LDRH: 0x0010 - 40 kept to 16 bits -> 0xffe8", r[1] == 0xffe8)
r = access(c + 0x50, STRH_W, RA, regs(r2=0x87e, r3=D11))
check("Thumb-32 STRH of a select: register unchanged", r[2] == 0x87e)
r = access(c + 0x60, LDRH_A, RD, regs(r0=RD, r1=0x15f6), arm=True)
check("ARM LDRH, select 0x87e: set to 0x1234", r[1] == 0x1234)
r = access(c + 0x70, STRH_A, RD, regs(r0=RD, r1=0x4444), arm=True)
check("ARM STRH to the matched address: register unchanged", r[1] == 0x4444)
r = access(c + 0x80, LDR(1, 0), D11 + 0x400, regs(r0=D11 + 0x400, r1=0x11223344))
check("rule without a select: bits 15:8 set", r[1] == 0x11225a44)
r = access(c + 0x90, STR(1, 0), D11 + 0x400, regs(r0=D11 + 0x400, r1=0x99))
check("store to it: unchanged", r[1] == 0x99)
r = access(c + 0xa0, LDRB_R(1, 0, 2), D11 + 0x400,
           regs(r0=D11, r1=0x44, r2=0x400))
check("register-offset LDRB: replaced", r[1] == 0x5a44)
r = access(c + 0xb0, STRB_R(1, 0, 2), D11 + 0x400,
           regs(r0=D11, r1=0x44, r2=0x400))
check("register-offset STRB: unchanged", r[1] == 0x44)
head, tail, dropped, hdr = ring()
rs = records(0, head, 64)
check("records: the 15 accesses and 5 override records", head == 20)
want = [(D11 + 0x3dc, 0x66), (RA, 0xabcd087d), (RD, 1), (RA, 0xffff087f), (RD, 0x17aa),
        (OVR, RD, 0x17d2, 0x17aa, 0), (RD, 0x5555), (D11 + 0x3dc, 0x77),
        (RD, 0xffe8), (OVR, RD, 0x0010, 0xffe8, 0), (RA, 0x87e),
        (RD, 0x1234), (OVR, RD, 0x15f6, 0x1234, 1), (RD, 0x4444),
        (D11 + 0x400, 0x11225a44), (OVR, D11 + 0x400, 0x11223344, 0x11225a44, 2),
        (D11 + 0x400, 0x99), (D11 + 0x400, 0x5a44),
        (OVR, D11 + 0x400, 0x44, 0x5a44, 2), (D11 + 0x400, 0x44)]
got = [x if x[0] == OVR else (x[1], x[2]) for x in rs]
check("each access record holds the value given, then real and rule",
      got == want)
for g, w in zip(got, want):
    if g != w:
        print("   ", [hex(v) for v in g], "!=", [hex(v) for v in w])
check("header: 5 overrides, none dropped", hdr[11] == 5 and dropped == 0)

# 8. A dropped access still gets its value; the gap counts it
setup(skip_sel=0, block=0, records=16, rules=rules)
access(c, STRH(1, 0), RA, regs(r0=RA, r1=0x87f))
for i in range(15):
    access(c + 0x30, STR(1, 0), D11 + 0x3fc, regs(r0=D11 + 0x3fc, r1=i))
r = access(c + 0x10, LDRH(1, 0), RD, regs(r0=RD, r1=0x1000))
check("ring full: the load still returns 0x1000 - 40", r[1] == 0x0fd8)
head, tail, dropped, hdr = ring()
check("dropped 1, override counted 1", dropped == 1 and hdr[11] == 1 and head == 16)
p32(RING + 8, 16)
access(c + 0x30, STR(1, 0), D11 + 0x3fc, regs(r0=D11 + 0x3fc, r1=99))
rs = records(16, r32(RING + 4), 16)
check("gap: 1 dropped, 1 of them overridden", rs[0] == (0xffffffff, 1, 0, 0xffffffff, 1))

# 9. Two free slots, an override and a pending gap: needs three, so dropped
setup(skip_sel=0, block=0, records=16, rules=rules)
access(c, STRH(1, 0), RA, regs(r0=RA, r1=0x87f))
for i in range(16):
    access(c + 0x30, STR(1, 0), D11 + 0x3fc, regs(r0=D11 + 0x3fc, r1=i))
p32(RING + 8, 2)
r = access(c + 0x10, LDRH(1, 0), RD, regs(r0=RD, r1=0x1000))
head, tail, dropped, hdr = ring()
check("gap + record + override in 2 slots: dropped, value still given",
      head == 16 and dropped == 2 and r[1] == 0x0fd8)
p32(RING + 8, 16)
r = access(c + 0x10, LDRH(1, 0), RD, regs(r0=RD, r1=0x1001))
rs = records(16, r32(RING + 4), 16)
check("then gap, record, override in three slots",
      len(rs) == 3 and rs[0][:2] == (0xffffffff, 2) and rs[0][4] == 1 and
      rs[1][1:3] == (RD, 0x0fd9) and rs[2] == (OVR, RD, 0x1001, 0x0fd9, 0))

# 10. A skipped access (ucode data port) still gets its value
OA, OD = D11 + 0x160, D11 + 0x164
setup(skip_sel=1 << 1, block=0, records=16,
      rules=[(OD, OA, 0xffffffff, 0x00010040, 0, 0, 0xbeef)])
access(c, STR(1, 0), OA, regs(r0=OA, r1=0x00010040))
r = access(c + 0x10, LDRH(1, 0), OD, regs(r0=OD, r1=0x1111))
check("skipped data port: the load still returns 0xbeef", r[1] == 0xbeef)
access(c + 0x30, STR(1, 0), D11 + 0x3fc, regs(r0=D11 + 0x3fc, r1=7))
rs = records(0, r32(RING + 4), 16)
check("gap: 1 skipped, 1 overridden, select 0x00010040",
      rs[1] == (0xffffffff, 0, 1, 0x00010040, 1))

# 11. Two posted descriptors and a masked 802.11 header copied from the first
# buffer. This exercises txq, the descriptor walk, txcopy, hdrlen and S_BUF.
setup(skip_sel=0, block=0, records=64, txd=3, txd_copy=192)
TXRING, TXBUF = 0x340000, 0x350000
frame = bytearray((i * 7 + 3) & 0xff for i in range(160))
struct.pack_into("<H", frame, 14, 36)       # 32 bytes past TX header + FCS
struct.pack_into("<H", frame, 128, 0x0008)  # data, no QoS: 24-byte 802.11 header
uc.mem_write(TXBUF, bytes(frame))
uc.mem_write(TXRING, struct.pack("<4I", 0x80000000, 152, TXBUF, 0))
uc.mem_write(TXRING + 16, struct.pack("<4I", 0x40000000, 8, TXBUF + 152, 0))
c = CODE + 0x400
access(c, STR(1, 0), D11 + 0xc0, regs(r0=D11 + 0xc0, r1=3))
access(c + 0x10, STR(1, 0), D11 + 0x88, regs(r0=D11 + 0x88, r1=TXRING))
access(c + 0x20, STR(1, 0), D11 + 0x84, regs(r0=D11 + 0x84, r1=TXRING + 32))
head, tail, dropped, hdr = ring()
rs = records(0, head, 64)
check("TXD: access, two descriptors, frame summary and ten data records",
      head == 16 and dropped == 0 and hdr[12] == 0)
check("TXD descriptors carry queue 3, addresses and all four words",
      rs[3] == (0xfe030000, 0x80000000, 152, TXBUF, 0) and
      rs[4] == (0xfe030010, 0x40000000, 8, TXBUF + 152, 0))
check("TXD frame summary has lengths, FC/header length and first descriptor",
      rs[5] == (0xfc000098, 36, 32, 0x00180008, TXRING))
expected = frame[:152]
expected[132:150] = bytes(18)               # A1, A2 and A3 are private
expected.extend(bytes(8))                    # zero to the last 16-byte record
copied = b"".join(struct.pack("<4I", *r[1:]) for r in rs[6:16])
check("TXD copied TX + 802.11 headers, masked addresses and padded to 16",
      [r[0] for r in rs[6:16]] == [0xfd000000 + 16 * i for i in range(10)] and
      copied == expected)

sys.exit(0 if ok else 1)
