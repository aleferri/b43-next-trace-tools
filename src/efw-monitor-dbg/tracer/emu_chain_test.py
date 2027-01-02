#!/usr/bin/env python3
"""Exercise native-abort chaining with an initially invalid SP_abt.

Run with r17's tracer.bin and offsets. With EXPECT_ENTRY_FAILURE=1, run against
r16 to confirm that its initial push faults instead of reaching the stock stub.
TRACER_BASE overrides the blob's base. A20_LAYOUT=1 also enforces the A20's
early trampoline/abort-entry layout; use TRACER_BASE=0x316100 for its image.
"""
import os
import struct
import sys

from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import *

BLOB = sys.argv[1]
OFF = sys.argv[2]
OFF = dict(l.split("=") for l in open(OFF).read().split())
OFF = {k: int(v, 0) for k, v in OFF.items()}
EXPECT_ENTRY_FAILURE = os.environ.get("EXPECT_ENTRY_FAILURE") == "1"
A20_LAYOUT = os.environ.get("A20_LAYOUT") == "1"
BASE = int(os.environ.get("TRACER_BASE", "0x300000"), 0)
CODE = int(os.environ.get("TRACER_CODE", "0x200000"), 0)
BAD_SP = 0xdead0000

if A20_LAYOUT:
    # The merged EFM3 state pushed these entries to 0x490/0x5c0/0x6c4 and
    # broke the A20's native boot abort. Keep the handlers in r17's early
    # region; the exact dabt/pabt offsets may move with instruction encoding.
    assert OFF["tramp"] == OFF["stack_top"] == 0x178, OFF
    assert OFF["dabt"] < 0x400 and OFF["pabt"] < 0x400, OFF
    print("PASS A20 early-entry layout:",
          ", ".join("%s=%#x" % (k, OFF[k]) for k in ("tramp", "dabt", "pabt")))

uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
uc.mem_map(0x200000, 0x200000)
uc.mem_write(BASE, open(BLOB, "rb").read())


def p32(addr, value):
    uc.mem_write(addr, struct.pack("<I", value & 0xffffffff))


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
        # A native translation fault, not the debug-event status 2.
        value = 5 if key in ((15, 0, 5, 0, 0), (15, 0, 5, 0, 1)) else 0
        uc.reg_write(reg, value)
    uc.reg_write(UC_ARM_REG_PC, (addr + 4) | 1)


uc.hook_add(UC_HOOK_CODE, hook)
p32(BASE + OFF["p_orig_dabt"], CODE | 1)
p32(BASE + OFF["p_orig_pabt"], CODE | 1)
if "p_stack_top" in OFF:
    p32(BASE + OFF["p_stack_top"], BASE + OFF["stack_top"])


def native_chain(name, serial):
    original = [0x10100000 + serial * 0x100 + i for i in range(13)]
    original_lr = CODE + 0x40 + serial * 8
    original_spsr = 0x13 | 0x20  # interrupted SVC/Thumb, IRQ and FIQ enabled
    for i, value in enumerate(original):
        uc.reg_write(UC_ARM_REG_R0 + i, value)
    uc.reg_write(UC_ARM_REG_CPSR, 0x17 | 0xc0)
    uc.reg_write(UC_ARM_REG_SPSR, original_spsr)
    uc.reg_write(UC_ARM_REG_SP, BAD_SP)
    uc.reg_write(UC_ARM_REG_LR, original_lr)
    uc.emu_start(BASE + OFF[name] | 1, CODE)

    resumed = [uc.reg_read(UC_ARM_REG_R0 + i) for i in range(13)]
    assert resumed == original, (name, "registers", resumed, original)
    actual_lr = uc.reg_read(UC_ARM_REG_LR)
    assert actual_lr == original_lr, (name, "LR_abt", hex(actual_lr), hex(original_lr),
                                      "PC", hex(uc.reg_read(UC_ARM_REG_PC)))
    assert uc.reg_read(UC_ARM_REG_SPSR) == original_spsr, (name, "SPSR_abt")
    assert uc.reg_read(UC_ARM_REG_SP) == BASE + OFF["stack_top"], (name, "SP_abt")
    if name == "pabt":
        # pabt saves LR too: main's frame is {r0-r12, lr}.
        frame = struct.unpack("<14I", uc.mem_read(BASE + OFF["stack_top"] - 56, 56))
        assert frame == tuple(original) + (original_lr,), (
            name, "saved frame", frame, original + [original_lr])
    else:
        frame = struct.unpack("<13I", uc.mem_read(BASE + OFF["stack_top"] - 52, 52))
        assert frame == tuple(original), (name, "saved frame", frame, original)
    print("PASS", name, "native chain", serial, "from invalid SP_abt")


try:
    # No trampoline has run: this covers the image's early-vector window.
    native_chain("dabt", 0)
    native_chain("pabt", 1)
    # Repeat after simulated stock-stub SP_abt clobbering on each prior return.
    native_chain("dabt", 2)
    native_chain("pabt", 3)
    if EXPECT_ENTRY_FAILURE:
        raise AssertionError("r16 unexpectedly survived an invalid initial SP_abt")
except UcError as error:
    if not EXPECT_ENTRY_FAILURE:
        raise
    print("PASS old entry rejected invalid SP_abt:", error)

print("NATIVE_CHAIN_EMULATION_OK=1")
