#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Check wlmmio_decode.py, b43trace wlmmio2ops and ops-fold on a capture made here.

Two radios with a small EROM; the values are made up.
"""
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "..", "..", "src")
RD, WR, MARK, MAP = 60, 61, 62, 70
WL0, WL1 = 0x90000000, 0x98000000
FUNCS = ["ai_scan", "write_shm", "mod_phyreg", "mod_radioreg", "write_table", "core_flags",
         "download", "read_dma"]

recs = []


def rec(op, addr, val, aux=0, sid=0, cpu=1):
    n = len(recs)
    recs.append(struct.pack("<QIIIHBBII", 12_000_000_000 + n * 1000, n, addr, val, aux, op, cpu, 0, sid))


def acc(kind, width, off, val, func, radio=WL0):
    rec(RD if kind == "R" else WR, radio + off, val, width | 0x600, FUNCS.index(func))


def mark(label):
    a, b, c = struct.unpack("<3I", label.encode().ljust(12, b"\0"))
    rec(MARK, a, b, sid=c)


# chipcommon at 0, D11 at 0x1000, a DMA engine at 0x6000, their wrappers from
# 0x100000 on: a CIA and a CIB per core, then its slave port and its wrapper
EROM = []
for core, rev, slave, wrap in ((0x800, 137, 0x0000, 0x100000), (0x812, 139, 0x1000, 0x101000),
                               (0x844, 136, 0x6000, 0x102000)):
    EROM += [0x4bf << 20 | core << 8 | 1, rev << 24 | 1,
             WL0 + slave | 0x5, WL0 + wrap | 0xc5]
EROM.append(0xf)

for radio in (WL0, WL1):
    rec(MAP, radio, 0xc00000)
    acc("R", 4, 0xfc, 0x9010e000, "ai_scan", radio)     # wl1's EROM has wl0's addresses too
    for i, w in enumerate(EROM):
        acc("R", 4, 0x10e000 + 4 * i, w, "ai_scan", radio)
mark("up")
acc("W", 4, 0x1160, 0x10018, "write_shm")
acc("W", 2, 0x1166, 0x1234, "write_shm")
acc("W", 2, 0x13fc, 0x0400, "mod_phyreg")
acc("W", 4, 0x1120, 1, "read_dma", WL1)                 # the other radio, in between
acc("R", 2, 0x13fe, 0x00f0, "mod_phyreg")
acc("W", 2, 0x13fe, 0x00f1, "mod_phyreg")
acc("W", 2, 0x13d8, 0x0829, "mod_radioreg")
acc("R", 2, 0x13da, 0x0010, "mod_radioreg")
acc("W", 2, 0x13da, 0x0000, "mod_radioreg")
for reg, val in ((0x0d, 0x20), (0x0e, 0x5), (0x10, 0x1111), (0x0f, 0x2222), (0x10, 0x3333), (0x0f, 0x4444)):
    acc("W", 4, 0x13fc, val << 16 | reg, "write_table")
acc("W", 4, 0x101408, 1, "core_flags")
acc("W", 4, 0x1160, 0x03000000, "download")
for i in range(8):
    acc("W", 4, 0x1164, i, "download")
for i in range(6):
    acc("W", 4, 0x6100 + 4 * i, i, "download")
acc("R", 4, 0x6200, 7, "read_dma")
acc("R", 4, 0x1688, 9, "read_dma")

OPS = """MARK 'up'
OBJ.WR addr=0x0062 val=0x1234 sel=0x10000 fn=write_shm
PHY.RD addr=0x0400 val=0x00f0 fn=mod_phyreg
PHY.WR addr=0x0400 val=0x00f1 fn=mod_phyreg
RAD.RD addr=0x0829 val=0x0010 fn=mod_radioreg
RAD.WR addr=0x0829 val=0x0000 fn=mod_radioreg
PHY.WR addr=0x000d val=0x0020 fn=write_table
PHY.WR addr=0x000e val=0x0005 fn=write_table
PHY.WR addr=0x0010 val=0x1111 fn=write_table
PHY.WR addr=0x000f val=0x2222 fn=write_table
PHY.WR addr=0x0010 val=0x3333 fn=write_table
PHY.WR addr=0x000f val=0x4444 fn=write_table
WRAP.WR core=0x812 base=0x101000 off=0x0408 val=0x00000001 reg=ioctrl fn=core_flags
OBJ.BULKW addr=0x0000 len=8 width=32 sel=0x0 fn=download
CORE.BULKW core=0x844 off=0x0006100 len=6 width=32 fn=download
CORE.RD core=0x844 off=0x0006200 val=0x00000007 fn=read_dma
REG.RD off=0x0688 val=0x00000009 reg=ifs_test fn=read_dma""".split("\n")
FOLDED = ["PHY.MOD addr=0x0400 val=0x0001 mask=0x0001 fn=mod_phyreg",
          "RAD.MOD addr=0x0829 val=0x0000 mask=0x0010 fn=mod_radioreg",
          "TBL.WR id=0x0020 off=0x0005 len=2 fn=write_table"]


def main():
    env = dict(os.environ, PYTHONPATH=SRC)
    with tempfile.TemporaryDirectory() as d:
        def run(*cmd):
            return subprocess.run([sys.executable, *cmd], cwd=d, env=env, text=True, check=True,
                                  stdout=subprocess.PIPE).stdout

        def check(name, got, want):
            if got != want:
                sys.exit(f"{name}: expected\n  " + "\n  ".join(want) + "\ngot\n  " + "\n  ".join(got))
            print(f"{name}: {len(want)} lines as expected")

        with open(os.path.join(d, "trace.bin"), "wb") as f:
            f.write(b"".join(recs))
        with open(os.path.join(d, "sites.tsv"), "w") as f:
            f.write("id\tmodule\toffset\twhere\tkind\twidth\tinsn\tword\tsource\n")
            for i, name in enumerate(FUNCS):
                f.write(f"{i:#010x}\twl.ko\t0x0\t{name}+0x10\tR\t4\t-\t0x0\tbarrier\n")
        with open(os.path.join(d, "regs.tsv"), "w") as f:
            f.write("group\tindex\tname\trev139\nlt40\t0\tifs_test\t0x0688\n")

        text = run(os.path.join(HERE, "wlmmio_decode.py"), "trace.bin", "--sites", "sites.tsv",
                   "--window", f"wl0={WL0:#x}:0x8000000").splitlines()
        check("wlmmio_decode", [str(len(text)), text[-1].split(" ", 2)[2]],
              [str(len(recs)), "cpu1 R32 0x90001688 =0x00000009 wl0+0x1688 read_dma+0x10"])
        cmd = ["-m", "b43trace", "wlmmio2ops", "trace.bin", "--sites", "sites.tsv",
               "--regs", "regs.tsv", "--radio"]
        out = run(*cmd, hex(WL0))
        lines = [line.split(None, 3)[3] for line in out.splitlines()]
        check("wlmmio2ops", lines[lines.index("MARK 'up'"):], OPS)
        other = run(*cmd, hex(WL1)).splitlines()
        check("wlmmio2ops, the other radio", [other[-1].split(None, 3)[3]],
              ["MAC.MCTRL val=0x00000001 fn=read_dma"])
        with open(os.path.join(d, "ops.txt"), "w") as f:
            f.write(out)
        folded = [line.split(None, 3)[3] for line in
                  run("-m", "b43trace", "ops-fold", "fold", "ops.txt").splitlines()]
        check("ops-fold", [line for line in folded if ".MOD" in line or line.startswith("TBL")], FOLDED)


if __name__ == "__main__":
    main()
