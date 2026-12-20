#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Decode a wlmmio capture (/sys/kernel/debug/wlmmio/trace).

    wlmmio_decode.py CAPTURE.bin --sites wl-sites.tsv --sites hnd-sites.tsv
                     [--window wl0=0x90000000:0x8000000 ...] [--trap out.bin]

Prints one line per record:

    <ts_ns> #<seq> cpu<N> R32 0x90001160 =0x00010006 wl0+0x1160 wlc_bmac_read_shm+0x44

Records are 32 bytes, little-endian: u64 ts_ns, u32 seq, u32 addr, u32 val,
u16 aux, u8 op, u8 cpu, u32 pc, u32 id (struct wlmmio_rec of wlmmio.c). The
site id gives the calling function through the site tables wlmmio_patch.py
wrote for the modules of the run. --window names the offset of an address
in a radio's window.

--trap writes the accesses and marks as wl_mmio_trap records (28 bytes,
big-endian: ts_ns, seq, addr, val, aux, op, cpu, pad; aux = width | 0x200
device offset | 0x400 physical address), which `b43trace decode-wl-mmio`
reads. MAP, UNMAP and PCICFG.WR have no wl_mmio_trap record and are left out
of it, and so are the accesses outside every mapping (log_ram=1).
"""
import argparse
import struct
import sys

REC = struct.Struct("<QIIIHBBII")
TRAP = struct.Struct(">QIIIIBBH")
OP_RD, OP_WR, OP_MARK, OP_MAP, OP_UNMAP, OP_PCICFG, OP_DROP = 60, 61, 62, 70, 71, 72, 255
AUX_WIDTH, AUX_DEV, AUX_PHYS, AUX_RAM = 0xFF, 0x200, 0x400, 0x800


def load_sites(paths):
    sites = {}
    for p in paths:
        with open(p) as f:
            next(f)
            for line in f:
                c = line.rstrip("\n").split("\t")
                sites[int(c[0], 16)] = c[3] + (" (fw-copy)" if c[8] == "fw-copy" else "")
    return sites


def parse_window(spec):
    name, rng = spec.split("=")
    base, size = rng.split(":")
    return name, int(base, 0), int(size, 0)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture")
    ap.add_argument("--sites", action="append", default=[], help="a site table of wlmmio_patch.py")
    ap.add_argument("--window", action="append", default=[], type=parse_window,
                    help="NAME=BASE:SIZE, a physical window to show offsets in")
    ap.add_argument("--trap", help="also write a wl_mmio_trap stream here")
    a = ap.parse_args()
    sites = load_sites(a.sites)

    def window(addr):
        for name, base, size in a.window:
            if base <= addr < base + size:
                return f" {name}+{addr - base:#x}"
        return ""

    data = open(a.capture, "rb").read()
    trap = open(a.trap, "wb") if a.trap else None
    out = sys.stdout
    if len(data) % REC.size:
        print(f"{len(data) % REC.size} trailing bytes ignored", file=sys.stderr)
    for i in range(0, len(data) - REC.size + 1, REC.size):
        ts, seq, addr, val, aux, op, cpu, pc, sid = REC.unpack_from(data, i)
        if op == OP_MARK:
            raw = struct.pack("<3I", addr, val, sid)
            label = raw.split(b"\0")[0].decode("ascii", "replace")
            out.write(f"{ts} #{seq} MARK {label}\n")
            if trap:
                trap.write(TRAP.pack(ts, seq, *struct.unpack(">3I", raw), OP_MARK, 0, 0))
        elif op == OP_DROP:
            out.write(f"{ts} #{seq} DROP {val}\n")
            if trap:
                trap.write(TRAP.pack(ts, seq, 0, 0, val, OP_DROP, 0, 0))
        elif op == OP_PCICFG:
            out.write(f"{ts} #{seq} cpu{cpu} PCICFG.WR off={addr:#x} size={aux} val={val:#010x} "
                      f"caller_pc={pc:#010x}\n")
        elif op in (OP_MAP, OP_UNMAP):
            out.write(f"{ts} #{seq} cpu{cpu} {'MAP' if op == OP_MAP else 'UNMAP'} phys={addr:#010x} "
                      f"size={val:#x} va={sid:#010x}{window(addr)} caller_pc={pc:#010x}\n")
        elif op in (OP_RD, OP_WR):
            width = aux & AUX_WIDTH
            space = "va:" if aux & AUX_RAM else ""
            out.write(f"{ts} #{seq} cpu{cpu} {'R' if op == OP_RD else 'W'}{width * 8} {space}{addr:#010x} "
                      f"={val:#0{2 + 2 * width}x}{'' if space else window(addr)} "
                      f"{sites.get(sid, f'site{sid:#010x}')}\n")
            if trap and not space:
                trap.write(TRAP.pack(ts, seq, addr, val, width | AUX_DEV | AUX_PHYS, op, cpu, 0))
        else:
            out.write(f"{ts} #{seq} op{op}\n")
    if trap:
        trap.close()


if __name__ == "__main__":
    main()
