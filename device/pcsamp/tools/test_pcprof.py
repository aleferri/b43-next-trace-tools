#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Check pcprof.py on samples made here: two CPUs, all contexts, a gap."""
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
KALLSYMS = """c0100000 T _stext
c0200000 T copy_page
c0300000 t cpu_idle
bf000000 t rx_poll\t[wlan]
bf000100 t $a\t[wlan]
bf001000 t tx_done\t[wlan]
"""
S = lambda pc, lr, pid, cpu, ctx: struct.pack("<IIHBB", pc, lr, pid, cpu, ctx | 0x80)
SAMPLES = (S(0xc0300010, 0, 0, 0, 0) * 5            # idle
           + S(0xbf000104, 0, 0, 0, 1) * 3          # softirq over the idle task
           + S(0xc0200008, 0xbf001010, 0, 0, 1) * 2
           + bytes(12 * 4)                          # the unused end of cpu0's buffer
           + S(0x00010000, 0, 77, 1, 2) * 10)
EXPECT = ["cpu0 busy  50 %  softirq 50", "cpu1 busy 100 %  user 100",
          "busy in all: 150 % of one CPU", "user 100.0  wlan 30.0  vmlinux 20.0",
          " 30.0%   20.0%  rx_poll [wlan]", " 20.0%   13.3%  copy_page  <- tx_done 100%",
          "100.0%   66.7%  user: iperf3 [user]"]

with tempfile.TemporaryDirectory() as d:
    for name, data in (("samples", SAMPLES), ("kallsyms", KALLSYMS.encode()), ("ps", b"77 iperf3\n")):
        with open(os.path.join(d, name), "wb") as f:
            f.write(data)
    out = subprocess.run([sys.executable, os.path.join(HERE, "pcprof.py"), "samples", "kallsyms",
                          "--ps", "ps"], cwd=d, capture_output=True, text=True, check=True).stdout
missing = [e for e in EXPECT if e not in out]
if missing:
    sys.exit(f"{out}\nmissing: {missing}")
print(f"pcprof: {len(EXPECT)} lines as expected")
