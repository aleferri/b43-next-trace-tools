#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Turn the samples of pcsamp.ko into a profile by CPU, module and function.

    pcprof.py samples kallsyms [--ps ps.txt] [--top N]

samples is /sys/kernel/debug/pcsamp/samples and kallsyms the router's
/proc/kallsyms, read as root in the same boot. ps.txt has a line `<pid> <name>`
per process and names the tasks.

A share is of one CPU: 100 % is one CPU busy for the whole run. The idle task
outside softirqs is idle. Functions that everything calls (copies, checksums,
cache maintenance, unlocks) also show who called them, from LR.
"""
import argparse
import bisect
import collections
import re
import struct

SAMPLE = struct.Struct("<IIHBB")    # pc lr pid cpu ctx, struct pcsamp
USED = 0x80
TASK, SOFTIRQ, USER = 0, 1, 2
CTX = {TASK: "task", SOFTIRQ: "softirq", USER: "user", 3: "?"}
SPLIT = re.compile(r"copy|memset|memzero|mmiocpy|mmioset|csum|dma_inv|dma_clean|dma_flush"
                   r"|cache_|_raw_|spin_|local_irq|__softirqentry|div64|kfree|kmalloc|kmem_cache")


class Symbols:
    def __init__(self, path):
        syms = []
        with open(path, errors="replace") as f:
            for line in f:
                p = line.split()
                if len(p) >= 3 and p[1] in "tTwW" and not p[2].startswith("$"):
                    syms.append((int(p[0], 16), p[2], p[3].strip("[]") if len(p) > 3 else "vmlinux"))
        syms.sort()
        if not syms or not syms[-1][0]:
            raise SystemExit(f"{path}: no addresses, read it as root with kptr_restrict at 0 or 1")
        self.syms, self.addrs = syms, [s[0] for s in syms]

    def at(self, addr):
        """(function, module)"""
        i = bisect.bisect_right(self.addrs, addr) - 1
        if i < 0 or addr - self.addrs[i] > 0x10000:
            return f"0x{addr:08x}", "?"
        return self.syms[i][1:]


def load_ps(path):
    names = {}
    with open(path, errors="replace") as f:
        for line in f:
            pid, _, name = line.strip().partition(" ")
            if pid.isdigit():
                names[int(pid) & 0xffff] = name.strip()[:24]
    return names


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("samples")
    ap.add_argument("kallsyms")
    ap.add_argument("--ps", help="names of the processes")
    ap.add_argument("--top", type=int, default=40, help="functions to list (default 40)")
    args = ap.parse_args()
    symbols = Symbols(args.kallsyms)
    names = load_ps(args.ps) if args.ps else {}

    count = collections.Counter
    cpus, callers = collections.defaultdict(count), collections.defaultdict(count)
    functions, modules, tasks = count(), count(), count()
    with open(args.samples, "rb") as f:
        raw = f.read()
    for pc, lr, pid, cpu, ctx in SAMPLE.iter_unpack(raw[:len(raw) // SAMPLE.size * SAMPLE.size]):
        if not ctx & USED:
            continue
        ctx &= ~USED
        if ctx == TASK and pid == 0:
            cpus[cpu]["idle"] += 1
            continue
        cpus[cpu][CTX[ctx]] += 1
        task = names.get(pid, f"pid {pid}")
        if ctx == USER:
            func, mod = f"user: {task}", "user"
        else:
            func, mod = symbols.at(pc)
            if SPLIT.search(func):
                callers[func, mod][symbols.at(lr)[0]] += 1
        functions[func, mod] += 1
        modules[mod] += 1
        tasks["softirq" if ctx == SOFTIRQ else task] += 1

    if not cpus:
        raise SystemExit(f"{args.samples}: no samples")
    one = sum(sum(c.values()) for c in cpus.values()) / len(cpus)
    busy = sum(functions.values())
    for cpu, c in sorted(cpus.items()):
        total = sum(c.values())
        print(f"cpu{cpu} busy {100 * (1 - c['idle'] / total):3.0f} %  "
              + "  ".join(f"{k} {100 * c[k] / total:.0f}" for k in ("softirq", "task", "user") if c[k]))
    print(f"busy in all: {100 * busy / one:.0f} % of one CPU\n")
    for title, table in (("by module", modules), ("by task", tasks)):
        print(f"{title + ':':<12}" + "  ".join(f"{k} {100 * n / one:.1f}" for k, n in table.most_common(8)))
    print(f"\n{'share':>6} {'of busy':>7}  function")
    for (func, mod), n in functions.most_common(args.top):
        who = ", ".join(f"{k} {100 * x / n:.0f}%" for k, x in callers[func, mod].most_common(3))
        print(f"{100 * n / one:5.1f}% {100 * n / busy:6.1f}%  {func}"
              + ("" if mod == "vmlinux" else f" [{mod}]") + (f"  <- {who}" if who else ""))


if __name__ == "__main__":
    main()
