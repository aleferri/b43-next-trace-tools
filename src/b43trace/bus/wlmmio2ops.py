# SPDX-License-Identifier: GPL-2.0
"""Decode a capture of device/wl-mmio-patch/ into the op classes of mmio2ops.

    b43trace wlmmio2ops trace.bin --radio 0x90000000 --sites wl-sites.tsv
                        --sites hnd-sites.tsv [--regs regs.tsv --rev 139]
                        [-o ops.txt]

On the BCA SoCs a radio is one flat window of the physical address space, and
every core of its backplane has a fixed place in it. --radio is the window's
address, the MAP records of the capture show it; a capture of two radios is
decoded once per radio. Where the cores are comes from the EROM that the
driver reads at attach. A capture that starts later has no EROM: give the one
of the attach with --attach, or the D11 core's offset with --d11.

Lines are mmio2ops', numbered with the sequence number of the record, plus
the function that made the access:

    12.000004 #7        cpu1 PHY.WR addr=0x0400 val=0x1234 fn=some_function

fn= comes from the site tables that wlmmio_patch.py wrote; one with a `?` is a
guess, the symbol before code that has none. The D11 core is PHY.*, RAD.*,
OBJ.*, MAC.* and REG.*, chipcommon is CC.*, a wrapper is WRAP.* with the core
it belongs to. Any other core is CORE.* with its id, and off= is then the
offset in the radio's window; a run of 32-bit writes to consecutive addresses
there is one CORE.BULKW. `b43trace ops-fold fold` rebuilds MOD and TBL from
this output.

--regs names the D11 registers. It is a table with tabs: a first line with the
columns name and rev139 (or whichever revision), then a line for each register,
the offset in hex.
"""
import argparse
import bisect
import collections
import struct
import sys

from b43trace.bus import mmio2ops
from b43trace.bus.mmio2ops import CC_NAMES, CORE_CC, CORE_D11, WRAP_NAMES, hexw, rw

REC = struct.Struct("<QIIIHBBII")   # ts_ns seq addr val aux op cpu pc id
RD, WR, MARK, MAP, UNMAP, PCICFG, DROP = 60, 61, 62, 70, 71, 72, 255
AUX_WIDTH, AUX_RAM = 0xff, 0x800
WINDOW = 0x8000000
D11_SIZE = 0x2000
PMU_CORE = 0x827

Region = collections.namedtuple("Region", "start core kind")


def records(path):
    with open(path, "rb") as f:
        while True:
            chunk = f.read(REC.size * 65536)
            if len(chunk) % REC.size:
                print(f"{path}: {len(chunk) % REC.size} trailing bytes ignored",
                      file=sys.stderr)
                chunk = chunk[:len(chunk) // REC.size * REC.size]
            if not chunk:
                return
            yield from REC.iter_unpack(chunk)


def load_sites(paths):
    """{site id: function} of the site tables of wlmmio_patch.py."""
    sites = {}
    for path in paths:
        with open(path) as f:
            next(f)
            for line in f:
                c = line.split("\t", 4)
                func, _, off = c[3].partition("+")
                sites[int(c[0], 16)] = func + ("?" if off.endswith("?") else "")
    return sites


def load_regs(path, rev):
    """{offset: name} of the column of REV in a table of registers."""
    names = {}
    with open(path) as f:
        head = next(f).rstrip("\n").split("\t")
        if f"rev{rev}" not in head:
            sys.exit(f"{path}: no column rev{rev}")
        col, name = head.index(f"rev{rev}"), head.index("name")
        for line in f:
            c = line.rstrip("\n").split("\t")
            if c[name] and c[col] not in ("", "-"):
                names.setdefault(int(c[col], 16), c[name])
    return names


def read_erom(path, radio, size=WINDOW):
    """The cores of the radio, from the EROM as the driver read it. Its
    addresses are the first radio's in every radio's EROM, so only the offset
    in the window counts."""
    base, words = None, {}
    for _, _, addr, val, aux, op, *_ in records(path):
        if op != RD or aux & AUX_RAM or not radio <= addr < radio + size:
            continue
        off = addr - radio
        if off == mmio2ops.CC_EROMPTR and base is None:
            base = val & (size - 1) & ~0xfff
        elif base is not None and base <= off < base + 0x1000:
            words.setdefault(off - base, val)
    if not words:
        return []
    missing = [o for o in range(0, max(words), 4) if o not in words]
    if missing:
        print(f"{path}: EROM not read whole, first gap at {missing[0]:#x}",
              file=sys.stderr)
        words = {o: v for o, v in words.items() if o < missing[0]}
    return mmio2ops.erom_cores([words[o] for o in sorted(words)])


def layout(cores, d11=0x1000, size=WINDOW):
    """The regions of the window, by start: each reaches up to the next."""
    regions = {0: Region(0, CORE_CC, "slave"), d11: Region(d11, CORE_D11, "slave")}
    if cores:
        regions = {}
    # The bridges' own descriptors repeat addresses of the cores behind them.
    for c in cores:
        for addr, kind in c["addr"]:
            off = addr & (size - 1)
            if kind != "bridge":
                regions.setdefault(off, Region(off, c["id"], kind))
    return [regions[k] for k in sorted(regions)]


class Decoder(mmio2ops.Decoder):
    """mmio2ops' decoder with every core at a known place."""

    def __init__(self, regions, regs=None, bulk_min=2):
        super().__init__(bulk_min=bulk_min)
        self.exact = True
        self.regions = regions
        self.starts = [r.start for r in regions]
        self.regs = regs or {}
        self.d11_base = next((r.start for r in regions if r.core == CORE_D11), None)
        self.run = None

    def classify(self, op):
        off = op.off
        if self.d11_base is not None and 0 <= off - self.d11_base < D11_SIZE:
            for line in self.d11(op._replace(off=off - self.d11_base)):
                if self.regs and line.startswith("REG."):
                    name = self.regs.get(off - self.d11_base)
                    line += f" reg={name}" if name else ""
                yield line
            return
        i = bisect.bisect_right(self.starts, off) - 1
        region = self.regions[i] if i >= 0 else Region(0, None, "slave")
        rel = off - region.start
        if region.core == CORE_CC and region.kind == "slave" and rel < 0x1000:
            yield from self.cc(op, rel)
        elif region.kind != "slave" and rel < 0x1000:
            name = WRAP_NAMES.get(rel, "")
            yield (f"WRAP.{rw(op)} core=0x{region.core:03x} base=0x{region.start:06x} "
                   f"off=0x{rel:04x} val={hexw(op)}" + (f" reg={name}" if name else ""))
        else:
            # past a 4 KiB register block the owner is not known
            known = region.start >= 0x200000 or rel < 0x1000
            yield from self.core(op, region.core if known else None, rel)

    def core(self, op, core, rel):
        tag = f"core=0x{core:03x} " if core is not None else ""
        if op.kind == "W" and op.width == 4:
            if self.run and self.run["next"] == op.off:
                self.run["vals"].append(op.val)
                self.run["next"] += 4
                return
            self.run = {"tag": tag, "off": op.off, "next": op.off + 4, "vals": [op.val],
                        "core": core, "rel": rel}
            return
        yield self.core_line(rw(op), tag, op.off, hexw(op), core, rel)

    @staticmethod
    def core_line(kind, tag, off, val, core, rel):
        name = CC_NAMES.get(rel, "") if core == PMU_CORE and rel >= 0x600 else ""
        return f"CORE.{kind} {tag}off=0x{off:07x} val={val}" + (f" reg={name}" if name else "")

    def flush_run(self):
        r, self.run = self.run, None
        if not r:
            return
        if len(r["vals"]) >= max(self.bulk_min, 4):
            yield f"CORE.BULKW {r['tag']}off=0x{r['off']:07x} len={len(r['vals'])} width=32"
            return
        for i, v in enumerate(r["vals"]):
            yield self.core_line("WR", r["tag"], r["off"] + 4 * i, f"0x{v:08x}",
                                 r["core"], r["rel"] + 4 * i)

    def continues(self, op):
        """Whether the access goes on with the run held back."""
        if self.run:
            return op.kind == "W" and op.width == 4 and op.off == self.run["next"]
        return (op.off - self.d11_base == mmio2ops.OBJDATA and op.width == 4
                and self.bulk["cls"] == "OBJ." + rw(op))

    def flush(self):
        yield from self.flush_bulk()
        yield from self.flush_run()


def decode(recs, dec, radio, sites, size=WINDOW):
    """(seconds, seq, cpu, line) of the ops of one radio. A run of accesses is
    one line, at the place of its first and of one function."""
    begin = None

    def flush():
        ts, seq, cpu, fn = begin
        for line in dec.flush():
            yield ts, seq, cpu, f"{line} fn={fn}"

    for ts, seq, addr, val, aux, op, cpu, _, sid in recs:
        ts /= 1e9
        if op in (RD, WR):
            if aux & AUX_RAM or not radio <= addr < radio + size:
                continue
            fn = sites.get(sid, f"site{sid:#010x}")
            acc = mmio2ops.Op(ts, "R" if op == RD else "W", aux & AUX_WIDTH, addr - radio, val)
            if (dec.run or dec.bulk) and not (fn == begin[3] and dec.continues(acc)):
                yield from flush()
            held = dec.run or dec.bulk
            for line in dec.classify(acc):
                yield ts, seq, cpu, f"{line} fn={fn}"
            if not held:
                begin = (ts, seq, cpu, fn)
            continue
        if op not in (MARK, DROP, PCICFG):
            continue
        if dec.run or dec.bulk:
            yield from flush()
        if op == MARK:
            label = struct.pack("<3I", addr, val, sid).split(b"\0")[0]
            yield ts, seq, cpu, f"MARK '{label.decode('ascii', 'replace')}'"
        elif op == DROP:
            yield ts, seq, cpu, f"MARK 'dropped: {val}'"
        else:
            yield ts, seq, cpu, f"PCICFG.WR off=0x{addr:02x} val=0x{val:08x}"
    if dec.run or dec.bulk:
        yield from flush()


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    num = lambda s: int(s, 0)
    ap.add_argument("trace")
    ap.add_argument("--radio", type=num, required=True,
                    help="physical address of the radio's window")
    ap.add_argument("--size", type=num, default=WINDOW, help="its size (default 128 MiB)")
    ap.add_argument("--sites", action="append", default=[], help="a site table of wlmmio_patch.py")
    ap.add_argument("--attach", metavar="CAPTURE", help="take the EROM from this capture")
    ap.add_argument("--d11", type=num, default=0x1000,
                    help="offset of the D11 core when there is no EROM (default 0x1000)")
    ap.add_argument("--regs", help="a table of D11 register names, see above")
    ap.add_argument("--rev", type=int, help="the D11 core's revision, for --regs "
                    "(default: from the EROM)")
    ap.add_argument("--erom", action="store_true", help="print the radio's cores and exit")
    ap.add_argument("--no-bulk", action="store_true", help="one line per access, no runs")
    ap.add_argument("-o", "--out", help="decoded ops (default: stdout)")
    args = ap.parse_args()

    cores = read_erom(args.attach or args.trace, args.radio, args.size)
    if args.erom:
        for c in cores:
            name = mmio2ops.CORE_NAMES.get(c["id"], "?")
            where = ", ".join(f"{a:#x}/{k}" for a, k in c["addr"])
            print(f"core 0x{c['id']:03x} {name:<10} rev {c['rev']:<3} {where}")
        return
    if not cores:
        print("no EROM in the capture: only chipcommon and D11 are told apart", file=sys.stderr)
    regs = {}
    if args.regs:
        rev = args.rev or next((c["rev"] for c in cores if c["id"] == CORE_D11), None)
        if rev is None:
            ap.error("--regs needs --rev, there is no EROM")
        regs = load_regs(args.regs, rev)
    dec = Decoder(layout(cores, args.d11, args.size), regs,
                  bulk_min=1 << 30 if args.no_bulk else 2)
    out = open(args.out, "w") if args.out else sys.stdout
    for ts, seq, cpu, line in decode(records(args.trace), dec, args.radio, load_sites(args.sites),
                                     args.size):
        out.write(f"{ts:15.6f} #{seq:<8} cpu{cpu} {line}\n")


if __name__ == "__main__":
    try:
        main()
    except (BrokenPipeError, KeyboardInterrupt):
        pass
