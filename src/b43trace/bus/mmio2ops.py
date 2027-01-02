"""Decode a bus-level capture of a PCIe BCMA wireless chip into op classes.

Eight capture formats, the same device traffic:

    mmiotrace     the Linux kernel's mmiotrace text, taken on an x86 host
                  (router-data/archer-t5e), including timestamped MARK lines;
    wl-mmio-trap  the binary records of device/wl-mmio-trap/, taken on a MIPS
                  big-endian router (router-data/vd625-agcombo/*.bin), or
                  on ARM by a trap that flags its device offsets;
    wl-mmio-trap-arm
                  the same records from the ARM trap before it flagged its
                  device offsets (router-data/r7000/mmio-*.zip);
    bpftrace      `<ns> R32|W16|... <va> <val>` lines from kprobes on the
                  hybrid wl's osl_read*/osl_write* (router-data/macbookair6-1);
    ftrace        the kprobe events of the same accessors as the ftrace
                  buffer prints them, plus osl_pci_write_config
                  (router-data/macbookair6-1, the wl-firstload and wl-tx ones);
    wl-diag       the same accessors and config writes in the records of
                  device/wl-diag/x86_64/, loaded with bus=1;
    qemu-vfio     QEMU's vfio trace events of the chip passed through to a
                  guest: BAR0's accesses and the config writes;
    efw           the accesses the chip's own ARM makes, as efw-monitor-dbg
                  prints them: backplane addresses, so the core of each one
                  is known (d11 at --d11, chipcommon at the enumeration
                  base, any other as CORE.*). The ts column is the record's
                  seq, the trace has no time; a gap record is a MARK, and
                  so is an override record: the load before it gave the
                  firmware the value printed, not the one the chip read.

The trace is the raw MMIO traffic on BAR0 (16 KiB, PCIe gen2 layout):

    0x0000-0x0fff  sliding window (PCI config BAR0_WIN, not visible here)
    0x1000-0x1fff  wrapper (agent) of the core in the window
    0x2000-0x2fff  PCIe core, fixed alias
    0x3000-0x3fff  chipcommon, fixed alias (SROM at 0x3800)

The window moves through PCI config space, which mmiotrace does not record,
so the core behind the sliding window is inferred: unambiguous register
offsets (chipcommon OTP/SROM/PMU words, D11 PHY/radio/SHM ports, ...) set
the state, ambiguous ones inherit it. The ftrace, wl-diag and qemu-vfio
captures record the config writes: there the window is known, the cores come
from the EROM the driver reads, and an access to a core other than
chipcommon and D11 is CORE.*.
The other config writes are PCICFG.WR.

Output lines follow the vendor capture format read by tracelib.py:

    <ts> #<n> cpu0 CLASS key=val ...

with the bus vocabulary of test/integration (PHY.WR/RD, RAD.WR/RD, OBJ.WR/RD
with sel=, MAC.MCTRL, MAC.MCMD, REG.WR/RD off=) plus CC.*, SROM.RD, WRAP.*,
PCIE.*, EROM.RD, CORE.* and PCICFG.WR for the parts the vendor tracer never
saw. A PHY data access with no register select of its own is PHY.RDW or
PHY.WRW, without an address, as the vendor tracer prints wl's wide reads.
"""
import argparse
import collections
import datetime
import re
import shutil
import struct
import sys
import tempfile
from contextlib import ExitStack

BAR0 = 0xfe400000
BAR0_SIZE = 0x4000

# D11 registers
MACCTL = 0x120
MACCMD = 0x124
OBJADDR = 0x160
OBJDATA = 0x164
OBJDATA_HI = 0x166
RADIO_CTL = 0x3d8
RADIO_DATA = 0x3da
# The radio registers of D11 cores before rev 24 (the BCM4312's 15)
RADIO_CTL_OLD = 0x3f6
RADIO_DATA_OLD = 0x3fa
PHY_VER = 0x3e0
PHY_CTL = 0x3fc
PHY_DATA = 0x3fe

SHM_SEL = 1

# PCI config space of the BCMA host bridge
PCI_BAR0_WIN = 0x80
PCI_BAR0_WRAP = (0x70, 0xac)    # wrapper window: PCIe gen2, gen1

SI_ENUM_BASE = 0x18000000       # chipcommon
CORE_CC = 0x800
CORE_D11 = 0x812
CC_EROMPTR = 0xfc

# chipcommon registers whose offset no D11 core uses: one of these in the
# sliding window means the window is on the chipcommon. The OTP block
# (0x10-0x1c, 0xf4) is left out because 0x18 is also the D11 gptimer; an
# otpprog write is recognised by its start bit instead.
CC_ONLY = {
    0x2c: "chipstatus", 0x4c: "otplayoutext", 0x58: "bcastaddr",
    0x5c: "bcastdata", 0xf0: "clkdiv2", 0xf8: "fabid", 0xfc: "eromptr",
    0x190: "sromcontrol", 0x194: "sromaddress", 0x198: "sromdata",
}
CC_NAMES = dict(CC_ONLY)
CC_NAMES.update({
    0x00: "chipid", 0x04: "capabilities", 0x08: "corecontrol", 0x0c: "bist",
    0x40: "flashcontrol", 0x44: "flashaddress", 0x48: "flashdata",
    0x10: "otpstatus", 0x14: "otpcontrol", 0x18: "otpprog", 0x1c: "otplayout",
    0xf4: "otpcontrol1",
    0x20: "intstatus", 0x24: "intmask", 0x28: "chipcontrol",
    0x64: "gpioout", 0x68: "gpioouten", 0x6c: "gpiocontrol", 0x70: "gpiointpol",
    0x74: "gpiointmask", 0x88: "gpiotimerval", 0x8c: "gpiotimeroutmask",
    0x1e0: "clk_ctl_st",
    0x600: "pmucontrol", 0x604: "pmucapabilities", 0x608: "pmustatus",
    0x60c: "res_state", 0x610: "res_pending", 0x614: "pmutimer",
    0x618: "min_res_mask", 0x61c: "max_res_mask", 0x620: "res_table_sel",
    0x624: "res_dep_mask", 0x628: "res_updn_timer", 0x62c: "res_timer",
    0x630: "clkstretch", 0x634: "pmuwatchdog", 0x638: "gpiosel",
    0x63c: "gpioenable", 0x650: "chipcontrol_addr", 0x654: "chipcontrol_data",
    0x658: "regcontrol_addr", 0x65c: "regcontrol_data", 0x660: "pllcontrol_addr",
    0x664: "pllcontrol_data",
})
WRAP_NAMES = {
    0x160: "oobseloutd30", 0x164: "oobseloutd74", 0x408: "ioctrl",
    0x500: "iostatus", 0x800: "resetctrl", 0x804: "resetstatus",
}

Op = collections.namedtuple("Op", "ts kind width off val")


def _mmio_records(capture):
    minimum = {"PCIDEV": 5, "MAP": 4, "UNMAP": 3, "R": 6, "W": 6}
    for number, line in enumerate(capture, 1):
        fields = line.split()
        if not fields:
            continue
        if len(fields) < minimum.get(fields[0], 0):
            raise ValueError(f"truncated {fields[0]} on line {number}")
        yield fields, line


def _mapped_bar0(capture):
    """Match a Broadcom PCI BAR0 to a MAP, even when BAR2 came first."""
    bars, maps, used = set(), set(), set()
    active = {}
    for f, _ in _mmio_records(capture):
        if f[0] == "PCIDEV" and f[2].lower().startswith("14e4"):
            bar = int(f[4], 16)
            if bar and not bar & 1:  # memory BAR, low four bits are flags
                bars.add(bar & ~0xf)
        elif f[0] == "MAP":
            active[f[2]] = int(f[3], 16)
            maps.add(active[f[2]])
        elif f[0] == "UNMAP":
            active.pop(f[2], None)
        elif f[0] in ("R", "W") and f[3] in active:
            used.add(active[f[3]])

    matches = bars & maps
    if len(matches) > 1:
        matches &= used
        if len(matches) != 1:
            raise ValueError("ambiguous Broadcom BAR0 mappings; specify --bar0")
    if matches:
        return next(iter(matches))
    if bars and maps:
        raise ValueError("no Broadcom BAR0 mapped; check PCIDEV or specify --bar0")
    if len(maps) > 1 and len(used) != 1:
        raise ValueError("ambiguous mappings without PCI metadata; specify --bar0")
    return next(iter(used or maps), None)


def parse_mmiotrace(path, bar0=None):
    """Track live map IDs for BAR0. Keep the archer-t5e fallback without MAPs."""
    with open(path) as capture, ExitStack() as stack:
        if bar0 is None:
            # Pipes cannot rewind for the second pass. Keep the raw trace
            # out of memory and leave explicit BAR selection single-pass.
            if not capture.seekable():
                replay = stack.enter_context(tempfile.TemporaryFile(mode="w+t"))
                shutil.copyfileobj(capture, replay)
                replay.seek(0)
                capture = replay
            bar0 = _mapped_bar0(capture)
            capture.seek(0)
        active = {}
        mapped = matched = False
        for f, line in _mmio_records(capture):
            if f[0] == "MARK":
                # Markers have no map id. Keep them even before the first MAP.
                parts = line.split(None, 2)
                if len(parts) >= 2 and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", parts[1]):
                    text = parts[2].rstrip("\n") if len(parts) == 3 else ""
                    yield Op(float(parts[1]), "M", 0, 0, text)
                continue
            if f[0] == "MAP":
                mapped = True
                active.pop(f[2], None)
                if int(f[3], 16) == bar0:
                    matched = True
                    active[f[2]] = int(f[5], 16) if len(f) >= 6 else None
            elif f[0] == "UNMAP":
                active.pop(f[2], None)
            elif f[0] in ("R", "W") and (f[3] in active or (not mapped and bar0 is None)):
                base = BAR0 if bar0 is None else bar0
                width, offset = int(f[1]), int(f[4], 16) - base
                length = active.get(f[3])
                if mapped and (offset < 0 or width <= 0 or
                               (length is not None and offset + width > length)):
                    raise ValueError(f"access at {f[4]} outside MAP {f[3]}")
                yield Op(float(f[2]), f[0], width, offset, int(f[5], 16))
        if bar0 is not None and not matched:
            raise ValueError("requested BAR0 has no matching MAP")


# struct wl_mmio_rec of device/wl-mmio-trap/wl_mmio_trap_main.c, packed, big-endian.
TRAP_REC = struct.Struct(">QIIIIBBH")      # ts_ns seq addr val aux op cpu pad
TRAP_RD, TRAP_WR, TRAP_MARK, TRAP_DROP = 60, 61, 62, 255
TRAP_AUX_WIDTH = 0xff
TRAP_AUX_DEV_OFFSET = 0x200


def trap_device_offset(off, width, aux, dev_offsets):
    """The register a sub-word access reaches on the device.

    The MIPS trap records the offset of wl's own load or store, the CPU side.
    On that big-endian host the 16-bit register accessors address the other
    half of the 32-bit word, r ^ 2, so the device sees offset ^ 2: taken
    literally, the capture writes PHY addresses to PHY_DATA and reads the
    data back from PHY_CONTROL. 32-bit accesses are not moved. The ARM trap
    records the device's offset and says so in aux; its captures from before
    that flag need `dev_offsets`."""
    if dev_offsets or aux & TRAP_AUX_DEV_OFFSET:
        return off
    return off ^ 2 if width == 2 else off


def parse_wl_mmio_trap_arm(path):
    """An ARM wl_mmio_trap capture recorded before the trap flagged its
    device offsets."""
    return parse_wl_mmio_trap(path, dev_offsets=True)


def trap_records(path):
    """(seconds, seq, addr, val, aux, op) of each record of a capture."""
    data = open(path, "rb").read()
    if len(data) % TRAP_REC.size:
        print(f"{path}: {len(data) % TRAP_REC.size} trailing bytes ignored",
              file=sys.stderr)
    for i in range(0, len(data) - TRAP_REC.size + 1, TRAP_REC.size):
        ts, seq, addr, val, aux, op, _, _ = TRAP_REC.unpack_from(data, i)
        yield ts / 1e9, seq, addr, val, aux, op


def trap_label(addr, val, aux):
    raw = b"".join(w.to_bytes(4, "big") for w in (addr, val, aux))
    return raw.split(b"\0")[0].decode("ascii", "replace")


def parse_wl_mmio_trap(path, dev_offsets=False):
    """Records of a wl_mmio_trap capture; marks come as kind 'M' with the
    label in `val`, drops are reported on stderr, as the queue loses them."""
    for t, seq, addr, val, aux, op in trap_records(path):
        if op in (TRAP_RD, TRAP_WR):
            width = aux & TRAP_AUX_WIDTH
            yield Op(t, "R" if op == TRAP_RD else "W", width,
                     trap_device_offset(addr, width, aux, dev_offsets), val)
        elif op == TRAP_MARK:
            yield Op(t, "M", 0, 0, trap_label(addr, val, aux))
        elif op == TRAP_DROP:
            print(f"{path}: {aux} records dropped before #{seq}", file=sys.stderr)


# wl_diag's own codes for what x86_64/wl_diag.c records beside the accesses
DIAG_DELAY, DIAG_MARK, DIAG_PCICFG_W = 15, 39, 67


def parse_wl_diag(path, keep_delay=False):
    """The bus side of a capture of device/wl-diag/x86_64/ taken with bus=1:
    its MMIO records are wl_mmio_trap's, its marks and osl_delay calls
    wl_diag's, its config writes kind 'C' as in ftrace. The calls of the
    accessors around them are skipped: decode-wl-diag prints them."""
    for t, seq, addr, val, aux, op in trap_records(path):
        if op in (TRAP_RD, TRAP_WR):
            width = aux & TRAP_AUX_WIDTH
            yield Op(t, "R" if op == TRAP_RD else "W", width,
                     trap_device_offset(addr, width, aux, False), val)
        elif op == DIAG_PCICFG_W:
            yield Op(t, "C", aux, addr, val)
        elif op == DIAG_DELAY and keep_delay:
            yield Op(t, "D", 0, 0, val)
        elif op == DIAG_MARK:
            yield Op(t, "M", 0, 0, trap_label(addr, val, aux))
        elif op == TRAP_DROP:
            print(f"{path}: {aux} records dropped before #{seq}", file=sys.stderr)


def parse_bpftrace(path, keep_delay=False):
    """Accesses of a bpftrace capture of osl_read*/osl_write*.

    The addresses are kernel virtual addresses of wl's BAR0 mapping; the base
    is the page of the lowest one, which is the sliding window at BAR0 + 0.
    The osl_delay lines are not bus traffic: they are skipped, or with
    keep_delay kept as Ops of kind 'D' with the microseconds in `val`. The
    script keys the open read by thread, so a read nested in an interrupt on
    the same thread loses its address and prints 0: those are dropped, and
    counted."""
    acc, lost = [], 0
    for line in open(path):
        f = line.split()
        if keep_delay and len(f) == 3 and f[1] == "DELAY":
            acc.append((int(f[0]), "D", 0, 0, int(f[2])))
        elif len(f) == 4 and f[1][0] in "RW" and f[1][1:] in ("8", "16", "32"):
            if int(f[2], 16) == 0:
                lost += 1
                continue
            acc.append((int(f[0]), f[1][0], int(f[1][1:]) // 8,
                        int(f[2], 16), int(f[3], 16)))
    if lost:
        print(f"{path}: {lost} reads without their address dropped", file=sys.stderr)
    base = min(a[3] for a in acc if a[1] != "D") & ~0xfff
    for ts, kind, width, addr, val in acc:
        yield Op(ts / 1e9, kind, width, addr if kind == "D" else addr - base, val)


FTRACE_LINE = re.compile(r"^\s*.+?-(?P<pid>\d+)\s+\[(?P<cpu>\d+)\]\s+\S+\s+(?P<ts>[\d.]+): "
                         r"(?P<ev>\w+): \([^)]*\)(?P<args>.*)$")


def parse_ftrace(path, keep_delay=False):
    """Accesses of an ftrace capture of osl_read*/osl_write* and of
    osl_pci_write_config, as the trace buffer prints the kprobe events.

    A read is two events of its task, the entry with the address (r32) and
    the return with the value (r32r), paired by task, and by CPU for the idle
    tasks, which all have pid 0. An interrupt can take the CPU between the
    two and read on its own, so each task keeps a stack of open reads; a read
    takes its place and time from its return. The base is found as in
    bpftrace. A
    config write is an Op of kind 'C' with the config offset in `off`. The
    osl_delay events are handled as in bpftrace."""
    acc, pending = [], collections.defaultdict(list)
    for line in open(path):
        m = FTRACE_LINE.match(line)
        if not m:
            continue
        ev = m["ev"]
        pid = m["pid"] if m["pid"] != "0" else "0/" + m["cpu"]
        args = dict(kv.split("=", 1) for kv in m["args"].split() if "=" in kv)
        ts = float(m["ts"])
        if ev == "cfgw":
            acc.append((ts, "C", int(args["size"]), int(args["off"], 16), int(args["val"], 16)))
        elif ev == "delay" and keep_delay:
            acc.append((ts, "D", 0, 0, int(args["us"])))
        elif ev in ("w8", "w16", "w32"):
            acc.append((ts, "W", int(ev[1:]) // 8, int(args["addr"], 16), int(args["val"], 16)))
        elif ev in ("r8", "r16", "r32"):
            pending[pid].append((ts, int(ev[1:]) // 8, int(args["addr"], 16)))
        elif ev in ("r8r", "r16r", "r32r"):
            if not pending[pid] or pending[pid][-1][1] != int(ev[1:-1]) // 8:
                print(f"{path}: {ev} of task {pid} at {ts} without its entry", file=sys.stderr)
                continue
            _, width, addr = pending[pid].pop()
            acc.append((ts, "R", width, addr, int(args["ret"], 16)))
    base = min(a[3] for a in acc if a[1] not in "CD") & ~0xfff
    for ts, kind, width, addr, val in acc:
        yield Op(ts, kind, width, addr if kind in "CD" else addr - base, val)


QEMU_VFIO_LINE = re.compile(
    r"^(?:\d+@(?P<ts>\d+\.\d+):|(?P<iso>\d{4}-\d\d-\d\dT[\d:.]+Z) )?"
    r"(?P<ev>vfio_region_read|vfio_region_write|vfio_pci_write_config)"
    r"\s+\((?P<args>[^)]*)\)(?: = 0x(?P<ret>[0-9a-f]+))?")


def parse_qemu_vfio(path):
    """Accesses of a device passed through to a QEMU guest, as QEMU's trace
    events vfio_region_read, vfio_region_write and vfio_pci_write_config
    log them with -device vfio-pci,x-no-mmap=on, which keeps every BAR0
    access in QEMU. The timestamps are there with -msg timestamp=on, as
    pid@seconds (QEMU 8) or in ISO 8601 (QEMU 10), and the lines without
    one take the last's. Region 0 is BAR0; its offsets are the device's. A
    config write is an Op of kind 'C', as in ftrace."""
    ts = 0.0
    for line in open(path):
        m = QEMU_VFIO_LINE.match(line)
        if not m:
            continue
        if m["ts"]:
            ts = float(m["ts"])
        elif m["iso"]:
            ts = datetime.datetime.strptime(m["iso"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(
                tzinfo=datetime.timezone.utc).timestamp()
        args = [a.strip() for a in m["args"].split(",")]
        if m["ev"] == "vfio_pci_write_config":
            off, val = int(args[1].lstrip("@"), 16), int(args[2], 16)
            yield Op(ts, "C", int(args[3].split("=")[1], 16), off, val)
            continue
        region, _, off = args[0].rpartition(":region")[2].partition("+")
        if region != "0":
            continue
        if m["ev"] == "vfio_region_write":
            yield Op(ts, "W", int(args[2]), int(off, 16), int(args[1], 16))
        else:
            yield Op(ts, "R", int(args[1]), int(off, 16), int(m["ret"], 16))


# seq pc state addr op value rt insn, as efw_monitor_dbg's format_rec()
EFW_LINE = re.compile(
    r"^([0-9a-f]{8}) [0-9a-f]{8} [TA] (d11\+([0-9a-f]+)|([0-9a-f]{8}))\s+"
    r"([RW?])([1248*?]) (\S+)")
EFW_GAP = re.compile(r"^# (gap|override): (.*)$")


def parse_efw(path, d11=0x18001000):
    """efw-monitor-dbg's records. The window is exact: a config write of
    BAR0_WIN, kind 'C', goes before every access to a core other than the
    one before it. An LDRD/STRD is its two words; an access whose value the
    tracer did not record (an LDM/STM, a register past r12) is a MARK."""
    base, seq = None, 0.0
    for line in open(path):
        m = EFW_GAP.match(line)
        if m:
            yield Op(seq, "M", 0, 0, m[1] + ": " + m[2])
            continue
        m = EFW_LINE.match(line)
        if not m:
            continue
        seq = float(int(m[1], 16))
        addr = d11 + int(m[3], 16) if m[3] else int(m[4], 16)
        kind, size, val = m[5], m[6], m[7]
        if kind == "?" or size in "*?" or "-" in val.split(",")[0]:
            yield Op(seq, "M", 0, 0, f"value not recorded: {kind}{size} 0x{addr:08x}")
            continue
        if addr & ~0xfff != base:
            base = addr & ~0xfff
            yield Op(seq, "C", 4, PCI_BAR0_WIN, base)
        if size == "8":
            words = val.split(",")
            for i, w in enumerate(words):
                if "-" not in w:
                    yield Op(seq, kind, 4, (addr & 0xfff) + 4 * i, int(w, 16))
            continue
        yield Op(seq, kind, int(size), addr & 0xfff, int(val, 16))


PARSERS = {"mmiotrace": parse_mmiotrace, "wl-mmio-trap": parse_wl_mmio_trap,
           "wl-mmio-trap-arm": parse_wl_mmio_trap_arm,
           "bpftrace": parse_bpftrace, "ftrace": parse_ftrace,
           "wl-diag": parse_wl_diag, "qemu-vfio": parse_qemu_vfio,
           "efw": parse_efw}


def guess_format(path):
    with open(path, "rb") as f:
        head = f.read(64)
    try:
        text = head.decode("ascii")
    except UnicodeDecodeError:
        return "wl-mmio-trap"
    if "vfio_" in text:
        return "qemu-vfio"
    if EFW_LINE.match(text.split("\n", 1)[0]):
        return "efw"
    # Both are ftrace buffers; mmiotrace names its own tracer.
    if text.startswith("# tracer:") and not text.startswith("# tracer: mmiotrace"):
        return "ftrace"
    return "mmiotrace"


class Decoder:
    """Turns bus accesses into ops; one instance per trace."""

    def __init__(self, bulk_min=2, mark_windows=False):
        self.mark_windows = mark_windows
        self.window = "CC"
        self.erom_next = None
        self.erom_words = {}
        # Set by the first config write: the window is known from then on.
        self.exact = False
        self.erom_base = None
        self.cores = {}
        self.win_core = None
        self.phy_addr = None
        # The PHY data accesses since the last register select: None right
        # after a select, else the kind ('R' or 'W') of the previous one.
        self.phy_last = None
        self.radio_addr = None
        self.objaddr = 0
        self.bulk_min = bulk_min
        self.bulk = None

    # -- window inference ---------------------------------------------------

    def is_d11(self, op):
        o, w = op.off, op.width
        if o in CC_ONLY:
            return False
        if 0x120 <= o < 0x1e0 or 0x200 <= o < 0x300 or 0x3d8 <= o < 0x400:
            return True
        if w == 2 and 0x400 <= o < 0x1000:
            return not (self.window == "CC" and op.kind == "R" and 0x800 <= o < 0xa00)
        if op.kind == "W" and 0x100 <= o < 0x120:
            return True
        return False

    def is_cc(self, op):
        o, w = op.off, op.width
        if o in CC_ONLY or (w == 4 and 0x600 <= o < 0x680):
            return True
        return o == 0x18 and op.kind == "W" and bool(op.val & 0x80000000)

    def track_window(self, op):
        if self.exact:
            return
        if self.window == "EROM":
            if op.off == self.erom_next or op.off == self.erom_next - 4:
                self.erom_next = op.off + 4
                return
            self.window = "CC"
        if self.is_d11(op):
            self.window = "D11"
        elif self.is_cc(op):
            self.window = "CC"

    def after(self, op):
        """The eromptr read is the last chipcommon access before the window
        moves onto the EROM."""
        if self.window != "CC" or op.off != CC_EROMPTR or op.kind != "R":
            return
        if self.exact:
            self.erom_base = op.val & ~0xfff
            return
        self.window = "EROM"
        self.erom_next = 0

    def move_window(self, op):
        """A write of the BAR0 window in PCI config space. The EROM is read
        through the window before any other core, so the cores it lists name
        every later position."""
        self.exact = True
        if op.off != PCI_BAR0_WIN:
            return
        if self.window == "EROM" and not self.cores:
            self.cores = {addr: c["id"] for c in erom_cores(
                [self.erom_words[k] for k in sorted(self.erom_words)])
                for addr, kind in c["addr"] if kind == "slave"}
        base = op.val & ~0xfff
        if base == self.erom_base:
            self.window = "EROM"
            return
        self.win_core = self.cores.get(base, CORE_CC if base == SI_ENUM_BASE else None)
        self.win_base = base
        self.window = {CORE_CC: "CC", CORE_D11: "D11"}.get(self.win_core, "CORE")

    # -- emission -----------------------------------------------------------

    def decode(self, ops):
        for op in ops:
            if op.kind == "M":
                yield from self.flush_timed_bulk()
                yield op.ts, f"MARK '{op.val}'"
                continue
            if op.kind == "D":
                yield from ((op.ts, o) for o in self.flush_bulk())
                yield op.ts, f"DELAY us={op.val}"
                continue
            if op.kind == "C":
                yield from ((op.ts, o) for o in self.flush_bulk())
                before = self.window
                self.move_window(op)
                if op.off not in (PCI_BAR0_WIN,) + PCI_BAR0_WRAP:
                    yield op.ts, f"PCICFG.WR off=0x{op.off:02x} val=0x{op.val:08x}"
                elif self.mark_windows and op.off == PCI_BAR0_WIN:
                    yield op.ts, f"WIN core={self.window} from={before} base=0x{op.val:08x}"
                continue
            before = self.window
            self.track_window(op)
            if self.mark_windows and self.window != before:
                yield from ((op.ts, o) for o in self.flush_bulk())
                yield op.ts, f"WIN core={self.window} from={before}"
            for out in self.classify(op):
                yield op.ts, out
            self.after(op)
        yield from self.flush_timed_bulk()

    def classify(self, op):
        o = op.off
        if o >= 0x3000:
            yield from self.flush_bulk()
            yield from self.cc(op, o - 0x3000)
        elif o >= 0x2000:
            yield from self.flush_bulk()
            yield f"PCIE.{rw(op)} off=0x{o - 0x2000:04x} val={hexw(op)}"
        elif o >= 0x1000:
            yield from self.flush_bulk()
            name = WRAP_NAMES.get(o - 0x1000, "")
            yield f"WRAP.{rw(op)} off=0x{o - 0x1000:04x} val={hexw(op)}" + (f" reg={name}" if name else "")
        elif self.window == "EROM":
            self.erom_words[o] = op.val
            yield f"EROM.RD off=0x{o:04x} val={hexw(op)}"
        elif self.window == "CORE":
            core = f"core=0x{self.win_core:03x}" if self.win_core is not None \
                else f"base=0x{self.win_base:08x}"
            yield f"CORE.{rw(op)} {core} off=0x{o:04x} val={hexw(op)}"
        elif self.window == "CC":
            yield from self.cc(op, o)
        else:
            yield from self.d11(op)

    def cc(self, op, o):
        if 0x800 <= o < 0xa00 and op.width == 2:
            yield f"SROM.RD word=0x{(o - 0x800) >> 1:03x} val={hexw(op)}"
            return
        name = CC_NAMES.get(o, "")
        yield f"CC.{rw(op)} off=0x{o:04x} val={hexw(op)}" + (f" reg={name}" if name else "")

    def d11(self, op):
        o, v, w = op.off, op.val, op.width
        if self.bulk and o not in (OBJDATA, OBJDATA_HI):
            yield from self.flush_bulk()
        # A read of an address register is the posted-write flush of the
        # write before it (the MIPS routers do one after every address
        # write); it is a bus operation of its own and stays in the output.
        if o in (PHY_CTL, RADIO_CTL, RADIO_CTL_OLD, OBJADDR) and op.kind == "R" and w != 4 \
                or o == OBJADDR and op.kind == "R":
            yield f"REG.RD off=0x{o:04x} val={hexw(op)}"
            return
        if o == PHY_CTL:
            if w == 4:
                self.phy_addr = v & 0xffff
                self.phy_last = "W"
                yield f"PHY.WR addr=0x{self.phy_addr:04x} val=0x{v >> 16:04x}"
            else:
                self.phy_addr = v
                self.phy_last = None
            return
        if o == PHY_DATA:
            # phy_reg_read/write select the register before every access,
            # and phy_reg_mod before its read, which its write follows. Any
            # other data access with no select of its own is wl's wide access
            # (phy_reg_read_wide and the stores of wlc_phy_write_table_ext),
            # the next word of a multi-word table cell, printed as the vendor
            # tracer prints it, without an address.
            kind = rw(op)[0]
            wide = not (self.phy_last is None or
                        self.phy_last == "R" and kind == "W")
            self.phy_last = kind
            if wide:
                yield f"PHY.{rw(op)}W val=0x{v & 0xffff:04x}"
            else:
                yield f"PHY.{rw(op)} addr=0x{self.phy_addr or 0:04x} val=0x{v & 0xffff:04x}"
            return
        if o in (RADIO_CTL, RADIO_CTL_OLD) and w == 2:
            self.radio_addr = v
            return
        if o in (RADIO_DATA, RADIO_DATA_OLD):
            yield f"RAD.{rw(op)} addr=0x{self.radio_addr or 0:04x} val=0x{v:04x}"
            return
        if o == OBJADDR:
            self.objaddr = v
            return
        if o in (OBJDATA, OBJDATA_HI):
            yield from self.obj(op)
            return
        if o == MACCTL and op.kind == "W":
            yield f"MAC.MCTRL val=0x{v:08x}"
            return
        if o == MACCMD and op.kind == "W":
            yield f"MAC.MCMD val=0x{v:08x}"
            return
        yield f"REG.{rw(op)} off=0x{o:04x} val={hexw(op)}"

    # -- shared memory --------------------------------------------------------

    def obj(self, op):
        sel = (self.objaddr >> 16) & 0xff
        autoinc = (self.objaddr >> 24) & 3
        idx = self.objaddr & 0xffff
        cls = "OBJ." + rw(op)
        if sel == SHM_SEL:
            addr = (idx << 2) + (2 if op.off == OBJDATA_HI else 0)
        else:
            addr = idx
        if op.width == 4 and autoinc:
            self.objaddr += 1
            yield from self.bulk_add(cls, sel, addr, (op.ts, op.val))
            return
        yield from self.flush_bulk()
        yield from self.obj_ops(cls, sel, addr, op.val, op.width)

    @staticmethod
    def obj_ops(cls, sel, addr, val, width):
        """One bus access as the ops the vendor logs: SHM is 16-bit words,
        so a 32-bit access there is two ops, low half first (little-endian
        host); the index-addressed spaces take the whole word."""
        tag = f"sel=0x{sel << 16:x}"
        if width == 2:
            yield f"{cls} addr=0x{addr:04x} val=0x{val:04x} {tag}"
        elif sel != SHM_SEL:
            yield f"{cls} addr=0x{addr:04x} val=0x{val:08x} {tag}"
        else:
            yield f"{cls} addr=0x{addr:04x} val=0x{val & 0xffff:04x} {tag}"
            yield f"{cls} addr=0x{addr + 2:04x} val=0x{val >> 16:04x} {tag}"

    def bulk_add(self, cls, sel, addr, val):
        step = 4 if sel == SHM_SEL else 1
        if self.bulk and (self.bulk["cls"], self.bulk["sel"]) == (cls, sel) \
                and self.bulk["next"] == addr:
            self.bulk["vals"].append(val)
            self.bulk["next"] = addr + step
            return
        yield from self.flush_bulk()
        self.bulk = {"cls": cls, "sel": sel, "addr": addr, "vals": [val],
                     "next": addr + step}

    def flush_bulk(self):
        for _, line in self.flush_timed_bulk():
            yield line

    def flush_timed_bulk(self):
        """Date collapsed runs at the last access, expanded words individually."""
        b, self.bulk = self.bulk, None
        if not b:
            return
        step = 4 if b["sel"] == SHM_SEL else 1
        if len(b["vals"]) >= self.bulk_min:
            yield b["vals"][-1][0], f"{b['cls'].replace('.', '.BULK')[:-1]} addr=0x{b['addr']:04x} len={len(b['vals'])} width=32 sel=0x{b['sel'] << 16:x}"
            return
        for i, (ts, v) in enumerate(b["vals"]):
            for line in self.obj_ops(b["cls"], b["sel"], b["addr"] + i * step, v, 4):
                yield ts, line


def hexw(op):
    return f"0x{op.val:0{2 * op.width}x}"


def rw(op):
    return "WR" if op.kind == "W" else "RD"


# BCMA_CORE_* of include/linux/bcma/bcma.h; the ARM ones (mfg 0x43b) by role.
CORE_NAMES = {0x800: "chipcommon", 0x812: "d11", 0x83c: "pcie2", 0x83e: "armcr4",
              0x81a: "usb20dev", 0x840: "gci", 0x820: "pcie", 0x827: "pmu",
              0x135: "default", 0x367: "oob-router", 0x366: "erom", 0x301: "axi2apb"}


def erom_cores(words):
    """Component and address descriptors of an EROM, as bcma scans them."""
    cores, i = [], 0
    while i < len(words):
        w = words[i]
        tag = w & 0xe
        if tag == 0xe:
            break
        if not w & 1:
            i += 1
            continue
        if (w & 0x6) == 4:
            kind = {0: "slave", 0x40: "bridge", 0x80: "swrap", 0xc0: "mwrap"}[w & 0xc0]
            addr = w & ~0xfff
            i += 1
            if w & 8:
                addr |= words[i] << 32
                i += 1
            if (w & 0x30) == 0x30:
                if words[i] & 8:
                    i += 1
                i += 1
            if cores:
                cores[-1]["addr"].append((addr, kind))
            continue
        if tag == 0:
            cib = words[i + 1]
            cores.append({"id": (w >> 8) & 0xfff, "mfg": w >> 20, "rev": cib >> 24,
                          "addr": []})
            i += 2
            continue
        i += 1
    return cores


def erom_report(ops, out):
    dec = Decoder()
    for _ in dec.decode(ops):
        pass
    words = dec.erom_words
    for c in erom_cores([words[k] for k in sorted(words)]):
        name = CORE_NAMES.get(c["id"], "?")
        addr = ", ".join(f"{a:#x}/{k}" for a, k in c["addr"])
        out.write(f"core 0x{c['id']:03x} {name:<10} rev {c['rev']:<3} mfg 0x{c['mfg']:03x}  {addr}\n")


SROM_RD = re.compile(r"SROM\.RD word=0x([0-9a-f]+) val=0x([0-9a-f]+)")


def write_srom(words, path):
    if not words:
        return 0
    n = max(words) + 1
    with open(path, "w") as f:
        for i in range(0, n, 8):
            row = "  ".join(f"0x{words.get(j, 0):04x}" for j in range(i, min(i + 8, n)))
            f.write(f"  srom[{i:03d}]:  {row}  \n")
    return n


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("trace")
    ap.add_argument("--format", choices=sorted(PARSERS),
                    help="capture format (default: binary is wl-mmio-trap, text is mmiotrace; "
                         "bpftrace and wl-diag must be named)")
    ap.add_argument("-o", "--out", help="decoded ops (default: stdout)")
    ap.add_argument("--srom", help="write the SROM words the driver read here")
    ap.add_argument("--erom", action="store_true",
                    help="print the cores enumerated from the EROM and exit")
    ap.add_argument("--no-bulk", action="store_true",
                    help="expand auto-increment runs into single OBJ ops")
    ap.add_argument("--mark-windows", action="store_true",
                    help="emit a WIN line where the sliding window is inferred to move")
    ap.add_argument("--bar0", type=lambda x: int(x, 0),
                    help="mmiotrace: select a mapped physical BAR0 address explicitly")
    ap.add_argument("--d11", type=lambda x: int(x, 0), default=0x18001000,
                    help="efw: the d11 core's base (default 0x18001000)")
    ap.add_argument("--keep-delay", action="store_true",
                    help="emit wl's osl_delay calls as DELAY us=N lines (bpftrace, ftrace and wl-diag only)")
    args = ap.parse_args()

    fmt = args.format or guess_format(args.trace)
    if args.bar0 is not None and fmt != "mmiotrace":
        ap.error("--bar0 requires mmiotrace")
    if args.keep_delay:
        if fmt not in ("bpftrace", "ftrace", "wl-diag"):
            ap.error(f"--keep-delay: {fmt} captures do not record osl_delay")
        ops = list(PARSERS[fmt](args.trace, keep_delay=True))
    elif fmt == "mmiotrace":
        try:
            ops = list(parse_mmiotrace(args.trace, args.bar0))
        except ValueError as exc:
            ap.error(str(exc))
    elif fmt == "efw":
        ops = list(parse_efw(args.trace, args.d11))
    else:
        ops = list(PARSERS[fmt](args.trace))
    if args.erom:
        erom_report(ops, sys.stdout)
        return
    dec = Decoder(bulk_min=1 << 30 if args.no_bulk else 2,
                  mark_windows=args.mark_windows)
    if fmt == "efw":
        dec.cores = {args.d11: CORE_D11, SI_ENUM_BASE: CORE_CC}
    out = open(args.out, "w") if args.out else sys.stdout
    n = 0
    srom = {}
    for ts, line in dec.decode(ops):
        n += 1
        out.write(f"{ts:15.6f} #{n:<8} cpu0 {line}\n")
        m = SROM_RD.match(line)
        if m:
            srom[int(m[1], 16)] = int(m[2], 16)
    if args.out:
        out.close()
        print(f"{n} ops -> {args.out}", file=sys.stderr)
    if args.srom:
        n = write_srom(srom, args.srom)
        print(f"srom: {n} words -> {args.srom}", file=sys.stderr)


if __name__ == "__main__":
    main()
