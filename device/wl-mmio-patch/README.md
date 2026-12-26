# wl-mmio-patch

Traces every register access of Broadcom's `wl.ko` and `hnd.ko` on the BCA
ARM SoCs (802.11ax/be radios inside the SoC) by rewriting a copy of the two
modules. Each access becomes a branch to a stub, and the stub calls
`wlmmio.ko`, which does the access itself and logs it.

I wrote it for the BCM6764 of my Cudy WR3600E, where the stock driver is
17.10.369.61. On that build `wl` and `hnd` have no register accessor
functions to hook. `R_REG`/`W_REG` are the kernel's `readX`/`writeX`, so
every access is an inline load or store with a barrier next to it:

```
readX   ldr{,h,b} Rt, [Rn, ...] ; dsb sy
writeX  dsb st ; ... ; str{,h,b} Rt, [Rn, ...]
```

These sites can be found in the object file. Patching them costs no page
fault per access, the trace starts at the first `ioremap()` of the attach,
and each record names the instruction that made it. The fault trap in
`../wl-mmio-trap/4-4-arm/` would also see accesses without a barrier.

## The pieces

- `tools/mmioscan.py` finds the sites:
  - a load followed by `dsb sy`, or up to three instructions before it;
  - the first store after a `dsb st` that is not to the stack;
  - every non-stack store of the functions that reference a firmware image.
    The copies into the core memories (CM7, CM4, PHY DSP, VASIP) are plain
    stores without a barrier;
  - loads and stores through the pointer an `ioremap()` call just returned.
    `hnd`'s `si_backplane_access` maps 4 bytes, does one access and unmaps.
- `tools/wlmmio_patch.py` writes the patched copy. Each site becomes a `b`
  to a 28-byte stub at the end of its section. The stub saves r0-r12 and lr
  and calls `wlmmio_emulate()` with a descriptor that holds the original
  instruction. The module's `bcm419_ioremap`/`iounmap` imports go to
  `wlmmio_ioremap`/`wlmmio_iounmap`, which keep a table of the mappings, so
  every record carries a physical address. `wl`'s `osl_pci_write_config`
  import goes to `wlmmio_pci_write_config`, which logs it and calls `hnd`'s.
  The offsets of the existing code and symbols do not change. `--sites`
  writes the table that maps a site id to its function.
- `wlmmio.ko` emulates LDR, STR, LDRB, STRB, LDRH and STRH (offset, pre-
  and post-indexed, immediate or shifted register, condition codes) with
  `__raw_read`/`__raw_write` at the same program point. The barriers around
  the site stay in the caller. It logs 32-byte records into a vmalloc ring
  and has a debugfs directory `/sys/kernel/debug/wlmmio/`:
  - `trace`: the records, binary, consumed as read;
  - `text`: the same as text (read one or the other);
  - `ctl`: `on`, `off`, `clear`, `mark <label>` (12 characters);
  - `status`: counters and the current mappings.

  Parameters: `ring_mb` (default 32), `on`, `log_ram` (also log patched
  stores that hit no recorded mapping; the firmware download functions
  also store to driver structures).
- `tools/wlmmio_decode.py` prints the records with the function of each
  site. `--trap` writes the accesses and marks as `wl_mmio_trap` records,
  with the physical address and aux `0x400 | 0x200 | width`, which
  `b43trace decode-wl-mmio` reads.
- `b43trace wlmmio2ops`, in the Python package of this repository, turns the
  records of one radio into PHY, radio, shared memory, wrapper, chipcommon and
  other operations, each with the function that made it. `mmio2ops` does the
  same for the PCIe chips, whose BAR0 is laid out differently.

A record (little-endian): `u64 ts_ns` (`local_clock()`), `u32 seq`,
`u32 addr`, `u32 val`, `u16 aux`, `u8 op`, `u8 cpu`, `u32 pc`, `u32 id`.
The op and aux codes are `wl_mmio_trap`'s (60 RD, 61 WR, 62 MARK, 255
DROP), plus 70 MAP, 71 UNMAP and 72 PCICFG.WR, and aux 0x800 for an
address outside every mapping. The id is the module (31:24) and the site
index (23:0).

## Use

What it takes: a 32-bit ARM router with debugfs, root on it, its `wl.ko` and
`hnd.ko` with their symbols, the build tree of the kernel it runs, and on the
host Python 3 with capstone and pyelftools. The kernel needs neither kprobes
nor kallsyms.

```sh
# host: the site tables are per module build, keep them with the capture
tools/wlmmio_patch.py wl.ko wl-trace.ko --module-id 0 --sites wl-sites.tsv
tools/wlmmio_patch.py hnd.ko hnd-trace.ko --module-id 1 --sites hnd-sites.tsv
make KDIR=... ARCH=arm CROSS_COMPILE=...

# device, on a boot where the vendor modules are not loaded yet
insmod wlmmio.ko ring_mb=64
# then the stock bring-up, with hnd-trace.ko and wl-trace.ko in place of
# hnd.ko and wl.ko; meanwhile drain the ring to a file:
while :; do dd if=/sys/kernel/debug/wlmmio/trace bs=65536 >> trace.bin; sleep 1; done
echo "mark ap-up" > /sys/kernel/debug/wlmmio/ctl

# host
tools/wlmmio_decode.py trace.bin --sites wl-sites.tsv --sites hnd-sites.tsv \
    --window wl0=0x90000000:0x8000000 --window wl1=0x98000000:0x8000000 \
    --trap trace.trap > trace.txt
```

If the modules were already edited by something else (a port to another
kernel, for instance), give the original with `--reference`: words that
differ from it are not patched.

`wlmmio.ko` stays loaded while the patched modules are. On my router `wl`
cannot be unloaded, so a capture takes one boot.

`trace.txt` is one line per access. For the operations, find the windows of
the radios first: they are the large MAP records.

```sh
grep ' MAP ' trace.txt | sort -u -k5,5 | head
# 12000001000 #5 cpu0 MAP phys=0x90000000 size=0xc00000 va=0xe1000000 ...

pip install -e '../..[elf]'      # b43trace, from this directory
b43trace wlmmio2ops trace.bin --radio 0x90000000 --erom     # the cores of that radio
b43trace wlmmio2ops trace.bin --radio 0x90000000 \
    --sites wl-sites.tsv --sites hnd-sites.tsv -o ops-wl0.txt
b43trace ops-fold fold ops-wl0.txt -o folded-wl0.txt
```

With made up values, `ops-wl0.txt` has lines like the first four here, and
folding turns the read and the write into the last one:

```
  12.000010 #40       cpu1 OBJ.WR addr=0x0060 val=0x1234 sel=0x10000 fn=wlc_bmac_write_shm
  12.000012 #44       cpu1 PHY.RD addr=0x0400 val=0x00f0 fn=phy_utils_mod_phyreg
  12.000013 #45       cpu1 PHY.WR addr=0x0400 val=0x00f1 fn=phy_utils_mod_phyreg
  12.000020 #46       cpu1 WRAP.WR core=0x812 base=0x101000 off=0x0408 val=0x00000001 reg=ioctrl fn=ai_core_cflags

  12.000012 #42       cpu0 PHY.MOD addr=0x0400 val=0x0001 mask=0x0001 fn=phy_utils_mod_phyreg
```

The registers of the D11 core get names with `--regs`, a table that you write,
with tabs between its columns: a first line with `name` and the revision, as
`rev139`, then a line for each register with its name and its offset in hex.
brcmsmac's `d11.h` has the names of many.

A capture holds keys, MAC addresses and network names (the key memory and the
beacon templates go through these registers). Look at what is in it before
passing it on.

## What it has done

One capture on the WR3600E, under OpenWrt with kernel 6.12.123 and the
stock 17.10.369.61 modules: the attach of both radios, their first up, the
AP start on 5 and 2.4 GHz, then 10 s of steady state. 1 513 367 records in
a 64 MiB ring, none dropped, no gap in the sequence numbers. The firmware
images in it match the ones in `wl.ko` byte for byte.

That capture was taken with a scanner that did not yet have the two last
kinds of site above (the loads a few instructions before their barrier, and
the accesses through the `ioremap()` pointer). With them the scanner finds
3975 sites in `wl` and 348 in `hnd`, 11 and 7 more than before. I have run
those too, for a bring-up of both radios, traffic with a station, and more
bring-ups on other channels. The first is 3.5 million records with none dropped, and it has the
whole EROM and the writes of `si_backplane_access`, which the first one missed.

## Checks

```sh
make -C tools check MODULE=wl.ko
```

runs `test_ops.py` (a small capture made there, through `wlmmio_decode.py`,
`wlmmio2ops` and `ops-fold`), builds and runs `test_cond` (the condition codes
against the ARM ARM's table, 240 cases), then on every patchable site of the
module compares `mmioscan.py`'s decode with capstone's (`check_decode.py`) and
the C decode in `wlmmio_insn.h` with the addresses capstone's operands give, on random
register values (`test_insn.py | ./test_insn`). The Python side needs
capstone and pyelftools.

## Limits

- A32 only. LDRD, LDM/STM, sp or pc as a register, and writeback onto Rt
  are reported and not patched; so is a word with a relocation.
- An access with no barrier outside the firmware download functions and
  outside the `ioremap()` pattern is not seen. The fault trap would catch
  it, and the two can be compared on the same board.
- `wlc_phydsp_write32` writes the PHY DSP's memory with plain stores and is one
  of those. A function that is missing from a trace is worth a look in a
  disassembler.
- `wlmmio_ioremap` takes `bcm419_ioremap`'s arguments (a u64 physical
  address in r0:r1, the size in r2), which is what my `wl` and `hnd` import.
  A build that imports another name gets no mappings recorded, and every access
  then counts as outside of them: add the name to the `redirect` table in
  `wlmmio_patch.py`, and check that its arguments are the same.
