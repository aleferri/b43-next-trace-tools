# efw-dbgcap — read the ARM Cortex-A7's debug capabilities from inside the core

The CA7 variant of `cr4-dbgcap`. On the BCM4365/4366 the on-chip ARM is a
**Cortex-A7** (SI core `0x847`) with a **SYS_MEM** code RAM (`0x849`), not a
Cortex-R4 — so the CR4 loader finds no `armcr4` (`0x83e`) in the EROM and does
nothing. This one targets the A7.

Two pieces:

- `probe/` — a 776-byte position-independent Thumb-2 blob that runs **on the
  A7**. Part 1 reads its own debug registers through CP14/CP15: DBGDIDR,
  DBGDRAR, DBGDSAR, DBGDSCR, DBGAUTHSTATUS, DBGOSLSR, plus MIDR to confirm the
  core; the CP14 encodings are the same on ARMv7-A and ARMv7-R. Part 2 is the
  watchpoint test below.
- `src/` — a host kmod that finds the A7, SYS_MEM and PCIe2 cores via the
  EROM, prepares the RAM as brcmfmac does, writes the probe into it, releases
  the core, polls the result, prints what the probe read, then parks the core
  again.

`efw-dbgapb` is the sibling that reads the same registers **from the host**
through the `axi2apb` bridge, without running code on the core. It reads
only, unless asked to bring cores out of reset; this module is write-heavy.

## Bring-up: what brcmfmac does before a download

In brcmfmac the A7 and the R4 are halted and released the same way:
`brcmf_chip_disable_arm` handles `BCMA_CORE_ARM_CR4` and `BCMA_CORE_ARM_CA7`
in one `case`, and `brcmf_chip_ca7_set_active` matches
`brcmf_chip_cr4_set_active`.

`rmmod brcmfmac` watchdog-resets the chip (`brcmf_pcie_remove` →
`brcmf_pcie_reset_device`), so the module redoes the steps brcmfmac takes
between that reset and the firmware download:

1. `ca7_set_passive`: A7 out of reset, clocked, CPUHALT held.
2. SYS_MEM up: if the core is not up, `ai_resetcore(sysmem, 0, 0, 0)`, as
   `brcmf_chip_sysmem_ramsize` does.
3. BAR2 sizing: read and rewrite PCIe2 config `0x4e0`, as `brcmf_pcie_attach`
   does.
4. Blob to `tcm + rambase`, then `ca7_set_active`: the reset word to
   `tcm + 0`, CPUHALT cleared.

The d11 reset in `brcmf_chip_ca7_set_passive` is skipped: the probe does not
need it.

## What comes back

`dmesg` after loading:

```
efw_dbgcap:   chip-id 0x4366 (17254)
efw_dbgcap:   armca7 wrap 0x18104000, sysmem wrap 0x..., pcie2 0x..., BAR2 ... bytes, rambase 0x200000 (chip-id)
efw_dbgcap:   sysmem IOCTL 0x... RESET_CTL 0x...: up | down, resetting
efw_dbgcap:   pcie2 cfg 0x4e0 = 0x..., rewritten
efw_dbgcap:   tcm+rambase before load: 0x........
efw_dbgcap:   probe OK
efw_dbgcap:   MIDR          0x410fc075
efw_dbgcap:   DBGDIDR       0x3515f005
efw_dbgcap:   watchpoints: 4  breakpoints: 6  ctx-cmp: 2  debug-arch ver: 0x5
efw_dbgcap:   DBGDRAR       0x00000000  (ROM table 0, not valid)
efw_dbgcap:   DBGDSAR       0x00010000  (offset from ROM 0x10000, not valid)
efw_dbgcap:   DBGDSCR       0x00000000  (halting debug off, monitor debug off)
efw_dbgcap:   DBGAUTHSTATUS 0x000000ff
efw_dbgcap:     invasive NS:on S:on  non-invasive NS:on S:on
efw_dbgcap:   DBGOSLSR      0x........
efw_dbgcap:     OS Lock ... (OSLM .)
```

The values are from a BCM4366; DBGOSLSR was added after that run.

- **MIDR** `0x410FC075`: Cortex-A7 r0p5.
- **DBGDIDR**: 4 watchpoints, 6 breakpoints (2 with context matching), debug
  architecture v7.1. The watchpoint count is how many address windows a
  watchpoint-based trace can cover at once.
- **DBGDRAR / DBGDSAR** Valid = 0: the core does not advertise its debug ROM
  table. The DBGDSAR offset (0x10000) is still where the standard A7 cluster
  layout puts CPU0 debug relative to the ROM table.
- **DBGAUTHSTATUS** `0xff`: invasive and non-invasive debug enabled in both
  security states, i.e. halting debug is allowed.
- **DBGOSLSR**: if the OS Lock is set, it must be cleared before breakpoints
  and watchpoints can be programmed.
- If the probe **faults** (`probe faulted at read #n`), that CP14 access
  UNDEF'd: debug is locked or absent.
- If it **does not finish** (`probe did not finish ... progress n`):
  progress 0 means the probe never started, i.e. the reset word at `tcm + 0`
  did not lead the core to rambase; n > 0 means it stopped at read #n without
  reaching its own fault handler.

## The watchpoint test, and why it is here

`efw-dbgapb` found no CoreSight behind the `axi2apb` bridge, so the host cannot
drive this core's debug unit: halting debug from outside is not available. The
remaining way to trace what the firmware does is **monitor mode**, inside the
core — a watchpoint raises a Data Abort that a handler in the core services.

Part 2 of the probe measures whether that works, and how. It clears the OS
Lock, arms watchpoint 0 on an 8-byte cell in its own result block, sets
`DBGDSCRext.MDBGen`, and stores to the cell **twice**.

The architecture has no way to let a stopped access through on return — there
is no "allow this one" bit, and the preferred return is the instruction that
made the access, so resuming re-triggers. The handler therefore does what a
tracer has to do: disarm, decode the faulting instruction, **perform the
access itself**, re-arm, and resume at the *next* instruction. That is one
exception per traced access. The alternative, a mismatch breakpoint to step
over the instruction (what Linux does), costs two.

The decoder here covers the 16-bit `STR`/`LDR rT,[rN,#imm5*4]` the test uses,
in both directions: a load has to be delivered into its destination register,
which is why the handler spills the whole frame. Anything else sets
`emu_fail`. `efw-monitor-dbg` does not emulate: it steps over each access
with a breakpoint on the next instruction, which needs no decoder.

`wp_hits == 3` (two stores, one load) with `emu_fail == 0` and the cell
holding `0x5a5a5a5a` is the result that says the loop holds in both
directions.

Measured on a BCM4366, Cortex-A7 r0p5:

| | |
|---|---|
| OS Lock at entry | locked (`DBGOSLSR` 0x0a), cleared by the probe |
| `MDBGen` | sets and sticks (`DBGDSCRext` 0x02008002) |
| watchpoint | fires; `DFSR` 0x02, a debug event |
| `DFAR` | **valid**, holds the watched address — so a tracer does not have to decode the instruction to learn *where*, only to emulate it |
| `DBGWFAR` | 0, RES0 as v7.1 Debug says |
| access completed | no — `0xaaaaaaaa` in the handler, as the architecture says |
| `LR_abt` − faulting PC | 8 |
| firmware context | SVC, Thumb (`SPSR_abt` 0x1f3), MMU off (`SCTLR` 0x40c50878) |
| backplane view | the A7 reads the chip-id at 0x18000000, same map as the host |

Part 1 sets the status word **before** part 2 runs, so a hang in the
watchpoint test cannot cost you the capability registers.

What the output answers:

- **`MDBGen off`** — monitor mode cannot be enabled; a watchpoint tracer is
  out and only firmware instrumentation is left.
- **`watchpoint did not fire`** — the store ran with no Data Abort, so the
  watchpoint setup (or the security state) does not match as configured.
- **`cell in handler`** — expected `0xAAAAAAAA`: the access does not complete.
  A precise Watchpoint debug event behaves as a precise Data Abort, and the
  preferred return is the instruction that made the access, so returning
  re-executes it and the watchpoint fires again. Linux hits exactly this and
  steps over the instruction with a mismatch breakpoint
  (`arch/arm/kernel/hw_breakpoint.c`); without that step-over the handler
  loops forever. `0x55555555` would mean this core does otherwise, which
  would make a tracer cheaper.
- **`DFAR` and `DBGWFAR`** — ARMv7 leaves DFAR UNKNOWN on a watchpoint debug
  event; Linux limited itself to one watchpoint at a time because of it. The
  address was meant to be in DBGWFAR, which v7.1 Debug deprecates as RES0 —
  and this core reports debug-arch 0x5, i.e. v7.1. If both come back useless,
  a tracer has to decode the instruction at the faulting PC to recover the
  address, which is cheap here because the firmware image is on the host.
- **`LR_abt - store PC`** — the Data Abort link-register offset actually
  used in Thumb, which a handler needs to compute the faulting PC.
- **`DFSR fault status`** — `0x02` is a debug event. Anything else means the
  abort came from somewhere other than the watchpoint.
- **`core reads [0x18000000]`** — whether the A7 sees the backplane at the
  same addresses the host does. If it reads the chip-id there, every region
  to watch can be computed on the host from the EROM and handed to the probe.
  If not, the core has its own map and nothing downstream can assume
  otherwise.
- **`SCTLR` / `CPSR at entry`** — whether exceptions are taken in Thumb, and
  whether the core really resets into Supervisor mode. The abort-mode stack is
  set up with `cps #0x17` / `cps #0x13` on that premise; if the mode is not
  `0x13`, that sequence needs revisiting before anything is built on it.

## Which regions a tracer has to watch

The d11 core's whole register space is under 4 KB, so **one** watchpoint with
MASK=12 covers all of it: no list of ports is needed to start. The layout, from
`brcmsmac/d11.h` and `b43/b43.h`:

| offset | what |
|---|---|
| 0x120 / 0x124 | `maccontrol` / `maccommand` |
| 0x130 / 0x134 | template RAM port (addr / data) |
| 0x160 / 0x164 | `objaddr` / `objdata` — object memory: SHM, SCR, tables |
| 0x1a0 | `maccontrol1` |
| 0x3d8 / 0x3da | radio port (addr / data) |
| 0x3fc / 0x3fe | PHY port (addr / data) |
| 0x480–0x4xx | `psm_*`, the d11 microcode control |
| 0x800–0xefe | SHM, directly mapped |

Everything indirect collapses onto a handful of addresses: PHY tables are PHY
register writes, SHM and the tables go through `objaddr`/`objdata`. So the
first pass does not enumerate ports — it watches the whole window and lets the
trace say which offsets the firmware actually uses, and from which PCs.

Once that is known, two watchpoints cover every indirect port and cut the
volume: MASK=7 at 0x100 (0x100–0x17f: maccontrol through objdata) and MASK=6
at 0x3c0 (0x3c0–0x3ff: radio and PHY). That leaves two comparators for what
is outside the d11 — its wrapper (IOCTL, where the force-clock and reset bits
live) and ChipCommon/PMU.

What a watchpoint cannot see, whatever the region:

- **the d11 microcode's own accesses.** Watchpoints fire on ARM accesses. The
  PSM reads and writes SHM by itself, so the firmware↔ucode traffic is only
  visible from the firmware's side.
- **DMA.** The d11 engines move data to and from dongle RAM without the ARM.
- **anything after the firmware enables the MMU.** Watchpoints match virtual
  addresses; the probe records SCTLR so the starting state is known.

## What the stock firmware does at reset (4366c, linux-firmware 10.28.2)

Read out of `brcmfmac4366c-pcie.bin` (r769115, FWID 01-d2cbb8fd), because a
tracer has to hook into it:

- The image begins with **two identical copies** of an 8-entry ARM vector
  table, at image +0x00 and +0x20, encoded to execute **at address 0**.
- brcmfmac copies image word 0 to `tcm+0` as the reset word: `0xb83ef200`,
  a Thumb `b.w` to 0x200080.
- The startup at 0x200080 does, first thing:
  `ldr.w r8,[pc,#0x44]` (= 0x00200020) / `mov.w r9,#0` /
  `ldm.w r8!,{r0-r7}` / `stm.w r9!,{r0-r7}` — it **copies the second table
  to address 0**. That table is the live one; its Data and Prefetch Abort
  handlers are at 0x204e50 and 0x204e30.
- It then sets the FIQ stack (sp = 0x2b5100), switches to SVC and jumps to
  0x205038, which finds its cores in the EROM, zeroes the BSS
  (0x2bcad0–0x2c8c6c), copies the NVRAM from the top of RAM to 0x3034c0 and
  puts the IRQ and SVC stacks at the top of RAM. No Abort-mode stack is set.
- The heap is created by `hnd_arena_init(0x311984, stack - 512)`, the base
  taken from the literal at image +0xe6f34. The areas between the BSS and
  0x311984 (attach-time code and data) are added to it after init.
- The image contains **no write to VBAR** anywhere, and SCTLR.V reads 0, so
  the vectors stay at 0 for the life of the firmware.

So the hooks are the reset word and the two abort entries of the table that
gets copied, and the room for a tracer is made by moving the heap base:
`efw-monitor-dbg` does exactly that.

`mapscan=1` reports which ranges below rambase are RAM: it writes and
restores one word per range. The firmware uses only 0x00–0x1f down there.

## rambase: an offset into BAR2, taken from the chip-id

The code RAM is **not** reached through the backplane window. brcmfmac maps it
through BAR2 (`pci_resource 2`, `tcm = ioremap(bar2)`) and writes the firmware
at `tcm + rambase`; this module does the same. So `rambase` is the CPU-side
offset into that BAR2 mapping — the SYS_MEM address the A7 itself runs from,
which is the chip's `brcmf_chip_tcm_rambase`. Your EROM shows it as the
SYS_MEM CPU slave:

```
core 0x849 sysmem ... 0x200000/slave ...
```

brcmfmac has no parameter for it: it looks rambase up by chip-id. The module
does the same for the entries of the 4365/4366 family (43465, 43525, 4365,
4366, 43664, 43666), all 0x200000. For another chip pass `rambase=`, which
also overrides the lookup; it must be 32-byte aligned (it becomes VBAR) and
below 16 MiB.

The word at `tcm + 0` is code: the core executes it at reset. brcmfmac writes
there the first word of the firmware image (`brcmf_pcie_buscore_activate`,
`write_tcm32(0, rstvec)`); in `brcmfmac4366b/c-pcie.bin` that is `0xb83ef200`,
a Thumb `b.w 0x200080` encoded to run at address 0. The module writes the same
kind of word, a Thumb `b.w` from 0 to rambase (`0xbffef1ff` for 0x200000).

After writing the blob the module reads `tcm + rambase` back. With SYS_MEM up
and BAR2 resized, a mismatch means a wrong rambase or that BAR2 does not map
the RAM at this offset.

## Safety — read before loading

This **writes to the A7 and releases it from reset**, so it refuses to run
while a driver is bound. Unload brcmfmac first:

```sh
rmmod brcmfmac
insmod efw_dbgcap
dmesg | tail -40
rmmod efw_dbgcap
modprobe brcmfmac
wifi up
```

The parameters are read-only in sysfs, so to change them you reload the
module.

What is solid: the blob is compile-verified and PIC, and every write goes to
an enumerated wrapper, the PCIe2 config register brcmfmac rewrites, `tcm + 0`
or the probe area at `tcm + rambase`, never to a guessed address — failure is
non-destructive, the worst case is the core sits halted until you reload the
driver or power-cycle.

The reset state is Thumb: the stock firmware's reset word is a Thumb `b.w`.

What is **chip-specific and must be confirmed**:

1. **rambase**, see above.
2. **MMU/cache.** Straight after the watchdog reset brcmfmac does on driver
   detach, the A7 comes up with MMU and caches off, which is what the blob
   needs (it runs from the physical SYS_MEM address). If something has run the
   core since, that no longer holds.

## Build

With the OpenWrt 25.12.6 SDK for bcm53xx/generic, drop this directory and
`../efw-common` in as `package/kernel/efw-dbgcap` and
`package/kernel/efw-common`, then:

```sh
make defconfig
make package/efw-dbgcap/compile V=s
```

Install `bin/targets/bcm53xx/generic/packages/kmod-efw-dbgcap-*.apk` with
`apk add --allow-untrusted`. The package never autoloads.

The probe blob (`src/probe_blob.h`) is pre-generated and committed, so the
build needs no extra tools. Only if you change `probe/probe.S`: assemble for
`-mcpu=cortex-a7 -mthumb`, link with `probe/probe.ld`, `objcopy -O binary`,
then run `probe/gen_blob.py` (commands at the top of that script).
