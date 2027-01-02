# efw-monitor-dbg — trace the embedded firmware with monitor-mode debug

Records every access the chip's ARM makes to the d11 register window, and to
up to three more windows, using the Cortex-A7's monitor-mode debug. "Monitor"
here is ARM's monitor debug mode, not 802.11 monitor mode.

The firmware is patched as a file; nothing is reflashed. brcmfmac and dhd
load the file into dongle RAM every time they load the driver, and both can be
told to take it from elsewhere, so the flash is never written and a reboot
reverts.

Three pieces:

- `tracer/tracer.S` — a Thumb-2 blob that runs **on the A7**, inside the stock
  firmware. It arms a CP14 watchpoint on each window and appends a record per
  access to a ring in dongle RAM.
- `tools/patch_fw.py` — appends the blob, reserves the ring by moving the
  start of the firmware's heap, and re-aims the reset word (or the entry
  literal the startup uses) and the two abort vectors. Needs no ARM toolchain.
- `src/` — a host module that drains the ring through BAR2 and serves it on
  debugfs, with brcmfmac or dhd loaded.

## How an access is traced

The host cannot drive this core's debug unit — `efw-dbgapb` found no CoreSight
behind the axi2apb bridge — so the watchpoints run in **monitor mode** and the
Data Abort is serviced on the core.

A watchpointed access does not complete (measured by `efw-dbgcap`): the
architecture returns to the instruction that made it, so resuming re-triggers.
The handler steps over the access:

| | |
|---|---|
| Data Abort | note PC, DFAR, the instruction, Rt and Rt2; disarm the watchpoints; set breakpoint 0 on the next instruction; return to the access with IRQ and FIQ masked, so it runs for real and nothing else runs before the breakpoint |
| Prefetch Abort | if it is our breakpoint, `R[Rt]` and `R[Rt2]` now hold the values stored or loaded: apply an override (see below), append the record, disarm the breakpoint, restore the interrupted code's IRQ/FIQ masks, re-arm the watchpoints, resume. Any other Prefetch Abort (a `BKPT`, a real fault) goes to the firmware's handler |

Two exceptions per access, and the only decoding on the core is where `Rt`
and `Rt2` are, and for an override whether the access is a load. Breakpoint
debug events are generated whether or not the instruction passes its condition
code, so the step completes inside IT blocks too; ARM and Thumb code are both
handled. The one access it cannot step is a load that writes PC, which never
targets device registers.

`DFAR` carries the address — measured valid on this A7 r0p5, despite ARMv7
leaving it UNKNOWN in general.

## Where it lives in RAM

The firmware is not handed memory it does not know about: the start of its
heap is moved past the ring. In `brcmfmac4366c-pcie.bin` 10.28.2 the startup
calls `hnd_arena_init(X, stack - 512)` with X = 0x311984 taken from one
literal (image +0xe6f34); the patcher raises it to the end of the ring.

```
0x311984  X, old heap start; the image's post-link trailer, left as is
0x311b00  tracer blob
0x312960  ring header, then 8192 records of 20 bytes (160 KiB)
0x33a9a0  new heap start, about 1 MiB of heap left below the top of RAM
```

The ring moves when the tracer grows, so always take `ring=` from what
`patch_fw.py` prints.

The heap literal is per image. `patch_fw.py` knows images by their FWID and
checks the literal still holds X; for another image pass `--heap-literal`
with the file offset of the word loaded into `r0` before the call to
`hnd_arena_init`.

For a 4366c0 image, the literal can be found without reading the code.
In the 13 images checked, X is where the image's trailer starts: a 38-byte
block, then the version string, then the string's length in the last two
bytes. X is also the largest word value in the image that lies in the last
64 KiB below the image end. The image holds X in three aligned words, and
only one of them is the literal. Patch each with `--heap-literal`, boot it
and start an AP. With the right one, the firmware starts, `status` shows the
ring magic and the trace parses with no jumps in `seq`. With a wrong one,
the firmware did not start, or the ring magic was 0, or the trace had
broken lines. Such an image also crashed the host on BAR2 reads (RT-AC86U).

## Use

The steps are for brcmfmac on OpenWrt; elsewhere only where the files go
changes. dhd differs in how it loads the image and when the ring can be read:
see "With dhd" below.

### Patch, on the PC

`patch_fw.py` needs Python 3, which OpenWrt usually does not have. With
OpenSSH 9 or later, `scp -O`: OpenWrt has no SFTP server by default.

```sh
scp -O root@ROUTER:/lib/firmware/brcm/brcmfmac4366c-pcie.bin orig.bin
tools/patch_fw.py orig.bin traced.bin --d11 0x18001000
scp -O traced.bin root@ROUTER:/tmp/
```

It prints the `insmod` line. The d11 register base, if not the usual
0x18001000, is printed by `efw-dbgapb` (read-only) as `d11 0x...`; it also
lists the other cores' regions.

`--watch BASE[:BITS]` adds a window of 2^BITS bytes (default 12, 4 KiB),
aligned to its size; repeat it for up to three windows besides d11's, e.g.
`--watch 0x18000000` for chipcommon. An access to any window costs the same
two exceptions as one to d11.

`--skip-sel SEL` leaves out the accesses to d11's object window data port
(0x164-0x167) while d11+0x160 selects SEL; repeat it for each select. With
`--skip-sel 0 --skip-sel 8` the uploads of the PSM's and the PSM-X's ucode,
whose words the image holds, take no room in the ring. They still cost the two
exceptions each; the writes to 0x160 are recorded.

`--block POLLS` makes the tracer wait for the reader when the ring is full:
it polls the tail up to POLLS times, with IRQ and FIQ masked, before it drops
the record. The firmware is stopped meanwhile, so its timeouts see the wait;
`status` says how many waits there were and the longest one, in polls.

`--override SPEC` changes the value that a load gives the firmware, for
example to sweep a calibration result. SPEC is `key=value` pairs separated by
commas; addresses may be written `d11+OFF`:

| | |
|---|---|
| `addr=` | the load's address; it must be in a watched window |
| `sel=`, `selval=`, `selmask=` | only while the last value seen at `sel` (written or read), ANDed with `selmask` (default 0xffffffff), equals `selval`: the address register of an address/data pair. A halfword store leaves the register's high bits as they were, so give `selmask=0xffff` for a 16-bit select |
| `add=K` | give the real value plus K (K may be negative) |
| `set=V`, `mask=M` | give V in the bits of M (default: all), the real value in the others |
| `bits=` | the load's size, 8, 16 or 32 (default 32): the result is cut to it |

Up to four rules; the first that matches applies. Only loads of one register
are changed (LDR, LDRH, LDRB, LDRSH, LDRSB); stores, LDRD and LDM never.
Radio register 0x87f read 40 lower, on the 4366 (select d11+0x3d8, data
d11+0x3da):

```sh
tools/patch_fw.py orig.bin traced.bin \
  --override addr=d11+0x3da,sel=d11+0x3d8,selmask=0xffff,selval=0x87f,add=-40,bits=16
```

The rules are in the image, so each set of values is its own image, and they
apply from the firmware's first instruction. Use `--block`: an override is
applied even when its record is dropped, and then only the gap's count says
so.

`--txd` records the d11 transmit descriptors that the firmware posts. The
4366c0's d11 (rev 65) selects a queue at d11+0xc0 (b67's `B67_MMIO_INDQSEL`).
The queue's transmit engine is at d11+0x80 and its AQM engine at d11+0xa0,
each with b43's 64-bit DMA registers (`B43_DMA64_TXINDEX` at +0x04,
`B43_DMA64_TXRINGLO` at +0x08). Each store to TXINDEX records the descriptors
from the last TXINDEX to the new one, at most `--txd-max` (default 256).
`status` counts the descriptors that were not recorded.

`--txd-copy BYTES` also copies the start of each frame's first buffer: the
128-byte TX header, then the 802.11 header with every address as 0, and
nothing after it, so no body and no key. It copies only when the TX header's
frame length (offset 14) fits the frame's bytes past the TX header; the
`# txcopy` line says why it did not. The other TX header bytes are copied as
they are: check a trace for the station's and the AP's addresses before you
keep it.

### Serve it from /tmp

The kernel looks for firmware in `firmware_class`'s custom path before
`/lib/firmware`:

```sh
mkdir -p /tmp/fw/brcm
cp /tmp/traced.bin /tmp/fw/brcm/brcmfmac4366c-pcie.bin
echo -n /tmp/fw > /sys/module/firmware_class/parameters/path
```

Use the name the image has in `/lib/firmware/brcm`. brcmfmac asks for a
board-specific `brcmfmac4366c-pcie.<board>.bin` before the plain name, so a
board-specific file in `/lib/firmware` wins over a plain one in `/tmp`.

### Capture

The trace goes to the PC over a wired link: traffic through the traced radio
would add its own accesses to the trace, and reloading brcmfmac drops it.

On the PC (`nc -l 5000` with some netcats):

```sh
nc -l -p 5000 > init.txt
```

On the router, where brcmfmac is already loaded since boot:

```sh
wifi down
rmmod brcmfmac_bca      # if lsmod lists it: it holds brcmfmac
rmmod brcmfmac
insmod efw_monitor_dbg ring=0x312960 d11=0x18001000
cat /sys/kernel/debug/efw_monitor_dbg/trace | nc PC_IP 5000 &
modprobe brcmfmac
wifi up
cat /sys/kernel/debug/efw_monitor_dbg/status
```

A read blocks until there are records, so the `cat` can start before
brcmfmac; it never ends by itself, kill it when done. With several Broadcom
radios, pick one with `pci=0000:01:00.0`.

To revert, `rm -r /tmp/fw` and reload brcmfmac, or reboot: the image in
`/lib/firmware` was never touched.

The ring never overwrites. When it is full, past `--block`'s polls, the
tracer drops the record; with no reader at all it keeps the first 8192
accesses of init. `--records` makes it larger. When the firmware is loaded
again the trace says `# ring restarted` and `seq` starts again from 0.

### The trace

One line per access, for example:

```
seq      pc       s addr     op value    rt  insn
00000000 00205e40 T d11+120  W4 00000004 r1  6039
00000001 00205e52 T d11+3fe  R2 0000c0de r0  f8b5 03fe
00000002 00205e58 T d11+128  W8 11111111,22222222 r2,r3 e9c1 2302
00000003 00205e60 T 18000004 R4 15034366 r3  6863
```

`s` is T (Thumb) or A (ARM). `op` is the direction and the access size in
bytes, decoded from the instruction (`*` for several registers, whose values
are not recorded). The value is masked to the access size; for LDRD/STRD it
is the word at `addr`, then the one at `addr+4`, as `rt` lists them.
Addresses in the d11 window print as `d11+offset`, the others as they are.

Where accesses were dropped or skipped, the next record kept comes after a
line

```
# gap: 2538 dropped, 0 skipped, object select 00010000
```

that stands exactly where they were, with the object select in force then,
and `, N overridden` at the end if overrides changed some of them.
The gap takes a slot of the ring, so `seq`, the slot's number, jumps by one
there.

A load that an override changed shows the value the firmware got, and the
line after it says what the chip gave:

```
0000176b 0022e534 T d11+3da  R2 000017aa r1  f8b3 13da
# override: rule 0, d11+3da real 000017d2, given 000017aa
```

Like the gap, it takes a slot, so `seq` jumps by one. `status` counts the
overrides.

With `--txd` and `--txd-copy`:

```
# txd: xmt q01 0fe0: 80060000 000000ac 00350000 00000000
# txcopy: 152 bytes, ok, flen 148, mpdu 144, fc 0050 hdr 24, desc 00340fe0
# txbytes: +080 50 00 3a 01 00 00 00 00 00 00 00 00 00 00 00 00
```

A descriptor line has the engine (`xmt` or `aqm`), the queue, the low half
of the descriptor's address and its four words. The copy follows the frame's
last descriptor. Each line takes a slot, so `seq` jumps.

The tracer (ring magic `EFM3`) also records the values of loads and stores
that use SP or LR (`r13`, `r14`), as the interrupted code saw them.

Traces taken before the gap records (ring magic `EFWM`) say `# dropped N
records, ring full` when the reader noticed the drops, not where they were:
those happened when the ring filled, at the head, up to a ring's capacity of
records after that line.

`status` also shows whether `MDBGen` stuck and whether invasive debug is
allowed (`DBGAUTHSTATUS`). If `stepping` stays on the same PC, the tracer is
stuck on that access.

BAR2 is read only with brcmfmac bound and not in probe or remove, which reset
the chip. brcmfmac's own recovery reset (after a firmware crash) runs outside
that lock: stop the reader before triggering one. `status` says why BAR2 is
not being read.

### With dhd

Broadcom's own driver loads the image the same way for the A7: to `rambase`,
reset word to address 0. The patch is the same. Besides the linux-firmware
image `patch_fw.py` knows the `rtecdc.bin` 10.10.122.309 of the Askey RTV1907;
for another dhd image give `--heap-literal`. On the Archer A20, startup enters
through a literal at file offset `0xd0` after the reset word has been consumed,
so pass `--entry-literal 0xd0`; the reset word stays stock and the literal
points at the trampoline.

dhd resets the chip, and may power it off, outside the device lock. With
`dhd=1` the module hooks dhd's module as it loads, before any of its code has
run: the first instruction of each function below becomes a branch to a
trampoline that closes a gate, runs that instruction and goes on into the
function.

| | |
|---|---|
| `dhd_bus_download_firmware` | SYS_MEM and ARM resets, then the image; records a successful selected-radio download but keeps the gate closed |
| `pcie_watchdog_reset` | every chip watchdog |
| `si_core_reset`, `si_core_disable` | core resets, in the download and at attach |
| `dhdpcie_free_irq` | first step of power off and remove |
| `dhdpcie_bus_release` | remove |
| `dhd_bus_release_dongle`, `dhdpcie_bus_release_dongle` | power off, with or without a watchdog |

A name also matches its GCC clones (`.constprop.N`); each match gets its own
trampoline. The first three are required, the others are hooked where they
exist. The gate is a spinlock held across every BAR2 access, so no hooked
reset starts in the middle of one.

The gate stays closed through probe, soak and health checks. A successful
download by the selected radio (`pci=`) is recorded, but the following bus
init and ioctl sync can still fail and leave BAR2 unresponsive. At
`MODULE_STATE_LIVE`, after all radios have probed and retries are done, the
module restores readiness for the selected radio only when its download
succeeded and no release hook marked the load failed. Root must then validate
dmesg and the selected interface and set `read_allow=1`; before that, `trace`,
`status` and other BAR2 accesses remain refused. Any hooked reset or release
clears `read_allow` and readiness before touching the chip. `status` reports
`read_allow`, `fw_loaded`, `target_downloaded`, `live` and `failed`, and why
BAR2 access is closed. `read_allow=1` is refused unless the module is live and
healthy for the selected radio.

`start_delay_ms` delays the selected-radio path after a successful download
for diagnosis; it defaults to 0. On AArch64 it releases `dhd_perim_lock`
around `msleep()` and takes it back before sync, instead of sleeping with the
lock held. Keeping `read_allow=0` during load, soak and `wl` checks and
enabling it only after external health validation is the safe operating
order.

`ioctl_timeout_ms` (default 0) is an optional read-only module parameter for
dhd capture with full-ring backpressure. The hook scan also resolves dhd's
writable data symbol `dhd_ioctl_timeout_msec` inside the module core. Once
every `read_allow=1` gate and radio health check succeeds, and only then, the
module writes the requested 1000..300000 ms value, logs
`s: dhd ioctl resp timeout <old> -> <new> ms`, and opens the gate. If the
parameter is set and the symbol is missing, `read_allow=1` is refused. This
is needed because a full ring makes the firmware poll the ring tail with IRQ
and FIQ masked while the host drains the ring; that stall can exceed dhd's
2000 ms ioctl response timeout and fail `wl` with `-110`. Raising only the
response timeout lets the pending ioctl complete without dropped records;
waits are counted and accepted. dhd resets the variable to 2000 ms during
load and suspend, so the module applies it on each capture boot after sync;
the stock `dhd.ko` file is never modified.

After an active-watchpoint trace, stop readers and unload `dhd` and the
monitor using the capture order, then cold-power-cycle the router. The host
cannot quiesce the dongle's CP14 debug state; reloading stock firmware on the
same boot can fail. Do not restore stock firmware in the same boot after
tracing.

On the A20, the A7 debug setup unlocks `DBGOSLAR`, clears `DBGVCR` and all
breakpoint/watchpoint registers, and enables `MDBGen` only afterwards. Both
Abort entries reload `SP_abt` from a patcher-supplied absolute pointer before
saving r0-r12 (and LR on Prefetch Abort), because the stock abort stubs clobber
`SP_abt` and the patched vectors are live before the trampoline's one-time
stack setup. The 16-record and larger-ring images share the same r17
abort-vector and CP14 bytes.

The A20 also needs the trampoline and Abort entries in the early r17 code
region. Putting the larger EFM3 scratch state before the Abort stack moved
those entries from `0x178`/`0x2a2`/`0x3a4` to `0x490`/`0x5c0`/`0x6c4`, and
the firmware then failed its native boot abort before publishing the DHD
shared-area address. The scratch state therefore follows `pabt`; the current
`tramp`/`dabt`/`pabt` offsets are `0x178`/`0x2a8`/`0x3ac`. Keep both Abort
entries below `0x400`: `A20_LAYOUT=1` in `emu_chain_test.py` enforces this
while running the handlers at the A20 blob base.

This needs an ARM (no `THUMB2_KERNEL`) or AArch64 kernel before 4.5 with
writable module text (no `DEBUG_SET_MODULE_RONX`) and `KALLSYMS`; no kprobes.
A first instruction is moved only if it is a `push` without `pc` or an `ldr`
with an immediate offset and no `pc` (ARM), or an `stp x29, x30, [sp, #imm]!`
or such an `ldr` (AArch64): anything else and dhd is not hooked (dmesg says
which), and BAR2 is not read. dhd must load after this module, and this
module cannot be removed while dhd is loaded: dhd runs its trampolines.

Checked on the dhd.ko of 7.14.164.307 (cpe4.16L05, BCM63138, 3.4.11-rt19):
all seven functions found start with `push` or `ldr r3, [r0]`. Checked on the
dhd.ko of 1.363.45.84015 (TP-Link Archer A20, BCM4908, 4.1.27 AArch64): all
six functions found start with `stp x29, x30, [sp, #-N]!`. dhd opens
`firmware_path` + `/4366c0/rtecdc.bin` (for the 4365 too), and needs nothing
else from that directory: serve the patched image from one of its own
(`ring=` and `d11=` as `patch_fw.py` prints them):

```sh
mkdir -p /tmp/dhd/4366c0
cp /tmp/traced.bin /tmp/dhd/4366c0/rtecdc.bin
insmod efw_monitor_dbg.ko ring=... d11=... dhd=1 pci=0000:01:00.0
cat /sys/kernel/debug/efw_monitor_dbg/trace | nc PC_IP 5000 &
insmod dhd.ko firmware_path=/tmp/dhd
```

The other parameters of dhd stay those of the boot script. With other radios
on the bus `pci=` picks the 4366 (`/sys/bus/pci/devices/*/device`). Every download
restarts the ring: the trace says `# ring restarted`.

The host-side dhd trampoline validation suite and its run instructions are in
[`tests/dhd-trampoline`](tests/dhd-trampoline/README.md).

## What a watchpoint cannot see

- **The d11 microcode's own accesses.** Watchpoints fire on ARM accesses; the
  PSM reads and writes SHM by itself, so firmware↔ucode traffic shows only the
  firmware's side.
- **DMA**, which bypasses the ARM entirely. `--txd` shows what the firmware
  posted, not what the engine fetched or when.
- Anything after the firmware enables the MMU — it does not, on this image.

Not measured: whether a watchpointed *load* from a device register performs
the read before the abort. If it does, a clear-on-read register would be read
twice.

## Build

Drop this directory and `../efw-common` into an OpenWrt 25.12.6 SDK for
bcm53xx/generic as `package/kernel/efw-monitor-dbg` and
`package/kernel/efw-common`, then `make package/efw-monitor-dbg/compile V=s`,
and install the resulting `kmod-efw-monitor-dbg` package on the router.

Elsewhere, build out of tree against the configured tree of the kernel the
device runs (3.4 or later):

```sh
make -C src KDIR=/path/to/kernel ARCH=arm CROSS_COMPILE=arm-linux-gnueabi-
```

A Broadcom BSP kernel (4.16L05: `kernel/linux-3.4rt`) also wants `BCM_KF=y`
and the BSP's `BRCMDRIVERS_DIR` on every make, `modules_prepare` included.
With a gcc newer than the kernel knows, copy `include/linux/compiler-gcc4.h`
to `compiler-gcc<major>.h` in the kernel tree and pass
`KCFLAGS="-fno-pie -fno-PIE"`.

`tracer/tracer.bin` and `tracer/tracer.offsets` are pre-built and committed,
so patching needs no ARM toolchain. If you change `tracer.S`, rebuild both
with `tracer/build.sh` (`CROSS=` to point at another binutils); `patch_fw.py`
takes the entry points, the parameter block's layout and the number of
watchpoints from the offsets file. `tracer/emu_test.py` runs the blob's
handlers under the unicorn emulator (`pip install unicorn`), access by
access, and checks the ring: records, gaps, skips, waits, overrides, TX
descriptors and masked frame-header copies.
`tracer/emu_chain_test.py` exercises DABT/PABT native chaining from an
invalid `SP_abt` against the same blob and offsets. Run both at the A20's
actual blob base, with the layout assertion on the second, after rebuilding:

```sh
TRACER_BASE=0x316100 python3 tracer/emu_test.py
TRACER_BASE=0x316100 A20_LAYOUT=1 \
    python3 tracer/emu_chain_test.py tracer/tracer.bin tracer/tracer.offsets
```
