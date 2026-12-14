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
  start of the firmware's heap, and re-aims the reset word and the two abort
  vectors. Needs no ARM toolchain.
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
| Prefetch Abort | if it is our breakpoint, `R[Rt]` and `R[Rt2]` now hold the values stored or loaded: append the record, disarm the breakpoint, restore the interrupted code's IRQ/FIQ masks, re-arm the watchpoints, resume. Any other Prefetch Abort (a `BKPT`, a real fault) goes to the firmware's handler |

Two exceptions per access, and the only decoding on the core is where `Rt`
and `Rt2` are. Breakpoint debug events are generated whether or not the
instruction passes its condition code, so the step completes inside IT blocks
too; ARM and Thumb code are both handled. The one access it cannot step is a
load that writes PC, which never targets device registers.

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
0x311f20  ring header, then 8192 records of 20 bytes (160 KiB)
0x339f50  new heap start, about 1 MiB of heap left below the top of RAM
```

The heap literal is per image. `patch_fw.py` knows images by their FWID and
checks the literal still holds X; for another image pass `--heap-literal`
with the file offset of the word loaded into `r0` before the call to
`hnd_arena_init`.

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
insmod efw_monitor_dbg ring=0x311f20 d11=0x18001000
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

that stands exactly where they were, with the object select in force then.
The gap takes a slot of the ring, so `seq`, the slot's number, jumps by one
there.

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

Broadcom's own driver (read in bcmdhd 1.579.77.41 for kernel 4.4) loads the
image the same way for the A7: to `rambase`, reset word to address 0. The
patch is the same. Besides the linux-firmware image `patch_fw.py` knows the
`rtecdc.bin` 10.10.122.309 of the Askey RTV1907; for another dhd image
(`rtecdc.bin`, `fw_bcmdhd.bin`) give `--heap-literal`.

dhd opens the image named by its `firmware_path` parameter at every download;
a dhd built with `BCMEMBEDIMAGE` carries the image inside and reads no file.
It downloads at probe, or, built with `ENABLE_INSMOD_NO_FW_LOAD` (Android),
every time its interface comes up.

dhd resets the chip, and may power it off, outside the device lock, so with
`dhd=1` the module hooks it with kprobes instead. These, at entry, close the
gate before dhd touches the chip:

| | |
|---|---|
| `pcie_watchdog_reset` | every chip watchdog: attach, release, remove, the `pcie_wd_reset` iovar |
| `dhd_bus_download_firmware` | SYS_MEM reset, then the image |
| `dhdpcie_free_irq` | first step of power off and remove |
| `dhd_bus_release_dongle` | power off; with `DONGLE_ENABLE_ISOLATION` there is no watchdog |
| `dhdpcie_bus_release` | remove |

and a kretprobe opens it when `dhd_bus_download_firmware` returns success,
with the ARM running the new image. The gate is a spinlock held across every
BAR2 access, so a reset never starts in the middle of one, and reading starts
with the firmware's first instruction. If dhd is a module loaded after this
one, it is hooked as it loads, before its init runs; one already running is
read from its next download. Removing dhd unhooks it. Needs `CONFIG_KPROBES`
and `CONFIG_KRETPROBES`.

```sh
insmod efw_monitor_dbg.ko ring=0x311f20 d11=0x18001000 dhd=1
cat /sys/kernel/debug/efw_monitor_dbg/trace | nc PC_IP 5000 &
insmod dhd.ko firmware_path=/tmp/traced.bin
```

A kprobe sees only real calls. All but `dhd_bus_release_dongle` are called
from a file other than the one defining them, so only LTO could inline them;
check a dhd you did not build, and `dhd_bus_release_dongle` always:

```sh
arm-linux-gnueabi-objdump -dr dhd.ko | awk '/^[0-9a-f]+ <.*>:$/ {f=$2}
  /R_ARM_(CALL|JUMP24)/ && $NF ~ /^(pcie_watchdog_reset|dhd_bus_download_firmware|dhdpcie_free_irq|dhd_bus_release_dongle|dhdpcie_bus_release)$/ {print f, $NF}' | sort | uniq -c
```

Every caller listed in the sources should be there (`dhd_bus_devreset` twice
for the power off). A dhd of another version may reset the chip from
elsewhere: read its `pcie_watchdog_reset`, `si_core_reset` and power callers
before trusting the list.

Each download restarts the ring: the trace says `# ring restarted`. A dhd
built with `DHD_PCIE_RUNTIMEPM` puts the device in D3 when idle, which no hook
sees: BAR2 is not read out of D0, but turn it off (`idletime` iovar 0) before
capturing.

## What a watchpoint cannot see

- **The d11 microcode's own accesses.** Watchpoints fire on ARM accesses; the
  PSM reads and writes SHM by itself, so firmware↔ucode traffic shows only the
  firmware's side.
- **DMA**, which bypasses the ARM entirely.
- Anything after the firmware enables the MMU — it does not, on this image.

Not measured: whether a watchpointed *load* from a device register performs
the read before the abort. If it does, a clear-on-read register would be read
twice.

## Build

Drop this directory and `../efw-common` into an OpenWrt 25.12.6 SDK for
bcm53xx/generic as `package/kernel/efw-monitor-dbg` and
`package/kernel/efw-common`, then `make package/efw-monitor-dbg/compile V=s`,
and install the resulting `kmod-efw-monitor-dbg` package on the router.

Elsewhere, e.g. a vendor kernel 4.4, build out of tree against the configured
tree of the kernel the device runs (4.4 or later):

```sh
make -C src KDIR=/path/to/kernel ARCH=arm CROSS_COMPILE=arm-linux-gnueabi-
```

`tracer/tracer.bin` and `tracer/tracer.offsets` are pre-built and committed,
so patching needs no ARM toolchain. If you change `tracer.S`, rebuild both
with `tracer/build.sh` (`CROSS=` to point at another binutils); `patch_fw.py`
takes the entry points, the parameter block's layout and the number of
watchpoints from the offsets file. `tracer/emu_test.py` runs the blob's
handlers under the unicorn emulator (`pip install unicorn`), access by
access, and checks the ring: records, gaps, skips and waits.
