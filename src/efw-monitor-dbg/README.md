# efw-monitor-dbg — trace the embedded firmware with monitor-mode debug

Records every access the chip's ARM makes to the d11 register window while
the firmware boots, using the Cortex-A7's monitor-mode debug. "Monitor" here
is ARM's monitor debug mode, not 802.11 monitor mode.

The firmware is patched in place, in `/lib/firmware`. Nothing is reflashed:
brcmfmac reloads that file into dongle RAM on every `modprobe`, so reverting
is restoring the file.

Three pieces:

- `tracer/tracer.S` — a 524-byte Thumb-2 blob that runs **on the A7**, inside
  the stock firmware. It arms a CP14 watchpoint on the d11 register window and
  appends a record per access to a ring in dongle RAM.
- `tools/patch_fw.py` — appends the blob and the ring to the firmware image
  and re-aims three words of it. Needs no ARM toolchain: the blob is
  position-independent and its parameter block is filled at patch time.
- `src/` — a host module that reads the ring through BAR2 and serves it on
  debugfs. Read-only, runs with brcmfmac loaded.

## How an access is traced

The host cannot drive this core's debug unit — `efw-dbgapb` found no CoreSight
behind the axi2apb bridge — so the watchpoint runs in **monitor mode** and the
Data Abort is serviced on the core.

A watchpointed access does not complete: the architecture returns to the
instruction that made it, so resuming re-triggers. Rather than decode and
emulate every load/store encoding the firmware might use, the handler steps
over the access:

| | |
|---|---|
| Data Abort | disarm the watchpoint, note PC / DFAR / Rt / width, set breakpoint 0 on the next instruction, return to the faulting one so it runs for real |
| Prefetch Abort | it has now run, so `R[Rt]` holds the value — stored or loaded. Write the record, disarm the breakpoint, re-arm the watchpoint, resume |

Two exceptions per access instead of one, but correct for **every** encoding:
the only decoding is width and `Rt`, which is the same two cases for all the
load/store forms (16-bit: `Rt` = bits[2:0]; 32-bit: `Rt` = hw2 bits[15:12]).

`DFAR` carries the address — measured valid on this A7 r0p5, despite ARMv7
leaving it UNKNOWN in general — so nothing has to be decoded to learn *where*.

## Use

Get the d11 register base from the EROM:

```sh
rmmod brcmfmac; insmod efw_dbgcap; dmesg | grep 'd11 '
```

Patch the firmware, keeping the original:

```sh
cd tools
cp /lib/firmware/brcm/brcmfmac4366c-pcie.bin ./orig.bin
./patch_fw.py orig.bin traced.bin --d11 0x18001000
cp traced.bin /lib/firmware/brcm/brcmfmac4366c-pcie.bin
```

It prints the ring address and the `insmod` line to use. Then:

```sh
insmod efw_monitor_dbg ring=0x312210 records=8192 d11=0x18001000
cat /sys/kernel/debug/efw_monitor_dbg/trace > init.txt &
modprobe brcmfmac
wifi up
cat /sys/kernel/debug/efw_monitor_dbg/status
```

Reads drain, so start the `cat` before loading brcmfmac to get the whole of
init. To revert: copy `orig.bin` back and reload the driver.

One line per access:

```
seq      pc       addr       value    width reg insn
00000000 002051f8 d11+120    00000004 w2    r3  6039
```

`insn` is the first instruction halfword; the PC is enough to find the rest in
the image.

## Where it goes in RAM, and the one thing to watch

The blob and the ring are appended past the end of the image, on the first
4 KiB boundary — 0x312000 for the stock 4366c image, with 1.2 MiB of RAM
above it. nexmon solves the same problem for the firmwares it supports with a
hand-found `PATCHSTART` (for 4366c0 / 10_10_122_20, 16 KiB at 0x2C3394, carved
out of the area reclaimed after the ucode upload); for this image there is no
such constant, so the region is simply taken from past the image and the
firmware is not told about it.

If the firmware's heap reaches that far, the ring gets overwritten and the
trace turns to garbage — visible immediately, and harmless. During init it has
room to spare. `efw-ramscan` measures it if a run ever looks wrong.

## What a watchpoint cannot see

- **The d11 microcode's own accesses.** Watchpoints fire on ARM accesses; the
  PSM reads and writes SHM by itself, so firmware↔ucode traffic shows only the
  firmware's side.
- **DMA**, which bypasses the ARM entirely.
- **An access made from an FIQ handler** that interrupts ours: FIQ is not
  masked on abort entry, and the watchpoint is disarmed in that window.
- Anything after the firmware enables the MMU — it does not, on this image.

## Build

Drop the directory into an OpenWrt 25.12.6 SDK for bcm53xx/generic as
`package/kernel/efw-monitor-dbg`, then `make package/efw-monitor-dbg/compile V=s`.
`tracer/tracer.bin` and `tracer/tracer.offsets` are pre-built and committed,
so patching needs no ARM toolchain. If you change `tracer.S`, rebuild both
with `tracer/build.sh` (`CROSS=` to point at another binutils); `patch_fw.py`
reads the offsets file, so the two cannot drift apart.
