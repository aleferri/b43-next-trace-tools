# efw-monitor-dbg — trace the embedded firmware with monitor-mode debug

Records every access the chip's ARM makes to the d11 register window, using
the Cortex-A7's monitor-mode debug. "Monitor" here is ARM's monitor debug
mode, not 802.11 monitor mode.

The firmware is patched in place, in `/lib/firmware`. Nothing is reflashed:
brcmfmac reloads that file into dongle RAM on every `modprobe`, so reverting
is restoring the file.

Three pieces:

- `tracer/tracer.S` — a Thumb-2 blob that runs **on the A7**, inside the stock
  firmware. It arms a CP14 watchpoint on the d11 register window and appends
  a record per access to a ring in dongle RAM.
- `tools/patch_fw.py` — appends the blob, reserves the ring by moving the
  start of the firmware's heap, and re-aims the reset word and the two abort
  vectors. Needs no ARM toolchain.
- `src/` — a host module that drains the ring through BAR2 and serves it on
  debugfs, with brcmfmac loaded.

## How an access is traced

The host cannot drive this core's debug unit — `efw-dbgapb` found no CoreSight
behind the axi2apb bridge — so the watchpoint runs in **monitor mode** and the
Data Abort is serviced on the core.

A watchpointed access does not complete (measured by `efw-dbgcap`): the
architecture returns to the instruction that made it, so resuming re-triggers.
The handler steps over the access:

| | |
|---|---|
| Data Abort | note PC, DFAR, the instruction and Rt; disarm the watchpoint; set breakpoint 0 on the next instruction; return to the access with IRQ and FIQ masked, so it runs for real and nothing else runs before the breakpoint |
| Prefetch Abort | if it is our breakpoint, `R[Rt]` now holds the value stored or loaded: append the record, disarm the breakpoint, restore the interrupted code's IRQ/FIQ masks, re-arm the watchpoint, resume. Any other Prefetch Abort (a `BKPT`, a real fault) goes to the firmware's handler |

Two exceptions per access, and the only decoding on the core is where `Rt`
is. Breakpoint debug events are generated whether or not the instruction
passes its condition code, so the step completes inside IT blocks too; ARM
and Thumb code are both handled. The one access it cannot step is a load that
writes PC, which never targets d11 registers.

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
0x311dc0  ring header, then 8192 records (128 KiB)
0x331de0  new heap start, about 1 MiB of heap left below the top of RAM
```

The heap literal is per image. `patch_fw.py` knows images by their FWID and
checks the literal still holds X; for another image pass `--heap-literal`
with the file offset of the word loaded into `r0` before the call to
`hnd_arena_init`.

## Use

The d11 register base, if not the usual 0x18001000, is printed by
`efw-dbgapb` (read-only) as `d11 0x...`.

Patch the firmware, keeping the original:

```sh
cp /lib/firmware/brcm/brcmfmac4366c-pcie.bin ./orig.bin
tools/patch_fw.py orig.bin traced.bin --d11 0x18001000
cp traced.bin /lib/firmware/brcm/brcmfmac4366c-pcie.bin
```

It prints the `insmod` line. Then:

```sh
insmod efw_monitor_dbg ring=0x311dc0 d11=0x18001000
cat /sys/kernel/debug/efw_monitor_dbg/trace > init.txt &
modprobe brcmfmac
wifi up
cat /sys/kernel/debug/efw_monitor_dbg/status
```

A read blocks until there are records, so the `cat` can start before
brcmfmac. With several Broadcom radios, pick one with `pci=0000:01:00.0`.
To revert: copy `orig.bin` back and reload the driver.

The ring never overwrites. When it is full the tracer counts the record as
dropped and the trace says `# dropped N records`; with no reader at all it
keeps the first 8192 accesses of init. `--records` makes it larger.

One line per access, for example:

```
seq      pc       s addr     op value    rt  insn
00000000 00205e40 T d11+120  W4 00000004 r1  6039
00000001 00205e52 T d11+3fe  R2 0000c0de r0  f8b5 03fe
```

`s` is T (Thumb) or A (ARM). `op` is the direction and the access size in
bytes, decoded from the instruction (`*` for several registers, whose values
are not recorded). The value is masked to the access size.

`status` also shows whether `MDBGen` stuck and whether invasive debug is
allowed (`DBGAUTHSTATUS`). If `stepping` stays on the same PC, the tracer is
stuck on that access.

BAR2 is read only with brcmfmac bound and not in probe or remove, which reset
the chip. brcmfmac's own recovery reset (after a firmware crash) runs outside
that lock: stop the reader before triggering one.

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
`package/kernel/efw-common`, then `make package/efw-monitor-dbg/compile V=s`.
`tracer/tracer.bin` and `tracer/tracer.offsets` are pre-built and committed,
so patching needs no ARM toolchain. If you change `tracer.S`, rebuild both
with `tracer/build.sh` (`CROSS=` to point at another binutils); `patch_fw.py`
takes the entry points and the parameter block's layout from the offsets
file.
