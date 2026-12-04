# efw-dbgapb — read the Cortex-A7 debug unit from the host, over axi2apb

The host-side counterpart of `efw-dbgcap`. It reads the A7's debug registers
**without running any code on the core**, through the chip's AXI→APB bridge
(`axi2apb`, SI core `0x301`) that the EROM lists.

`efw-dbgcap` has shown from inside the core that debug is fully authorised
(DBGAUTHSTATUS `0xff`) but that the core does not advertise its ROM table
(DBGDRAR Valid = 0). This module finds out whether the debug unit is reachable
from the host, which is the path to halting-debug watchpoints.

## What it does

1. Finds `armca7`, `d11` and `axi2apb` in the EROM, prints the d11 register
   base (what `efw-monitor-dbg` watches), and lists every slave and bridge
   region the EROM gives the bridge, with its size.
2. Checks that both cores are out of reset and clocked. If one is not, it
   stops (see below).
3. In each region looks for CoreSight at the base, and otherwise at +0x10000,
   where the Cortex-A7 debug map puts CPU0's debug unit (the offset DBGDSAR
   reports from inside the core), but only if the region is that large. A ROM
   table is walked **following only the component offsets it declares**
   (never a blind scan, which could stall the backplane). Where there is no
   signature it prints the word it read.
4. For each CoreSight component prints address, class, part, JEP106 designer
   (ARM reads `0x43b`) and DEVTYPE. For a core debug unit (DEVTYPE `0x15`) it
   decodes DBGDIDR, DBGAUTHSTATUS, DBGLSR (software lock), DBGOSLSR (OS
   Lock), DBGPRSR (power/reset/halted) and, when accessible, DBGDSCRext.

## Reads only, unless bringup=1

`rmmod brcmfmac` watchdog-resets the chip, and cores come back in reset:
`efw-dbgcap` found SYS_MEM down. An APB access to a block in reset or
unclocked can stall the backplane, so by default, if `armca7` or `axi2apb`
is down, the module prints the wrapper state and stops without touching the
APB.

With `bringup=1` it brings them up instead: `axi2apb` with a core reset, the
A7 into brcmfmac's download state (out of reset, clocked, CPUHALT held). These
wrapper writes are the only writes the module makes. The debug lock at `0xfb0`
is never touched.

DBGDSCRext is read only if DBGPRSR says the core is powered and DBGOSLSR says
the OS Lock is clear: otherwise the access can return an APB error. Reading
DBGPRSR clears its sticky power-down and reset bits.

Load it with brcmfmac unloaded (it refuses while a driver is bound) so the
BAR0 window is uncontended.

## What is known vs. assumed

Solid: the CoreSight ROM-table and ID-register layout (ARM IHI 0029) and the
ARMv7 memory-mapped debug register offsets are architectural, and the walk
verifies the component-ID signature before trusting anything.

To confirm on the bench:

1. **That a ROM table sits at one of the bridge's EROM addresses.** If none
   has the signature, the dumped words are the clue to where it really is.
2. **That the A7 cluster layout holds behind the bridge.** In the standard
   Cortex-A7 debug map CPU0's debug unit sits at ROM + 0x10000, the offset
   DBGDSAR reports from inside the core.

## Usage

```sh
rmmod brcmfmac
insmod efw_dbgapb              # reads only; stops if a core is down
# insmod efw_dbgapb bringup=1  # brings armca7 / axi2apb up first
dmesg | tail -60
rmmod efw_dbgapb
modprobe brcmfmac
wifi up
```

Expected shape (addresses illustrative):

```
efw_dbgapb:   d11 0x18001000
efw_dbgapb:   axi2apb slave 0x18200000 size 0x...
efw_dbgapb:   armca7 IOCTL 0x21 RESET_CTL 0x0: up
efw_dbgapb:   axi2apb IOCTL 0x1 RESET_CTL 0x0: up
efw_dbgapb:   @0x18200000  ROM table
efw_dbgapb:   @0x18210000  class coresight  part 0xc07 designer 0x43b devtype 0x15
efw_dbgapb:       DBGDIDR       0x3515f005  wps:4 bps:6 ctx:2 debug-arch:0x5
efw_dbgapb:       DBGAUTHSTATUS 0x000000ff  invasive NS:on S:on  non-invasive NS:on S:on
efw_dbgapb:       DBGLSR        0x........  software lock ...
efw_dbgapb:       DBGOSLSR      0x........  OS Lock ...
efw_dbgapb:       DBGPRSR       0x........  powered on, in reset off, halted off
efw_dbgapb:       DBGDSCRext    0x........  halting debug off, monitor debug off, halted off
```

The DBGDIDR read over APB should match the one `efw-dbgcap` reads with CP14.

## Build

With the OpenWrt 25.12.6 SDK for bcm53xx/generic, drop this directory and
`../efw-common` in as `package/kernel/efw-dbgapb` and
`package/kernel/efw-common`, then:

```sh
make defconfig
make package/efw-dbgapb/compile V=s
```

Install `bin/targets/bcm53xx/generic/packages/kmod-efw-dbgapb-*.apk` with
`apk add --allow-untrusted`. It never autoloads.
