# efw-bpdump — a Broadcom PCIe chip's backplane, as words

The registers a model of the chip needs (b43-tools' `backplane.CHIPS`, the
dongle emulation), read from the router: the EROM to its terminator, every
agent, ChipCommon, the PMU with its indirect tables, GCI, the PCIe core,
the other cores when they are up, and the ROM. Nothing is decoded but the
EROM, to know where to read; the decoding is the host's.

It runs in userspace: the window register (configuration 0x80) is written
in the function's sysfs `config`, BAR0 is `resource0` mapped. No module to
build for the kernel. It refuses to run while a driver is bound, enables
the function if no driver has, and puts the window back where it was.

## Building

As an OpenWrt package (`Makefile`, the efw-* modules' layout: `efw-common`
next to it), or by hand with the router's toolchain:

```sh
$CC -O2 -Wall -include src/uapi_compat.h -I../efw-common -o efw-bpdump \
    src/efw_bpdump.c src/bp_sysfs.c ../efw-common/erom_walk.c
```

## Running

The output is streamed: run it over ssh, into a file on the PC, so that
what was read before a hang is kept (`/tmp` on the router is RAM).

```sh
ssh root@router efw-bpdump 0000:01:00.0 > cold-0.txt
ssh root@router efw-bpdump -a 0000:01:00.0 > cold-0-a.txt
```

Reset values are the cold chip's: boot without brcmfmac/dhd loaded
(OpenWrt: move `/etc/modules.d/*brcmfmac*` away and reboot), dump, then
`-a`. Where the driver cannot be kept from loading (the FASTGate's dhd),
remove it and dump the state it leaves.

The ROM is read only while SYSMEM is up; dhd and brcmfmac leave it in
reset. `-u` brings it up as brcmfmac does to read its banks, and puts it
back after:

```sh
ssh root@router efw-bpdump -u 0000:01:00.0 > after-dhd-0.txt
```

| option | |
|---|---|
| (none) | the configuration space, ChipCommon 0x000-0x7ff, the EROM, each agent's registers (aidmp.h's), the PMU, GCI and PCIe cores whole and the PMU's tables, every other Broadcom core whose agents say up (clocked, not forced, out of reset: its first region, 64 KiB at most), SYSMEM's region at 0, the ROM the ARM boots from |
| `-a` | the risky reads, last: ChipCommon 0x800-0xfff (the SPROM/OTP shadow), each agent's whole 4 KiB, the ARM components' registers (OOB router, AXI2APB...) but the default slave and the empty space, the CA7's other regions, BAR0 0x2000-0x7fff as BAR0 maps it |
| `-m` | SYSMEM's other regions, the RAM, whole |
| `-u` | SYSMEM brought up for its reads (`brcmf_chip_ai_resetcore`, no core flags), then put back in the reset and ioctrl it had |
| `-f` | the cores and memories whose agents say down, too: a read of a core in reset can hang the backplane, and the PCIe link with it |
| `-n` | no writes: the PMU's tables are left out; not with `-u` |
| `-r ADDR:LEN` | a backplane range, too (up to 16) |

Never read: regions above 4 GiB, the PCIe core's regions past its
registers (they are the host's memory, seen from the chip), the ARM
default slave and the empty space (decode errors).

The only writes are the window, unless `-n` the selectors of the PMU's
resource, chip control, regulator control and PLL control tables (0x620,
0x650, 0x658, 0x660), each put back after its 32 entries, and with `-u`
SYSMEM's ioctrl and resetctrl.

## Output

```
# efw-bpdump 0000:01:00.0                    notes, states, errors
# resource 0x00000000c0800000 ...            sysfs' resource lines
== pci-config 0 0x1000                       a section: name, base, length
00000000: 436514e4 00100006 ...              address: up to 8 words
== erom 0x1810a000 0xe8
# core 0x849 sysmem rev 3 mfg 0x4bf  slave 0x18002000+0x1000 ...
== mwrap-812 0x18101400 0xc                  an agent: kind and core id
# state 0x812 mwrap 0x18101000 ioctrl 0x00000000 resetctrl 0x00000001
# skipped 0x812: down (-f reads it anyway)
== pmu-resources 0x18005620 0x40             a table: index: data [data2]
00: 00000000 00000000
== sysmem-rom 0x00000000 0x...
# end
```

The words are the chip's, little-endian values as read. `????????` is a
word the chip answered with an error: an external abort, SIGBUS, which
the tool survives; the kernel logs each one (`Unhandled fault: external
abort on non-linefetch`). A 4366 that dhd has let go (FASTGate, dhd
removed) answers so from ChipCommon 0x10, the OTP's first register, and
for the PMU core's first 256 bytes. A section with any says how many; a
memory is left after 1024 in a row, with a `# error` line. `# end` is the
last line of a complete run.
