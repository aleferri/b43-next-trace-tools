# efw-ramscan — find dongle RAM the running firmware does not use

A tracer running on the chip's Cortex-A7 needs somewhere for its handler and
its ring buffer. nexmon answers this per firmware version with a hand-found
`PATCHSTART` (for the 4366c0 / 10_10_122_20 it is 16 KiB at 0x2C3394, carved
out of the area reclaimed after the ucode upload). For a firmware nobody has
characterised there is no such constant, and guessing means landing in the
heap.

This measures it instead, and only ever reads.

BAR2 is a linear window onto dongle memory with no window register, so reading
it disturbs nothing. Unlike `efw-dbgcap` and `efw-dbgapb`, this module is meant
to run **with brcmfmac loaded and the radio up**. It checksums every 4 KiB page
twice, `delay_ms` apart, and classifies each:

| | |
|---|---|
| `zero` | all zero in both passes — never written since load |
| `unchanged` | same checksum, not all zero — code or constant data |
| `changed` | checksum moved — live memory |

A run of `zero` pages above the end of the firmware image is a candidate patch
region.

## Usage

```sh
modprobe brcmfmac
wifi up
# put the firmware to work, so idle memory is not mistaken for unused memory
iperf3 -c <host> &
insmod efw_ramscan
dmesg | tail -40
rmmod efw_ramscan
```

Defaults are the 4365/4366 family: `start=0x200000`, `size=0x240000`
(`RAMSTART`/`RAMSIZE` as nexmon has them for the 4366c0), `delay_ms=3000`.

Output is one line per run of pages in the same state:

```
efw_ramscan:   0x0200000-0x0310fff   1092 KiB  unchanged
efw_ramscan:   0x0311000-0x0315fff     20 KiB  changed
efw_ramscan:   0x0316000-0x043efff   1188 KiB  zero
efw_ramscan:   0x043f000-0x043ffff      4 KiB  unchanged
```

## What it can and cannot tell you

It cannot prove a page is never used — only that nothing wrote to it while we
watched. So:

- run it under load, and repeat with different traffic (a scan, an
  association, a large transfer) before trusting a region;
- prefer a candidate in the middle of a large `zero` run, away from the edges
  of whatever the firmware is allocating;
- the top of RAM is where brcmfmac puts the NVRAM, so expect a small
  `unchanged` region there and stay below it.

A `changed` region is live, a `zero` region is merely untouched so far.
