# dhd trampoline validation

Host-side validation for the `dhd=1` hook in `efw_monitor_dbg.c`. The QEMU
test compiles the AArch64 implementation extracted verbatim from the module;
it does not use a second copy of the trampoline.

These tests do **not** replace the on-router smoke test. They do not load a
kernel module, patch a live `dhd`, access BAR2, or modify firmware.

## Files

- `tramp_test.c`: ABI, branch, relocation, download-success, and
  download-failure tests.
- `tramp_targets.c`: hook targets, including the A20 download function's exact
  `stp x29, x30, [sp, #-144]!` first instruction.
- `arm32_compile.c`: compile check for the extracted ARM32 implementation.
- `extract_snippet.py`: extracts the ARM64 or ARM32 block from the module.
- `extract_readiness.py`, `readiness_test.c`: compile the real readiness/reset/
  download/module-event functions and exercise the three-radio probe, failed
  downloads/probes, post-LIVE reset/release revocation, redownload, and removal.
- `check_arm32_template.py`: compares all 18 ARM32 template words with a git
  base ref (`main` by default).
- `check_dhd.py`: applies the hook-name scan and AArch64 `movable()` policy to
  a stock `dhd.ko`.
- `Makefile`: builds and runs the checks. Everything generated goes into the
  ignored `build/` directory.

The QEMU caller and targets are deliberately separate translation units.
Otherwise GCC's interprocedural register allocation can keep live values in
caller-saved registers because it knows the unpatched local target's exact
clobbers; the inserted hook would invalidate that assumption. The test also
makes trampoline memory executable and synchronizes each rewritten instruction
range with `__builtin___clear_cache`.

## Requirements

- Python 3 and GNU make.
- An AArch64 GCC/binutils toolchain and a statically linkable libc.
- `qemu-aarch64-static` (or set `QEMU=qemu-aarch64`).
- An ARM32 GCC for the ARM32 compile check.
- Git and the base ref for `arm32-template`.
- The stock `dhd.ko` and AArch64 `nm`/`objdump` for `check-dhd`.

Useful overrides:

| Variable | Default | Purpose |
|---|---|---|
| `AARCH64_CC` | `aarch64-linux-gnu-gcc` | AArch64 compiler |
| `AARCH64_NM` | `aarch64-linux-gnu-nm` | AArch64 symbol reader |
| `AARCH64_OBJDUMP` | `aarch64-linux-gnu-objdump` | AArch64 disassembler |
| `ARM_CC` | `arm-linux-gnueabi-gcc` | ARM32 compiler |
| `AARCH64_TOOLCHAIN_LIB` | empty | Optional toolchain `lib` directory |
| `ARM_TOOLCHAIN_LIB` | empty | Optional ARM32 toolchain `lib` directory |
| `QEMU` | `qemu-aarch64-static` | AArch64 user-mode emulator |
| `RUNS` | `20` | Number of identical QEMU runs required |
| `BASE_REF` | `main` | Git ref used for the ARM32 comparison |
| `DHD_KO` | `/tmp/a20-dhd.ko` | Stock AArch64 dhd module |

## Run on `owrt-build` for the Archer A20

```sh
cd ~/b43-nxt-a20/src/efw-monitor-dbg/tests/dhd-trampoline

A64=$HOME/A20v1_US_GPL/toolchain/opt/toolchains/crosstools-aarch64-gcc-5.3-linux-4.1-glibc-2.22-binutils-2.25/usr
A32=$HOME/A20v1_US_GPL/toolchain/opt/toolchains/crosstools-arm-gcc-5.3-linux-4.1-glibc-2.22-binutils-2.25/usr

make validate \
  AARCH64_CC="$A64/bin/aarch64-buildroot-linux-gnu-gcc" \
  AARCH64_NM="$A64/bin/aarch64-buildroot-linux-gnu-nm" \
  AARCH64_OBJDUMP="$A64/bin/aarch64-buildroot-linux-gnu-objdump" \
  AARCH64_TOOLCHAIN_LIB="$A64/lib" \
  ARM_CC="$A32/bin/arm-buildroot-linux-gnueabi-gcc.br_real" \
  ARM_TOOLCHAIN_LIB="$A32/lib" \
  DHD_KO=/tmp/a20-dhd.ko \
  BASE_REF=main
```

`validate` runs `aarch64`, `arm32`, `arm32-template`, `readiness`, and
`check-dhd`. If the stock dhd module is unavailable, run the first four without it:

```sh
make check \
  AARCH64_CC="$A64/bin/aarch64-buildroot-linux-gnu-gcc" \
  AARCH64_TOOLCHAIN_LIB="$A64/lib" \
  ARM_CC="$A32/bin/arm-buildroot-linux-gnueabi-gcc.br_real" \
  ARM_TOOLCHAIN_LIB="$A32/lib"
```

A successful AArch64 run prints:

```text
plain hook: ret=204 reset=2, arguments/sp/canary preserved
x8 hook: ret=feedface
x29/x30 hook: sentinel and caller frame preserved
download hook: ret=84 started=84 calls=1, sp/canary preserved
failed download: ret=-5, dhd_started not called
ldr prologue: ret=123456789abcdef0
OK: all AArch64 trampoline tests passed
PASS: 20 identical AArch64 QEMU runs
```

A successful readiness run finishes with:

```text
OK: all readiness tests passed using extracted module C
```

For the stock A20 dhd, `check-dhd` must find all three required hooks and
accept all six targets found in that binary. Its final line is:

```text
PASS: all required hooks present; all 6 targets accepted
```

Run individual targets with `make aarch64`, `make arm32`, `make readiness`,
`make arm32-template`, or `make check-dhd` and the same tool variables. Use
`make clean` to remove `build/`.

## Rebuild the kernel module against the OEM tree

With `A64` set as above:

```sh
cd ~/b43-nxt-a20/src/efw-monitor-dbg/src
KDIR=$HOME/A20v1_US_GPL/sdk/bcm963xx_router/kernel/linux-4.1
CROSS=$A64/bin/aarch64-buildroot-linux-gnu-
export LD_LIBRARY_PATH=$A64/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}

make KDIR="$KDIR" ARCH=arm64 CROSS_COMPILE="$CROSS" clean
make KDIR="$KDIR" ARCH=arm64 CROSS_COMPILE="$CROSS" W=1 -j4
strings efw_monitor_dbg.ko | grep '^vermagic='
sha256sum efw_monitor_dbg.ko
```

Expected vermagic:

```text
vermagic=4.1.27 SMP preempt mod_unload aarch64
```

Preserve the module outside the worktree before cleaning generated files:

```sh
cp efw_monitor_dbg.ko /tmp/a20-efw_monitor_dbg.ko
make KDIR="$KDIR" ARCH=arm64 CROSS_COMPILE="$CROSS" clean
```

## Still requires the router

The remaining validation is a serial-console smoke test on the A20 with one
radio isolated: load this module before dhd, confirm `dhd hooked, 6 functions`,
check gate transitions across download and reset, and only then read the BAR2
trace. No host-side test proves those device-specific reset and power paths.
