#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Apply the dhd hook scan and AArch64 prologue policy to a stock dhd.ko."""

import argparse
import re
import subprocess

HOOKS = [
    "dhd_bus_download_firmware",
    "pcie_watchdog_reset",
    "si_core_reset",
    "si_core_disable",
    "dhdpcie_free_irq",
    "dhdpcie_bus_release",
    "dhd_bus_release_dongle",
    "dhdpcie_bus_release_dongle",
]
DHD_REQUIRED = 3
MAX_PATCH = 2 * len(HOOKS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dhd_ko")
    parser.add_argument("--nm", default="aarch64-linux-gnu-nm")
    parser.add_argument("--objdump", default="aarch64-linux-gnu-objdump")
    args = parser.parse_args()

    nm = subprocess.check_output([args.nm, "-n", args.dhd_ko], text=True)
    found = {}
    for line in nm.splitlines():
        fields = line.split()
        if len(fields) < 3 or not re.fullmatch(r"[0-9a-fA-F]+", fields[0]):
            continue
        address, kind, name = int(fields[0], 16), fields[-2], fields[-1]
        if kind.lower() != "t":
            continue
        for hook, expected in enumerate(HOOKS):
            if name == expected or name.startswith(expected + "."):
                found.setdefault(address, (hook, name))
                break

    if len(found) > MAX_PATCH:
        raise SystemExit(f"FAIL: {len(found)} matches exceed MAX_PATCH={MAX_PATCH}")
    missing = [HOOKS[i] for i in range(DHD_REQUIRED)
               if not any(hook == i for hook, _ in found.values())]
    if missing:
        raise SystemExit("FAIL: required hooks missing: " + ", ".join(missing))

    disassembly = subprocess.check_output(
        [args.objdump, "-d", args.dhd_ko], text=True
    )
    instructions = {}
    for line in disassembly.splitlines():
        match = re.match(r"\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(.+)", line)
        if match:
            instructions[int(match.group(1), 16)] = (
                int(match.group(2), 16), match.group(3)
            )

    for address, (hook, name) in sorted(found.items()):
        try:
            word, text = instructions[address]
        except KeyError as exc:
            raise SystemExit(f"FAIL: no instruction found for {name}") from exc
        movable = (
            (word & 0xFFC07FFF) == 0xA9807BFD
            or (word & 0xFFC00000) in (0xF9400000, 0xB9400000)
        )
        if not movable:
            raise SystemExit(f"FAIL: {name} starts with unsupported {word:08x}")
        print(f"{address:08x}  {word:08x}  {name:<32} {text}")

    print(f"PASS: all required hooks present; all {len(found)} targets accepted")


if __name__ == "__main__":
    main()
