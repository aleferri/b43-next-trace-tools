#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Check that the ARM32 trampoline table is unchanged from a git base ref."""

import argparse
import re
import subprocess
from pathlib import Path

TABLE = re.compile(r"static const u32 tramp_tmpl\[T_WORDS\] = \{(.*?)\};", re.S)


def words(body):
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    return [int(x, 0) for x in re.findall(r"\b(?:0x[0-9a-fA-F]+|0)\b", body)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--base-ref", default="main")
    args = parser.parse_args()

    repo = args.repo_root.resolve()
    source = args.source.resolve()
    relative = source.relative_to(repo).as_posix()
    base = subprocess.check_output(
        ["git", "-C", str(repo), "show", f"{args.base_ref}:{relative}"],
        text=True,
    )
    current = source.read_text()
    base_tables = TABLE.findall(base)
    current_tables = TABLE.findall(current)
    if not base_tables or len(current_tables) < 2:
        raise SystemExit("cannot locate the ARM32 trampoline tables")

    # The ARM32 implementation is the last table after the AArch64 port.
    base_words = words(base_tables[-1])
    current_words = words(current_tables[-1])
    if len(base_words) != 18 or len(current_words) != 18:
        raise SystemExit("unexpected ARM32 trampoline table size")
    if base_words != current_words:
        raise SystemExit(f"FAIL: ARM32 trampoline differs from {args.base_ref}")
    print(f"PASS: all 18 ARM32 trampoline words match {args.base_ref}")


if __name__ == "__main__":
    main()
