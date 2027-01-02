#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Extract one trampoline implementation verbatim from efw_monitor_dbg.c."""

import argparse
from pathlib import Path

MARKERS = {
    "arm64": (
        "#if defined(CONFIG_ARM64)\n",
        "#else\t/* CONFIG_ARM: 32-bit trampolines */",
    ),
    "arm32": (
        "#else\t/* CONFIG_ARM: 32-bit trampolines */\n",
        "\n#endif\n\n/* Hook @mod",
    ),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--arch", choices=sorted(MARKERS), required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    text = args.source.read_text()
    start_marker, end_marker = MARKERS[args.arch]
    try:
        start = text.index(start_marker) + len(start_marker)
        end = text.index(end_marker, start)
    except ValueError as exc:
        raise SystemExit(f"cannot find {args.arch} markers in {args.source}") from exc

    snippet = text[start:end]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(snippet)
    print(f"extracted {args.arch}: {len(snippet.splitlines())} lines -> {args.output}")


if __name__ == "__main__":
    main()
