#!/usr/bin/env python3
"""Extract the real dhd readiness functions for the host state-machine test."""

import argparse
import re
from pathlib import Path


def function(source, signature):
    match = re.search(r"static\s+(?:void|int)\s+" + re.escape(signature), source)
    if not match:
        raise SystemExit("function not found: " + signature)
    start = match.start()
    brace = source.find("{", match.end())
    if brace < 0:
        raise SystemExit("function has no body: " + signature)

    depth = 0
    state = "code"
    i = brace
    while i < len(source):
        c = source[i]
        n = source[i + 1] if i + 1 < len(source) else ""
        if state == "code":
            if c == "/" and n == "*":
                state = "comment"
                i += 2
                continue
            if c == "/" and n == "/":
                state = "linecomment"
                i += 2
                continue
            if c == '"':
                state = "string"
            elif c == "'":
                state = "char"
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return source[start:i + 1]
        elif state == "comment":
            if c == "*" and n == "/":
                state = "code"
                i += 2
                continue
        elif state == "linecomment":
            if c == "\n":
                state = "code"
        elif state in ("string", "char"):
            if c == "\\":
                i += 2
                continue
            if (state == "string" and c == '"') or (state == "char" and c == "'"):
                state = "code"
        i += 1
    raise SystemExit("unterminated function: " + signature)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    source = Path(args.source).read_text()
    signatures = [
        "dhd_reset(int hook)",
        "dhd_started(int ret, void *bus)",
        "dhd_module_event(struct notifier_block *nb, unsigned long ev, void *data)",
        "read_allow_set(const char *val, const struct kernel_param *kp)",
    ]
    functions = [function(source, signature) for signature in signatures]
    output = "/* Generated from efw_monitor_dbg.c; do not edit. */\n\n" + "\n\n".join(functions) + "\n"
    Path(args.output).write_text(output)
    print("extracted readiness functions:", ", ".join(name.split("(", 1)[0] for name in signatures))


if __name__ == "__main__":
    main()
