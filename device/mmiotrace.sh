#!/bin/sh
# Usage: sh device/mmiotrace.sh [output [buffer-MiB]]
set -eu
trace=/sys/kernel/tracing
output=${1-trace.log}
size=${2-64}

usage() {
    echo "usage: $0 [output [positive-buffer-MiB]]" >&2
    exit 2
}

[ "$#" -le 2 ] && [ -n "$output" ] || usage
case "$size" in
    ''|0*|*[!0-9]*) usage ;;
esac
[ "$size" -le 2097151 ] || usage
kb=$((size * 1024))

# mmiotrace leaves CPU 0 online. Avoid allocating the requested buffer
# on every CPU before the tracer starts.
buffer=$trace/per_cpu/cpu0/buffer_size_kb
[ "$(cat "$trace/current_tracer")" = nop ] || {
    echo "another tracer is active" >&2
    exit 1
}
umask 077
exec 3>"$output"
echo "$kb" > "$buffer"
actual=$(cat "$buffer")
[ "$actual" -ge "$kb" ] || {
    echo "requested $kb KiB, got $actual" >&2
    exit 1
}

trap 'echo nop > "$trace/current_tracer"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
echo mmiotrace > "$trace/current_tracer"
cat "$trace/trace_pipe" >&3
