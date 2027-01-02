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
[ "$(cat "$trace/tracing_on")" = 1 ] || {
    echo "tracing is disabled" >&2
    exit 1
}
echo "$kb" > "$buffer"
actual=$(cat "$buffer")
[ "$actual" -ge "$kb" ] || {
    echo "requested $kb KiB, got $actual" >&2
    exit 1
}

umask 077
exec 3>"$output"

# A signal sent to the shell alone must also stop a blocked reader.
stop() {
    trap '' INT TERM HUP
    if [ -n "${reader:-}" ]; then
        kill "$reader" 2>/dev/null || :
        wait "$reader" 2>/dev/null || :
    fi
    echo nop > "$trace/current_tracer" || exit 1
}
reader=
trap stop EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
echo mmiotrace > "$trace/current_tracer"
cat "$trace/trace_pipe" >&3 &
reader=$!
status=0
wait "$reader" || status=$?
reader=
exit "$status"
