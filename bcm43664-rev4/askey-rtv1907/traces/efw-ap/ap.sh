#!/bin/sh
# ap.sh [ifname]: bring the radio up as an AP and walk a few sample chanspecs, slowly, while
# efw-monitor-dbg traces the firmware (dhd=1, reader running, firmware patched with --block).
# Each step is {down; chanspec; up; bss up}, and after each command the script waits for the ring
# to drain (pending <= DRAIN) and then SETTLE seconds more: the firmware waits on a full ring, so a
# step taken while the reader is behind would run against a stalled firmware.
# It prints `head` before each command: the trace's seq where that command's accesses start.
# Env: SSID (efw-test), COUNTRY (IT), SETTLE (20), DRAIN (64), ROUNDS (1), CHANSPECS (below).
# Rejected chanspecs are skipped; the defaults have no radar channel, so there is no CAC to wait.
# Only shell builtins plus wl and sleep. usage: sh ap.sh wl0 | tee ap.log

IF=${1:-wl0}
SSID=${SSID:-efw-test}
COUNTRY=${COUNTRY:-IT}
SETTLE=${SETTLE:-20}
DRAIN=${DRAIN:-64}
ROUNDS=${ROUNDS:-1}
CHANSPECS=${CHANSPECS:-"36/20 48/20 36/40 44/40 36/80 149/20 149/80"}
ST=/sys/kernel/debug/efw_monitor_dbg/status

# field <name>: the first word after <name> in status, without a trailing comma.
field() {
	while read k v rest; do
		[ "$k" = "$1" ] && { echo "${v%,}"; return 0; }
	done < "$ST"
	return 1
}

# Wait for pending <= DRAIN, then SETTLE seconds. Stops the run if the ring cannot be read or
# pending does not move for 30 s: with no reader the firmware crawls, and so would every step.
drain() {
	last=; still=0
	while :; do
		p=`field pending` || { echo "the ring is not readable:" >&2; cat "$ST" >&2; exit 1; }
		[ "$p" -le "$DRAIN" ] && break
		if [ "$p" = "$last" ]; then still=$((still + 1)); else still=0; fi
		[ $still -ge 30 ] && { echo "pending stuck at $p: is the reader running?" >&2; exit 1; }
		last=$p
		sleep 1
	done
	sleep "$SETTLE"
}

# run <command...>: note where it starts in the trace, run it, wait for the ring.
run() {
	echo "seq `field head`: wl -i $IF $*"
	wl -i "$IF" "$@"
	rc=$?
	drain
	return $rc
}

report() {
	echo "    chanspec `wl -i $IF chanspec 2>&1`, bss `wl -i $IF bss 2>&1`;" \
	     "dropped `field dropped`, waits `field waits`"
}

[ -r "$ST" ] || { echo "no $ST: load efw_monitor_dbg and mount debugfs" >&2; exit 1; }
wl -i "$IF" status > /dev/null 2>&1 || { echo "'wl -i $IF status' fails" >&2; exit 1; }
drain

run down
run ap 1
run country "$COUNTRY" || echo "country $COUNTRY refused: see 'wl -i $IF country list'"
run ssid "$SSID"

r=0
while [ $r -lt "$ROUNDS" ]; do
	r=$((r + 1))
	for cs in $CHANSPECS; do
		echo "--- round $r, $cs"
		run down
		run chanspec "$cs" || { echo "    $cs refused, skipped"; continue; }
		run up
		run bss up
		report
	done
done

echo "--- done"
report
cat "$ST"
