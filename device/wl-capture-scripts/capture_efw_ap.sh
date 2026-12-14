#!/bin/sh
# capture_efw_ap.sh [ifname] [profile...]: bring a dhd radio up as an AP and walk chanspecs, slowly,
# while efw-monitor-dbg traces the firmware (dhd=1, reader running, firmware patched with --block).
# Each chanspec is {down; chanspec; up; bss up}. After each command the script waits for the ring
# to drain (pending <= DRAIN) and then SETTLE seconds more: the firmware waits on a full ring, so a
# step taken while the reader is behind would run against a stalled firmware.
# It prints `head` before each command: the trace's seq where that command's accesses start.
#
# Profiles are those of capture_profiles.sh, copied next to this script: 20 40 80, 20dfs 40dfs
# 80dfs, 20meteo 40meteo 80meteo, 2g20; `5g` for every 5 GHz one, `all` for every one, in that
# order. With no profile it walks CHANSPECS, a few non-DFS samples. Chanspecs the radio or the country refuses
# are skipped. Radar channels get `spect 1` and `radar 1`, set once before the first of them,
# and after `bss up` wait out the CAC: SETTLE_DFS (70) or SETTLE_METEO (620) seconds.
#
# Env: SSID (efw-test), COUNTRY (IT), SETTLE (20), DRAIN (64), ROUNDS (1), CHANSPECS,
# SETTLE_DFS (70), SETTLE_METEO (620). `5g` takes about three hours, an hour and a half of it in
# CACs; run it detached: nohup sh capture_efw_ap.sh wl0 5g > /tmp/sweep.log 2>&1 &
# Only shell builtins plus wl and sleep.

IF=${1:-wl0}
[ $# -gt 0 ] && shift
SSID=${SSID:-efw-test}
COUNTRY=${COUNTRY:-IT}
SETTLE=${SETTLE:-20}
DRAIN=${DRAIN:-64}
ROUNDS=${ROUNDS:-1}
SETTLE_DFS=${SETTLE_DFS:-70}
SETTLE_METEO=${SETTLE_METEO:-620}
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
		n=`field pending` || { echo "the ring is not readable:" >&2; cat "$ST" >&2; exit 1; }
		[ "$n" -le "$DRAIN" ] && break
		if [ "$n" = "$last" ]; then still=$((still + 1)); else still=0; fi
		[ $still -ge 30 ] && { echo "pending stuck at $n: is the reader running?" >&2; exit 1; }
		last=$n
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

# cycle <chanspec> <cac seconds>
cycle() {
	echo "--- round $r, $1"
	run down
	run chanspec "$1" || { echo "    $1 refused, skipped"; return 0; }
	run up
	run bss up
	if [ "$2" -gt 0 ]; then
		echo "    CAC: $2 s"
		sleep "$2"
		drain
		echo "    dfs_status: `wl -i $IF dfs_status 2>&1`"
	fi
	report
}

radar_on() {
	[ -n "$RADAR" ] && return 0
	RADAR=1
	run down
	run spect 1
	run radar 1
}

# walk <profile>: every chanspec of a capture_profiles.sh profile.
walk() {
	profilo "$1"
	cac=0
	case "$1" in
	*dfs)   cac=$SETTLE_DFS; radar_on ;;
	*meteo) cac=$SETTLE_METEO; radar_on ;;
	esac
	for c in $LIST; do
		cycle "$BAND$c/$BW" "$cac"
	done
}

[ -r "$ST" ] || { echo "no $ST: load efw_monitor_dbg and mount debugfs" >&2; exit 1; }
wl -i "$IF" status > /dev/null 2>&1 || { echo "'wl -i $IF status' fails" >&2; exit 1; }
if [ $# -gt 0 ]; then
	DIR=${0%/*}
	[ "$DIR" = "$0" ] && DIR=.
	[ -f "$DIR/capture_profiles.sh" ] || { echo "no $DIR/capture_profiles.sh: copy it next to this script" >&2; exit 1; }
	. "$DIR/capture_profiles.sh"
	case "$1" in
	all) set -- $PROFILI ;;
	5g)  l=; for p in $PROFILI; do case "$p" in 2g*) ;; *) l="$l $p" ;; esac; done; set -- $l ;;
	esac
	for p in "$@"; do
		profilo "$p" || { echo "unknown profile '$p': $PROFILI, 5g or all" >&2; exit 1; }
	done
fi
drain

run down
run ap 1
run country "$COUNTRY" || echo "country $COUNTRY refused: see 'wl -i $IF country list'"
run ssid "$SSID"

r=0
while [ $r -lt "$ROUNDS" ]; do
	r=$((r + 1))
	if [ $# -eq 0 ]; then
		for cs in $CHANSPECS; do
			cycle "$cs" 0
		done
	else
		for p in "$@"; do
			echo "=== profile $p"
			walk "$p"
		done
	fi
done

echo "--- done"
report
cat "$ST"
