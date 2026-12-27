# pcsamp

A sampling profiler for a router whose kernel has no perf. I wrote it to see
where the CPU time goes while the Wi-Fi driver is under load.

`pcsamp.ko` runs a timer on every CPU, 1993 times a second by default, and
notes the interrupted PC and LR, the task and whether it was a task, a softirq
or user space. `tools/pcprof.py` turns that into a profile on the host.

## Needs

- a 32-bit ARM kernel with debugfs and high resolution timers. I built and ran
  it on 6.12 and 6.18 (from 6.15 on it uses hrtimer_setup(), which replaced
  hrtimer_init());
- the kernel's build tree, configured as the one on the router;
- root on the router, and Python 3 on the host.

## Build

```sh
make KDIR=/path/to/kernel ARCH=arm CROSS_COMPILE=arm-linux-gnueabi-
make check      # pcprof.py on made up samples, no kernel needed
```

## Use

```sh
# router: start the load first, then sample 10 seconds of it
insmod pcsamp.ko secs=20
echo 10 > /sys/kernel/debug/pcsamp/ctl; sleep 10
cat /sys/kernel/debug/pcsamp/samples > /tmp/samples
cat /proc/kallsyms > /tmp/kallsyms
for p in /proc/[0-9]*; do echo "${p#/proc/} $(cat $p/comm)"; done > /tmp/ps

# host, with the three files copied over
tools/pcprof.py samples kallsyms --ps ps
```

What comes out looks like this (the numbers are made up):

```
cpu0 busy  50 %  softirq 50
cpu1 busy 100 %  user 100
busy in all: 150 % of one CPU

by module:  user 100.0  wlan 30.0  vmlinux 20.0
by task:    iperf3 100.0  softirq 50.0

 share of busy  function
100.0%   66.7%  user: iperf3 [user]
 30.0%   20.0%  rx_poll [wlan]
 20.0%   13.3%  copy_page  <- tx_done 100%
```

Parameters: `hz` (samples a second on each CPU) and `secs` (the longest run,
it sets the size of the buffers: 12 bytes a sample). Writing 0 to `ctl` stops a
run, a new run overwrites the old one.

## Limits

- Code that runs with interrupts off is counted at the place that turns them
  on again. Time in hard interrupt handlers shows up the same way.
- The caller comes from LR, which is only right in functions that have not
  called anything yet. That is why only the small helpers show it.
- No call graphs, and user space is one line per process.
