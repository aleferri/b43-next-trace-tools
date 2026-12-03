#!/bin/sh
# Rebuild tracer.bin and tracer.offsets from tracer.S. Needs any ARM
# binutils, e.g. the SDK's staging_dir/toolchain-*/bin/arm-openwrt-linux-*.
# patch_fw.py reads the offsets, so the two cannot drift apart.
set -e
CROSS="${CROSS:-arm-none-eabi-}"
cd "$(dirname "$0")"
${CROSS}as -mcpu=cortex-a7 -mthumb tracer.S -o tracer.o
${CROSS}ld -T tracer.ld tracer.o -o tracer.elf
${CROSS}objcopy -O binary tracer.elf tracer.bin
${CROSS}nm tracer.elf | awk '$2=="T" && ($3=="tramp"||$3=="dabt"||$3=="pabt") \
	{ printf "%s=0x%s\n", $3, $1 }' | sort > tracer.offsets
rm -f tracer.o tracer.elf
cat tracer.offsets
echo "tracer.bin: $(wc -c < tracer.bin) bytes"
