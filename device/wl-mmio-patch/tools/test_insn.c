// SPDX-License-Identifier: GPL-2.0
/* Native check of wlmmio_insn.h against test_insn.py's vectors (stdin). */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t u32;
typedef int32_t s32;
typedef uint8_t u8;
#include "wlmmio_insn.h"

int main(void)
{
	unsigned int n = 0, bad = 0, width, load, rt, wb;
	u32 insn, psr, regs[15], va, newb;
	struct wlmmio_access a;

	for (;;) {
		if (scanf("%x %x", &insn, &psr) != 2)
			break;
		for (int i = 0; i < 15; i++)
			scanf("%x", &regs[i]);
		scanf("%x %u %u %u %u %x", &va, &width, &load, &rt, &wb, &newb);
		wlmmio_decode(insn, regs, psr, &a);
		n++;
		if (a.va != va || a.width != width || a.load != load || a.rt != rt ||
		    a.wb != wb || (wb && a.new_base != newb)) {
			bad++;
			printf("insn %08x: got va %08x w%u l%u rt%u, want %08x w%u l%u rt%u\n",
			       insn, a.va, a.width, a.load, a.rt, va, width, load, rt);
		}
	}
	printf("%u vectors, %u mismatches\n", n, bad);
	return bad != 0;
}
