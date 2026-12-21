// SPDX-License-Identifier: GPL-2.0
/* Native check of wlmmio_cond_pass() against the ARM ARM condition table. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t u32;
typedef int32_t s32;
typedef uint8_t u8;
#include "wlmmio_insn.h"

static bool ref(u32 cond, bool n, bool z, bool c, bool v)
{
	switch (cond) {
	case 0: return z;		case 1: return !z;
	case 2: return c;		case 3: return !c;
	case 4: return n;		case 5: return !n;
	case 6: return v;		case 7: return !v;
	case 8: return c && !z;		case 9: return !c || z;
	case 10: return n == v;		case 11: return n != v;
	case 12: return !z && n == v;	case 13: return z || n != v;
	default: return true;
	}
}

int main(void)
{
	unsigned int bad = 0;

	for (u32 cond = 0; cond < 15; cond++)
		for (u32 f = 0; f < 16; f++) {
			u32 psr = f << 28;
			bool want = ref(cond, f & 8, f & 4, f & 2, f & 1);

			if (wlmmio_cond_pass(cond, psr) != want) {
				printf("cond %u flags %x: got %d want %d\n", cond, f,
				       wlmmio_cond_pass(cond, psr), want);
				bad++;
			}
		}
	printf("240 cases, %u mismatches\n", bad);
	return bad != 0;
}
