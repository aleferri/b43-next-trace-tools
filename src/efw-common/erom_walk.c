// SPDX-License-Identifier: GPL-2.0
/*
 * SI EROM walk, a faithful C port of erom_cores() in mmio2ops.py.
 *
 * Descriptor words, by the low bits:
 *   (w & 0xe) == 0xe : terminator, ends the EROM.
 *   !(w & 1)         : not valid, stepped over one word (as bcma does).
 *   (w & 0x6) == 4   : address descriptor. base = w & ~0xfff; kind = w[7:6]
 *                      (0 slave, 1 bridge, 2 swrap, 3 mwrap). If w&8, a
 *                      64-bit base: the next word is the high 32 bits,
 *                      reported in addrhi.
 *                      Size: 4 KB << w[5:4], or, if (w & 0x30) == 0x30, the
 *                      size descriptor that follows (size = szw & ~0xfff),
 *                      plus its own high word when its bit 3 is set (sizes
 *                      above 4 GB are not represented). Attaches to the
 *                      current core.
 *   (w & 0xe) == 0   : component descriptor, two words. id = w[19:8],
 *                      mfg = w[31:20], rev = cib[31:24] from the second
 *                      word. Starts a new core.
 *   anything else    : stepped over one word.
 */

#include <linux/types.h>
#include "erom_walk.h"

const char *erom_core_name(u32 id)
{
	switch (id) {
	case 0x800: return "chipcommon";
	case 0x812: return "d11";
	case 0x83c: return "pcie2";
	case 0x83e: return "armcr4";
	case 0x847: return "armca7";
	case 0x849: return "sysmem";
	case 0x82a: return "armcm3";
	case 0x81a: return "usb20dev";
	case 0x840: return "gci";
	case 0x820: return "pcie";
	case 0x827: return "pmu";
	case 0x135: return "default";
	case 0x367: return "oob-router";
	case 0x366: return "erom";
	case 0x301: return "axi2apb";
	default:    return "?";
	}
}

int erom_walk(erom_read_fn read, void *rctx,
	      erom_emit_fn emit, void *ectx, u32 start)
{
	struct erom_core cur;
	bool have = false;
	u32 i = start;
	int ncores = 0;
	int guard = 0;

	cur.naddr = 0;

	for (;;) {
		u32 w, cib;

		if (guard++ > 4096)
			return -1;		/* too long: likely a misread */
		if (read(rctx, i, &w) < 0)
			break;			/* truncation ends the walk */

		if ((w & 0xe) == 0xe)		/* terminator */
			break;

		if (!(w & 1)) {			/* not valid */
			i++;
			continue;
		}

		if ((w & 0x6) == 4) {		/* address descriptor */
			u32 base = w & ~0xfffu, hi = 0;
			unsigned kind = (w >> 6) & 3;
			u32 size = 0x1000u << ((w >> 4) & 3);

			i++;
			if (w & 8) {		/* 64-bit base high word */
				if (read(rctx, i, &hi) < 0)
					break;
				i++;
			}
			if ((w & 0x30) == 0x30) {
				u32 szw;

				if (read(rctx, i, &szw) < 0)
					break;
				size = szw & ~0xfffu;
				if (szw & 8)
					i++;
				i++;
			}
			if (have && cur.naddr < 8) {
				cur.addr[cur.naddr] = base;
				cur.addrhi[cur.naddr] = hi;
				cur.kind[cur.naddr] = (u8)kind;
				cur.size[cur.naddr] = size;
				cur.naddr++;
			}
			continue;
		}

		if ((w & 0xe) == 0) {		/* component descriptor */
			if (have) {
				emit(ectx, &cur);
				ncores++;
			}
			if (read(rctx, i + 1, &cib) < 0)
				break;
			cur.id = (w >> 8) & 0xfff;
			cur.mfg = w >> 20;
			cur.rev = cib >> 24;
			cur.naddr = 0;
			have = true;
			i += 2;
			continue;
		}

		i++;				/* unknown tag */
	}

	if (have) {
		emit(ectx, &cur);
		ncores++;
	}
	return ncores;
}
