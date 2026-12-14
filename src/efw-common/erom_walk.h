/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Pure SI EROM walker: no kernel, no MMIO, no window logic. It reads the
 * EROM one 32-bit word at a time through a caller-supplied reader; the
 * modules drive it with ioread32 over a slid BAR0 window (efw_bp.c).
 *
 * The descriptor format and the emitted fields mirror erom_cores() in
 * src/b43trace/bus/mmio2ops.py exactly; see that function for the authority.
 */
#ifndef EROM_WALK_H
#define EROM_WALK_H

#include <linux/types.h>

/* Read the EROM word at zero-based index @idx. Returns 0 (success) with the
 * word in *out, or negative if that index cannot be reached (e.g. a window
 * move was refused); a negative return ends the walk as a truncation. */
typedef int (*erom_read_fn)(void *ctx, u32 idx, u32 *out);

/* Reported for each core as it is completed. @naddr address descriptors are
 * in @addr[0..naddr-1]; a core with none reports naddr==0. */
struct erom_core {
	u32 id;
	u32 mfg;
	u32 rev;
	u32 addr[8];		/* region base */
	u32 addrhi[8];		/* its high 32 bits, 0 for a 32-bit base */
	u32 size[8];		/* region size in bytes */
	u8  kind[8];		/* 0 slave, 1 bridge, 2 swrap, 3 mwrap */
	unsigned naddr;
};

typedef void (*erom_emit_fn)(void *ctx, const struct erom_core *c);

/* Walk from word index @start. Returns the number of cores emitted, or
 * negative on a structural problem (too long -> likely a misread). */
int erom_walk(erom_read_fn read, void *read_ctx,
	      erom_emit_fn emit, void *emit_ctx, u32 start);

const char *erom_core_name(u32 id);

#endif /* EROM_WALK_H */
