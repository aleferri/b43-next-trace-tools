/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The entry points the patched vendor modules import (tools/wlmmio_patch.py):
 * the stub calls wlmmio_emulate(); the bcm419_ioremap/iounmap imports are
 * redirected to wlmmio_ioremap()/wlmmio_iounmap(), with bcm419_ioremap's ABI
 * (u64 physical address in r0:r1, size in r2); wl's osl_pci_write_config
 * import (exported by hnd.ko) to wlmmio_pci_write_config().
 */
#ifndef WLMMIO_H
#define WLMMIO_H

#include <linux/types.h>
#include <linux/compiler.h>

/* The descriptor wlmmio_patch.py puts after each stub */
struct wlmmio_site {
	u32 insn;	/* the original load/store */
	s32 ret_delta;	/* from the descriptor to the instruction after the site */
	u32 id;		/* module (31:24), site index (23:0) */
};

void wlmmio_emulate(u32 *frame, const struct wlmmio_site *site, u32 psr);
void __iomem *wlmmio_ioremap(u64 phys, size_t size);
void wlmmio_iounmap(volatile void __iomem *va);
void wlmmio_pci_write_config(void *osh, unsigned int offset, unsigned int size,
			     unsigned int val);

#endif /* WLMMIO_H */
