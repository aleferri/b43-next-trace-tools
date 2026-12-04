/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Backplane access through the BAR0 window, and the bcma wrapper sequences
 * of brcmfmac (chip.c) on top of it.
 */
#ifndef EFW_BP_H
#define EFW_BP_H

#include <linux/pci.h>
#include "erom_walk.h"

#define EFW_CC_BASE		0x18000000u
#define EFW_WIN_SIZE		0x1000u

#define EFW_ARMCA7_COREID	0x847
#define EFW_SYSMEM_COREID	0x849
#define EFW_PCIE2_COREID	0x83c
#define EFW_D11_COREID		0x812
#define EFW_AXI2APB_COREID	0x301

struct efw_bp {
	struct pci_dev *pdev;
	void __iomem *bar0;
	u32 cur_win;
	bool win_valid;
};

int efw_bp_read(struct efw_bp *bp, u32 addr, u32 *val);
int efw_bp_write(struct efw_bp *bp, u32 addr, u32 val);

/* Walk the EROM ChipCommon points at; @emit is called once per core. */
int efw_erom_scan(struct efw_bp *bp, erom_emit_fn emit, void *ctx);

/* As brcmf_chip_dmp_get_regaddr: the first MWRAP, else the first SWRAP. */
u32 efw_core_wrap(const struct erom_core *c);
/* The first slave region. */
u32 efw_core_base(const struct erom_core *c);

int efw_ai_corestate(struct efw_bp *bp, u32 wrap, u32 *ioctl, u32 *rst, bool *up);
int efw_ai_resetcore(struct efw_bp *bp, u32 wrap,
		     u32 prereset, u32 reset, u32 postreset);
/* brcmf_chip_disable_arm(CA7): out of reset, clocked, CPUHALT held. */
int efw_ca7_set_passive(struct efw_bp *bp, u32 wrap);

#define EFW_ARM_IOCTL_CPUHALT	0x20

#endif
