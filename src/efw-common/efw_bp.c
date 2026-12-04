// SPDX-License-Identifier: GPL-2.0
/*
 * Backplane access through the BAR0 window, and ports of brcmfmac's
 * brcmf_chip_ai_iscoreup / ai_coredisable / ai_resetcore / disable_arm over
 * it. The window moves can be refused, so unlike the driver these return
 * -EIO; the register sequence is otherwise the driver's. The IOCTL readbacks
 * are kept because the driver keeps them: they post the preceding write.
 */

#include <linux/delay.h>
#include <linux/io.h>
#include "efw_bp.h"

#define PCI_BAR0_WIN		0x80
#define CC_EROMPTR		0xfc

/* include/linux/bcma/bcma_regs.h */
#define BCMA_IOCTL		0x408
#define BCMA_IOCTL_CLK		0x1
#define BCMA_IOCTL_FGC		0x2
#define BCMA_RESET_CTL		0x800
#define BCMA_RESET_CTL_RESET	0x1

static int win_point(struct efw_bp *bp, u32 addr)
{
	u32 want = addr & ~(EFW_WIN_SIZE - 1), rb;

	if (bp->win_valid && want == bp->cur_win)
		return 0;
	pci_write_config_dword(bp->pdev, PCI_BAR0_WIN, want);
	pci_read_config_dword(bp->pdev, PCI_BAR0_WIN, &rb);
	if (rb != want)
		return -EIO;
	bp->cur_win = want;
	bp->win_valid = true;
	return 0;
}

int efw_bp_read(struct efw_bp *bp, u32 addr, u32 *val)
{
	if (win_point(bp, addr))
		return -EIO;
	*val = ioread32(bp->bar0 + (addr & (EFW_WIN_SIZE - 1)));
	return 0;
}

int efw_bp_write(struct efw_bp *bp, u32 addr, u32 val)
{
	if (win_point(bp, addr))
		return -EIO;
	iowrite32(val, bp->bar0 + (addr & (EFW_WIN_SIZE - 1)));
	return 0;
}

struct erom_io {
	struct efw_bp *bp;
	u32 base;
};

static int erom_rd(void *ctx, u32 idx, u32 *out)
{
	struct erom_io *io = ctx;

	return efw_bp_read(io->bp, io->base + (idx << 2), out);
}

int efw_erom_scan(struct efw_bp *bp, erom_emit_fn emit, void *ctx)
{
	struct erom_io io = { .bp = bp };

	if (efw_bp_read(bp, EFW_CC_BASE + CC_EROMPTR, &io.base))
		return -EIO;
	io.base &= ~0xfffu;
	if (!io.base)
		return -ENODEV;
	return erom_walk(erom_rd, &io, emit, ctx, 0) < 0 ? -EIO : 0;
}

u32 efw_core_wrap(const struct erom_core *c)
{
	u32 swrap = 0;
	unsigned int j;

	for (j = 0; j < c->naddr; j++) {
		if (c->kind[j] == 3)
			return c->addr[j];
		if (c->kind[j] == 2 && !swrap)
			swrap = c->addr[j];
	}
	return swrap;
}

u32 efw_core_base(const struct erom_core *c)
{
	unsigned int j;

	for (j = 0; j < c->naddr; j++)
		if (c->kind[j] == 0)
			return c->addr[j];
	return 0;
}

int efw_ai_corestate(struct efw_bp *bp, u32 wrap, u32 *ioctl, u32 *rst, bool *up)
{
	if (efw_bp_read(bp, wrap + BCMA_IOCTL, ioctl) ||
	    efw_bp_read(bp, wrap + BCMA_RESET_CTL, rst))
		return -EIO;
	*up = (*ioctl & (BCMA_IOCTL_FGC | BCMA_IOCTL_CLK)) == BCMA_IOCTL_CLK &&
	      !(*rst & BCMA_RESET_CTL_RESET);
	return 0;
}

static int ai_coredisable(struct efw_bp *bp, u32 wrap, u32 prereset, u32 reset)
{
	u32 v;
	int i;

	if (efw_bp_read(bp, wrap + BCMA_RESET_CTL, &v))
		return -EIO;
	if (!(v & BCMA_RESET_CTL_RESET)) {
		if (efw_bp_write(bp, wrap + BCMA_IOCTL,
				 prereset | BCMA_IOCTL_FGC | BCMA_IOCTL_CLK))
			return -EIO;
		efw_bp_read(bp, wrap + BCMA_IOCTL, &v);
		if (efw_bp_write(bp, wrap + BCMA_RESET_CTL, BCMA_RESET_CTL_RESET))
			return -EIO;
		usleep_range(10, 20);
		for (i = 0; i < 300; i++) {
			if (efw_bp_read(bp, wrap + BCMA_RESET_CTL, &v))
				return -EIO;
			if (v & BCMA_RESET_CTL_RESET)
				break;
			udelay(1);
		}
	}
	if (efw_bp_write(bp, wrap + BCMA_IOCTL,
			 reset | BCMA_IOCTL_FGC | BCMA_IOCTL_CLK))
		return -EIO;
	efw_bp_read(bp, wrap + BCMA_IOCTL, &v);
	return 0;
}

int efw_ai_resetcore(struct efw_bp *bp, u32 wrap,
		     u32 prereset, u32 reset, u32 postreset)
{
	u32 v;
	int count;

	if (ai_coredisable(bp, wrap, prereset, reset))
		return -EIO;
	for (count = 0; count <= 50; count++) {
		if (efw_bp_read(bp, wrap + BCMA_RESET_CTL, &v))
			return -EIO;
		if (!(v & BCMA_RESET_CTL_RESET))
			break;
		if (efw_bp_write(bp, wrap + BCMA_RESET_CTL, 0))
			return -EIO;
		usleep_range(40, 60);
	}
	if (efw_bp_write(bp, wrap + BCMA_IOCTL, postreset | BCMA_IOCTL_CLK))
		return -EIO;
	efw_bp_read(bp, wrap + BCMA_IOCTL, &v);
	return 0;
}

int efw_ca7_set_passive(struct efw_bp *bp, u32 wrap)
{
	u32 ioctl;

	if (efw_bp_read(bp, wrap + BCMA_IOCTL, &ioctl))
		return -EIO;
	ioctl &= EFW_ARM_IOCTL_CPUHALT;		/* keep only the HALT bit */
	return efw_ai_resetcore(bp, wrap, ioctl,
				EFW_ARM_IOCTL_CPUHALT, EFW_ARM_IOCTL_CPUHALT);
}
