// SPDX-License-Identifier: GPL-2.0
/*
 * efw_dbgcap - load the tiny debug probe (probe/probe.S) onto the Broadcom ARM
 * Cortex-A7, run it, and read back what its CP14 debug registers say: DBGDIDR
 * (how many breakpoints/watchpoints, which debug arch), DBGDRAR (the debug ROM
 * table address), and the authentication/status registers.
 *
 * Since efw_dbgapb found no CoreSight behind the axi2apb bridge -- so the host
 * cannot drive this core's debug unit -- the probe also runs a watchpoint
 * test: it arms watchpoint 0 in monitor mode and takes the resulting Data
 * Abort in its own handler. That measures the three things a monitor-mode
 * tracer has to be built on: whether MDBGen can be set at all, whether the
 * watched access completes before the abort (so whether a handler resumes at
 * the faulting instruction or the next one), and the Data Abort link-register
 * offset in Thumb. See probe/probe.S.
 *
 * This is the CA7 (0x847) variant of cr4_dbgcap. On the BCM4365/4366 the ARM
 * is a Cortex-A7 with a SYS_MEM (0x849) code RAM, not a Cortex-R4, so the CR4
 * module finds no armcr4 core and does nothing. The ARM bring-up is otherwise
 * identical: in brcmfmac, brcmf_chip_disable_arm handles ARM_CR4 and ARM_CA7
 * in the same case, and ca7_set_active matches cr4_set_active. So the reset
 * sequence here is byte-for-byte the CR4 one, only the core id differs.
 *
 * Memory vs registers: like brcmfmac (regs=BAR0, tcm=BAR2), the core wrapper
 * registers are reached through the BAR0 backplane window, but the code RAM is
 * reached through BAR2 mapped linearly -- the blob at tcm+rambase, the reset
 * vector at tcm+0. The backplane window does NOT reach the code RAM.
 *
 * It is WRITE-HEAVY and takes over the A7, so it REQUIRES the real driver
 * (brcmfmac) to be unloaded -- there is no force override. brcmfmac's remove
 * watchdog-resets the chip, so this module redoes what brcmfmac does before a
 * firmware download: halt the A7, bring SYS_MEM up, resize the BAR2 window.
 * Then it loads the probe, releases the core, polls the result, and parks it
 * again. The radio does not come up; that is expected.
 *
 * WHAT IS AND IS NOT VERIFIED
 * ---------------------------
 * The probe blob is compile-verified and position-independent, and the CP14
 * debug-register encodings are the same on ARMv7-A (A7) as on ARMv7-R. The
 * bring-up follows brcmfmac (chip.c, pcie.c) step by step. The reset word is
 * a Thumb B.W from address 0 to rambase, the same shape as the first word of
 * the stock 4366 firmware (0xb83ef200, b.w 0x200080), which also settles that
 * the A7 resets into Thumb. What stays chip-specific is rambase itself
 * (brcmf_chip_tcm_rambase, 0x200000 on the 4366). Every write goes to an
 * enumerated wrapper, the PCIe2 config register brcmfmac rewrites, tcm+0, or
 * the probe area at tcm+rambase.
 *
 * Read the whole thing before loading it on a board you care about.
 *
 * Target: OpenWrt bcm53xx host (little-endian ARMv7, Cortex-A9, kernel 6.12).
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/pci.h>
#include <linux/io.h>
#include <linux/delay.h>

#include "erom_walk.h"
#include "probe_blob.h"

#define DRV "efw_dbgcap"

#define BCM_VENDOR		0x14e4
#define PCI_BAR0_WIN		0x80
#define CC_BACKPLANE_BASE	0x18000000u
#define CC_EROMPTR		0xfc
#define WIN_CORE_SIZE		0x1000u

#define ARMCA7_COREID		0x847
#define SYSMEM_COREID		0x849
#define PCIE2_COREID		0x83c
#define D11_COREID		0x812

/* PCIe2 core: indirect access to its config space, and the register
 * brcmf_pcie_attach rewrites because the BAR2 window "may not be sized
 * properly" until it does. */
#define PCIE2_CONFIGADDR	0x120
#define PCIE2_CONFIGDATA	0x124
#define PCIE2_CFG_BAR1_WIN	0x4e0

/* bcma wrapper register offsets and IOCTL bits, the long-stable bcma ABI
 * (include/linux/bcma/bcma_regs.h); ARMCR4_IOCTL_CPUHALT is brcmfmac's. */
#define BCMA_IOCTL		0x408
#define BCMA_RESET_CTL		0x800
#define BCMA_RESET_CTL_RESET	0x1
#define BCMA_IOCTL_CLK		0x1	/* clock enable */
#define BCMA_IOCTL_FGC		0x2	/* force gated clock */
#define ARMCR4_IOCTL_CPUHALT	0x20	/* hold the A7 halted */

static u32 rambase;	/* code RAM offset in BAR2; 0 = from the chip-id */
module_param(rambase, uint, 0444);
MODULE_PARM_DESC(rambase,
	"Offset of the code RAM in BAR2 (4366: 0x200000). Default 0: taken "
	"from the chip-id, as brcmf_chip_tcm_rambase does; required only for "
	"a chip outside that table. Must be 32-byte aligned (VBAR) and below "
	"16 MiB (reach of the B.W written at tcm+0).");

static bool mapscan;
module_param(mapscan, bool, 0444);
MODULE_PARM_DESC(mapscan,
	"Probe BAR2 for writable RAM below the firmware load address, to find "
	"somewhere a tracer's handler and ring buffer can live. Writes a "
	"pattern and restores the original word. Off by default.");

static unsigned long poll_ms = 50;
module_param(poll_ms, ulong, 0444);
MODULE_PARM_DESC(poll_ms, "how long to poll the result before giving up (ms)");

struct dev_ctx {
	struct pci_dev *pdev;
	void __iomem *bar0;	/* core registers, reached via the backplane window */
	void __iomem *tcm;	/* dongle memory (BAR2), mapped linearly */
	size_t tcm_len;
	u32 cur_win;
	bool win_valid;
};

/* Dongle memory lives behind BAR2, exactly as brcmfmac maps it (regs=BAR0,
 * tcm=pci_resource 2). The code RAM is at tcm + rambase and the reset vector
 * at tcm + 0 -- a linear mapping, NOT the backplane window, which only reaches
 * the core wrappers. mem_off is a CPU-side offset into that mapping. */
static int tcm_write32(struct dev_ctx *d, u32 mem_off, u32 val)
{
	if (mem_off + 4 > d->tcm_len)
		return -EIO;
	iowrite32(val, d->tcm + mem_off);
	return 0;
}

static int tcm_read32(struct dev_ctx *d, u32 mem_off, u32 *val)
{
	if (mem_off + 4 > d->tcm_len)
		return -EIO;
	*val = ioread32(d->tcm + mem_off);
	return 0;
}

static void __iomem *win_point(struct dev_ctx *d, u32 backplane)
{
	u32 rb;

	pci_write_config_dword(d->pdev, PCI_BAR0_WIN, backplane);
	pci_read_config_dword(d->pdev, PCI_BAR0_WIN, &rb);
	if (rb != backplane)
		return NULL;
	d->cur_win = backplane;
	d->win_valid = true;
	return d->bar0;
}

/* Read/write a single backplane word, sliding the window as needed. */
static int bp_read(struct dev_ctx *d, u32 addr, u32 *val)
{
	u32 want = addr & ~(WIN_CORE_SIZE - 1);

	if (!d->win_valid || want != d->cur_win)
		if (!win_point(d, want))
			return -EIO;
	*val = ioread32(d->bar0 + (addr & (WIN_CORE_SIZE - 1)));
	return 0;
}

static int bp_write(struct dev_ctx *d, u32 addr, u32 val)
{
	u32 want = addr & ~(WIN_CORE_SIZE - 1);

	if (!d->win_valid || want != d->cur_win)
		if (!win_point(d, want))
			return -EIO;
	iowrite32(val, d->bar0 + (addr & (WIN_CORE_SIZE - 1)));
	return 0;
}

/* --- EROM: the cores the bring-up touches ------------------------------ */
struct chip_cores {
	u32 ca7_wrap;
	u32 sysmem_wrap;
	u32 pcie2_base;
	u32 d11_base;		/* what a tracer watches */
};

struct erom_io { struct dev_ctx *d; u32 erom_bp; };

static int erom_rd(void *ctx, u32 idx, u32 *out)
{
	struct erom_io *io = ctx;

	return bp_read(io->d, io->erom_bp + (idx << 2), out);
}

/* As brcmf_chip_dmp_get_regaddr: the first MWRAP for a core with master
 * ports, else the first SWRAP. */
static u32 core_wrap(const struct erom_core *c)
{
	u32 swrap = 0;
	unsigned j;

	for (j = 0; j < c->naddr; j++) {
		if (c->kind[j] == 3)
			return c->addr[j];
		if (c->kind[j] == 2 && !swrap)
			swrap = c->addr[j];
	}
	return swrap;
}

static u32 core_base(const struct erom_core *c)
{
	unsigned j;

	for (j = 0; j < c->naddr; j++)
		if (c->kind[j] == 0)
			return c->addr[j];
	return 0;
}

/* rambase is not taken from here: like brcmfmac, it is a per-chip constant
 * (brcmf_chip_tcm_rambase), see chip_rambase(). */
static void cores_emit(void *ctx, const struct erom_core *c)
{
	struct chip_cores *f = ctx;

	switch (c->id) {
	case ARMCA7_COREID:
		if (!f->ca7_wrap)
			f->ca7_wrap = core_wrap(c);
		break;
	case SYSMEM_COREID:
		if (!f->sysmem_wrap)
			f->sysmem_wrap = core_wrap(c);
		break;
	case PCIE2_COREID:
		if (!f->pcie2_base)
			f->pcie2_base = core_base(c);
		break;
	case D11_COREID:
		if (!f->d11_base)
			f->d11_base = core_base(c);
		break;
	}
}

static int cores_locate(struct dev_ctx *d, struct chip_cores *out)
{
	struct erom_io io = { .d = d };
	u32 erom_bp;
	int n;

	if (bp_read(d, CC_BACKPLANE_BASE + CC_EROMPTR, &erom_bp))
		return -EIO;
	erom_bp &= ~0xfffu;
	if (!erom_bp)
		return -ENODEV;
	io.erom_bp = erom_bp;
	memset(out, 0, sizeof(*out));
	n = erom_walk(erom_rd, &io, cores_emit, out, 0);
	if (n < 0)
		return -EIO;
	return 0;
}

/* --- Bring-up over the wrappers, following brcmfmac -------------------- *
 * A port of brcmf_chip_ai_iscoreup / ai_coredisable / ai_resetcore (brcmfmac
 * chip.c), over the backplane window instead of the driver's ops. The window reads/writes can be refused, so unlike the
 * driver these propagate -EIO; the register sequence is otherwise identical.
 * The IOCTL readbacks are kept because the driver keeps them: they post the
 * preceding write before the next access. */
static int ai_coredisable(struct dev_ctx *d, u32 wrap, u32 prereset, u32 reset)
{
	u32 v;
	int i;

	if (bp_read(d, wrap + BCMA_RESET_CTL, &v))
		return -EIO;
	if (!(v & BCMA_RESET_CTL_RESET)) {
		if (bp_write(d, wrap + BCMA_IOCTL,
			     prereset | BCMA_IOCTL_FGC | BCMA_IOCTL_CLK))
			return -EIO;
		bp_read(d, wrap + BCMA_IOCTL, &v);
		if (bp_write(d, wrap + BCMA_RESET_CTL, BCMA_RESET_CTL_RESET))
			return -EIO;
		usleep_range(10, 20);
		for (i = 0; i < 300; i++) {	/* wait till reset reads back 1 */
			if (bp_read(d, wrap + BCMA_RESET_CTL, &v))
				return -EIO;
			if (v & BCMA_RESET_CTL_RESET)
				break;
			udelay(1);
		}
	}
	if (bp_write(d, wrap + BCMA_IOCTL, reset | BCMA_IOCTL_FGC | BCMA_IOCTL_CLK))
		return -EIO;
	bp_read(d, wrap + BCMA_IOCTL, &v);
	return 0;
}

static int ai_resetcore(struct dev_ctx *d, u32 wrap,
			u32 prereset, u32 reset, u32 postreset)
{
	u32 v;
	int count, rc;

	rc = ai_coredisable(d, wrap, prereset, reset);
	if (rc)
		return rc;

	for (count = 0; count <= 50; count++) {
		if (bp_read(d, wrap + BCMA_RESET_CTL, &v))
			return -EIO;
		if (!(v & BCMA_RESET_CTL_RESET))
			break;
		if (bp_write(d, wrap + BCMA_RESET_CTL, 0))
			return -EIO;
		usleep_range(40, 60);
	}
	if (bp_write(d, wrap + BCMA_IOCTL, postreset | BCMA_IOCTL_CLK))
		return -EIO;
	bp_read(d, wrap + BCMA_IOCTL, &v);
	return 0;
}

/* passive: brcmf_chip_disable_arm(CA7) -- leave the core out of reset,
 * clocked and halted (CPUHALT held). This is the state brcmfmac downloads
 * firmware in. */
static int ca7_set_passive(struct dev_ctx *d, u32 wrap)
{
	u32 ioctl;

	if (bp_read(d, wrap + BCMA_IOCTL, &ioctl))
		return -EIO;
	ioctl &= ARMCR4_IOCTL_CPUHALT;		/* keep only the HALT bit */
	return ai_resetcore(d, wrap, ioctl,
			    ARMCR4_IOCTL_CPUHALT, ARMCR4_IOCTL_CPUHALT);
}

static int ai_corestate(struct dev_ctx *d, u32 wrap, u32 *ioctl, u32 *rst,
			bool *up)
{
	if (bp_read(d, wrap + BCMA_IOCTL, ioctl) ||
	    bp_read(d, wrap + BCMA_RESET_CTL, rst))
		return -EIO;
	*up = (*ioctl & (BCMA_IOCTL_FGC | BCMA_IOCTL_CLK)) == BCMA_IOCTL_CLK &&
	      !(*rst & BCMA_RESET_CTL_RESET);
	return 0;
}

/* What brcmfmac does between set_passive and the firmware download:
 * brcmf_chip_sysmem_ramsize brings SYS_MEM out of reset if it is not up, and
 * brcmf_pcie_attach rewrites PCIe2 config 0x4e0 so BAR2 is sized right. */
static int prepare_ram(struct dev_ctx *d, const struct chip_cores *c)
{
	u32 ioctl, rst, cfg;
	bool up;

	if (ai_corestate(d, c->sysmem_wrap, &ioctl, &rst, &up))
		return -EIO;
	pr_info(DRV ":   sysmem IOCTL %#x RESET_CTL %#x: %s\n",
		ioctl, rst, up ? "up" : "down, resetting");
	if (!up) {
		if (ai_resetcore(d, c->sysmem_wrap, 0, 0, 0) ||
		    ai_corestate(d, c->sysmem_wrap, &ioctl, &rst, &up))
			return -EIO;
		pr_info(DRV ":   sysmem IOCTL %#x RESET_CTL %#x: %s\n",
			ioctl, rst, up ? "up" : "still down");
		if (!up)
			return -EIO;
	}

	if (bp_write(d, c->pcie2_base + PCIE2_CONFIGADDR, PCIE2_CFG_BAR1_WIN) ||
	    bp_read(d, c->pcie2_base + PCIE2_CONFIGDATA, &cfg) ||
	    bp_write(d, c->pcie2_base + PCIE2_CONFIGDATA, cfg))
		return -EIO;
	pr_info(DRV ":   pcie2 cfg %#x = %#x, rewritten\n", PCIE2_CFG_BAR1_WIN, cfg);
	return 0;
}

/* Thumb-2 B.W (encoding T4) placed at @from, branching to @to; the caller
 * keeps @to within +-16 MiB of @from. */
static u32 thumb_bw(u32 from, u32 to)
{
	u32 off = to - (from + 4);
	u32 s = (off >> 24) & 1;
	u32 j1 = (~(off >> 23) ^ s) & 1;
	u32 j2 = (~(off >> 22) ^ s) & 1;
	u32 hw1 = 0xf000 | (s << 10) | ((off >> 12) & 0x3ff);
	u32 hw2 = 0x9000 | (j1 << 13) | (j2 << 11) | ((off >> 1) & 0x7ff);

	return hw1 | (hw2 << 16);
}

/* active: brcmf_chip_ca7_set_active -- write rstvec to tcm offset 0, as
 * brcmf_pcie_buscore_activate does, then clear CPUHALT so the core runs.
 * rstvec is the code word the core executes at address 0; brcmfmac passes
 * the first word of the firmware image. */
static int ca7_set_active(struct dev_ctx *d, u32 wrap, u32 rstvec)
{
	if (tcm_write32(d, 0, rstvec))
		return -EIO;
	return ai_resetcore(d, wrap, ARMCR4_IOCTL_CPUHALT, 0, 0);
}

static int load_blob(struct dev_ctx *d, u32 rambase)
{
	unsigned i;

	/* Code goes to tcm + rambase, the same place brcmfmac puts the firmware
	 * (memcpy_toio(tcm + ci->rambase, ...)), through the linear BAR2 mapping
	 * -- not the backplane window, which does not reach the code RAM. */
	for (i = 0; i < ARRAY_SIZE(probe_blob); i++)
		if (tcm_write32(d, rambase + i * 4, probe_blob[i]))
			return -EIO;
	/* clear the status word so we can see the probe set it, and ask the
	 * probe to read ChipCommon: if the A7 reads the chip-id there, its
	 * view of the backplane is the host's, and watchpoint addresses can
	 * be computed here from the EROM. */
	if (tcm_write32(d, rambase + PROBE_RESULT_OFF + PROBE_R_BP_ADDR,
			CC_BACKPLANE_BASE))
		return -EIO;
	return tcm_write32(d, rambase + PROBE_RESULT_OFF + PROBE_R_STATUS, 0);
}

static void decode_dbgdidr(u32 v)
{
	/* ARMv7 DBGDIDR: WRPs [31:28]+1, BRPs [27:24]+1, CTX_CMPs [23:20]+1,
	 * Version [19:16] (debug arch), and the Variant/Revision low. */
	unsigned wrps = ((v >> 28) & 0xf) + 1;
	unsigned brps = ((v >> 24) & 0xf) + 1;
	unsigned ctxs = ((v >> 20) & 0xf) + 1;
	unsigned ver  = (v >> 16) & 0xf;

	pr_info(DRV ":   watchpoints: %u  breakpoints: %u  ctx-cmp: %u  "
		"debug-arch ver: 0x%x\n", wrps, brps, ctxs, ver);
}

/* DBGDRAR / DBGDSAR Valid field [1:0]: 0b11 valid, 0b00 not valid. */
static const char *addr_valid(u32 v)
{
	switch (v & 3) {
	case 3:  return "valid";
	case 0:  return "not valid";
	default: return "reserved";
	}
}

static const char *onoff(u32 v, unsigned bit)
{
	return (v & BIT(bit)) ? "on" : "off";
}

static void decode_authstatus(u32 v)
{
	pr_info(DRV ":     invasive NS:%s S:%s  non-invasive NS:%s S:%s\n",
		onoff(v, 0), onoff(v, 4), onoff(v, 2), onoff(v, 6));
}

static void decode_oslsr(u32 v)
{
	pr_info(DRV ":     OS Lock %s (OSLM %u)\n",
		(v & BIT(1)) ? "LOCKED" : "unlocked",
		((v >> 2) & 2) | (v & 1));
}

/* Part 2 of the probe: whether a monitor-mode watchpoint can be the basis of
 * a tracer, now that the host-side APB path is known to be unreachable. */
static void report_wp_test(struct dev_ctx *d, u32 res, u32 chipid)
{
	u32 st = 0, hits = 0, cell_in = 0, lr = 0, pc = 0, v;
	unsigned long deadline;

	deadline = jiffies + msecs_to_jiffies(poll_ms);
	do {
		if (tcm_read32(d, res + PROBE_R_WP_STATUS, &st))
			return;
		if (st == PROBE_WP_DONE)
			break;
		usleep_range(200, 400);
	} while (time_before(jiffies, deadline));

	tcm_read32(d, res + PROBE_R_BP_VAL, &v);
	pr_info(DRV ":   core reads [%#010x] = %#010x: %s\n",
		CC_BACKPLANE_BASE, v, (v & 0xffff) == chipid ?
		"chip-id matches, the A7 shares the host's backplane map" :
		"NOT the chip-id -- the A7 sees the backplane differently");
	tcm_read32(d, res + PROBE_R_WFAR, &v);
	pr_info(DRV ":   DBGWFAR       %#010x  (before any watchpoint)\n", v);
	tcm_read32(d, res + PROBE_R_SCTLR, &v);
	pr_info(DRV ":   SCTLR         %#010x  (exceptions in %s, MMU %s)\n",
		v, (v & BIT(30)) ? "Thumb" : "ARM", onoff(v, 0));
	tcm_read32(d, res + PROBE_R_CPSR, &v);
	pr_info(DRV ":   CPSR at entry %#010x  (mode %#x%s)\n", v, v & 0x1f,
		(v & 0x1f) == 0x13 ? ", Supervisor as expected" :
		" -- NOT Supervisor, the abort-mode stack setup assumed it");

	if (st != PROBE_WP_DONE) {
		tcm_read32(d, res + PROBE_R_PROGRESS, &v);
		pr_warn(DRV ":   watchpoint test did not finish (progress %u); "
			"the core is stuck in or before that step\n", v);
		return;
	}

	tcm_read32(d, res + PROBE_R_DSCREXT, &v);
	pr_info(DRV ":   DBGDSCRext    %#010x  MDBGen %s%s\n", v, onoff(v, 15),
		(v & BIT(15)) ? "" : " -- monitor mode refused to enable");
	tcm_read32(d, res + PROBE_R_EMU_FAIL, &v);
	if (v)
		pr_warn(DRV ":   handler could not emulate the access: it met "
			"an encoding its decoder does not cover\n");
	tcm_read32(d, res + PROBE_R_WP_HITS, &hits);
	if (!hits) {
		pr_warn(DRV ":   watchpoint did not fire: the watched store ran "
			"without a Data Abort. Monitor-mode watchpoints are not "
			"usable here as set up; only firmware instrumentation "
			"is left.\n");
		return;
	}

	tcm_read32(d, res + PROBE_R_DFAR, &v);
	pr_info(DRV ":   watchpoint fired %u time(s)%s; cell is at %#010x\n",
		hits, hits == 3 ? " -- trap/emulate/resume holds" :
		" -- expected 3: two watched stores and one watched load",
		res + PROBE_R_CELL);
	pr_info(DRV ":   DFAR          %#010x  %s\n", v,
		v == res + PROBE_R_CELL ?
		"= the watched address, so no decode is needed for it" :
		"-- ARMv7 leaves DFAR UNKNOWN on a watchpoint");
	tcm_read32(d, res + PROBE_R_WFAR_IN, &v);
	pr_info(DRV ":   DBGWFAR       %#010x  %s\n", v, !v ?
		"(RES0, as v7.1 Debug deprecates it)" :
		"-- carries something, worth decoding");
	tcm_read32(d, res + PROBE_R_DFSR, &v);
	pr_info(DRV ":   DFSR          %#010x  fault status %#04x%s\n", v,
		(((v >> 10) & 1) << 4) | (v & 0xf),
		((((v >> 10) & 1) << 4) | (v & 0xf)) == 0x02 ?
		" (debug event)" : " -- NOT a debug event");

	tcm_read32(d, res + PROBE_R_LR_ABT, &lr);
	tcm_read32(d, res + PROBE_R_WP_PC, &pc);
	tcm_read32(d, res + PROBE_R_SPSR_ABT, &v);
	pr_info(DRV ":   LR_abt %#010x, store PC %#010x: offset %d; SPSR_abt "
		"%#010x (mode %#x, %s)\n", lr, pc, lr - pc, v, v & 0x1f,
		(v & BIT(5)) ? "Thumb" : "ARM");

	tcm_read32(d, res + PROBE_R_CELL_IN, &cell_in);
	tcm_read32(d, res + PROBE_R_CELL_AFTER, &v);
	pr_info(DRV ":   cell in handler %#010x, after %#010x %s\n", cell_in, v,
		v == 0x5A5A5A5Au ? "(both emulated stores landed)" :
		"-- expected 0x5a5a5a5a from the second store");
	if (cell_in == PROBE_CELL_PRIMED)
		pr_info(DRV ":     the access did NOT complete, as the "
			"architecture says: a tracer steps over it with a "
			"mismatch breakpoint\n");
	else if (cell_in == PROBE_CELL_STORED)
		pr_info(DRV ":     the access COMPLETED before the abort -- "
			"not what a precise watchpoint should do; then the "
			"handler need not emulate at all\n");
	else
		pr_warn(DRV ":     unexpected cell value; the handler may not "
			"have read what we think it did\n");
}

static int run_probe(struct dev_ctx *d, u32 rambase, const struct chip_cores *c,
		     u32 chipid)
{
	u32 res = rambase + PROBE_RESULT_OFF;
	u32 wrap = c->ca7_wrap;
	unsigned long deadline;
	u32 st = 0, v;
	int rc;

	rc = ca7_set_passive(d, wrap);
	if (rc) { pr_err(DRV ": halt (passive) failed\n"); return rc; }

	rc = prepare_ram(d, c);
	if (rc) { pr_err(DRV ": SYS_MEM / BAR2 setup failed\n"); goto park; }

	if (!tcm_read32(d, rambase, &v))
		pr_info(DRV ":   tcm+rambase before load: %#010x\n", v);

	rc = load_blob(d, rambase);
	if (rc) { pr_err(DRV ": blob write failed\n"); goto park; }

	/* Confirm the code RAM took the write before we let the core run. */
	if (tcm_read32(d, rambase, &v) || v != probe_blob[0]) {
		pr_err(DRV ": code RAM readback mismatch (wrote %#010x read "
		       "%#010x); wrong rambase, or BAR2 does not map the RAM "
		       "here -- see README, do not trust a later result\n",
		       probe_blob[0], v);
		rc = -EIO;
		goto park;
	}

	/* Same shape as the stock firmware's first word: a Thumb B.W executed
	 * at address 0, landing on the probe's vector table at rambase. */
	rc = ca7_set_active(d, wrap, thumb_bw(0, rambase));
	if (rc) { pr_err(DRV ": release (run) failed\n"); return rc; }

	deadline = jiffies + msecs_to_jiffies(poll_ms);
	do {
		if (tcm_read32(d, res + PROBE_R_STATUS, &st))
			break;
		if (st == PROBE_STATUS_OK || st == PROBE_STATUS_FAULT)
			break;
		usleep_range(200, 400);
	} while (time_before(jiffies, deadline));

	if (st == PROBE_STATUS_OK) {
		pr_info(DRV ": probe OK\n");
		tcm_read32(d, res + PROBE_R_MIDR, &v);
		pr_info(DRV ":   MIDR          %#010x\n", v);
		tcm_read32(d, res + PROBE_R_DBGDIDR, &v);
		pr_info(DRV ":   DBGDIDR       %#010x\n", v);
		decode_dbgdidr(v);
		tcm_read32(d, res + PROBE_R_DBGDRAR, &v);
		pr_info(DRV ":   DBGDRAR       %#010x  (ROM table %#x, %s)\n",
			v, v & ~0xfffu, addr_valid(v));
		tcm_read32(d, res + PROBE_R_DBGDSAR, &v);
		pr_info(DRV ":   DBGDSAR       %#010x  (offset from ROM %#x, %s)\n",
			v, v & ~0xfffu, addr_valid(v));
		tcm_read32(d, res + PROBE_R_DBGDSCR, &v);
		pr_info(DRV ":   DBGDSCR       %#010x  (halting debug %s, "
			"monitor debug %s)\n", v, onoff(v, 14), onoff(v, 15));
		tcm_read32(d, res + PROBE_R_AUTHSTATUS, &v);
		pr_info(DRV ":   DBGAUTHSTATUS %#010x\n", v);
		decode_authstatus(v);
		tcm_read32(d, res + PROBE_R_OSLSR, &v);
		pr_info(DRV ":   DBGOSLSR      %#010x\n", v);
		decode_oslsr(v);
		report_wp_test(d, res, chipid);
		rc = 0;
	} else if (st == PROBE_STATUS_FAULT) {
		tcm_read32(d, res + PROBE_R_PROGRESS, &v);
		pr_warn(DRV ": probe faulted at read #%u -- that CP14 access "
			"UNDEF'd (debug locked/absent or encoding wrong)\n", v);
		rc = 0;
	} else {
		tcm_read32(d, res + PROBE_R_PROGRESS, &v);
		pr_warn(DRV ": probe did not finish (status %#010x, progress "
			"%u). progress 0: it never started, the word at tcm+0 "
			"did not lead to rambase; n: it stopped at step #n "
			"without reaching its own fault handler. See README.\n",
			st, v);
		rc = -ETIMEDOUT;
	}

park:
	ca7_set_passive(d, wrap);		/* leave the core halted */
	return rc;
}

/* brcmf_chip_tcm_rambase, the entries of the 4365/4366 family. */
static u32 chip_rambase(u32 chip)
{
	switch (chip) {
	case 43465:
	case 43525:
	case 0x4365:
	case 0x4366:
	case 43664:
	case 43666:
		return 0x200000;
	}
	return 0;
}

/* Where could a tracer put its handler and ring buffer? The firmware's live
 * vector table is 8 words at address 0 (its startup copies them there from
 * image+0x20), so anything just above that is unused by it -- if it is RAM at
 * all. One word per range: save, write a pattern, read back, restore. */
static void scan_ram(struct dev_ctx *d, u32 rambase)
{
	static const u32 off[] = {
		0x20, 0x40, 0x100, 0x400, 0x1000, 0x4000, 0x10000,
		0x40000, 0x100000, 0x1c0000, 0x1ff000,
	};
	unsigned i;

	pr_info(DRV ":   BAR2 scan below rambase %#x (core halted):\n", rambase);
	for (i = 0; i < ARRAY_SIZE(off); i++) {
		u32 save, back1, back2;

		if (off[i] >= rambase)
			break;
		if (tcm_read32(d, off[i], &save))
			continue;
		if (tcm_write32(d, off[i], 0xa5a55a5au) ||
		    tcm_read32(d, off[i], &back1) ||
		    tcm_write32(d, off[i], 0x5a5aa5a5u) ||
		    tcm_read32(d, off[i], &back2))
			continue;
		tcm_write32(d, off[i], save);
		pr_info(DRV ":     %#09x was %#010x  %s\n", off[i], save,
			(back1 == 0xa5a55a5au && back2 == 0x5a5aa5a5u) ?
			"writable RAM" : "not RAM (reads back fixed)");
	}
}

static struct pci_dev *next_bcm(struct pci_dev *from)
{
	struct pci_dev *p = from;

	while ((p = pci_get_device(BCM_VENDOR, PCI_ANY_ID, p)) != NULL)
		if ((p->class >> 16) == PCI_BASE_CLASS_NETWORK)
			return p;
	return NULL;
}

static int __init efw_dbgcap_init(void)
{
	struct pci_dev *pdev = NULL;
	int handled = 0;

	pr_info(DRV ": CA7 debug-capability probe loader\n");

	while ((pdev = next_bcm(pdev)) != NULL) {
		struct dev_ctx d = { .pdev = pdev };
		struct chip_cores c;
		u32 chipid = 0, base;

		pr_info(DRV ": device %s [%04x:%04x]\n", pci_name(pdev),
			pdev->vendor, pdev->device);

		if (pdev->driver) {
			pr_err(DRV ":   a driver is bound; unload it first "
			       "(rmmod brcmfmac). Refusing: this writes to "
			       "the A7.\n");
			continue;
		}
		if (pci_resource_len(pdev, 0) < WIN_CORE_SIZE ||
		    pci_resource_len(pdev, 2) < WIN_CORE_SIZE)
			continue;
		d.bar0 = ioremap(pci_resource_start(pdev, 0),
				 pci_resource_len(pdev, 0));
		d.tcm_len = pci_resource_len(pdev, 2);
		d.tcm = ioremap(pci_resource_start(pdev, 2), d.tcm_len);
		if (!d.bar0 || !d.tcm)
			goto unmap;

		/* ChipCommon offset 0: chip-id in bits [15:0]. */
		if (bp_read(&d, CC_BACKPLANE_BASE, &chipid)) {
			pr_err(DRV ":   ChipCommon not readable\n");
			goto unmap;
		}
		chipid &= 0xffff;
		pr_info(DRV ":   chip-id %#06x (%u)\n", chipid, chipid);

		base = rambase ? rambase : chip_rambase(chipid);
		if (!base) {
			pr_err(DRV ":   no rambase known for this chip-id; pass "
			       "rambase= (brcmf_chip_tcm_rambase)\n");
			goto unmap;
		}
		if ((base & 0x1f) || base >= (1u << 24)) {
			pr_err(DRV ":   rambase %#x must be 32-byte aligned and "
			       "below 16 MiB\n", base);
			goto unmap;
		}
		if (base + PROBE_RESULT_OFF + PROBE_R_END >
		    d.tcm_len) {
			pr_err(DRV ":   rambase %#x outside BAR2 (%zu bytes)\n",
			       base, d.tcm_len);
			goto unmap;
		}

		if (cores_locate(&d, &c)) {
			pr_warn(DRV ":   EROM walk failed\n");
			goto unmap;
		}
		if (!c.ca7_wrap || !c.sysmem_wrap || !c.pcie2_base) {
			pr_warn(DRV ":   EROM: armca7 wrap %#x, sysmem wrap %#x, "
				"pcie2 %#x; need all three\n",
				c.ca7_wrap, c.sysmem_wrap, c.pcie2_base);
			goto unmap;
		}
		pr_info(DRV ":   armca7 wrap %#x, sysmem wrap %#x, pcie2 %#x, "
			"d11 %#x, BAR2 %zu bytes, rambase %#x (%s)\n",
			c.ca7_wrap, c.sysmem_wrap, c.pcie2_base, c.d11_base,
			d.tcm_len, base, rambase ? "parameter" : "chip-id");

		if (mapscan)
			scan_ram(&d, base);

		run_probe(&d, base, &c, chipid);
		handled++;
unmap:
		if (d.tcm)
			iounmap(d.tcm);
		if (d.bar0)
			iounmap(d.bar0);
	}

	if (!handled)
		pr_info(DRV ": nothing probed\n");
	/* a one-shot: nothing to keep resident. */
	return 0;
}

static void __exit efw_dbgcap_exit(void) { }

module_init(efw_dbgcap_init);
module_exit(efw_dbgcap_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Load a CA7 debug-capability probe and read back DBGDIDR/DBGDRAR");
