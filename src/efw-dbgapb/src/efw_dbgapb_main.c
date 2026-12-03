// SPDX-License-Identifier: GPL-2.0
/*
 * efw_dbgapb - read the Broadcom ARM Cortex-A7's debug registers FROM THE HOST,
 * through the chip's AXI->APB bridge (axi2apb, SI core 0x301), without running
 * any code on the core. It is the host-side sibling of efw_dbgcap, which reads
 * the same registers from inside the core.
 *
 * What it does: find the armca7 and axi2apb cores in the EROM, check that both
 * are out of reset and clocked, then look for CoreSight in each region the
 * EROM declares for the bridge: at its base, else at +0x10000 (CPU0 debug in
 * the Cortex-A7 debug map) if the region reaches that far. A ROM table found
 * is walked following only the offsets it declares, never scanning blindly. For
 * each CoreSight component it prints class, part, designer and DEVTYPE; for a
 * core debug unit (DEVTYPE 0x15) it decodes the debug registers.
 *
 * Reads only, by default. rmmod brcmfmac watchdog-resets the chip and leaves
 * cores in reset (efw_dbgcap saw SYS_MEM down), and an APB access to a block
 * in reset can stall the backplane. So if either core is down the module
 * stops, unless bringup=1: then it brings the bridge up and puts the A7 in
 * brcmfmac's download state (out of reset, clocked, halted). Those are the
 * only writes; the debug lock at 0xfb0 is never touched.
 *
 * Registers that can answer with an APB error are read only when the debug
 * unit says they are accessible: DBGDSCRext only with the core powered up
 * (DBGPRSR.PU) and the OS Lock clear (DBGOSLSR.OSLK).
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

#define DRV "efw_dbgapb"

#define BCM_VENDOR		0x14e4
#define PCI_BAR0_WIN		0x80		/* config: BAR0 backplane window */
#define CC_BACKPLANE_BASE	0x18000000u
#define CC_EROMPTR		0xfc
#define WIN_CORE_SIZE		0x1000u

#define ARMCA7_COREID		0x847
#define AXI2APB_COREID		0x301

/* bcma wrapper registers (include/linux/bcma/bcma_regs.h) and brcmfmac's
 * ARM halt bit. */
#define BCMA_IOCTL		0x408
#define BCMA_RESET_CTL		0x800
#define BCMA_RESET_CTL_RESET	0x1
#define BCMA_IOCTL_CLK		0x1
#define BCMA_IOCTL_FGC		0x2
#define ARMCR4_IOCTL_CPUHALT	0x20

/* CoreSight management registers at the top of each 4 KB component
 * (ARM IHI 0029). */
#define CS_DEVTYPE	0xfcc
#define CS_PIDR4	0xfd0
#define CS_PIDR0	0xfe0
#define CS_PIDR1	0xfe4
#define CS_PIDR2	0xfe8
#define CS_CIDR0	0xff0
#define CS_CIDR1	0xff4
#define CS_CIDR2	0xff8
#define CS_CIDR3	0xffc
#define CS_CID0		0x0d
#define CS_CID2		0x05
#define CS_CID3		0xb1
#define CS_CLASS_ROM	0x1		/* CIDR1[7:4]: ROM table */
#define CS_CLASS_CS	0x9		/* CIDR1[7:4]: CoreSight component */
#define CS_DEVTYPE_CORE_DEBUG	0x15	/* major 5 (debug logic), sub 1 (core) */
#define CS_ROM_ENTRIES_END	0xf00

#define A7_CPU0_DEBUG_OFF	0x10000	/* Cortex-A7 debug map: ROM + 0x10000 */

/* ARMv7 debug, memory-mapped view. */
#define DBG_DIDR	0x000
#define DBG_DSCRext	0x088
#define DBG_OSLSR	0x304
#define DBG_PRSR	0x314
#define DBG_LSR		0xfb4
#define DBG_AUTHSTATUS	0xfb8

#define WALK_MAX_COMPONENTS	64
#define WALK_MAX_DEPTH		4

static bool bringup;
module_param(bringup, bool, 0444);
MODULE_PARM_DESC(bringup,
	"If armca7 or axi2apb is in reset or unclocked, bring it up instead of "
	"stopping: axi2apb via a core reset, the A7 into brcmfmac's download "
	"state (halted). Default off: the module only reads.");

struct dev_ctx {
	struct pci_dev *pdev;
	void __iomem *bar0;
	u32 cur_win;
	bool win_valid;
	int seen;			/* components visited, a global guard */
};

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

/* One backplane word, sliding the 4 KB window as needed. */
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

/* --- EROM ------------------------------------------------------------ */
struct chip_cores {
	u32 ca7_wrap;
	bool have_apb;
	u32 apb_wrap;
	u32 apb_addr[8];
	u32 apb_size[8];
	u8  apb_kind[8];
	unsigned apb_n;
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

static void cores_emit(void *ctx, const struct erom_core *c)
{
	struct chip_cores *f = ctx;
	unsigned j;

	if (c->id == ARMCA7_COREID && !f->ca7_wrap) {
		f->ca7_wrap = core_wrap(c);
		return;
	}
	if (c->id != AXI2APB_COREID || f->have_apb)
		return;
	f->have_apb = true;
	f->apb_wrap = core_wrap(c);
	for (j = 0; j < c->naddr; j++) {
		if (c->kind[j] > 1)			/* slave and bridge only */
			continue;
		f->apb_addr[f->apb_n] = c->addr[j];
		f->apb_size[f->apb_n] = c->size[j];
		f->apb_kind[f->apb_n] = c->kind[j];
		f->apb_n++;
	}
}

static int cores_locate(struct dev_ctx *d, struct chip_cores *out)
{
	struct erom_io io = { .d = d };
	u32 erom_bp;

	if (bp_read(d, CC_BACKPLANE_BASE + CC_EROMPTR, &erom_bp))
		return -EIO;
	erom_bp &= ~0xfffu;
	if (!erom_bp)
		return -ENODEV;
	io.erom_bp = erom_bp;
	memset(out, 0, sizeof(*out));
	return erom_walk(erom_rd, &io, cores_emit, out, 0) < 0 ? -EIO : 0;
}

/* --- Core state, and bring-up when asked ------------------------------- *
 * brcmf_chip_ai_iscoreup / ai_coredisable / ai_resetcore / disable_arm, as in
 * efw_dbgcap. */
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
		for (i = 0; i < 300; i++) {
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
	int count;

	if (ai_coredisable(d, wrap, prereset, reset))
		return -EIO;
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

static int ca7_set_passive(struct dev_ctx *d, u32 wrap)
{
	u32 ioctl;

	if (bp_read(d, wrap + BCMA_IOCTL, &ioctl))
		return -EIO;
	ioctl &= ARMCR4_IOCTL_CPUHALT;
	return ai_resetcore(d, wrap, ioctl,
			    ARMCR4_IOCTL_CPUHALT, ARMCR4_IOCTL_CPUHALT);
}

/* Report @name's wrapper state; if it is down and bringup is set, bring it
 * up with @up_fn. Returns 0 when the core is up. */
static int ensure_up(struct dev_ctx *d, const char *name, u32 wrap,
		     int (*up_fn)(struct dev_ctx *, u32))
{
	u32 ioctl, rst;
	bool up;

	if (ai_corestate(d, wrap, &ioctl, &rst, &up))
		return -EIO;
	pr_info(DRV ":   %s IOCTL %#x RESET_CTL %#x: %s\n",
		name, ioctl, rst, up ? "up" : "down");
	if (up)
		return 0;
	if (!bringup) {
		pr_warn(DRV ":   %s is down; not touching the APB. Reload with "
			"bringup=1 to bring it up (writes its wrapper).\n", name);
		return -EAGAIN;
	}
	if (up_fn(d, wrap) || ai_corestate(d, wrap, &ioctl, &rst, &up))
		return -EIO;
	pr_info(DRV ":   %s IOCTL %#x RESET_CTL %#x: %s\n",
		name, ioctl, rst, up ? "up" : "still down");
	return up ? 0 : -EIO;
}

static int apb_set_up(struct dev_ctx *d, u32 wrap)
{
	return ai_resetcore(d, wrap, 0, 0, 0);
}

/* --- CoreSight walk -------------------------------------------------- */

/* Read the four component-ID bytes and return the class nibble, or -1 if the
 * CoreSight signature is absent at @base. */
static int cs_class(struct dev_ctx *d, u32 base)
{
	u32 c0, c1, c2, c3;

	if (bp_read(d, base + CS_CIDR0, &c0) || bp_read(d, base + CS_CIDR1, &c1) ||
	    bp_read(d, base + CS_CIDR2, &c2) || bp_read(d, base + CS_CIDR3, &c3))
		return -1;
	if ((c0 & 0xff) != CS_CID0 || (c2 & 0xff) != CS_CID2 ||
	    (c3 & 0xff) != CS_CID3 || (c1 & 0x0f) != 0)
		return -1;
	return (c1 >> 4) & 0xf;
}

/* 12-bit part number and JEP106 designer, continuation code in bits [11:8]
 * and identity code in [6:0]: ARM reads 0x43b. */
static void cs_ident(struct dev_ctx *d, u32 base, u32 *part, u32 *designer)
{
	u32 p0 = 0, p1 = 0, p2 = 0, p4 = 0;

	bp_read(d, base + CS_PIDR0, &p0);
	bp_read(d, base + CS_PIDR1, &p1);
	bp_read(d, base + CS_PIDR2, &p2);
	bp_read(d, base + CS_PIDR4, &p4);
	*part = (p0 & 0xff) | ((p1 & 0xf) << 8);
	*designer = ((p1 >> 4) & 0xf) | ((p2 & 0x7) << 4) | ((p4 & 0xf) << 8);
}

static const char *onoff(u32 v, unsigned bit)
{
	return (v & BIT(bit)) ? "on" : "off";
}

static void report_debug(struct dev_ctx *d, u32 base)
{
	u32 v, oslsr = 0, prsr = 0;
	bool oslsr_ok, prsr_ok;

	if (!bp_read(d, base + DBG_DIDR, &v))
		pr_info(DRV ":       DBGDIDR       %#010x  wps:%u bps:%u ctx:%u "
			"debug-arch:0x%x\n", v, ((v >> 28) & 0xf) + 1,
			((v >> 24) & 0xf) + 1, ((v >> 20) & 0xf) + 1,
			(v >> 16) & 0xf);
	if (!bp_read(d, base + DBG_AUTHSTATUS, &v))
		pr_info(DRV ":       DBGAUTHSTATUS %#010x  invasive NS:%s S:%s  "
			"non-invasive NS:%s S:%s\n", v, onoff(v, 0),
			onoff(v, 4), onoff(v, 2), onoff(v, 6));
	if (!bp_read(d, base + DBG_LSR, &v))
		pr_info(DRV ":       DBGLSR        %#010x  software lock %s\n",
			v, !(v & 1) ? "not implemented" :
			(v & 2) ? "LOCKED (writes ignored; not unlocking)" :
			"unlocked");

	oslsr_ok = !bp_read(d, base + DBG_OSLSR, &oslsr);
	if (oslsr_ok)
		pr_info(DRV ":       DBGOSLSR      %#010x  OS Lock %s\n", oslsr,
			(oslsr & BIT(1)) ? "LOCKED" : "unlocked");
	/* Reading DBGPRSR clears its sticky SPD and SR bits. */
	prsr_ok = !bp_read(d, base + DBG_PRSR, &prsr);
	if (prsr_ok)
		pr_info(DRV ":       DBGPRSR       %#010x  powered %s, in reset "
			"%s, halted %s\n", prsr, onoff(prsr, 0), onoff(prsr, 2),
			onoff(prsr, 4));

	if (!oslsr_ok || !prsr_ok || (oslsr & BIT(1)) || !(prsr & BIT(0))) {
		pr_info(DRV ":       DBGDSCRext    not read: needs the core "
			"powered and the OS Lock clear\n");
		return;
	}
	if (!bp_read(d, base + DBG_DSCRext, &v))
		pr_info(DRV ":       DBGDSCRext    %#010x  halting debug %s, "
			"monitor debug %s, halted %s\n", v, onoff(v, 14),
			onoff(v, 15), onoff(v, 0));
}

static void report_component(struct dev_ctx *d, u32 base, int class)
{
	u32 part = 0, designer = 0, devtype = 0;

	cs_ident(d, base, &part, &designer);
	bp_read(d, base + CS_DEVTYPE, &devtype);
	devtype &= 0xff;
	pr_info(DRV ":   @%#010x  class %s  part 0x%03x designer 0x%03x "
		"devtype 0x%02x\n", base,
		class == CS_CLASS_CS ? "coresight" : "?", part, designer,
		devtype);

	if (class == CS_CLASS_CS && devtype == CS_DEVTYPE_CORE_DEBUG)
		report_debug(d, base);
}

static void walk_rom(struct dev_ctx *d, u32 rom_base, int depth);

static void visit(struct dev_ctx *d, u32 base, int depth)
{
	int class;

	if (d->seen++ >= WALK_MAX_COMPONENTS || depth > WALK_MAX_DEPTH)
		return;

	class = cs_class(d, base);
	if (class < 0) {
		pr_info(DRV ":   @%#010x  no CoreSight signature\n", base);
		return;
	}
	if (class == CS_CLASS_ROM) {
		pr_info(DRV ":   @%#010x  ROM table\n", base);
		walk_rom(d, base, depth + 1);
		return;
	}
	report_component(d, base, class);
}

static void walk_rom(struct dev_ctx *d, u32 rom_base, int depth)
{
	u32 i;

	for (i = 0; i < CS_ROM_ENTRIES_END; i += 4) {
		u32 e;
		s32 off;

		if (d->seen >= WALK_MAX_COMPONENTS)
			return;
		if (bp_read(d, rom_base + i, &e))
			return;
		if (e == 0)				/* end of table */
			return;
		if (!(e & 0x1))				/* entry not present */
			continue;
		off = (s32)(e & 0xfffff000u);
		visit(d, rom_base + off, depth);
	}
}

/* Look for CoreSight in one EROM region: a ROM table or component at its
 * base, else the CPU0 debug unit where the Cortex-A7 debug map puts it
 * (ROM + 0x10000, the offset DBGDSAR reports), if the region reaches it. */
static bool try_region(struct dev_ctx *d, u32 base, u32 size)
{
	u32 dbg = base + A7_CPU0_DEBUG_OFF, v;

	if (cs_class(d, base) >= 0) {
		visit(d, base, 0);
		return true;
	}
	if (!bp_read(d, base, &v))
		pr_info(DRV ":   [%#x]=%#010x, no CoreSight signature\n",
			base, v);
	if (size < A7_CPU0_DEBUG_OFF + WIN_CORE_SIZE) {
		pr_info(DRV ":   region ends before +%#x, not looking there\n",
			A7_CPU0_DEBUG_OFF);
		return false;
	}
	if (cs_class(d, dbg) >= 0) {
		visit(d, dbg, 0);
		return true;
	}
	if (!bp_read(d, dbg + CS_CIDR0, &v))
		pr_info(DRV ":   [%#x+0xff0]=%#010x, no CoreSight signature\n",
			dbg, v);
	return false;
}

static struct pci_dev *next_bcm(struct pci_dev *from)
{
	struct pci_dev *p = from;

	while ((p = pci_get_device(BCM_VENDOR, PCI_ANY_ID, p)) != NULL)
		if ((p->class >> 16) == PCI_BASE_CLASS_NETWORK)
			return p;
	return NULL;
}

static const char *const kind_name[] = { "slave", "bridge", "swrap", "mwrap" };

static int __init efw_dbgapb_init(void)
{
	struct pci_dev *pdev = NULL;
	int handled = 0;

	pr_info(DRV ": host-side CA7 debug read over axi2apb\n");

	while ((pdev = next_bcm(pdev)) != NULL) {
		struct dev_ctx d = { .pdev = pdev };
		struct chip_cores c;
		bool found = false;
		unsigned j;

		pr_info(DRV ": device %s [%04x:%04x]\n", pci_name(pdev),
			pdev->vendor, pdev->device);

		if (pdev->driver) {
			pr_err(DRV ":   a driver is bound; unload it first "
			       "(rmmod brcmfmac)\n");
			continue;
		}
		if (pci_resource_len(pdev, 0) < WIN_CORE_SIZE)
			continue;
		d.bar0 = ioremap(pci_resource_start(pdev, 0),
				 pci_resource_len(pdev, 0));
		if (!d.bar0)
			continue;

		if (cores_locate(&d, &c)) {
			pr_warn(DRV ":   EROM walk failed\n");
			goto unmap;
		}
		if (!c.ca7_wrap || !c.have_apb || !c.apb_n) {
			pr_warn(DRV ":   EROM: armca7 wrap %#x, axi2apb %s with %u "
				"slave/bridge addresses; cannot go on\n",
				c.ca7_wrap, c.have_apb ? "found" : "absent",
				c.apb_n);
			goto unmap;
		}
		for (j = 0; j < c.apb_n; j++)
			pr_info(DRV ":   axi2apb %s %#x size %#x\n",
				kind_name[c.apb_kind[j]], c.apb_addr[j],
				c.apb_size[j]);

		if (ensure_up(&d, "armca7", c.ca7_wrap, ca7_set_passive))
			goto unmap;
		if (c.apb_wrap) {
			if (ensure_up(&d, "axi2apb", c.apb_wrap, apb_set_up))
				goto unmap;
		} else {
			pr_info(DRV ":   axi2apb has no wrapper in the EROM; "
				"state not checked\n");
		}

		d.seen = 0;
		for (j = 0; j < c.apb_n && !found; j++)
			found = try_region(&d, c.apb_addr[j], c.apb_size[j]);
		if (!found) {
			pr_warn(DRV ":   no CoreSight signature in any axi2apb "
				"region\n");
			goto unmap;
		}
		handled++;
unmap:
		iounmap(d.bar0);
	}

	if (!handled)
		pr_info(DRV ": nothing read\n");
	return 0;
}

static void __exit efw_dbgapb_exit(void) { }

module_init(efw_dbgapb_init);
module_exit(efw_dbgapb_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Host-side read of the Broadcom CA7 debug unit over axi2apb");
