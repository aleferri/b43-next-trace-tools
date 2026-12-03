// SPDX-License-Identifier: GPL-2.0
/*
 * efw_ramscan - find dongle RAM the running firmware does not use.
 *
 * A tracer that runs on the Broadcom ARM needs somewhere to put its handler
 * and its ring buffer. nexmon answers this per firmware version with a
 * hand-found PATCHSTART; for a firmware nobody has characterised, guessing
 * means landing in the heap and corrupting it.
 *
 * This measures it instead. BAR2 is a linear window onto dongle memory with
 * no window register, so reading it disturbs nothing: unlike the sibling
 * modules this one is meant to run WITH brcmfmac loaded and the radio up.
 * It checksums every page twice, @delay_ms apart, and classifies each:
 *
 *   zero       both passes all zero          -- never written since load
 *   unchanged  same checksum, not all zero   -- code or constant data
 *   changed    checksum moved                -- live: code is running on it
 *
 * A run of "zero" pages above the firmware image is where a patch region can
 * go. Run it under load (iperf, a scan) so idle memory is not mistaken for
 * unused memory, and confirm a candidate over several runs before trusting
 * it: this cannot prove a page is never used, only that it was not used
 * while we watched.
 *
 * It only ever reads.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/pci.h>
#include <linux/io.h>
#include <linux/delay.h>
#include <linux/slab.h>

#define DRV "efw_ramscan"

#define BCM_VENDOR	0x14e4
#define PAGE_BYTES	0x1000u

static u32 start = 0x200000;	/* rambase on the 4365/4366 family */
module_param(start, uint, 0444);
MODULE_PARM_DESC(start, "first BAR2 offset to scan (default 0x200000)");

static u32 size = 0x240000;	/* RAMSIZE for the 4366c0 */
module_param(size, uint, 0444);
MODULE_PARM_DESC(size, "bytes to scan (default 0x240000)");

static unsigned long delay_ms = 3000;
module_param(delay_ms, ulong, 0444);
MODULE_PARM_DESC(delay_ms, "ms between the two passes (default 3000)");

enum page_state { PG_ZERO, PG_SAME, PG_CHANGED };
static const char *const state_name[] = { "zero", "unchanged", "changed" };

/* Cheap, order-sensitive checksum: enough to notice a page being written,
 * and it costs one pass over BAR2. */
static u32 page_sum(void __iomem *p, bool *all_zero)
{
	u32 sum = 0;
	unsigned i;

	*all_zero = true;
	for (i = 0; i < PAGE_BYTES; i += 4) {
		u32 v = ioread32(p + i);

		if (v)
			*all_zero = false;
		sum = (sum << 1) + (sum >> 31) + v;
	}
	return sum;
}

static void scan_pass(void __iomem *base, u32 npages, u32 *sum, u8 *zero)
{
	u32 i;

	for (i = 0; i < npages; i++) {
		bool z;

		sum[i] = page_sum(base + (size_t)i * PAGE_BYTES, &z);
		if (zero)
			zero[i] = z;
		cond_resched();
	}
}

/* One line per run of pages in the same state, so a 2 MB scan stays readable. */
static void report(u32 npages, const u32 *a, const u32 *b, const u8 *za,
		   const u8 *zb)
{
	u32 i, run_start = 0;
	enum page_state run = PG_ZERO;

	for (i = 0; i <= npages; i++) {
		enum page_state st = PG_ZERO;

		if (i < npages) {
			if (a[i] != b[i])
				st = PG_CHANGED;
			else if (!za[i] || !zb[i])
				st = PG_SAME;
		}
		if (i == 0) {
			run = st;
			continue;
		}
		if (i < npages && st == run)
			continue;
		pr_info(DRV ":   %#09x-%#09x  %4u KiB  %s\n",
			start + run_start * PAGE_BYTES,
			start + i * PAGE_BYTES - 1,
			(i - run_start) * PAGE_BYTES / 1024, state_name[run]);
		run_start = i;
		run = st;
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

static int __init efw_ramscan_init(void)
{
	struct pci_dev *pdev = NULL;
	int handled = 0;

	if (size < PAGE_BYTES || (start | size) & (PAGE_BYTES - 1)) {
		pr_err(DRV ": start and size must be page-aligned, size >= 4K\n");
		return -EINVAL;
	}

	while ((pdev = next_bcm(pdev)) != NULL) {
		u32 npages = size / PAGE_BYTES;
		u32 *sum_a = NULL, *sum_b = NULL;
		u8 *zero_a = NULL, *zero_b = NULL;
		void __iomem *tcm = NULL;
		size_t tcm_len;

		pr_info(DRV ": device %s [%04x:%04x], driver %s\n",
			pci_name(pdev), pdev->vendor, pdev->device,
			pdev->driver ? pdev->driver->name : "none");
		if (!pdev->driver)
			pr_warn(DRV ":   no driver bound: with no firmware "
				"running everything will read as unchanged\n");

		tcm_len = pci_resource_len(pdev, 2);
		if (tcm_len < (size_t)start + size) {
			pr_err(DRV ":   BAR2 is %zu bytes, scan wants %u\n",
			       tcm_len, start + size);
			continue;
		}
		/* No pci_request_region: brcmfmac owns this BAR and we are a
		 * read-only guest in it. */
		tcm = ioremap(pci_resource_start(pdev, 2) + start, size);
		sum_a = kcalloc(npages, sizeof(*sum_a), GFP_KERNEL);
		sum_b = kcalloc(npages, sizeof(*sum_b), GFP_KERNEL);
		zero_a = kcalloc(npages, 1, GFP_KERNEL);
		zero_b = kcalloc(npages, 1, GFP_KERNEL);
		if (!tcm || !sum_a || !sum_b || !zero_a || !zero_b)
			goto out;

		pr_info(DRV ":   scanning %#x-%#x, %lu ms apart\n",
			start, start + size - 1, delay_ms);
		scan_pass(tcm, npages, sum_a, zero_a);
		msleep(delay_ms);
		scan_pass(tcm, npages, sum_b, zero_b);
		report(npages, sum_a, sum_b, zero_a, zero_b);
		handled++;
out:
		kfree(zero_b);
		kfree(zero_a);
		kfree(sum_b);
		kfree(sum_a);
		if (tcm)
			iounmap(tcm);
	}

	if (!handled)
		pr_info(DRV ": nothing scanned\n");
	return 0;
}

static void __exit efw_ramscan_exit(void) { }

module_init(efw_ramscan_init);
module_exit(efw_ramscan_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Find dongle RAM the running Broadcom firmware does not touch");
