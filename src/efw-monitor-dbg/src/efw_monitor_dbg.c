// SPDX-License-Identifier: GPL-2.0
/*
 * efw_monitor_dbg - drain the MMIO trace the patched firmware writes.
 *
 * tools/patch_fw.py appends tracer/tracer.S to the firmware image and hooks
 * it into two vector-table words. The code there watches the d11 register
 * window with a CP14 watchpoint and appends a record per access to a ring in
 * dongle RAM. This module reads that ring through BAR2 and hands it out as
 * text on debugfs.
 *
 * BAR2 is a linear window with no window register, so reading it does not
 * disturb brcmfmac: load this with the driver up. It only ever reads.
 *
 *   insmod efw_monitor_dbg ring=0x312210 records=8192   (patch_fw.py prints this)
 *   cat /sys/kernel/debug/efw_monitor_dbg/trace > init.txt
 *
 * The read drains: each record is handed out once. Start the cat before
 * bringing the radio up if you want the whole of init.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/pci.h>
#include <linux/io.h>
#include <linux/debugfs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/mutex.h>

#define DRV "efw_monitor_dbg"

#define BCM_VENDOR	0x14e4
#define RING_MAGIC	0x4d574645u	/* 'EFWM' */
#define RING_HDR	16
#define REC_BYTES	16

static u32 ring;
module_param(ring, uint, 0444);
MODULE_PARM_DESC(ring, "REQUIRED. Ring address in dongle RAM, as patch_fw.py printed it");

static u32 records = 8192;
module_param(records, uint, 0444);
MODULE_PARM_DESC(records, "ring capacity in records, must match the patch");

static u32 d11;
module_param(d11, uint, 0444);
MODULE_PARM_DESC(d11, "d11 register base; if given, lines also carry the offset into it");

struct tracer {
	void __iomem *base;	/* the ring, mapped */
	struct dentry *dir;
	struct mutex lock;	/* one draining reader at a time */
	u32 tail;
	u64 dropped;
};

static struct tracer *t;

static u32 ring_head(void)
{
	return ioread32(t->base + 4);
}

/* One record: pc, address, value, then width | Rt<<8 | first halfword<<16. */
static int format_rec(char *buf, size_t len, u32 seq, const u32 *r)
{
	u32 info = r[3];

	if (d11 && r[1] - d11 < 0x1000)
		return scnprintf(buf, len,
			"%08x %08x d11+%03x %08x w%u r%-2u %04x\n",
			seq, r[0], r[1] - d11, r[2], info & 0xff,
			(info >> 8) & 0xff, info >> 16);
	return scnprintf(buf, len, "%08x %08x %08x %08x w%u r%-2u %04x\n",
			 seq, r[0], r[1], r[2], info & 0xff,
			 (info >> 8) & 0xff, info >> 16);
}

static ssize_t trace_read(struct file *f, char __user *ubuf, size_t count,
			  loff_t *ppos)
{
	char line[96];
	size_t done = 0;
	u32 head;

	if (mutex_lock_interruptible(&t->lock))
		return -ERESTARTSYS;

	head = ring_head();
	/* The producer never blocks. If it lapped us, say so and resync. */
	if (head - t->tail > records) {
		u32 lost = head - t->tail - records;

		t->dropped += lost;
		t->tail = head - records;
		done += scnprintf(line, sizeof(line),
				  "# lost %u records\n", lost);
		if (copy_to_user(ubuf, line, done)) {
			mutex_unlock(&t->lock);
			return -EFAULT;
		}
	}

	while (t->tail != head && done + sizeof(line) <= count) {
		u32 r[4];
		unsigned i;
		int n;

		for (i = 0; i < 4; i++)
			r[i] = ioread32(t->base + RING_HDR +
					(t->tail & (records - 1)) * REC_BYTES +
					i * 4);
		n = format_rec(line, sizeof(line), t->tail, r);
		if (copy_to_user(ubuf + done, line, n)) {
			mutex_unlock(&t->lock);
			return -EFAULT;
		}
		done += n;
		t->tail++;
		if (!(t->tail & 0x3ff))
			cond_resched();
	}

	mutex_unlock(&t->lock);
	*ppos += done;
	return done;
}

static const struct file_operations trace_fops = {
	.owner	= THIS_MODULE,
	.read	= trace_read,
	.llseek	= no_llseek,
};

static int status_show(struct seq_file *m, void *v)
{
	u32 head = ring_head();

	seq_printf(m, "magic    %#010x %s\n", ioread32(t->base),
		   ioread32(t->base) == RING_MAGIC ? "ok" :
		   "-- the firmware is not the patched one, or has not run yet");
	seq_printf(m, "head     %u\n", head);
	seq_printf(m, "tail     %u\n", t->tail);
	seq_printf(m, "pending  %u\n", head - t->tail);
	seq_printf(m, "capacity %u\n", records);
	seq_printf(m, "lost     %llu\n", t->dropped);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(status);

static struct pci_dev *next_bcm(struct pci_dev *from)
{
	struct pci_dev *p = from;

	while ((p = pci_get_device(BCM_VENDOR, PCI_ANY_ID, p)) != NULL)
		if ((p->class >> 16) == PCI_BASE_CLASS_NETWORK)
			return p;
	return NULL;
}

static int __init efw_monitor_dbg_init(void)
{
	struct pci_dev *pdev;
	size_t len = RING_HDR + (size_t)records * REC_BYTES;
	u32 magic;

	if (!ring || (records & (records - 1))) {
		pr_err(DRV ": ring= is required and records= must be a power of two\n");
		return -EINVAL;
	}
	pdev = next_bcm(NULL);
	if (!pdev) {
		pr_err(DRV ": no Broadcom network device\n");
		return -ENODEV;
	}
	if (pci_resource_len(pdev, 2) < ring + len) {
		pr_err(DRV ": ring %#x + %zu is past the end of BAR2\n", ring, len);
		return -EINVAL;
	}

	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return -ENOMEM;
	mutex_init(&t->lock);
	/* No pci_request_region: brcmfmac owns this BAR, we only read it. */
	t->base = ioremap(pci_resource_start(pdev, 2) + ring, len);
	if (!t->base) {
		kfree(t);
		return -ENOMEM;
	}

	magic = ioread32(t->base);
	t->tail = (magic == RING_MAGIC) ? ring_head() : 0;
	pr_info(DRV ": ring %#x, %u records, magic %#010x %s\n", ring, records,
		magic, magic == RING_MAGIC ? "ok" :
		"-- load the patched firmware first");

	t->dir = debugfs_create_dir(DRV, NULL);
	debugfs_create_file("trace", 0400, t->dir, NULL, &trace_fops);
	debugfs_create_file("status", 0400, t->dir, NULL, &status_fops);
	return 0;
}

static void __exit efw_monitor_dbg_exit(void)
{
	debugfs_remove_recursive(t->dir);
	iounmap(t->base);
	kfree(t);
}

module_init(efw_monitor_dbg_init);
module_exit(efw_monitor_dbg_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Drain the MMIO trace written by the patched Broadcom firmware");
