// SPDX-License-Identifier: GPL-2.0
/*
 * efw_monitor_dbg - drain the MMIO trace the patched firmware writes.
 *
 * tools/patch_fw.py adds tracer/tracer.S to the firmware image. On the chip,
 * the tracer appends one record per ARM access to the watched windows (d11's
 * and any other) to a ring in dongle RAM; this module drains it through BAR2
 * and serves it as text on debugfs. The ring never overwrites: when it is full
 * the tracer waits for the reader as long as the patch told it to, then drops
 * the record; the next record it keeps comes after a gap record, which says
 * how many were dropped there, and how many the patch told it to skip.
 *
 * BAR2 is touched only while the chip can answer. brcmfmac resets it only in
 * probe and remove, which hold the device lock: BAR2 is read with that lock
 * held and the driver bound. dhd (dhd=1) also resets the chip and powers it off
 * and on outside that lock. Kprobes on the functions it does that through close
 * a gate before the reset starts, and a kretprobe opens it once the firmware
 * download has started the ARM. The gate is a spinlock held across every BAR2
 * access, so no reset starts in the middle of one.
 *
 *   insmod efw_monitor_dbg ring=0x311f20 d11=0x18001000   (patch_fw.py prints it)
 *   cat /sys/kernel/debug/efw_monitor_dbg/trace | nc PC_IP 5000 &
 *   modprobe brcmfmac            (dhd: dhd=1 above, then load dhd)
 *
 * A read blocks until there are records (O_NONBLOCK: -EAGAIN), so the cat can
 * be started before the driver.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/pci.h>
#include <linux/io.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/kprobes.h>

#include "efw_compat.h"
#include "efw_pci.h"

#define DRV "efw_monitor_dbg"

#define RING_MAGIC	0x324d4645u	/* 'EFM2' */

/* Ring header, as tracer/tracer.S lays it out. */
#define R_MAGIC		0x00
#define R_HEAD		0x04
#define R_TAIL		0x08
#define R_DROPPED	0x0c
#define R_MASK		0x10
#define R_STEP		0x14
#define R_DSCR		0x18
#define R_AUTH		0x1c
#define R_SKIPPED	0x20
#define R_WAITS		0x24
#define R_WAITMAX	0x28
#define R_RECORDS	0x30
#define REC_WORDS	5
#define REC_BYTES	(REC_WORDS * 4)
#define MAX_RECORDS	(1u << 20)
#define GAP_PC		0xffffffffu	/* a gap record: dropped, skipped, select */

#define BATCH		1024
#define LINE_MAX	96

static u32 ring;
module_param(ring, uint, 0444);
MODULE_PARM_DESC(ring, "REQUIRED. Ring address in dongle RAM, as patch_fw.py printed it");

static u32 d11;
module_param(d11, uint, 0444);
MODULE_PARM_DESC(d11, "d11 register base; if given, addresses in it print as d11+offset");

static char *pci;
module_param(pci, charp, 0444);
MODULE_PARM_DESC(pci, "PCI address of the radio (e.g. 0000:01:00.0); required if there are several");

static unsigned int poll_ms = 20;
module_param(poll_ms, uint, 0444);
MODULE_PARM_DESC(poll_ms, "how often a blocked read looks at the ring (default 20 ms)");

static bool dhd;
module_param(dhd, bool, 0444);
MODULE_PARM_DESC(dhd, "the driver is dhd: read BAR2 only from a firmware download to the next chip reset, seen with kprobes");

struct tracer {
	struct pci_dev *pdev;
	resource_size_t bar2, bar2_len;
	void __iomem *hdr;	/* the ring, mapped to the end of BAR2 */
	void __iomem *recs;
	u32 nrec;
	u32 tail_seen;		/* the tail last written; the firmware resets it on boot */
	bool tail_known;
	struct dentry *dir;
	struct mutex lock;	/* one reader at a time, and the fields above */
	spinlock_t gate;	/* dhd: held across BAR2 accesses, and by the hooks */
	unsigned long gate_flags;
	bool running;		/* dhd: firmware downloaded, chip not reset since */
	__le32 raw[BATCH][REC_WORDS];
	char buf[BATCH * LINE_MAX];
};

static struct tracer *t;

/* --- dhd ------------------------------------------------------------------ */

/*
 * dhd calls one of these before every chip watchdog, SYS_MEM reset, power off
 * and remove; with DONGLE_ENABLE_ISOLATION there is no watchdog, and power off
 * goes through dhdpcie_free_irq, or dhd_bus_release_dongle without an IRQ.
 * All but dhd_bus_release_dongle are called from a file other than their own,
 * so without LTO they are never inlined into their caller.
 */
static const char * const dhd_resets[] = {
	"pcie_watchdog_reset",
	"dhd_bus_download_firmware",
	"dhdpcie_free_irq",
	"dhd_bus_release_dongle",
	"dhdpcie_bus_release",
};

static struct kprobe reset_kp[ARRAY_SIZE(dhd_resets)];
static struct kretprobe started_krp;
static bool hooked;
static DEFINE_MUTEX(hooks_lock);	/* the three above */

static void set_running(bool on)
{
	unsigned long flags;

	spin_lock_irqsave(&t->gate, flags);
	t->running = on;
	spin_unlock_irqrestore(&t->gate, flags);
}

static int dhd_reset(struct kprobe *kp, struct pt_regs *regs)
{
	set_running(false);
	return 0;
}

/* dhd_bus_download_firmware returns once the ARM runs the new image. */
static int dhd_started(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	if ((int)regs_return_value(regs) >= 0)
		set_running(true);
	return 0;
}

/* Hook dhd if its functions are loaded; with hooks_lock held. */
static void dhd_hook(void)
{
	unsigned int i;
	int rc;

	for (i = 0; i < ARRAY_SIZE(dhd_resets); i++) {
		memset(&reset_kp[i], 0, sizeof(reset_kp[i]));
		reset_kp[i].symbol_name = dhd_resets[i];
		reset_kp[i].pre_handler = dhd_reset;
		rc = register_kprobe(&reset_kp[i]);
		if (rc)
			goto undo;
	}
	memset(&started_krp, 0, sizeof(started_krp));
	started_krp.kp.symbol_name = "dhd_bus_download_firmware";
	started_krp.handler = dhd_started;
	started_krp.maxactive = 4;
	rc = register_kretprobe(&started_krp);
	if (rc)
		goto undo;
	hooked = true;
	pr_info(DRV ": dhd hooked\n");
	return;

undo:
	if (i)
		pr_err(DRV ": %s: cannot hook it (%d), BAR2 is not read\n",
		       i < ARRAY_SIZE(dhd_resets) ? dhd_resets[i] : "dhd_bus_download_firmware",
		       rc);
	while (i--)
		unregister_kprobe(&reset_kp[i]);
}

static void dhd_unhook(void)
{
	unsigned int i;

	set_running(false);
	unregister_kretprobe(&started_krp);
	for (i = 0; i < ARRAY_SIZE(dhd_resets); i++)
		unregister_kprobe(&reset_kp[i]);
	hooked = false;
}

/* dhd as a module: hooked as it comes, before its init downloads anything. */
static int dhd_module_event(struct notifier_block *nb, unsigned long ev, void *data)
{
	struct module *mod = data;

	mutex_lock(&hooks_lock);
	if (ev == MODULE_STATE_COMING && !hooked)
		dhd_hook();
	else if (ev == MODULE_STATE_GOING && hooked &&
		 within_module((unsigned long)reset_kp[0].addr, mod))
		dhd_unhook();
	mutex_unlock(&hooks_lock);
	return NOTIFY_DONE;
}

static struct notifier_block dhd_nb = {
	.notifier_call = dhd_module_event,
};

/* --- BAR2 ------------------------------------------------------------------ */

/* NULL if BAR2 can be read, until chip_put(); else why it cannot. */
static const char *chip_get(void)
{
	struct device *dev = &t->pdev->dev;
	const char *why = NULL;

	if (dhd) {
		spin_lock_irqsave(&t->gate, t->gate_flags);
		if (!t->running)
			why = hooked ? "dhd has not started the firmware since the last chip reset"
				     : "dhd not hooked: not loaded yet";
		else if (!pci_is_enabled(t->pdev) || t->pdev->current_state != PCI_D0)
			why = "device disabled or not in D0";
		if (why)
			spin_unlock_irqrestore(&t->gate, t->gate_flags);
		return why;
	}

	if (!device_trylock(dev))
		return "probe or remove in progress";
	if (!dev->driver)
		why = "no driver bound";
	else if (strcmp(dev->driver->name, "brcmfmac"))
		why = "the driver is not brcmfmac: for dhd load with dhd=1";
	if (why)
		device_unlock(dev);
	return why;
}

static void chip_put(void)
{
	if (dhd)
		spin_unlock_irqrestore(&t->gate, t->gate_flags);
	else
		device_unlock(&t->pdev->dev);
}

static int set_records(u32 mask)
{
	u32 n = mask + 1;

	if (!n || (n & mask) || n > MAX_RECORDS ||
	    ring + R_RECORDS + (u64)n * REC_BYTES > t->bar2_len)
		return -EINVAL;
	t->nrec = n;
	return 0;
}

/* --- Decoding the recorded instruction --------------------------------- */

struct access {
	char dir;	/* 'R', 'W', '?' */
	char size;	/* '1' '2' '4' '8', '*' several registers, '?' */
	int rt;		/* -1: the value is not one register's */
	int rt2;	/* the high word's register for '8' */
};

static void decode_t16(u16 hw, struct access *a)
{
	static const char reg_size[] = "42114212";	/* STR STRH STRB LDRSB LDR LDRH LDRB LDRSH */
	unsigned int op = (hw >> 9) & 7;

	a->rt = hw & 7;
	a->dir = (hw & 0x0800) ? 'R' : 'W';
	switch (hw >> 12) {
	case 0x5:
		a->size = reg_size[op];
		a->dir = op < 3 ? 'W' : 'R';
		return;
	case 0x6:
		a->size = '4';
		return;
	case 0x7:
		a->size = '1';
		return;
	case 0x8:
		a->size = '2';
		return;
	case 0x9:
		a->size = '4';
		a->rt = (hw >> 8) & 7;
		return;
	case 0x4:
		if ((hw & 0xf800) == 0x4800) {
			a->size = '4';
			a->dir = 'R';
			a->rt = (hw >> 8) & 7;
			return;
		}
		break;
	case 0xb:				/* PUSH / POP */
	case 0xc:				/* STM / LDM */
		if ((hw >> 12) == 0xb && (hw & 0x0600) != 0x0400)
			break;
		a->size = '*';
		a->rt = -1;
		return;
	}
	a->dir = '?';
	a->rt = -1;
}

static void decode_t32(u16 hw1, u16 hw2, struct access *a)
{
	unsigned int sz = (hw1 >> 5) & 3;

	a->rt = hw2 >> 12;
	a->dir = (hw1 & 0x10) ? 'R' : 'W';
	if ((hw1 & 0xfe00) == 0xf800 && sz < 3) {	/* load/store single */
		a->size = "124"[sz];
	} else if ((hw1 & 0xffe0) == 0xe840) {		/* LDREX / STREX */
		a->size = '4';
	} else if ((hw1 & 0xfe40) == 0xe840 && (hw1 & 0x120)) {	/* LDRD / STRD */
		a->size = '8';
		a->rt2 = (hw2 >> 8) & 15;
	} else if ((hw1 & 0xfe40) == 0xe800 &&
		   (((hw1 >> 7) & 3) == 1 || ((hw1 >> 7) & 3) == 2)) {	/* LDM / STM */
		a->size = '*';
		a->rt = -1;
	} else {
		a->dir = '?';
		a->rt = -1;
	}
}

static void decode_arm(u32 w, struct access *a)
{
	bool load = w & BIT(20);

	a->rt = (w >> 12) & 15;
	a->dir = load ? 'R' : 'W';
	if ((w & 0x0c000000) == 0x04000000 && (w & 0x02000010) != 0x02000010) {
		a->size = (w & BIT(22)) ? '1' : '4';
	} else if ((w & 0x0e000090) == 0x00000090 && (w & 0x60)) {
		unsigned int sh = (w >> 5) & 3;

		if (load)
			a->size = sh == 2 ? '1' : '2';
		else if (sh == 1)
			a->size = '2';
		else {
			a->size = '8';
			a->dir = sh == 2 ? 'R' : 'W';	/* LDRD / STRD */
			a->rt2 = a->rt + 1;
		}
	} else if ((w & 0x0e000000) == 0x08000000) {
		a->size = '*';
		a->rt = -1;
	} else {
		a->dir = '?';
		a->rt = -1;
	}
}

/* seq pc state addr op value rt insn; a gap record as a comment */
static int format_rec(char *buf, u32 seq, const __le32 *raw)
{
	u32 pc = le32_to_cpu(raw[0]), addr = le32_to_cpu(raw[1]);
	u32 val = le32_to_cpu(raw[2]), insn = le32_to_cpu(raw[3]);
	u32 val2 = le32_to_cpu(raw[4]);
	struct access a = { '?', '?', -1, -1 };
	char where[16], vbuf[20], rbuf[8], ibuf[12];
	bool thumb = pc & 1, t32 = thumb && (insn & 0xffff) >= 0xe800;

	if (pc == GAP_PC)
		return scnprintf(buf, LINE_MAX,
				 "# gap: %u dropped, %u skipped, object select %08x\n",
				 addr, val, insn);
	if (!thumb)
		decode_arm(insn, &a);
	else if (t32)
		decode_t32(insn & 0xffff, insn >> 16, &a);
	else
		decode_t16(insn & 0xffff, &a);

	if (d11 && addr - d11 < 0x1000)
		snprintf(where, sizeof(where), "d11+%03x", addr - d11);
	else
		snprintf(where, sizeof(where), "%08x", addr);

	if (a.rt < 0 || a.rt > 12 || a.size == '?') {
		strscpy(vbuf, "--------", sizeof(vbuf));
		strscpy(rbuf, "-", sizeof(rbuf));
	} else if (a.size == '8') {
		if (a.rt2 <= 12)
			snprintf(vbuf, sizeof(vbuf), "%08x,%08x", val, val2);
		else
			snprintf(vbuf, sizeof(vbuf), "%08x,--------", val);
		snprintf(rbuf, sizeof(rbuf), "r%d,r%d", a.rt, a.rt2);
	} else {
		if (a.size == '1')
			val &= 0xff;
		else if (a.size == '2')
			val &= 0xffff;
		snprintf(vbuf, sizeof(vbuf), "%08x", val);
		snprintf(rbuf, sizeof(rbuf), "r%d", a.rt);
	}

	if (!thumb)
		snprintf(ibuf, sizeof(ibuf), "%08x", insn);
	else if (t32)
		snprintf(ibuf, sizeof(ibuf), "%04x %04x", insn & 0xffff, insn >> 16);
	else
		snprintf(ibuf, sizeof(ibuf), "%04x", insn & 0xffff);

	return scnprintf(buf, LINE_MAX, "%08x %08x %c %-8s %c%c %s %-3s %s\n",
			 seq, pc & ~1u, thumb ? 'T' : 'A', where, a.dir, a.size,
			 vbuf, rbuf, ibuf);
}

/* --- The ring ------------------------------------------------------------ */

/* Format into t->buf what fits in @room bytes; 0 if there is nothing yet. */
static size_t drain(size_t room)
{
	u32 head, tail = 0, n = 0, first, k, i;
	size_t len = 0;

	if (chip_get())
		return 0;
	if (ioread32(t->hdr + R_MAGIC) != RING_MAGIC ||
	    set_records(ioread32(t->hdr + R_MASK)))
		goto out;

	head = ioread32(t->hdr + R_HEAD);
	tail = ioread32(t->hdr + R_TAIL);

	if (t->tail_known && tail != t->tail_seen)
		len += scnprintf(t->buf + len, LINE_MAX,
				 "# ring restarted: the firmware was reloaded\n");
	if ((s32)(head - tail) < 0 || head - tail > t->nrec) {
		/* A tail written across a firmware reload. */
		len += scnprintf(t->buf + len, LINE_MAX,
				 "# ring reset: head %u tail %u\n", head, tail);
		tail = head > t->nrec ? head - t->nrec : 0;
		iowrite32(tail, t->hdr + R_TAIL);
	}

	n = min3(head - tail, (u32)BATCH, (u32)((room - len) / LINE_MAX));
	first = tail & (t->nrec - 1);
	k = min(n, t->nrec - first);
	memcpy_fromio(t->raw, t->recs + first * REC_BYTES, k * REC_BYTES);
	memcpy_fromio(t->raw[k], t->recs, (n - k) * REC_BYTES);
	if (n)
		iowrite32(tail + n, t->hdr + R_TAIL);
	t->tail_seen = tail + n;
	t->tail_known = true;
out:
	chip_put();
	for (i = 0; i < n; i++)
		len += format_rec(t->buf + len, tail + i, t->raw[i]);
	return len;
}

static ssize_t trace_read(struct file *f, char __user *ubuf, size_t count,
			  loff_t *ppos)
{
	size_t room = min(count, sizeof(t->buf));
	ssize_t ret;

	if (room < 3 * LINE_MAX)
		return -EINVAL;
	for (;;) {
		if (mutex_lock_interruptible(&t->lock))
			return -ERESTARTSYS;
		ret = drain(room);
		if (ret && copy_to_user(ubuf, t->buf, ret))
			ret = -EFAULT;
		mutex_unlock(&t->lock);
		if (ret)
			return ret;
		if (f->f_flags & O_NONBLOCK)
			return -EAGAIN;
		if (msleep_interruptible(poll_ms))
			return -ERESTARTSYS;
	}
}

static const struct file_operations trace_fops = {
	.owner	= THIS_MODULE,
	.open	= stream_open,
	.read	= trace_read,
};

static int status_show(struct seq_file *m, void *v)
{
	u32 magic, head, tail, dropped, mask, step, dscr, auth;
	u32 skipped, waits, waitmax;
	const char *why;

	seq_printf(m, "device   %s\nring     %#x\n", pci_name(t->pdev), ring);
	mutex_lock(&t->lock);
	why = chip_get();
	if (why) {
		mutex_unlock(&t->lock);
		seq_printf(m, "-- BAR2 not read: %s\n", why);
		return 0;
	}
	magic = ioread32(t->hdr + R_MAGIC);
	head = ioread32(t->hdr + R_HEAD);
	tail = ioread32(t->hdr + R_TAIL);
	dropped = ioread32(t->hdr + R_DROPPED);
	mask = ioread32(t->hdr + R_MASK);
	step = ioread32(t->hdr + R_STEP);
	dscr = ioread32(t->hdr + R_DSCR);
	auth = ioread32(t->hdr + R_AUTH);
	skipped = ioread32(t->hdr + R_SKIPPED);
	waits = ioread32(t->hdr + R_WAITS);
	waitmax = ioread32(t->hdr + R_WAITMAX);
	chip_put();
	mutex_unlock(&t->lock);

	if (magic != RING_MAGIC) {
		seq_printf(m, "magic    %#010x -- not the patched firmware, or it has not booted yet\n",
			   magic);
		return 0;
	}
	seq_printf(m, "head     %u\ntail     %u\npending  %u\ncapacity %u\ndropped  %u\n",
		   head, tail, head - tail, mask + 1, dropped);
	seq_printf(m, "skipped  %u\nwaits    %u, the longest %u polls\n",
		   skipped, waits, waitmax);
	seq_printf(m, "monitor  %s (DBGDSCRext %#010x)\n",
		   (dscr & BIT(15)) ? "on" : "OFF -- MDBGen did not stick", dscr);
	seq_printf(m, "debug    invasive NS:%s S:%s (DBGAUTHSTATUS %#010x)\n",
		   (auth & BIT(0)) ? "on" : "off", (auth & BIT(4)) ? "on" : "off", auth);
	if (step)
		seq_printf(m, "stepping %#010x -- stuck there if it does not change\n",
			   step & ~1u);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(status);

static struct pci_dev *find_radio(void)
{
	struct pci_dev *p = NULL, *found = NULL;
	int n = 0;

	while ((p = efw_next_bcm(p)) != NULL) {
		if (pci && strcmp(pci_name(p), pci))
			continue;
		pr_info(DRV ": radio %s [%04x:%04x]\n", pci_name(p), p->vendor, p->device);
		if (!found)
			found = pci_dev_get(p);
		n++;
	}
	if (n > 1) {
		pr_err(DRV ": %d radios, choose one with pci=\n", n);
		pci_dev_put(found);
		return NULL;
	}
	return found;
}

static int __init efw_monitor_dbg_init(void)
{
	int rc = -EINVAL;

	if (!ring || (ring & 3)) {
		pr_err(DRV ": ring= is required, 4-byte aligned\n");
		return -EINVAL;
	}
	t = vzalloc(sizeof(*t));
	if (!t)
		return -ENOMEM;
	mutex_init(&t->lock);
	spin_lock_init(&t->gate);

	t->pdev = find_radio();
	if (!t->pdev) {
		pr_err(DRV ": no Broadcom radio%s%s\n", pci ? " at " : "", pci ?: "");
		vfree(t);
		return -ENODEV;
	}
	t->bar2 = pci_resource_start(t->pdev, 2);
	t->bar2_len = pci_resource_len(t->pdev, 2);
	if (ring + R_RECORDS > t->bar2_len) {
		pr_err(DRV ": ring %#x is past the end of BAR2\n", ring);
		goto err;
	}
	/* No pci_request_region: the driver owns this BAR. */
	t->hdr = ioremap(t->bar2 + ring, t->bar2_len - ring);
	if (!t->hdr) {
		rc = -ENOMEM;
		goto err;
	}
	t->recs = t->hdr + R_RECORDS;

	if (dhd) {
		rc = register_module_notifier(&dhd_nb);
		if (rc) {
			iounmap(t->hdr);
			goto err;
		}
		mutex_lock(&hooks_lock);
		dhd_hook();
		mutex_unlock(&hooks_lock);
		if (hooked)
			pr_info(DRV ": dhd was already loaded: BAR2 is read from its next firmware download\n");
	}

	t->dir = debugfs_create_dir(DRV, NULL);
	debugfs_create_file("trace", 0400, t->dir, NULL, &trace_fops);
	debugfs_create_file("status", 0400, t->dir, NULL, &status_fops);
	pr_info(DRV ": %s, ring %#x\n", pci_name(t->pdev), ring);
	return 0;

err:
	pci_dev_put(t->pdev);
	vfree(t);
	return rc;
}

static void __exit efw_monitor_dbg_exit(void)
{
	debugfs_remove_recursive(t->dir);
	if (dhd) {
		unregister_module_notifier(&dhd_nb);
		mutex_lock(&hooks_lock);
		if (hooked)
			dhd_unhook();
		mutex_unlock(&hooks_lock);
	}
	iounmap(t->hdr);
	pci_dev_put(t->pdev);
	vfree(t);
}

module_init(efw_monitor_dbg_init);
module_exit(efw_monitor_dbg_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Drain the MMIO trace written by the patched Broadcom firmware");
