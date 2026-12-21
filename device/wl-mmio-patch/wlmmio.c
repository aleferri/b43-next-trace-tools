// SPDX-License-Identifier: GPL-2.0
/*
 * wlmmio: register access log for Broadcom's wl.ko / hnd.ko on BCA ARM SoCs.
 *
 * The vendor modules access the chip with inline readX/writeX (no accessor
 * function to hook). tools/wlmmio_patch.py rewrites every such load/store of a
 * copy of the modules into a branch to a stub that calls wlmmio_emulate()
 * with the saved registers and a descriptor holding the original
 * instruction. This module performs that access (same width, same address,
 * same program point; the barriers around it stay in the caller), updates the
 * saved registers and logs one record. The sites are the barrier-marked
 * readX/writeX, every non-stack store of the firmware download functions
 * (plain-store copy loops into core memories) and the accesses through a
 * pointer an ioremap() call just returned.
 *
 * The patched modules also take their ioremap()/iounmap() from here, so each
 * access carries the physical address of the mapping it went through.
 *
 * debugfs (/sys/kernel/debug/wlmmio/):
 *   trace   binary records (struct wlmmio_rec, little-endian), consuming read
 *   text    the same records as text, consuming read (use one of the two)
 *   ctl     "on", "off", "clear", "mark <label>" (12 characters kept)
 *   status  counters and the mapping table
 *
 * Load wlmmio.ko before the patched hnd.ko/wl.ko: they import its symbols.
 * Logging starts with on=1 (default) and can be toggled through ctl; the
 * emulation itself always runs, since the patched modules depend on it.
 *
 * The record keeps the fields of wl_mmio_trap's (ts, seq, addr, val, aux,
 * op, cpu) with the same op and aux codes, plus the site, so
 * tools/wlmmio_decode.py can write that stream.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/io.h>
#include <linux/debugfs.h>
#include <linux/vmalloc.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/sched/clock.h>
#include <linux/seq_file.h>
#include <linux/smp.h>
#include <linux/mm.h>

#include "wlmmio.h"
#include "wlmmio_insn.h"

#define WLMMIO_OP_RD		60	/* as wl_mmio_trap */
#define WLMMIO_OP_WR		61
#define WLMMIO_OP_MARK		62
#define WLMMIO_OP_MAP		70
#define WLMMIO_OP_UNMAP		71
#define WLMMIO_OP_PCICFG	72	/* addr = config offset, aux = size */
#define WLMMIO_OP_DROP		255

#define WLMMIO_AUX_WIDTH	0x00ff
#define WLMMIO_AUX_DEV_OFFSET	0x0200	/* addr is what the device sees (LE) */
#define WLMMIO_AUX_PHYS		0x0400	/* addr is a physical address */
#define WLMMIO_AUX_RAM		0x0800	/* not in a recorded mapping: addr is the VA */
#define WLMMIO_AUX_COND_FAIL	0x1000	/* conditional insn, condition false */

/* 32 bytes, little-endian */
struct wlmmio_rec {
	u64 ts_ns;
	u32 seq;
	u32 addr;
	u32 val;
	u16 aux;
	u8 op;
	u8 cpu;
	u32 pc;		/* address of the patched instruction, or the caller */
	u32 id;		/* site id: module (31:24), site index (23:0) */
};

struct wlmmio_map {
	unsigned long va;
	phys_addr_t phys;
	size_t size;
};

static unsigned int ring_mb = 32;
module_param(ring_mb, uint, 0444);
MODULE_PARM_DESC(ring_mb, "record ring size in MiB (32 bytes per record)");
static bool on = true;
module_param(on, bool, 0644);
MODULE_PARM_DESC(on, "log accesses (the emulation always runs)");
static bool log_ram;
module_param(log_ram, bool, 0644);
MODULE_PARM_DESC(log_ram, "also log patched accesses outside every recorded mapping");

#define WLMMIO_MAPS 256

static DEFINE_RAW_SPINLOCK(wlmmio_lock);
static struct wlmmio_rec *ring;
static u32 ring_slots, ring_head, ring_tail;	/* free-running */
static u32 seq, dropped, pending_drop;
static u64 n_emul, n_ram, n_cond;	/* unlocked, approximate */
static struct wlmmio_map maps[WLMMIO_MAPS];
static unsigned int nmaps;
static struct dentry *dir;

/* --- ring ------------------------------------------------------------ */

static void ring_put_locked(struct wlmmio_rec *r)
{
	if (ring_head - ring_tail >= ring_slots) {
		dropped++;
		pending_drop++;
		return;
	}
	if (pending_drop && ring_head - ring_tail < ring_slots - 1) {
		struct wlmmio_rec *d = &ring[ring_head++ % ring_slots];

		memset(d, 0, sizeof(*d));
		d->ts_ns = r->ts_ns;
		d->seq = seq++;
		d->op = WLMMIO_OP_DROP;
		d->val = pending_drop;
		pending_drop = 0;
	}
	r->seq = seq++;
	ring[ring_head++ % ring_slots] = *r;
}

static void log_rec(u8 op, u32 addr, u32 val, u16 aux, u32 pc, u32 id)
{
	struct wlmmio_rec r = {
		.addr = addr, .val = val, .aux = aux, .op = op,
		.pc = pc, .id = id,
	};
	unsigned long flags;

	r.ts_ns = local_clock();
	r.cpu = raw_smp_processor_id();
	raw_spin_lock_irqsave(&wlmmio_lock, flags);
	ring_put_locked(&r);
	raw_spin_unlock_irqrestore(&wlmmio_lock, flags);
}

/* --- mappings ---------------------------------------------------------- */

void __iomem *wlmmio_ioremap(u64 phys, size_t size)
{
	void __iomem *va = ioremap((phys_addr_t)phys, size);
	unsigned long flags;

	raw_spin_lock_irqsave(&wlmmio_lock, flags);
	if (va && nmaps < WLMMIO_MAPS) {
		maps[nmaps].va = (unsigned long)va;
		maps[nmaps].phys = (phys_addr_t)phys;
		maps[nmaps].size = size;
		nmaps++;
	}
	raw_spin_unlock_irqrestore(&wlmmio_lock, flags);
	log_rec(WLMMIO_OP_MAP, (u32)phys, (u32)size, 0,
		(u32)(unsigned long)__builtin_return_address(0), (u32)(unsigned long)va);
	return va;
}
EXPORT_SYMBOL(wlmmio_ioremap);

void wlmmio_iounmap(volatile void __iomem *va)
{
	unsigned long flags;
	unsigned int i;
	u32 phys = 0;

	raw_spin_lock_irqsave(&wlmmio_lock, flags);
	for (i = 0; i < nmaps; i++) {
		if (maps[i].va == (unsigned long)va) {
			phys = maps[i].phys;
			maps[i] = maps[--nmaps];
			break;
		}
	}
	raw_spin_unlock_irqrestore(&wlmmio_lock, flags);
	log_rec(WLMMIO_OP_UNMAP, phys, 0, 0,
		(u32)(unsigned long)__builtin_return_address(0), (u32)(unsigned long)va);
	iounmap(va);
}
EXPORT_SYMBOL(wlmmio_iounmap);

typedef void (*wlmmio_pciw_t)(void *osh, unsigned int offset, unsigned int size,
			      unsigned int val);
static wlmmio_pciw_t pci_write_config;

/* hnd.ko is loaded after this module, so its export is looked up on first use */
void wlmmio_pci_write_config(void *osh, unsigned int offset, unsigned int size,
			     unsigned int val)
{
	wlmmio_pciw_t fn = READ_ONCE(pci_write_config);

	if (!fn) {
		fn = (wlmmio_pciw_t)__symbol_get("osl_pci_write_config");
		if (WARN_ON_ONCE(!fn))
			return;
		WRITE_ONCE(pci_write_config, fn);
	}
	if (READ_ONCE(on))
		log_rec(WLMMIO_OP_PCICFG, offset, val, size,
			(u32)(unsigned long)__builtin_return_address(0), 0);
	fn(osh, offset, size, val);
}
EXPORT_SYMBOL(wlmmio_pci_write_config);

/* VA -> physical through the recorded mappings; false if none covers it */
static bool va_to_phys(unsigned long va, u32 *phys)
{
	unsigned long flags;
	unsigned int i;
	bool ok = false;

	raw_spin_lock_irqsave(&wlmmio_lock, flags);
	for (i = 0; i < nmaps; i++) {
		if (va - maps[i].va < maps[i].size) {
			*phys = maps[i].phys + (va - maps[i].va);
			ok = true;
			break;
		}
	}
	raw_spin_unlock_irqrestore(&wlmmio_lock, flags);
	return ok;
}

/* --- A32 emulation ------------------------------------------------------ */

/*
 * Called from the stub with the caller's r0-r12, lr in frame[0..13] and the
 * return slot at frame[14] (frame[15] is padding). lr may be Rt, Rn or Rm.
 * Rn != Rt when the base is written back (mmioscan.py refuses the others), so
 * the order of the two register updates does not matter. The forms are those
 * of wlmmio_insn.h.
 */
void wlmmio_emulate(u32 *frame, const struct wlmmio_site *site, u32 psr)
{
	struct wlmmio_access a;
	void __iomem *va;
	u32 regs[15], val, pc, phys;
	u16 aux;

	frame[14] = (u32)(unsigned long)site + site->ret_delta;
	pc = frame[14] - 4;
	n_emul++;
	if (!wlmmio_cond_pass(site->insn >> 28, psr)) {
		n_cond++;
		return;
	}
	/* frame: r0-r12, lr (push {r0-r12, lr}); regs: indexed by number */
	memcpy(regs, frame, 13 * sizeof(u32));
	regs[13] = 0;
	regs[14] = frame[13];
	wlmmio_decode(site->insn, regs, psr, &a);
	va = (void __iomem *)(unsigned long)a.va;
	if (a.load) {
		switch (a.width) {
		case 1: val = __raw_readb(va); break;
		case 2: val = __raw_readw(va); break;
		default: val = __raw_readl(va); break;
		}
		frame[a.rt == 14 ? 13 : a.rt] = val;
	} else {
		val = regs[a.rt];
		switch (a.width) {
		case 1: val &= 0xff; __raw_writeb(val, va); break;
		case 2: val &= 0xffff; __raw_writew(val, va); break;
		default: __raw_writel(val, va); break;
		}
	}
	if (a.wb)
		frame[a.rn == 14 ? 13 : a.rn] = a.new_base;

	if (!READ_ONCE(on))
		return;
	aux = a.width;
	if (va_to_phys(a.va, &phys)) {
		aux |= WLMMIO_AUX_PHYS | WLMMIO_AUX_DEV_OFFSET;
	} else {
		n_ram++;
		if (!READ_ONCE(log_ram))
			return;
		phys = a.va;
		aux |= WLMMIO_AUX_RAM;
	}
	log_rec(a.load ? WLMMIO_OP_RD : WLMMIO_OP_WR, phys, val, aux, pc, site->id);
}
EXPORT_SYMBOL(wlmmio_emulate);

/* --- debugfs ------------------------------------------------------------- */

/* Copy whole records from the ring; returns bytes, or -errno */
static ssize_t take(char __user *buf, size_t count, bool text)
{
	struct wlmmio_rec r;
	unsigned long flags;
	char line[160];
	size_t done = 0;
	int len;

	while (done < count) {
		raw_spin_lock_irqsave(&wlmmio_lock, flags);
		if (ring_tail == ring_head) {
			raw_spin_unlock_irqrestore(&wlmmio_lock, flags);
			break;
		}
		r = ring[ring_tail % ring_slots];
		raw_spin_unlock_irqrestore(&wlmmio_lock, flags);

		if (text) {
			switch (r.op) {
			case WLMMIO_OP_MARK: {
				char label[13] = {};

				memcpy(label, &r.addr, 4);
				memcpy(label + 4, &r.val, 4);
				memcpy(label + 8, &r.id, 4);
				len = scnprintf(line, sizeof(line), "%llu %u MARK %s\n",
						r.ts_ns, r.seq, label);
				break;
			}
			case WLMMIO_OP_DROP:
				len = scnprintf(line, sizeof(line), "%llu %u DROP %u\n",
						r.ts_ns, r.seq, r.val);
				break;
			case WLMMIO_OP_PCICFG:
				len = scnprintf(line, sizeof(line), "%llu %u cpu%u PCICFG.WR off=%x size=%u val=%08x %pS\n",
						r.ts_ns, r.seq, r.cpu, r.addr, r.aux, r.val,
						(void *)(unsigned long)r.pc);
				break;
			case WLMMIO_OP_MAP:
			case WLMMIO_OP_UNMAP:
				len = scnprintf(line, sizeof(line), "%llu %u cpu%u %s phys=%08x size=%x va=%08x %pS\n",
						r.ts_ns, r.seq, r.cpu,
						r.op == WLMMIO_OP_MAP ? "MAP" : "UNMAP",
						r.addr, r.val, r.id, (void *)(unsigned long)r.pc);
				break;
			default:
				len = scnprintf(line, sizeof(line), "%llu %u cpu%u %c%u %s%08x %0*x %pS id=%08x\n",
						r.ts_ns, r.seq, r.cpu,
						r.op == WLMMIO_OP_RD ? 'R' : 'W',
						(r.aux & WLMMIO_AUX_WIDTH) * 8,
						r.aux & WLMMIO_AUX_RAM ? "va:" : "",
						r.addr, (r.aux & WLMMIO_AUX_WIDTH) * 2, r.val,
						(void *)(unsigned long)r.pc, r.id);
				break;
			}
			if (done + len > count)
				break;
			if (copy_to_user(buf + done, line, len))
				return done ? done : -EFAULT;
			done += len;
		} else {
			if (done + sizeof(r) > count)
				break;
			if (copy_to_user(buf + done, &r, sizeof(r)))
				return done ? done : -EFAULT;
			done += sizeof(r);
		}
		raw_spin_lock_irqsave(&wlmmio_lock, flags);
		ring_tail++;
		raw_spin_unlock_irqrestore(&wlmmio_lock, flags);
	}
	return done;
}

static ssize_t trace_read(struct file *f, char __user *buf, size_t count, loff_t *ppos)
{
	if (count < sizeof(struct wlmmio_rec))
		return -EINVAL;
	return take(buf, count, false);
}

static ssize_t text_read(struct file *f, char __user *buf, size_t count, loff_t *ppos)
{
	if (count < 160)
		return -EINVAL;
	return take(buf, count, true);
}

static const struct file_operations trace_fops = {
	.owner = THIS_MODULE,
	.read = trace_read,
	.llseek = noop_llseek,
};

static const struct file_operations text_fops = {
	.owner = THIS_MODULE,
	.read = text_read,
	.llseek = noop_llseek,
};

static ssize_t ctl_write(struct file *f, const char __user *ubuf, size_t count, loff_t *ppos)
{
	char buf[32] = {};
	unsigned long flags;

	if (copy_from_user(buf, ubuf, min(count, sizeof(buf) - 1)))
		return -EFAULT;
	strim(buf);
	if (!strcmp(buf, "on")) {
		WRITE_ONCE(on, true);
	} else if (!strcmp(buf, "off")) {
		WRITE_ONCE(on, false);
	} else if (!strcmp(buf, "clear")) {
		raw_spin_lock_irqsave(&wlmmio_lock, flags);
		ring_tail = ring_head;
		dropped = pending_drop = 0;
		raw_spin_unlock_irqrestore(&wlmmio_lock, flags);
	} else if (!strncmp(buf, "mark ", 5)) {
		u32 w[3] = {};

		memcpy(w, buf + 5, min_t(size_t, strlen(buf + 5), sizeof(w)));
		log_rec(WLMMIO_OP_MARK, w[0], w[1], 0, 0, w[2]);
	} else {
		return -EINVAL;
	}
	return count;
}

static const struct file_operations ctl_fops = {
	.owner = THIS_MODULE,
	.write = ctl_write,
	.llseek = noop_llseek,
};

static int status_show(struct seq_file *s, void *unused)
{
	unsigned long flags;
	unsigned int i;

	raw_spin_lock_irqsave(&wlmmio_lock, flags);
	seq_printf(s, "on=%d log_ram=%d slots=%u queued=%u seq=%u dropped=%u\n",
		   on, log_ram, ring_slots, ring_head - ring_tail, seq, dropped);
	seq_printf(s, "emulated=%llu outside_maps=%llu cond_false=%llu\n",
		   n_emul, n_ram, n_cond);
	for (i = 0; i < nmaps; i++)
		seq_printf(s, "map va=%08lx phys=%08llx size=%zx\n", maps[i].va,
			   (unsigned long long)maps[i].phys, maps[i].size);
	raw_spin_unlock_irqrestore(&wlmmio_lock, flags);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(status);

static int __init wlmmio_init(void)
{
	size_t bytes = (size_t)ring_mb << 20;

	if (!ring_mb || ring_mb > 256)
		return -EINVAL;
	ring_slots = bytes / sizeof(struct wlmmio_rec);
	ring = vmalloc(bytes);
	if (!ring)
		return -ENOMEM;
	dir = debugfs_create_dir("wlmmio", NULL);
	debugfs_create_file("trace", 0400, dir, NULL, &trace_fops);
	debugfs_create_file("text", 0400, dir, NULL, &text_fops);
	debugfs_create_file("ctl", 0200, dir, NULL, &ctl_fops);
	debugfs_create_file("status", 0400, dir, NULL, &status_fops);
	pr_info("wlmmio: %u records (%u MiB), record %zu bytes\n",
		ring_slots, ring_mb, sizeof(struct wlmmio_rec));
	return 0;
}

static void __exit wlmmio_exit(void)
{
	if (pci_write_config)
		__symbol_put("osl_pci_write_config");
	debugfs_remove_recursive(dir);
	vfree(ring);
}

module_init(wlmmio_init);
module_exit(wlmmio_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("register access log for the patched vendor wl/hnd modules");
