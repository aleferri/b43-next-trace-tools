// SPDX-License-Identifier: GPL-2.0
/*
 * lastmmio: the last register accesses of a driver, kept in memory that
 * outlives the reset after a hang.
 *
 *	insmod lastmmio.ko phys=0xff801c00 size=512
 *
 * It prints what the memory has from before the reset, clears it and takes the
 * accesses of a driver that was built with lastmmio.h. An access is in the
 * memory before it is done, so a read that never ends is there without a value.
 *
 * Each CPU has an equal part of the memory: a word with a mark and the place of
 * its last access, the time of it in ms, then a ring of address and value.
 */
#define LASTMMIO_MODULE
#include "lastmmio.h"

#include <linux/irqflags.h>
#include <linux/jiffies.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/pfn.h>
#include <linux/smp.h>
#include <linux/vmalloc.h>

static ulong phys;
module_param(phys, ulong, 0444);
MODULE_PARM_DESC(phys, "Physical address of the memory that outlives a reset");
static uint size = 512;
module_param(size, uint, 0444);
MODULE_PARM_DESC(size, "Its size in bytes (512)");

#define LASTMMIO_MARK		0x4c4d0000U	/* Upper half of the first word */
#define LASTMMIO_WRITE_BIT	1U		/* In the address of a write */
#define LASTMMIO_HEAD		8		/* Bytes before the ring */
#define LASTMMIO_ENTRY		8		/* Bytes of an access */

struct lastmmio_cpu {
	u32 at;		/* Address of the last access */
	u32 place;	/* It in the ring */
};

static DEFINE_PER_CPU(struct lastmmio_cpu, lastmmio_cpus);
static void __iomem *lastmmio_mem;
static unsigned int lastmmio_part;	/* Bytes of a CPU */
static unsigned int lastmmio_ring;	/* Accesses of a CPU */

/* The lower half of the physical address, from the page table */
static u32 lastmmio_phys(const volatile void __iomem *io)
{
	const void *at = (__force const void *)io;

	if (!is_vmalloc_addr(at))
		return (uintptr_t)at;
	return PFN_PHYS(vmalloc_to_pfn(at)) + offset_in_page(at);
}

/* An access that is about to be done; returns its place for the value */
void __iomem *lastmmio_note(const volatile void __iomem *io, u32 val,
			    bool write)
{
	u32 at = (lastmmio_phys(io) & ~LASTMMIO_WRITE_BIT) |
		 (write ? LASTMMIO_WRITE_BIT : 0);
	void __iomem *part, *entry;
	struct lastmmio_cpu *c;
	unsigned long flags;

	/* One access, one place: not another CPU's, not an interrupt's */
	local_irq_save(flags);
	c = this_cpu_ptr(&lastmmio_cpus);
	/* A loop that polls does not push out what came before it */
	if (c->at != at) {
		c->at = at;
		c->place = (c->place + 1) % lastmmio_ring;
	}
	part = lastmmio_mem + smp_processor_id() * lastmmio_part;
	entry = part + LASTMMIO_HEAD + c->place * LASTMMIO_ENTRY;
	__raw_writel(at, entry);
	__raw_writel(val, entry + 4);
	__raw_writel(jiffies_to_msecs(jiffies - INITIAL_JIFFIES), part + 4);
	__raw_writel(LASTMMIO_MARK | c->place, part);
	local_irq_restore(flags);
	/* All of it has to be there before the access starts */
	mb();
	return entry;
}
EXPORT_SYMBOL_GPL(lastmmio_note);

/* What a read got; its place may have gone to another access meanwhile */
void lastmmio_done(void __iomem *entry, const volatile void __iomem *io,
		   u32 val)
{
	u32 at = lastmmio_phys(io) & ~LASTMMIO_WRITE_BIT;
	unsigned long flags;

	local_irq_save(flags);
	if (__raw_readl(entry) == at)
		__raw_writel(val, entry + 4);
	local_irq_restore(flags);
}
EXPORT_SYMBOL_GPL(lastmmio_done);

/* What a CPU's part has from before the reset, the oldest access first */
static void __init lastmmio_print(unsigned int cpu)
{
	void __iomem *part = lastmmio_mem + cpu * lastmmio_part, *entry;
	u32 head = __raw_readl(part), at, val;
	unsigned int i;

	if ((head & 0xffff0000) != LASTMMIO_MARK) {
		pr_info("lastmmio: CPU %u: nothing from before\n", cpu);
		return;
	}
	pr_info("lastmmio: CPU %u: the last at %u ms after its boot\n", cpu,
		__raw_readl(part + 4));
	for (i = 1; i <= lastmmio_ring; i++) {
		entry = part + LASTMMIO_HEAD +
			((head & 0xffff) + i) % lastmmio_ring * LASTMMIO_ENTRY;
		at = __raw_readl(entry);
		val = __raw_readl(entry + 4);
		if (!at)
			continue;
		if (at & LASTMMIO_WRITE_BIT)
			pr_info("lastmmio: CPU %u: %08x = %08x\n", cpu,
				at & ~LASTMMIO_WRITE_BIT, val);
		else if (val == LASTMMIO_PENDING)
			pr_info("lastmmio: CPU %u: %08x : never ended\n", cpu,
				at);
		else
			pr_info("lastmmio: CPU %u: %08x : %08x\n", cpu, at,
				val);
	}
}

static int __init lastmmio_init(void)
{
	unsigned int cpu, i;

	lastmmio_part = rounddown(size / nr_cpu_ids, LASTMMIO_ENTRY);
	if (!phys || lastmmio_part < LASTMMIO_HEAD + 2 * LASTMMIO_ENTRY) {
		pr_err("lastmmio: phys=, and size= of at least %u bytes for each of the %u CPUs\n",
		       LASTMMIO_HEAD + 2 * LASTMMIO_ENTRY, nr_cpu_ids);
		return -EINVAL;
	}
	lastmmio_ring = min((lastmmio_part - LASTMMIO_HEAD) / LASTMMIO_ENTRY,
			    0xffffU);
	lastmmio_mem = ioremap(phys, size);
	if (!lastmmio_mem)
		return -ENOMEM;
	for (cpu = 0; cpu < nr_cpu_ids; cpu++)
		lastmmio_print(cpu);
	for (i = 0; i < size; i += 4)
		__raw_writel(0, lastmmio_mem + i);
	/* What does not keep what is written is no memory */
	__raw_writel(LASTMMIO_MARK, lastmmio_mem);
	if (__raw_readl(lastmmio_mem) != LASTMMIO_MARK) {
		pr_err("lastmmio: no memory at %#lx\n", phys);
		iounmap(lastmmio_mem);
		return -ENODEV;
	}
	__raw_writel(0, lastmmio_mem);
	pr_info("lastmmio: the last %u accesses of each CPU go to %#lx\n",
		lastmmio_ring, phys);
	return 0;
}

static void __exit lastmmio_exit(void)
{
	iounmap(lastmmio_mem);
}
module_init(lastmmio_init);
module_exit(lastmmio_exit);

MODULE_AUTHOR("Ioann Mel'nikov");
MODULE_DESCRIPTION("The last register accesses of a driver, kept over a reset");
MODULE_LICENSE("GPL");
