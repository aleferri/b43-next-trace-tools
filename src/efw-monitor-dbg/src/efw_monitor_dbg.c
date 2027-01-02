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
 * When the patch told it to change the value a load gives the firmware, an
 * override record follows the access's record, with the real value. An EFM3
 * tracer can also record the d11 transmit descriptors the firmware posts and
 * copies of the frames' headers.
 *
 * BAR2 is touched only while the chip can answer. brcmfmac resets it only in
 * probe and remove, which hold the device lock: BAR2 is read with that lock
 * held and the driver bound. dhd (dhd=1) also resets the chip and may power it
 * off outside that lock. The functions it does that through are hooked as its
 * module loads: they close a gate before the reset starts. With dhd, a
 * successful download is not proof that the chip is healthy: probing, ioctl
 * sync and retries still lie ahead. The gate therefore stays closed until the
 * whole module is live and root explicitly sets read_allow=1 after validating
 * the selected radio. Every hooked reset/release closes it again. The gate is
 * a spinlock held across every BAR2 access, so no hooked reset starts in the
 * middle of one.
 *
 *   insmod efw_monitor_dbg ring=0x312960 d11=0x18001000   (patch_fw.py prints it)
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
#include <linux/kallsyms.h>
#include <asm/cacheflush.h>

#include "efw_compat.h"
#include "efw_pci.h"

#define DRV "efw_monitor_dbg"

#define RING_MAGIC	0x324d4645u	/* 'EFM2' */
#define RING_MAGIC3	0x334d4645u	/* 'EFM3': one more header word, more kinds */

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
#define R_OVERRIDES	0x2c
#define R_RECORDS	0x30
#define R_TXD_LOST	0x30	/* EFM3: descriptors and frame copies not recorded */
#define R_RECORDS3	0x34
#define REC_WORDS	5
#define REC_BYTES	(REC_WORDS * 4)
#define MAX_RECORDS	(1u << 20)
#define GAP_PC		0xffffffffu	/* a gap record: dropped, skipped, select, overridden */
#define OVR_PC		0xfffffffeu	/* an override record: address, real, new, rule */
#define KIND(pc)	((pc) >> 24)	/* EFM3, these: */
#define KIND_DESC	0xfe		/* a DMA descriptor: engine, queue, address */
#define KIND_COPY	0xfc		/* a frame copy: reason, bytes */
#define KIND_BYTES	0xfd		/* 16 bytes of it */

#define BATCH		1024	/* records per read() */
#define CHUNK		64	/* per hold of the chip: with dhd, interrupts are off */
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
MODULE_PARM_DESC(dhd, "the driver is dhd, loaded after this module: BAR2 stays closed until read_allow is enabled after a validated probe");

static unsigned int start_delay_ms;
module_param(start_delay_ms, uint, 0444);
MODULE_PARM_DESC(start_delay_ms, "dhd: after a successful firmware download, wait this long in dhd_started before dhd goes on to sync (default 0 ms)");

struct tracer {
	struct pci_dev *pdev;
	resource_size_t bar2, bar2_len;
	void __iomem *hdr;	/* the ring, mapped to the end of BAR2 */
	u32 nrec;
	u32 rec_off;		/* R_RECORDS or R_RECORDS3, by the magic */
	u32 tail_seen;		/* the tail last written; the firmware resets it on boot */
	bool tail_known;
	struct dentry *dir;
	struct mutex lock;	/* one reader at a time, and the fields above */
	spinlock_t gate;	/* dhd: held across BAR2 accesses, and by the hooks */
	unsigned long gate_flags;
	bool running;		/* dhd: read_allow set after probe, no hooked reset since */
	bool fw_loaded;		/* dhd: selected radio ready; set at download/LIVE, cleared by hooks */
	bool target_downloaded;	/* dhd: selected radio downloaded successfully in this load */
	bool live;		/* dhd: the module is live, so probing and retries are over */
	bool failed;		/* dhd: a release hook ran while loading */
	__le32 raw[CHUNK][REC_WORDS];
	char buf[BATCH * LINE_MAX];
};

static struct tracer *t;

/* --- dhd ------------------------------------------------------------------ */

/*
 * dhd's module is hooked as it loads, before any of its code has run: the
 * first instruction of each function below becomes a branch to a trampoline,
 * which closes the gate, runs that instruction and goes on into the function.
 * dhd_bus_download_firmware's return records whether the selected radio's
 * image started, but deliberately does not open the gate: the following bus
 * init and ioctl sync can still fail and leave BAR2 unresponsive. If a probe
 * attempt fails, its release hook closes the gate and marks it failed. The
 * module-live event records that probing and retries have finished; root can
 * then set read_allow after checking dmesg and the selected radio's interface.
 * Any hooked reset or release clears read_allow before touching the chip.
 * The resets themselves are hooked (pcie_watchdog_reset, si_core_*), and so are
 * the release paths, which cover a power off without a watchdog. A name also
 * matches its GCC clones (.constprop.N, .isra.N).
 */
static const char * const dhd_hooks[] = {
	"dhd_bus_download_firmware",	/* first: also opens the gate */
	"pcie_watchdog_reset",
	"si_core_reset",		/* SYS_MEM and ARM, in the download */
	"si_core_disable",
	"dhdpcie_free_irq",
	"dhdpcie_bus_release",
	"dhd_bus_release_dongle",
	"dhdpcie_bus_release_dongle",
};
#define DHD_REQUIRED	3	/* the first three */

static struct module *dhd_mod;	/* hooked */
static int closed_by = -1;	/* the hook that last closed the gate */
static bool read_allow;		/* root confirmed a healthy, live selected radio */
static int *dhd_timeout_msec;	/* dhd's dhd_ioctl_timeout_msec, when hooked */
static int ioctl_timeout_ms;	/* dhd: set the ioctl response timeout after read_allow; 0 leaves it */
module_param(ioctl_timeout_ms, int, 0444);
MODULE_PARM_DESC(ioctl_timeout_ms, "dhd: after read_allow=1 validation, set dhd_ioctl_timeout_msec to this many ms (0 leaves it unchanged; valid 1000..300000)");

#ifdef CONFIG_ARM64
/* dhd's perim lock helpers, resolved when dhd is scanned. */
static void (*dhd_perim_lock_fn)(void *dhd);
static void (*dhd_perim_unlock_fn)(void *dhd);
#endif

/*
 * The patch needs ARM or AArch64 state, writable module memory and the module
 * layout before 4.5 (module_core). Elsewhere dhd=1 is refused.
 */
#if !defined(CONFIG_DEBUG_SET_MODULE_RONX) && defined(CONFIG_KALLSYMS) && \
	LINUX_VERSION_CODE < KERNEL_VERSION(4, 5, 0) && \
	((defined(CONFIG_ARM) && !defined(CONFIG_THUMB2_KERNEL)) || \
	 defined(CONFIG_ARM64))

#define MAX_PATCH	(2 * ARRAY_SIZE(dhd_hooks))

static DEFINE_MUTEX(hooks_lock);	/* dhd_mod */

/* From the trampolines, in dhd's context. */
/* Hook indices 5.. are release paths, not the resets in the download. */
#define DHD_HOOK_RELEASE 5

static void dhd_reset(int hook)
{
	unsigned long flags;

	spin_lock_irqsave(&t->gate, flags);
	t->running = false;
	t->fw_loaded = false;
	read_allow = false;
	if (hook >= DHD_HOOK_RELEASE && !t->live)
		t->failed = true;
	closed_by = hook;
	spin_unlock_irqrestore(&t->gate, flags);
	pr_info(DRV ": dhd hook %s: gate closed, live=%u failed=%u read_allow=0\n",
		hook < ARRAY_SIZE(dhd_hooks) ? dhd_hooks[hook] : "unknown",
		t->live, t->failed);
}

#ifdef CONFIG_ARM64
static void dhd_started(int ret, void *bus)
{
	unsigned long flags;
	void *dhd = bus ? *(void **)bus : NULL;
	struct pci_dev *pdev = bus ? ((struct pci_dev **)bus)[1] : NULL;
	bool target = pdev == t->pdev;

	/* dhdpcie_bus_attach lays out bus->dhd at 0 and bus->pdev at 8. */
	pr_info(DRV ": dhd download ret=%d bus=%p dhd=%p pdev=%p target=%p match=%u\n",
		ret, bus, dhd, pdev, t->pdev, target);
	if (ret < 0 || !target)
		return;
	spin_lock_irqsave(&t->gate, flags);
	t->fw_loaded = true;
	t->target_downloaded = true;
	t->running = false;
	spin_unlock_irqrestore(&t->gate, flags);
	pr_info(DRV ": selected radio downloaded; gate remains closed until read_allow\n");
	/*
	 * dhd_bus_start calls dhd_bus_download_firmware with the perim
	 * lock held through spin_lock_bh, and holds it across the
	 * download, init and sync. Sleeping with that lock held schedules
	 * in atomic context; busy-waiting stalls softirqs on this CPU.
	 * Release the perim lock around msleep, as dhd_os_ioctl_resp_wait
	 * does around its own wait, and take it back before dhd goes on
	 * to sync. This is diagnostic only: unlocking also lets the
	 * already-armed watchdog and interrupt paths run before bus sync.
	 */
	if (!start_delay_ms || !dhd)
		return;
	pr_info(DRV ": start_delay=%u ms, lock=%p unlock=%p\n",
		start_delay_ms, dhd_perim_lock_fn, dhd_perim_unlock_fn);
	if (!dhd_perim_unlock_fn || !dhd_perim_lock_fn)
		return;
	pr_info(DRV ": perim unlock before msleep\n");
	dhd_perim_unlock_fn(dhd);
	pr_info(DRV ": perim unlocked, msleep(%u) begins\n", start_delay_ms);
	msleep(start_delay_ms);
	pr_info(DRV ": msleep ended, perim relock begins\n");
	dhd_perim_lock_fn(dhd);
	pr_info(DRV ": perim relocked\n");
}
#else
static void dhd_started(int ret)
{
	unsigned long flags;

	pr_info(DRV ": dhd download ret=%d; gate remains closed until read_allow\n", ret);
	if (ret < 0)
		return;
	spin_lock_irqsave(&t->gate, flags);
	t->fw_loaded = true;
	t->target_downloaded = true;
	t->running = false;
	spin_unlock_irqrestore(&t->gate, flags);
	/*
	 * dhd_bus_start calls dhd_bus_download_firmware and
	 * dhd_sync_with_dongle while holding a spin_lock_bh, so this runs
	 * with preemption and softirqs disabled: a sleeping delay would
	 * schedule in atomic context. Busy-wait instead; the firmware needs
	 * the time to finish its own init before the host sends the first
	 * iovars.
	 */
	if (start_delay_ms)
		mdelay(start_delay_ms);
}
#endif

/* The functions of a module's text to hook: a name of dhd_hooks or a clone. */
struct dhd_scan {
	const struct module *mod;
	unsigned long fn[MAX_PATCH];
	u8 hook[MAX_PATCH];
	unsigned int n;
	bool full;
	unsigned long perim_lock;
	unsigned long perim_unlock;
	unsigned long timeout;
};

static int dhd_scan_sym(void *data, const char *s, struct module *mod, unsigned long a)
{
	struct dhd_scan *d = data;
	unsigned long core = (unsigned long)d->mod->module_core;
	unsigned long text = core;
	unsigned int i, j;
	size_t len;

	if (mod != d->mod)
		return 0;
	if (!strcmp(s, "dhd_ioctl_timeout_msec")) {
		if (a >= core && a < core + d->mod->core_size)
			d->timeout = a;
		return 0;
	}
	if (a < text || a >= text + d->mod->core_text_size)
		return 0;
	if (!strcmp(s, "dhd_perim_lock"))
		d->perim_lock = a;
	else if (!strcmp(s, "dhd_perim_unlock"))
		d->perim_unlock = a;
	for (i = 0; i < ARRAY_SIZE(dhd_hooks); i++) {
		len = strlen(dhd_hooks[i]);
		if (!strncmp(s, dhd_hooks[i], len) && (!s[len] || s[len] == '.'))
			break;
	}
	if (i == ARRAY_SIZE(dhd_hooks))
		return 0;
	for (j = 0; j < d->n; j++)
		if (d->fn[j] == a)
			return 0;
	if (d->n == MAX_PATCH) {
		d->full = true;
		return 1;
	}
	d->fn[d->n] = a;
	d->hook[d->n++] = i;
	return 0;
}

#if defined(CONFIG_ARM64)

/*
 * One trampoline per hooked function, run from module memory, writable and
 * executable here. Word 15 runs the function's first instruction and goes on
 * into the function; for the download, words 15-22 instead call the function
 * at word 23 and pass its result and first argument to dhd_started. x9-x18
 * and the NEON registers are dead at a call, and kernel C is built with
 * -mgeneral-regs-only, so saving x0-x8, x29 and x30 around dhd_reset keeps
 * the entry state whole: x8 is the indirect-result register, x29 the
 * caller's frame.
 */
enum {
	T_HOOK = 6,			/* movz x0, #hook */
	T_FIRST = 15,			/* the function's first instruction */
	T_STARTED = 19,			/* bl dhd_started */
	T_CALL = 23,			/* the same, the download's call target */
	T_BACK = 26,			/* literals: the function + 4 */
	T_RESET = 28,			/* dhd_reset */
	T_WORDS = 30,
};

static const u32 tramp_tmpl[T_WORDS] = {
	0xa9b97bfd,	/*  0 stp x29, x30, [sp, #-0x70]! */
	0xa90107e0,	/*  1 stp x0, x1, [sp, #0x10] */
	0xa9020fe2,	/*  2 stp x2, x3, [sp, #0x20] */
	0xa90317e4,	/*  3 stp x4, x5, [sp, #0x30] */
	0xa9041fe6,	/*  4 stp x6, x7, [sp, #0x40] */
	0xf9002be8,	/*  5 str x8, [sp, #0x50] */
	0xd2800000,	/*  6 movz x0, #hook */
	0x580002b0,	/*  7 ldr x16, [pc, #84]: dhd_reset */
	0xd63f0200,	/*  8 blr x16 */
	0xf9402be8,	/*  9 ldr x8, [sp, #0x50] */
	0xa9441fe6,	/* 10 ldp x6, x7, [sp, #0x40] */
	0xa94317e4,	/* 11 ldp x4, x5, [sp, #0x30] */
	0xa9420fe2,	/* 12 ldp x2, x3, [sp, #0x20] */
	0xa94107e0,	/* 13 ldp x0, x1, [sp, #0x10] */
	0xa8c77bfd,	/* 14 ldp x29, x30, [sp], #0x70 */
	0,		/* 15 the function's first instruction */
	0x58000151,	/* 16 ldr x17, [pc, #40]: the function + 4 */
	0xd61f0220,	/* 17 br x17 */
	0xf9400fe1,	/* 18 ldr x1, [sp, #24]: the download's first arg */
	0,		/* 19 bl dhd_started, for the download */
	0xa8c107e0,	/* 20 ldp x0, x1, [sp], #0x10 */
	0xf84107fe,	/* 21 ldr x30, [sp], #0x10 */
	0xd65f03c0,	/* 22 ret */
	0,		/* 23 the function's first instruction, for the call */
	0x58000051,	/* 24 ldr x17, [pc, #8]: the function + 4 */
	0xd61f0220,	/* 25 br x17 */
	0,		/* 26 the function + 4 */
	0,
	0,		/* 28 dhd_reset */
	0,
};

static u32 tramp[MAX_PATCH][T_WORDS] __aligned(8);

/* Runs as well from the trampoline: stp x29, x30, [sp, #imm]!, or an ldr
 * immediate without writeback and without pc. */
static bool movable(u32 w)
{
	if ((w & 0xffc07fff) == 0xa9807bfd)
		return true;
	return (w & 0xffc00000) == 0xf9400000 ||
	       (w & 0xffc00000) == 0xb9400000;
}

/* b @to, at @from; 0 if out of range (the module area is 64 MiB). */
static u32 arm_b(unsigned long from, const void *to)
{
	long off = (long)((unsigned long)to - from);

	if (off < -(1L << 27) || off >= (1L << 27))
		return 0;
	return 0x14000000u | ((u32)(off >> 2) & 0x03ffffffu);
}

/* bl @to, at @from; 0 if out of range (the module area is 64 MiB). */
static u32 arm_bl(unsigned long from, const void *to)
{
	long off = (long)((unsigned long)to - from);

	if (off < -(1L << 27) || off >= (1L << 27))
		return 0;
	return 0x94000000u | ((u32)(off >> 2) & 0x03ffffffu);
}

static bool tramp_fill(u32 *tr, unsigned int hook, u32 first, unsigned long fn)
{
	memcpy(tr, tramp_tmpl, sizeof(tramp_tmpl));
	tr[T_HOOK] |= hook << 5;
	tr[T_FIRST] = first;
	tr[T_CALL] = first;
	if (hook == 0) {			/* the download: call it */
		tr[T_FIRST] = 0xa9bf03fe;	/* stp x30, x0, [sp, #-0x10]! */
		tr[T_FIRST + 1] = 0x94000007;	/* bl T_CALL */
		tr[T_FIRST + 2] = 0xa9bf07e0;	/* stp x0, x1, [sp, #-0x10]! */
		tr[T_STARTED] = arm_bl((unsigned long)&tr[T_STARTED],
				       (const void *)dhd_started);
		if (!tr[T_STARTED])
			return false;
	}
	tr[T_BACK] = (u32)(fn + 4);
	tr[T_BACK + 1] = (u32)((fn + 4) >> 32);
	tr[T_RESET] = (u32)(unsigned long)dhd_reset;
	tr[T_RESET + 1] = (u32)((unsigned long)dhd_reset >> 32);
	return true;
}

#else	/* CONFIG_ARM: 32-bit trampolines */

/*
 * One trampoline per hooked function, run from module memory, writable and
 * executable here. Word 5 goes straight on into the function, or for the
 * download calls it and passes its result to dhd_started.
 */
enum {
	T_HOOK = 1, T_GO = 5, T_FIRST = 13, T_BACK = 15, T_RESET = 16,
	T_STARTED = 17, T_WORDS = 18
};

static const u32 tramp_tmpl[T_WORDS] = {
	0xe92d500f,	/*  0 push {r0-r3, ip, lr} */
	0xe3a00000,	/*  1 mov r0, #hook */
	0xe59fc030,	/*  2 ldr ip, [pc, #48]: dhd_reset */
	0xe12fff3c,	/*  3 blx ip */
	0xe8bd500f,	/*  4 pop {r0-r3, ip, lr} */
	0xea000006,	/*  5 b 13, or for the download: push {r4, lr} */
	0xeb000005,	/*  6 bl 13 */
	0xe92d0003,	/*  7 push {r0, r1} */
	0xe59fc01c,	/*  8 ldr ip, [pc, #28]: dhd_started */
	0xe12fff3c,	/*  9 blx ip */
	0xe8bd0003,	/* 10 pop {r0, r1} */
	0xe8bd8010,	/* 11 pop {r4, pc} */
	0,
	0,		/* 13 the function's first instruction */
	0xe51ff004,	/* 14 ldr pc, [pc, #-4] */
	0,		/* 15 the function + 4 */
	0,		/* 16 dhd_reset */
	0,		/* 17 dhd_started */
};

static u32 tramp[MAX_PATCH][T_WORDS] __aligned(8);

/* Runs as well from the trampoline: push without pc, ldr imm without pc. */
static bool movable(u32 w)
{
	if ((w & 0xffff8000) == 0xe92d0000)
		return true;
	return (w & 0xff700000) == 0xe5100000 &&
	       ((w >> 16) & 15) != 15 && ((w >> 12) & 15) != 15;
}

/* b @to, at @from; 0 if out of range. */
static u32 arm_b(unsigned long from, const void *to)
{
	long off = (long)((unsigned long)to - from - 8);

	if (off < -(1L << 25) || off >= (1L << 25))
		return 0;
	return 0xea000000 | ((off >> 2) & 0x00ffffff);
}

static bool tramp_fill(u32 *tr, unsigned int hook, u32 first, unsigned long fn)
{
	memcpy(tr, tramp_tmpl, sizeof(tramp_tmpl));
	tr[T_HOOK] |= hook;
	if (hook == 0)			/* the download: call it */
		tr[T_GO] = 0xe92d4010;	/* push {r4, lr} */
	tr[T_FIRST] = first;
	tr[T_BACK] = fn + 4;
	tr[T_RESET] = (unsigned long)dhd_reset;
	tr[T_STARTED] = (unsigned long)dhd_started;
	return true;
}

#endif

/* Hook @mod if it is dhd: as it comes, so none of its code runs yet. */
static void dhd_patch(struct module *mod)
{
	struct dhd_scan *d;
	unsigned int i, j;

	pr_info(DRV ": scanning %s, start_delay_ms=%u read_allow=%u\n",
		mod->name, start_delay_ms, read_allow);
	d = kzalloc(sizeof(*d), GFP_KERNEL);
	if (!d)
		return;
	d->mod = mod;
	mutex_lock(&module_mutex);
	kallsyms_on_each_symbol(dhd_scan_sym, d);
	mutex_unlock(&module_mutex);

	for (i = 0; i < DHD_REQUIRED; i++) {
		for (j = 0; j < d->n && d->hook[j] != i; j++)
			;
		if (j == d->n) {
			if (i)
				pr_err(DRV ": %s: no %s, not hooked: BAR2 is not read\n",
				       mod->name, dhd_hooks[i]);
			pr_info(DRV ": required hook %u/%u %s: %s\n", i + 1,
				DHD_REQUIRED, dhd_hooks[i], j == d->n ? "MISSING" : "found");
			goto out;
		}
		pr_info(DRV ": required hook %u/%u %s at %p\n", i + 1,
			DHD_REQUIRED, dhd_hooks[i], (void *)d->fn[j]);
	}
	pr_info(DRV ": required hooks present: %u/%u, matched total=%u\n",
		DHD_REQUIRED, DHD_REQUIRED, d->n);
	for (j = 0; j < d->n; j++)
		pr_info(DRV ": match[%u] hook=%u %s at %p\n", j, d->hook[j],
			dhd_hooks[d->hook[j]], (void *)d->fn[j]);
	if (d->full) {
		pr_err(DRV ": %s: more than %zu functions to hook, not hooked\n",
		       mod->name, MAX_PATCH);
		goto out;
	}
	for (j = 0; j < d->n; j++) {
		u32 first = *(u32 *)d->fn[j];

		if (!movable(first) || !arm_b(d->fn[j], tramp[j])) {
			pr_err(DRV ": %s: %s at %p starts with %08x%s, not hooked: BAR2 is not read\n",
			       mod->name, dhd_hooks[d->hook[j]], (void *)d->fn[j], first,
			       movable(first) ? ", out of branch range" : "");
			goto out;
		}
	}

#ifdef CONFIG_ARM64
	dhd_perim_lock_fn = (void (*)(void *))d->perim_lock;
	dhd_perim_unlock_fn = (void (*)(void *))d->perim_unlock;
	pr_info(DRV ": %s perim_lock=%p perim_unlock=%p start_delay_ms=%u\n",
		mod->name, dhd_perim_lock_fn, dhd_perim_unlock_fn, start_delay_ms);
	if (start_delay_ms && (!d->perim_lock || !d->perim_unlock))
		pr_warn(DRV ": %s: no dhd_perim_lock/unlock; start_delay_ms ignored\n",
			mod->name);
#endif
	for (j = 0; j < d->n; j++) {
		if (!tramp_fill(tramp[j], d->hook[j], *(u32 *)d->fn[j], d->fn[j])) {
			pr_err(DRV ": %s: cannot encode branch to dhd_started, not hooked: BAR2 is not read\n",
			       mod->name);
			goto out;
		}
		flush_icache_range((unsigned long)tramp[j], (unsigned long)(tramp[j] + T_WORDS));
	}
	for (j = 0; j < d->n; j++) {
		*(u32 *)d->fn[j] = arm_b(d->fn[j], tramp[j]);
		flush_icache_range(d->fn[j], d->fn[j] + 4);
	}
	__module_get(THIS_MODULE);	/* dhd runs our trampolines */
	dhd_mod = mod;
	dhd_timeout_msec = (int *)d->timeout;
	if (dhd_timeout_msec)
		pr_info(DRV ": dhd_ioctl_timeout_msec at %p, %d ms\n",
			dhd_timeout_msec, READ_ONCE(*dhd_timeout_msec));
	else if (ioctl_timeout_ms)
		pr_err(DRV ": %s: dhd_ioctl_timeout_msec not found; read_allow will refuse\n",
		       mod->name);
	pr_info(DRV ": %s hooked, %u functions\n", mod->name, d->n);
out:
	kfree(d);
}

static int dhd_module_event(struct notifier_block *nb, unsigned long ev, void *data)
{
	struct module *mod = data;
	unsigned long flags;

	mutex_lock(&hooks_lock);
	if (ev == MODULE_STATE_COMING && !dhd_mod) {
		dhd_patch(mod);
	} else if (ev == MODULE_STATE_LIVE && mod == dhd_mod) {
		/*
		 * The other radios can probe after the selected one, and their
		 * resets clear the global fw_loaded even though they do not reset
		 * the selected radio. All probing and retries are finished now.
		 * Restore readiness only from the selected radio's successful
		 * download and a failure-free probe. This does not open the gate:
		 * root must still validate health and set read_allow. Every later
		 * hooked reset or release clears fw_loaded and read_allow again.
		 */
		spin_lock_irqsave(&t->gate, flags);
		t->live = true;
		t->fw_loaded = t->target_downloaded && !t->failed;
		t->running = read_allow && t->fw_loaded && !t->failed;
		spin_unlock_irqrestore(&t->gate, flags);
		pr_info(DRV ": dhd LIVE: running=%u fw_loaded=%u target_downloaded=%u failed=%u read_allow=%u\n",
			t->running, t->fw_loaded, t->target_downloaded, t->failed,
			read_allow);
	} else if (ev == MODULE_STATE_GOING && mod == dhd_mod) {
		spin_lock_irqsave(&t->gate, flags);
		t->running = false;
		t->fw_loaded = false;
		t->target_downloaded = false;
		t->live = false;
		t->failed = false;
		read_allow = false;
		closed_by = -1;
		dhd_timeout_msec = NULL;
		spin_unlock_irqrestore(&t->gate, flags);
		pr_info(DRV ": dhd GOING: gate closed, read_allow=0\n");
		dhd_mod = NULL;
		module_put(THIS_MODULE);
	}
	mutex_unlock(&hooks_lock);
	return NOTIFY_DONE;
}

static int read_allow_set(const char *val, const struct kernel_param *kp)
{
	unsigned long flags;
	const char *why = NULL;
	bool enable;
	bool timeout_changed = false;
	int old_timeout = 0;
	int rc;

	rc = strtobool(val, &enable);
	if (rc)
		return rc;
	if (!enable) {
		if (t) {
			spin_lock_irqsave(&t->gate, flags);
			read_allow = false;
			t->running = false;
			spin_unlock_irqrestore(&t->gate, flags);
		} else {
			read_allow = false;
		}
		pr_info(DRV ": read_allow=0, gate closed\n");
		return 0;
	}
	if (!t || !dhd)
		return -EOPNOTSUPP;

	spin_lock_irqsave(&t->gate, flags);
	if (!dhd_mod)
		why = "dhd is not hooked";
	else if (ioctl_timeout_ms && !dhd_timeout_msec)
		why = "dhd_ioctl_timeout_msec is missing; cannot set the requested ioctl timeout";
	else if (!t->live)
		why = "dhd is not LIVE";
	else if (t->failed)
		why = "a dhd probe attempt failed";
	else if (!t->target_downloaded)
		why = "the selected radio did not download successfully";
	else if (!t->fw_loaded)
		why = "a hooked reset ran after the selected radio's download";
	else if (!pci_is_enabled(t->pdev) || t->pdev->current_state != PCI_D0)
		why = "the selected PCI device is disabled or not in D0";
	if (!why) {
		if (ioctl_timeout_ms) {
			old_timeout = READ_ONCE(*dhd_timeout_msec);
			WRITE_ONCE(*dhd_timeout_msec, ioctl_timeout_ms);
			timeout_changed = true;
		}
		read_allow = true;
		t->running = true;
	}
	spin_unlock_irqrestore(&t->gate, flags);
	if (why) {
		pr_err(DRV ": read_allow=1 refused: %s\n", why);
		return -EPERM;
	}
	if (timeout_changed)
		pr_info(DRV ": dhd ioctl resp timeout %d -> %d ms\n",
			old_timeout, ioctl_timeout_ms);
	pr_info(DRV ": read_allow=1 after external health validation; gate open\n");
	return 0;
}

static const struct kernel_param_ops read_allow_ops = {
	.set = read_allow_set,
	.get = param_get_bool,
};
module_param_cb(read_allow, &read_allow_ops, &read_allow, 0644);
MODULE_PARM_DESC(read_allow, "dhd: set to 1 only after dhd is LIVE and dmesg plus the selected interface confirm a healthy probe; every hooked reset clears it");

static struct notifier_block dhd_nb = {
	.notifier_call = dhd_module_event,
};

static int dhd_hook_init(void)
{
	return register_module_notifier(&dhd_nb);
}

static void dhd_hook_exit(void)
{
	unregister_module_notifier(&dhd_nb);
}

#else

static int dhd_hook_init(void)
{
	pr_err(DRV ": dhd=1 needs an ARM or AArch64 kernel before 4.5 with writable module text\n");
	return -EOPNOTSUPP;
}

static void dhd_hook_exit(void)
{
}

#endif

/* --- BAR2 ------------------------------------------------------------------ */

/* NULL if BAR2 can be read, until chip_put(); else why it cannot. */
static const char *chip_get(void)
{
	struct device *dev = &t->pdev->dev;
	const char *why = NULL;

	if (dhd) {
		spin_lock_irqsave(&t->gate, t->gate_flags);
		if (!t->running)
			why = !dhd_mod ? "dhd not hooked: load this module before dhd" :
			      t->failed ? "an earlier dhd probe attempt failed" :
			      !t->live ? (t->fw_loaded ? "dhd is still loading" :
					  "dhd has not started the firmware since the last chip reset") :
			      !read_allow ? "read_allow=0: validate the selected radio before enabling BAR2" :
			      "a hooked reset or release closed the gate";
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

/* Read polls can be 1 ms apart: log gate transitions, not every poll. */
static void diag_chip_state(const char *where, const char *why)
{
	static bool valid;
	static u32 old_state;
	static const char *old_why;
	u32 state = t->running | (t->fw_loaded << 1) |
		    (t->target_downloaded << 2) | (t->live << 3) |
		    (t->failed << 4) | (read_allow << 5);

	if (!valid || state != old_state || why != old_why)
		pr_info(DRV ": %s chip_get: %s, running=%u fw=%u target=%u live=%u failed=%u read_allow=%u\n",
			where, why ?: "BAR2 allowed", t->running, t->fw_loaded,
			t->target_downloaded, t->live, t->failed, read_allow);
	valid = true;
	old_state = state;
	old_why = why;
}

/* The layout of the ring the firmware published, from its magic */
static int set_records(u32 magic)
{
	u32 mask, n, off;

	if (magic == RING_MAGIC)
		off = R_RECORDS;
	else if (magic == RING_MAGIC3)
		off = R_RECORDS3;
	else
		return -EINVAL;
	mask = ioread32(t->hdr + R_MASK);
	n = mask + 1;
	if (!n || (n & mask) || n > MAX_RECORDS ||
	    ring + off + (u64)n * REC_BYTES > t->bar2_len)
		return -EINVAL;
	t->nrec = n;
	t->rec_off = off;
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

static void format_addr(char *where, size_t len, u32 addr)
{
	if (d11 && addr - d11 < 0x1000)
		snprintf(where, len, "d11+%03x", addr - d11);
	else
		snprintf(where, len, "%08x", addr);
}

/* Why a frame copy has no 802.11 header: tracer.S's TXC_* */
static const char * const copy_reason[] = {
	"ok", "noram", "flen", "fc", "split",
};

/* The EFM3 kinds of the tracer's own records */
static int format_efm3(char *buf, const __le32 *raw)
{
	u32 pc = le32_to_cpu(raw[0]), w1 = le32_to_cpu(raw[1]);
	u32 w2 = le32_to_cpu(raw[2]), w3 = le32_to_cpu(raw[3]);
	u32 w4 = le32_to_cpu(raw[4]), r = (pc >> 16) & 0xff;

	if (KIND(pc) == KIND_DESC)
		return scnprintf(buf, LINE_MAX,
				 "# txd: %s q%02u %04x: %08x %08x %08x %08x\n",
				 pc & BIT(23) ? "aqm" : "xmt", (pc >> 16) & 0x7f,
				 pc & 0xffff, w1, w2, w3, w4);
	if (KIND(pc) == KIND_COPY)
		return scnprintf(buf, LINE_MAX,
				 "# txcopy: %u bytes, %s, flen %u, mpdu %d, fc %04x hdr %u, desc %08x\n",
				 pc & 0xffff, r < ARRAY_SIZE(copy_reason) ? copy_reason[r] : "?",
				 w1, (int)w2, w3 & 0xffff, w3 >> 16, w4);
	if (KIND(pc) == KIND_BYTES)
		return scnprintf(buf, LINE_MAX, "# txbytes: +%03x %16ph\n",
				 pc & 0xffff, &raw[1]);
	return scnprintf(buf, LINE_MAX, "# unknown record %08x %08x %08x %08x %08x\n",
			 pc, w1, w2, w3, w4);
}

/* seq pc state addr op value rt insn; the tracer's own records as comments */
static int format_rec(char *buf, u32 seq, const __le32 *raw)
{
	u32 pc = le32_to_cpu(raw[0]), addr = le32_to_cpu(raw[1]);
	u32 val = le32_to_cpu(raw[2]), insn = le32_to_cpu(raw[3]);
	u32 val2 = le32_to_cpu(raw[4]);
	struct access a = { '?', '?', -1, -1 };
	char where[16], vbuf[20], rbuf[8], ibuf[12];
	bool thumb = pc & 1, t32 = thumb && (insn & 0xffff) >= 0xe800;
	int last = t->rec_off == R_RECORDS3 ? 14 : 12;	/* EFM3 records SP and LR */

	if (pc == GAP_PC && val2)
		return scnprintf(buf, LINE_MAX,
				 "# gap: %u dropped, %u skipped, object select %08x, %u overridden\n",
				 addr, val, insn, val2);
	if (pc == GAP_PC)
		return scnprintf(buf, LINE_MAX,
				 "# gap: %u dropped, %u skipped, object select %08x\n",
				 addr, val, insn);
	if (pc == OVR_PC) {
		format_addr(where, sizeof(where), addr);
		return scnprintf(buf, LINE_MAX,
				 "# override: rule %u, %s real %08x, given %08x\n",
				 val2, where, val, insn);
	}
	if (t->rec_off == R_RECORDS3 && pc >= 0xf0000000u)
		return format_efm3(buf, raw);
	if (!thumb)
		decode_arm(insn, &a);
	else if (t32)
		decode_t32(insn & 0xffff, insn >> 16, &a);
	else
		decode_t16(insn & 0xffff, &a);

	format_addr(where, sizeof(where), addr);

	if (a.rt < 0 || a.rt > last || a.size == '?') {
		strscpy(vbuf, "--------", sizeof(vbuf));
		strscpy(rbuf, "-", sizeof(rbuf));
	} else if (a.size == '8') {
		if (a.rt2 <= last)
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

/* @n records from slot @first on, by words: memcpy_fromio may read bytes. */
static void read_recs(__le32 (*dst)[REC_WORDS], u32 first, u32 n)
{
	u32 i, w;

	for (i = 0; i < n; i++, first = (first + 1) & (t->nrec - 1))
		for (w = 0; w < REC_WORDS; w++)
			dst[i][w] = cpu_to_le32(ioread32(t->hdr + t->rec_off +
							  first * REC_BYTES + w * 4));
}

/* Up to CHUNK records, formatted at t->buf + *len within @room; how many. */
static u32 drain_chunk(size_t room, size_t *len)
{
	static bool first_read_logged;
	const char *why;
	u32 head, tail = 0, n = 0, i;

	why = chip_get();
	diag_chip_state("drain", why);
	if (why)
		return 0;
	if (!first_read_logged) {
		pr_info(DRV ": drain: gate checks passed, first BAR2 read follows\n");
		first_read_logged = true;
	}
	if (set_records(ioread32(t->hdr + R_MAGIC)))
		goto out;

	head = ioread32(t->hdr + R_HEAD);
	tail = ioread32(t->hdr + R_TAIL);

	if (t->tail_known && tail != t->tail_seen)
		*len += scnprintf(t->buf + *len, LINE_MAX,
				  "# ring restarted: the firmware was reloaded\n");
	if ((s32)(head - tail) < 0 || head - tail > t->nrec) {
		/* A tail written across a firmware reload. */
		*len += scnprintf(t->buf + *len, LINE_MAX,
				  "# ring reset: head %u tail %u\n", head, tail);
		tail = head > t->nrec ? head - t->nrec : 0;
		iowrite32(tail, t->hdr + R_TAIL);
	}

	n = min3(head - tail, (u32)CHUNK, (u32)((room - *len) / LINE_MAX));
	read_recs(t->raw, tail & (t->nrec - 1), n);
	if (n)
		iowrite32(tail + n, t->hdr + R_TAIL);
	t->tail_seen = tail + n;
	t->tail_known = true;
out:
	chip_put();
	for (i = 0; i < n; i++)
		*len += format_rec(t->buf + *len, tail + i, t->raw[i]);
	return n;
}

/* Format into t->buf what fits in @room bytes; 0 if there is nothing yet. */
static size_t drain(size_t room)
{
	size_t len = 0;

	while (drain_chunk(room, &len) == CHUNK && room - len >= 3 * LINE_MAX)
		;
	return len;
}

static ssize_t trace_read(struct file *f, char __user *ubuf, size_t count,
			  loff_t *ppos)
{
	static bool first_call_logged;
	size_t room = min(count, sizeof(t->buf));
	ssize_t ret;

	if (!first_call_logged) {
		pr_info(DRV ": trace_read entered, count=%zu poll_ms=%u read_allow=%u\n",
			count, poll_ms, read_allow);
		first_call_logged = true;
	}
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
	u32 skipped, waits, waitmax, overrides, txd_lost = 0;
	const char *why;

	seq_printf(m, "device   %s\nring     %#x\n", pci_name(t->pdev), ring);
	if (dhd)
		seq_printf(m, "allow    read_allow=%u fw_loaded=%u target_downloaded=%u live=%u failed=%u\n",
			   read_allow, t->fw_loaded, t->target_downloaded, t->live, t->failed);
	if (dhd && !dhd_mod)
		seq_puts(m, "dhd      not hooked\n");
	else if (dhd) {
		seq_puts(m, "dhd      gate ");
		if (t->running)
			seq_puts(m, "open\n");
		else if (t->failed)
			seq_puts(m, "closed, an earlier probe failed\n");
		else if (t->live && t->fw_loaded && !read_allow)
			seq_puts(m, "closed, read_allow=0 (external health validation required)\n");
		else if (t->fw_loaded)
			seq_puts(m, "closed, dhd still loading\n");
		else if (closed_by < 0)
			seq_puts(m, "closed, no download yet\n");
		else
			seq_printf(m, "closed by %s\n", dhd_hooks[closed_by]);
	}
	mutex_lock(&t->lock);
	why = chip_get();
	diag_chip_state("status", why);
	pr_info(DRV ": status chip_get: %s, running=%u live=%u failed=%u read_allow=%u\n",
		why ?: "BAR2 allowed", t->running, t->live, t->failed, read_allow);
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
	overrides = ioread32(t->hdr + R_OVERRIDES);
	if (magic == RING_MAGIC3)
		txd_lost = ioread32(t->hdr + R_TXD_LOST);
	chip_put();
	mutex_unlock(&t->lock);

	if (magic != RING_MAGIC && magic != RING_MAGIC3) {
		seq_printf(m, "magic    %#010x -- not the patched firmware, or it has not booted yet\n",
			   magic);
		return 0;
	}
	seq_printf(m, "head     %u\ntail     %u\npending  %u\ncapacity %u\ndropped  %u\n",
		   head, tail, head - tail, mask + 1, dropped);
	seq_printf(m, "skipped  %u\nwaits    %u, the longest %u polls\n",
		   skipped, waits, waitmax);
	seq_printf(m, "override %u loads given another value\n", overrides);
	if (magic == RING_MAGIC3)
		seq_printf(m, "txd lost %u descriptors or frame copies not recorded\n",
			   txd_lost);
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

	if (ioctl_timeout_ms && (!dhd ||
	    ioctl_timeout_ms < 1000 || ioctl_timeout_ms > 300000)) {
		pr_err(DRV ": ioctl_timeout_ms must be 0 or 1000..300000 with dhd=1\n");
		return -EINVAL;
	}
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
	if (ring + R_RECORDS3 > t->bar2_len) {
		pr_err(DRV ": ring %#x is past the end of BAR2\n", ring);
		goto err;
	}
	/* No pci_request_region: the driver owns this BAR. */
	t->hdr = ioremap(t->bar2 + ring, t->bar2_len - ring);
	if (!t->hdr) {
		rc = -ENOMEM;
		goto err;
	}

	if (dhd) {
		rc = dhd_hook_init();
		if (rc) {
			iounmap(t->hdr);
			goto err;
		}
	}

	t->dir = debugfs_create_dir(DRV, NULL);
	debugfs_create_file("trace", 0400, t->dir, NULL, &trace_fops);
	debugfs_create_file("status", 0400, t->dir, NULL, &status_fops);
	pr_info(DRV ": %s, ring %#x, read_allow=%u start_delay_ms=%u\n",
		pci_name(t->pdev), ring, read_allow, start_delay_ms);
	return 0;

err:
	pci_dev_put(t->pdev);
	vfree(t);
	return rc;
}

static void __exit efw_monitor_dbg_exit(void)
{
	debugfs_remove_recursive(t->dir);
	if (dhd)
		dhd_hook_exit();
	iounmap(t->hdr);
	pci_dev_put(t->pdev);
	vfree(t);
}

module_init(efw_monitor_dbg_init);
module_exit(efw_monitor_dbg_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Drain the MMIO trace written by the patched Broadcom firmware");
