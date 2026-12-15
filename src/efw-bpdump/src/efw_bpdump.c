// SPDX-License-Identifier: GPL-2.0
/*
 * efw-bpdump: what a Broadcom PCIe chip's backplane holds, as words, for a
 * model of the chip. Read from userspace through the BAR0 window (bp.h);
 * nothing is decoded but the EROM, to know where to read. See README.
 *
 *   efw-bpdump [-a] [-m] [-u] [-f] [-n] [-r ADDR:LEN]... BDF
 */

#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "bp.h"
#include "erom_walk.h"

#define CC_BASE		0x18000000u
#define CC_EROMPTR	0xfc
#define EROM_MAX_WORDS	1024
#define MAX_CORES	64
#define CORE_MAX	0x10000u
#define MEM_RUN_MAX	1024

#define MFG_ARM		0x43b
#define MFG_BRCM	0x4bf
#define ID_CC		0x800
#define ID_PCIE		0x820
#define ID_PCIE2	0x83c
#define ID_PMU		0x827
#define ID_GCI		0x840
#define ID_SYSMEM	0x849
#define ID_ARMCA7	0x847
#define ID_ARM_DEFAULT	0x135
#define ID_EROM		0x366
#define ID_ARM_EMPTY	0xfff

#define KIND_SLAVE	0
#define KIND_SWRAP	2
#define KIND_MWRAP	3

/* aidmp.h: the agent's registers (oob selects and widths, ioctrl, iostatus,
 * resets, error log, intstatus, config, itcr, the AMBA IDs) */
static const uint32_t dmp_regs[][2] = {
	{ 0x000, 0x070 }, { 0x100, 0x170 }, { 0x200, 0x270 }, { 0x300, 0x370 },
	{ 0x400, 0x40c }, { 0x500, 0x504 }, { 0x700, 0x708 }, { 0x800, 0x810 },
	{ 0x900, 0x920 }, { 0xa00, 0xa04 }, { 0xe00, 0xe04 }, { 0xf00, 0xf04 },
	{ 0xfd0, 0x1000 },
};
#define DMP_IOCTL	0x408
#define DMP_RESETCTRL	0x800
#define IOCTL_CLK	0x1
#define IOCTL_FGC	0x2
#define RESETCTRL_RESET	0x1

/* sbchipc.h: the PMU's indirect tables, selector and data */
static const struct {
	const char *name;
	uint32_t sel, data, data2;
} pmu_tables[] = {
	{ "pmu-resources", 0x620, 0x624, 0x628 },	/* dep mask, up/down timer */
	{ "pmu-chipcontrol", 0x650, 0x654, 0 },
	{ "pmu-regcontrol", 0x658, 0x65c, 0 },
	{ "pmu-pllcontrol", 0x660, 0x664, 0 },
};
#define PMU_TABLE_LEN	32	/* the selectors have 5 bits */

static struct erom_core cores[MAX_CORES];
static int ncores;
static bool opt_all, opt_mem, opt_up, opt_force, opt_nowrite;

static void note(const char *fmt, ...)
{
	va_list ap;

	fputs("# ", stdout);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
}

/* A word, or ???????? for a read the chip answered with an error. */
static void word(int r, uint32_t v)
{
	if (r == BP_EBUS)
		printf(" ????????");
	else
		printf(" %08x", v);
}

/* "== name base len", then "addr: w0 .. w7"; stops at the first word the
 * window cannot reach, or after maxrun errors in a row (0: never). */
static int dump_run(const char *name, uint32_t base, uint32_t len,
		    uint32_t maxrun)
{
	uint32_t off, v = 0, nbus = 0, run = 0;
	int r;

	printf("== %s 0x%08x %#x\n", name, base, len);
	for (off = 0; off < len; off += 4) {
		if (off % 32 == 0)
			printf("%08x:", base + off);
		r = bp_rd(base + off, &v);
		if (r == BP_EWIN) {
			printf("\n");
			note("error: the window does not reach 0x%08x", base + off);
			return -1;
		}
		word(r, v);
		if (off % 32 == 28 || off + 4 == len)
			printf("\n");
		if (r != BP_EBUS) {
			run = 0;
			continue;
		}
		nbus++;
		if (++run == maxrun && off + 4 < len) {
			if (off % 32 != 28)
				printf("\n");
			note("error: %u reads in a row answered with an error, "
			     "%s left at 0x%08x", run, name, base + off + 4);
			break;
		}
	}
	if (nbus)
		note("%u words of %s answered with an error", nbus, name);
	return 0;
}

static int dump(const char *name, uint32_t base, uint32_t len)
{
	return dump_run(name, base, len, 0);
}

static void dump_ranges(const char *name, uint32_t base,
			const uint32_t (*r)[2], int n)
{
	int i;

	for (i = 0; i < n; i++)
		if (dump(name, base + r[i][0], r[i][1] - r[i][0]) < 0)
			return;
}

static const char *kind_name(unsigned int k)
{
	static const char *const names[] = { "slave", "bridge", "swrap", "mwrap" };

	return names[k & 3];
}

static void emit(void *ctx, const struct erom_core *c)
{
	unsigned int j;

	(void)ctx;
	if (ncores == MAX_CORES)
		return;
	cores[ncores++] = *c;
	printf("# core %#05x %-10s rev %-3u mfg %#05x", c->id,
	       erom_core_name(c->id), c->rev, c->mfg);
	for (j = 0; j < c->naddr; j++) {
		printf("  %s 0x", kind_name(c->kind[j]));
		if (c->addrhi[j])
			printf("%x", c->addrhi[j]);
		printf("%08x+%#x", c->addr[j], c->size[j]);
	}
	putchar('\n');
}

static uint32_t erom_words[EROM_MAX_WORDS];

static int erom_rd(void *ctx, u32 idx, u32 *out)
{
	int n = *(int *)ctx;

	if (idx >= (u32)n)
		return -1;
	*out = erom_words[idx];
	return 0;
}

/* The raw EROM to its terminator, then the cores the walk finds in it. */
static int read_erom(void)
{
	uint32_t ptr, w;
	int n = 0;

	if (bp_rd(CC_BASE + CC_EROMPTR, &ptr)) {
		note("error: no ChipCommon");
		return -1;
	}
	ptr &= ~0xfffu;
	note("erom pointer 0x%08x", ptr);
	while (n < EROM_MAX_WORDS) {
		if (bp_rd(ptr + n * 4, &w)) {
			note("error: the EROM read stops at word %d", n);
			break;
		}
		erom_words[n++] = w;
		if ((w & 0xe) == 0xe)
			break;
	}
	printf("== erom 0x%08x %#x\n", ptr, n * 4);
	for (int i = 0; i < n; i++) {
		if (i % 8 == 0)
			printf("%08x:", ptr + i * 4);
		printf(" %08x", erom_words[i]);
		if (i % 8 == 7 || i + 1 == n)
			printf("\n");
	}
	if (n == EROM_MAX_WORDS)
		note("error: no terminator in %d words", n);
	return erom_walk(erom_rd, &n, emit, NULL, 0) < 0 ? -1 : 0;
}

static const struct erom_core *find(uint32_t id)
{
	for (int i = 0; i < ncores; i++)
		if (cores[i].id == id)
			return &cores[i];
	return NULL;
}

/* The first 32-bit slave region, the core's registers. */
static int first_slave(const struct erom_core *c)
{
	for (unsigned int j = 0; j < c->naddr; j++)
		if (c->kind[j] == KIND_SLAVE && !c->addrhi[j])
			return j;
	return -1;
}

static uint32_t cap(uint32_t size, uint32_t max)
{
	return size < max ? size : max;
}

static void dump_core(const char *name, const struct erom_core *c, uint32_t max)
{
	int j = c ? first_slave(c) : -1;

	if (j < 0)
		return;
	dump(name, c->addr[j], cap(c->size[j], max));
}

/* As brcmf_chip_ai_iscoreup: clocked, not forced, out of reset. A core with
 * several agents is up when all are. */
static bool core_up(const struct erom_core *c, bool *has_wrap)
{
	bool up = true;

	*has_wrap = false;
	for (unsigned int j = 0; j < c->naddr; j++) {
		uint32_t ioctl, rst;

		if (c->kind[j] != KIND_SWRAP && c->kind[j] != KIND_MWRAP)
			continue;
		*has_wrap = true;
		if (bp_rd(c->addr[j] + DMP_IOCTL, &ioctl) ||
		    bp_rd(c->addr[j] + DMP_RESETCTRL, &rst)) {
			note("state %#05x %s 0x%08x unreadable", c->id,
			     kind_name(c->kind[j]), c->addr[j]);
			return false;
		}
		note("state %#05x %s 0x%08x ioctrl 0x%08x resetctrl 0x%08x",
		     c->id, kind_name(c->kind[j]), c->addr[j], ioctl, rst);
		if ((ioctl & (IOCTL_FGC | IOCTL_CLK)) != IOCTL_CLK ||
		    (rst & RESETCTRL_RESET))
			up = false;
	}
	return up;
}

static void dump_wrappers(bool full)
{
	for (int i = 0; i < ncores; i++)
		for (unsigned int j = 0; j < cores[i].naddr; j++) {
			const struct erom_core *c = &cores[i];
			char name[32];

			if (c->kind[j] != KIND_SWRAP && c->kind[j] != KIND_MWRAP)
				continue;
			snprintf(name, sizeof(name), "%s-%03x", kind_name(c->kind[j]),
				 c->id);
			if (full)
				dump(name, c->addr[j], BP_WIN_SIZE);
			else
				dump_ranges(name, c->addr[j], dmp_regs,
					    sizeof(dmp_regs) / sizeof(dmp_regs[0]));
		}
}

/* Each table entry through its selector, which is put back after. */
static void dump_pmu_tables(uint32_t base)
{
	for (size_t t = 0; t < sizeof(pmu_tables) / sizeof(pmu_tables[0]); t++) {
		uint32_t sel0, v = 0;
		int r;

		if (bp_rd(base + pmu_tables[t].sel, &sel0)) {
			note("skipped %s: its selector is unreadable",
			     pmu_tables[t].name);
			continue;
		}
		printf("== %s 0x%08x %#x\n", pmu_tables[t].name,
		       base + pmu_tables[t].sel, PMU_TABLE_LEN);
		for (uint32_t i = 0; i < PMU_TABLE_LEN; i++) {
			if (bp_wr(base + pmu_tables[t].sel, i))
				break;
			printf("%02x:", i);
			r = bp_rd(base + pmu_tables[t].data, &v);
			word(r, v);
			if (pmu_tables[t].data2) {
				r = bp_rd(base + pmu_tables[t].data2, &v);
				word(r, v);
			}
			printf("\n");
		}
		bp_wr(base + pmu_tables[t].sel, sel0);
	}
}

/* -u: SYSMEM out of reset and clocked, as brcmf_chip_sysmem_ramsize brings
 * it up to read its banks (brcmf_chip_ai_resetcore, no core flags): put in
 * reset forced and clocked, released, then clocked only. sysmem_down puts
 * back the reset and ioctrl it had. */
static uint32_t sysmem_ioctl0, sysmem_rst0;
static int sysmem_wrap = -1;

static void agent_wr(uint32_t wrap, uint32_t off, uint32_t val)
{
	uint32_t rb;

	bp_wr(wrap + off, val);
	bp_rd(wrap + off, &rb);
}

static void sysmem_up(const struct erom_core *c)
{
	uint32_t wrap, rst = 0;
	int i;

	for (unsigned int j = 0; c && j < c->naddr; j++)
		if (c->kind[j] == KIND_SWRAP)
			sysmem_wrap = j;
	if (sysmem_wrap < 0)
		return;
	wrap = c->addr[sysmem_wrap];
	if (bp_rd(wrap + DMP_IOCTL, &sysmem_ioctl0) ||
	    bp_rd(wrap + DMP_RESETCTRL, &sysmem_rst0)) {
		sysmem_wrap = -1;
		return;
	}
	if (!(sysmem_rst0 & RESETCTRL_RESET)) {
		agent_wr(wrap, DMP_IOCTL, IOCTL_FGC | IOCTL_CLK);
		agent_wr(wrap, DMP_RESETCTRL, RESETCTRL_RESET);
		usleep(20);
	}
	agent_wr(wrap, DMP_IOCTL, IOCTL_FGC | IOCTL_CLK);
	for (i = 0; i < 50; i++) {
		if (bp_rd(wrap + DMP_RESETCTRL, &rst) || !(rst & RESETCTRL_RESET))
			break;
		bp_wr(wrap + DMP_RESETCTRL, 0);
		usleep(40);
	}
	agent_wr(wrap, DMP_IOCTL, IOCTL_CLK);
	note("sysmem up: was ioctrl 0x%08x resetctrl 0x%08x", sysmem_ioctl0,
	     sysmem_rst0);
}

static void sysmem_down(const struct erom_core *c)
{
	uint32_t wrap;

	if (sysmem_wrap < 0)
		return;
	wrap = c->addr[sysmem_wrap];
	if (sysmem_rst0 & RESETCTRL_RESET) {
		agent_wr(wrap, DMP_IOCTL, IOCTL_FGC | IOCTL_CLK);
		agent_wr(wrap, DMP_RESETCTRL, RESETCTRL_RESET);
		usleep(20);
	}
	agent_wr(wrap, DMP_IOCTL, sysmem_ioctl0);
	note("sysmem back: ioctrl 0x%08x resetctrl 0x%08x", sysmem_ioctl0,
	     sysmem_rst0);
}

/* D11, SYSMEM, the ARM and any other Broadcom core behind an agent: read
 * only when up, or with -f; their first region, 64 KiB at most. */
static void dump_gated_cores(void)
{
	for (int i = 0; i < ncores; i++) {
		const struct erom_core *c = &cores[i];
		char name[32];
		bool has_wrap;

		if (c->mfg != MFG_BRCM || c->id == ID_CC || c->id == ID_PCIE ||
		    c->id == ID_PCIE2)
			continue;
		if (!core_up(c, &has_wrap) && has_wrap && !opt_force) {
			note("skipped %#05x: down (-f reads it anyway)", c->id);
			continue;
		}
		if (!has_wrap && (c->id == ID_PMU || c->id == ID_GCI))
			continue;
		snprintf(name, sizeof(name), "core-%03x", c->id);
		dump_core(name, c, CORE_MAX);
	}
}

/* -a: the ARM components' registers but the default slave and the empty
 * space, the ARM CA7's other regions. */
static void dump_arm(void)
{
	for (int i = 0; i < ncores; i++) {
		const struct erom_core *c = &cores[i];
		char name[32];

		if (c->mfg == MFG_ARM && c->id != ID_ARM_DEFAULT &&
		    c->id != ID_ARM_EMPTY && c->id != ID_EROM) {
			snprintf(name, sizeof(name), "arm-%03x", c->id);
			dump_core(name, c, BP_WIN_SIZE);
		}
		if (c->id == ID_ARMCA7) {
			bool has_wrap;
			int first = first_slave(c);

			if (!core_up(c, &has_wrap) && !opt_force)
				continue;
			for (unsigned int j = 0; j < c->naddr; j++)
				if ((int)j != first && c->kind[j] == KIND_SLAVE &&
				    !c->addrhi[j])
					dump("armca7-region", c->addr[j],
					     cap(c->size[j], CORE_MAX));
		}
	}
}

/* SYSMEM's memories, whole: the one at 0, where the ARM boots, its ROM;
 * with -m the others, the RAM. */
static void dump_mem(void)
{
	const struct erom_core *c = find(ID_SYSMEM);
	bool has_wrap;
	int first;

	if (!c)
		return;
	if (!core_up(c, &has_wrap) && !opt_force) {
		note("skipped sysmem's memories: down (-f reads them anyway)");
		return;
	}
	first = first_slave(c);
	for (unsigned int j = 0; j < c->naddr; j++) {
		if ((int)j == first || c->kind[j] != KIND_SLAVE || c->addrhi[j])
			continue;
		if (!c->addr[j])
			dump_run("sysmem-rom", c->addr[j], c->size[j], MEM_RUN_MAX);
		else if (opt_mem)
			dump_run("sysmem-ram", c->addr[j], c->size[j], MEM_RUN_MAX);
	}
}

static void dump_bar0(void)
{
	uint32_t v = 0;
	int r;

	printf("== bar0 0x%08x %#x\n", 0x2000, BP_BAR0_SIZE - 0x2000);
	for (uint32_t off = 0x2000; off < BP_BAR0_SIZE; off += 4) {
		if (off % 32 == 0)
			printf("%08x:", off);
		r = bp_bar0(off, &v);
		word(r, v);
		if (off % 32 == 28)
			printf("\n");
	}
}

static void on_signal(int sig)
{
	bp_close();
	signal(sig, SIG_DFL);
	raise(sig);
}

static void usage(void)
{
	fprintf(stderr,
		"usage: efw-bpdump [-a] [-m] [-u] [-f] [-n] [-r ADDR:LEN]... BDF\n"
		"  -a  also the risky reads (README)\n"
		"  -m  also SYSMEM's RAM, whole\n"
		"  -u  bring SYSMEM up for its reads (ROM), as brcmfmac does\n"
		"  -f  read the cores whose agents say down\n"
		"  -n  no writes: skip the PMU's indirect tables (not with -u)\n"
		"  -r  a backplane range, also\n");
	exit(2);
}

int main(int argc, char **argv)
{
	uint32_t raw[16][2];
	int nraw = 0, opt, n;
	static uint8_t cfg[4096];
	static char res[1024];
	const struct erom_core *c;

	while ((opt = getopt(argc, argv, "amufnr:")) != -1) {
		switch (opt) {
		case 'a': opt_all = true; break;
		case 'm': opt_mem = true; break;
		case 'u': opt_up = true; break;
		case 'f': opt_force = true; break;
		case 'n': opt_nowrite = true; break;
		case 'r':
			if (nraw == 16 ||
			    sscanf(optarg, "%i:%i", &raw[nraw][0], &raw[nraw][1]) != 2)
				usage();
			nraw++;
			break;
		default: usage();
		}
	}
	if (optind + 1 != argc || (opt_up && opt_nowrite))
		usage();
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (bp_open(argv[optind]) < 0)
		return 1;
	atexit(bp_close);
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGPIPE, on_signal);

	note("efw-bpdump %s%s%s%s%s%s", argv[optind], opt_all ? " -a" : "",
	     opt_mem ? " -m" : "", opt_up ? " -u" : "", opt_force ? " -f" : "",
	     opt_nowrite ? " -n" : "");
	if (bp_resources(res, sizeof(res)) > 0)
		for (char *l = strtok(res, "\n"); l; l = strtok(NULL, "\n"))
			note("resource %s", l);
	n = bp_cfg(cfg, sizeof(cfg));
	printf("== pci-config 0 %#x\n", n > 0 ? n : 0);
	for (int i = 0; i + 4 <= n; i += 4) {
		if (i % 32 == 0)
			printf("%08x:", i);
		printf(" %02x%02x%02x%02x", cfg[i + 3], cfg[i + 2], cfg[i + 1], cfg[i]);
		if (i % 32 == 28 || i + 4 >= n)
			printf("\n");
	}

	dump("chipcommon", CC_BASE, 0x800);
	if (read_erom() < 0)
		return 1;
	dump_wrappers(false);
	c = find(ID_PMU);
	dump_core("pmu", c, CORE_MAX);
	if (!opt_nowrite)
		dump_pmu_tables(c ? c->addr[first_slave(c)] : CC_BASE);
	dump_core("gci", find(ID_GCI), CORE_MAX);
	dump_core("pcie2", find(ID_PCIE2), CORE_MAX);
	dump_core("pcie", find(ID_PCIE), CORE_MAX);
	if (opt_up)
		sysmem_up(find(ID_SYSMEM));
	dump_gated_cores();

	dump_mem();
	if (opt_up)
		sysmem_down(find(ID_SYSMEM));
	if (opt_all) {
		dump("chipcommon-high", CC_BASE + 0x800, 0x800);
		dump_wrappers(true);
		dump_arm();
		dump_bar0();
	}
	for (int i = 0; i < nraw; i++)
		dump("raw", raw[i][0], raw[i][1]);
	note("end");
	return 0;
}
