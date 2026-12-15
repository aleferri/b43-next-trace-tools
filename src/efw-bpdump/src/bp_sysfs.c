// SPDX-License-Identifier: GPL-2.0
/*
 * bp.h through sysfs: the window register written in the function's config
 * file, BAR0 mapped from resource0. The window moves as efw_bp.c moves it
 * (the readback must match); its first position is put back on close.
 *
 * A read the chip answers with an error (a register whose block is off,
 * like ChipCommon's OTP on a 4366 that dhd has let go) is an external
 * abort, which comes back as SIGBUS on the load: the word is lost, the
 * read returns BP_EBUS.
 */

#include <endian.h>
#include <fcntl.h>
#include <limits.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "bp.h"

#define PCI_BAR0_WIN	0x80

static struct {
	char dir[PATH_MAX];
	int cfg;
	volatile uint32_t *bar0;
	uint32_t win, win0;
	bool win_ok, have_win0;
} bp = { .cfg = -1 };

static sigjmp_buf bus_jmp;
static volatile sig_atomic_t bus_armed;

static void on_sigbus(int sig)
{
	if (bus_armed)
		siglongjmp(bus_jmp, 1);
	signal(sig, SIG_DFL);
	raise(sig);
}

static int guarded(volatile uint32_t *p, uint32_t *val)
{
	if (sigsetjmp(bus_jmp, 0)) {
		bus_armed = 0;
		return BP_EBUS;
	}
	bus_armed = 1;
	*val = le32toh(*p);
	bus_armed = 0;
	return 0;
}

static int cfg32(uint32_t off, uint32_t *val)
{
	uint32_t le;

	if (pread(bp.cfg, &le, 4, off) != 4)
		return -1;
	*val = le32toh(le);
	return 0;
}

static int cfg32_set(uint32_t off, uint32_t val)
{
	uint32_t le = htole32(val);

	return pwrite(bp.cfg, &le, 4, off) == 4 ? 0 : -1;
}

static int sysfs_put(const char *name, const char *val)
{
	char path[PATH_MAX + 16];
	int fd, ok;

	snprintf(path, sizeof(path), "%s/%s", bp.dir, name);
	fd = open(path, O_WRONLY);
	if (fd < 0)
		return -1;
	ok = write(fd, val, strlen(val)) == (ssize_t)strlen(val);
	close(fd);
	return ok ? 0 : -1;
}

static int sysfs_get(const char *name, char *buf, int max)
{
	char path[PATH_MAX + 16];
	int fd, n;

	snprintf(path, sizeof(path), "%s/%s", bp.dir, name);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	n = read(fd, buf, max - 1);
	close(fd);
	if (n < 0)
		return -1;
	buf[n] = 0;
	return n;
}

int bp_open(const char *bdf)
{
	struct sigaction sa = { .sa_handler = on_sigbus, .sa_flags = SA_NODEFER };
	char path[PATH_MAX + 16], en[8];
	struct stat st;
	void *map;
	int fd;

	snprintf(bp.dir, sizeof(bp.dir), "/sys/bus/pci/devices/%s", bdf);
	snprintf(path, sizeof(path), "%s/driver", bp.dir);
	if (lstat(path, &st) == 0) {
		fprintf(stderr, "%s: a driver is bound, unbind it first\n", bdf);
		return -1;
	}
	if (sysfs_get("enable", en, sizeof(en)) < 0) {
		fprintf(stderr, "%s: no such PCI function\n", bdf);
		return -1;
	}
	if (en[0] == '0' && sysfs_put("enable", "1") < 0) {
		fprintf(stderr, "%s: cannot enable it\n", bdf);
		return -1;
	}
	snprintf(path, sizeof(path), "%s/config", bp.dir);
	bp.cfg = open(path, O_RDWR);
	if (bp.cfg < 0 || cfg32(PCI_BAR0_WIN, &bp.win0) < 0) {
		fprintf(stderr, "%s: cannot use its configuration space\n", bdf);
		return -1;
	}
	bp.have_win0 = true;
	snprintf(path, sizeof(path), "%s/resource0", bp.dir);
	fd = open(path, O_RDWR | O_SYNC);
	if (fd < 0) {
		fprintf(stderr, "%s: cannot open BAR0\n", bdf);
		return -1;
	}
	map = mmap(NULL, BP_BAR0_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	close(fd);
	if (map == MAP_FAILED) {
		fprintf(stderr, "%s: cannot map BAR0\n", bdf);
		return -1;
	}
	bp.bar0 = map;
	sigaction(SIGBUS, &sa, NULL);
	return 0;
}

void bp_close(void)
{
	if (bp.have_win0)
		cfg32_set(PCI_BAR0_WIN, bp.win0);
	bp.have_win0 = false;
}

int bp_cfg(uint8_t *buf, int max)
{
	return pread(bp.cfg, buf, max, 0);
}

int bp_resources(char *buf, int max)
{
	return sysfs_get("resource", buf, max);
}

static int win_point(uint32_t addr)
{
	uint32_t want = addr & ~(BP_WIN_SIZE - 1), rb;

	if (bp.win_ok && want == bp.win)
		return 0;
	bp.win_ok = false;
	if (cfg32_set(PCI_BAR0_WIN, want) < 0 || cfg32(PCI_BAR0_WIN, &rb) < 0 ||
	    rb != want)
		return -1;
	bp.win = want;
	bp.win_ok = true;
	return 0;
}

int bp_rd(uint32_t addr, uint32_t *val)
{
	if (win_point(addr))
		return BP_EWIN;
	return guarded(&bp.bar0[(addr & (BP_WIN_SIZE - 1)) >> 2], val);
}

int bp_wr(uint32_t addr, uint32_t val)
{
	if (win_point(addr))
		return BP_EWIN;
	bp.bar0[(addr & (BP_WIN_SIZE - 1)) >> 2] = htole32(val);
	return 0;
}

int bp_bar0(uint32_t off, uint32_t *val)
{
	return guarded(&bp.bar0[off >> 2], val);
}
