// SPDX-License-Identifier: GPL-2.0
/*
 * Functional test for efw_monitor_dbg's AArch64 dhd trampoline.
 * tramp_snippet.h is extracted verbatim from the module's CONFIG_ARM64 block.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define __aligned(x) __attribute__((aligned(x)))
#define MAX_PATCH 6
typedef uint32_t u32;

static volatile int reset_hook = -1;
static volatile int reset_calls;
static volatile int started_ret = -999;
static volatile int started_calls;
static volatile unsigned long started_arg0;

static void dhd_reset(int hook)
{
	reset_hook = hook;
	reset_calls++;
}

static void dhd_started(int ret, unsigned long arg0)
{
	if (ret < 0)
		return;
	started_calls++;
	started_ret = ret;
	started_arg0 = arg0;
}

#include "tramp_snippet.h"

long plain_fn(long a, long b, long c, long d, long e, long f, long g, long h);
long x8_echo(void);
int dl_fn(int x);
int dl_fn_neg(int x);
long call_x8_echo(void);
unsigned long call_x29_echo(void);
long x29_echo(void);
long ldr_first_fn(const unsigned long *p);

static void make_rwx(void *p, size_t len)
{
	long page = getpagesize();
	uintptr_t first = (uintptr_t)p & ~((uintptr_t)page - 1);
	uintptr_t end = ((uintptr_t)p + len + page - 1) & ~((uintptr_t)page - 1);

	if (mprotect((void *)first, end - first,
		     PROT_READ | PROT_WRITE | PROT_EXEC)) {
		perror("mprotect");
		exit(1);
	}
}

#define FIRST_WORD(fn)		(*(uint32_t *)(fn))
#define STP_X29_X30(w)		(((w) & 0xffc07fff) == 0xa9807bfd)

static void install_hook(unsigned int slot, unsigned int hook, void *fn)
{
	u32 branch;

	assert(slot < MAX_PATCH);
	assert(movable(FIRST_WORD(fn)));
	branch = arm_b((unsigned long)fn, tramp[slot]);
	assert(branch);
	assert(tramp_fill(tramp[slot], hook, FIRST_WORD(fn), (unsigned long)fn));
	__builtin___clear_cache((char *)tramp[slot],
				(char *)(tramp[slot] + T_WORDS));
	FIRST_WORD(fn) = branch;
	__builtin___clear_cache((char *)fn, (char *)fn + 4);
}

int main(void)
{
	static const unsigned long pair[2] = { 0, 0x123456789abcdef0 };
	volatile unsigned long canary[4] = { 0x1111, 0x2222, 0x3333, 0x4444 };
	unsigned long sp1, sp2;
	long r;

	/* Relocation policy and branch-range rejection. */
	assert(movable(0xa9b77bfd));		/* stp x29, x30, [sp,#-144]! */
	assert(movable(0xa9bf7bfd));		/* stp x29, x30, [sp,#-16]! */
	assert(movable(0xf9402be8));		/* ldr x8, [sp,#0x50] */
	assert(movable(0xb9402be8));		/* ldr w8, [sp,#0x50] */
	assert(!movable(0x580002b0));		/* PC-relative ldr literal */
	assert(!movable(0x90000000));		/* adrp */
	assert(!movable(0xf8408c00));		/* ldr x0, [x0],#8: writeback */
	assert(arm_b(0x1000, (void *)0x1004) == 0x14000001);
	assert(arm_b(0, (void *)(1UL << 27)) == 0);
	assert(arm_b(1UL << 27, (void *)(1UL << 28)) == 0);
	assert(arm_bl(0x1000, (void *)0x1004) == 0x94000001);
	assert(arm_bl(0, (void *)(1UL << 27)) == 0);
	assert(arm_bl(1UL << 27, (void *)(1UL << 28)) == 0);

	/* The generated C targets must have the same prologue shape as A20 dhd. */
	assert(STP_X29_X30(FIRST_WORD(plain_fn)));
	assert(STP_X29_X30(FIRST_WORD(x8_echo)));
	assert(FIRST_WORD(dl_fn) == 0xa9b77bfd); /* A20 download: sp,#-144 */
	assert(STP_X29_X30(FIRST_WORD(dl_fn_neg)));
	assert(STP_X29_X30(FIRST_WORD(x29_echo)));

	make_rwx(plain_fn, 4);
	make_rwx(x8_echo, 4);
	make_rwx(dl_fn, 4);
	make_rwx(dl_fn_neg, 4);
	make_rwx(x29_echo, 4);
	make_rwx(ldr_first_fn, 4);
	make_rwx(tramp, sizeof(tramp));

	/* 1: a normal reset hook preserves all eight incoming arguments. */
	install_hook(0, 2, plain_fn);
	reset_hook = -1; reset_calls = 0; started_calls = 0;
	asm volatile("mov %0, sp" : "=r"(sp1));
	r = plain_fn(1, 2, 3, 4, 5, 6, 7, 8);
	asm volatile("mov %0, sp" : "=r"(sp2));
	assert(sp1 == sp2);
	assert(r == 1 + 4 + 9 + 16 + 25 + 36 + 49 + 64);
	assert(reset_hook == 2 && reset_calls == 1);
	assert(started_calls == 0);
	assert(canary[0] == 0x1111 && canary[1] == 0x2222 &&
	       canary[2] == 0x3333 && canary[3] == 0x4444);
	printf("plain hook: ret=%ld reset=%d, arguments/sp/canary preserved\n",
	       r, reset_hook);

	/* 2: x8, the indirect-result register, survives dhd_reset. */
	install_hook(1, 3, x8_echo);
	reset_hook = -1; reset_calls = 0;
	r = call_x8_echo();
	assert(r == 0xfeedface);
	assert(reset_hook == 3 && reset_calls == 1);
	printf("x8 hook: ret=%lx\n", (unsigned long)r);

	/* 3: x29 and x30 survive; the original caller frame remains intact. */
	install_hook(2, 4, x29_echo);
	reset_hook = -1; reset_calls = 0;
	r = call_x29_echo();
	assert((unsigned long)r == 0x123456789abcdef0UL);
	assert(reset_hook == 4 && reset_calls == 1);
	printf("x29/x30 hook: sentinel and caller frame preserved\n");

	/* 4: the download calls the original function and reports success once,
	 * passing its result and original first argument (not the result) on. */
	install_hook(3, 0, dl_fn);
	reset_hook = -1; reset_calls = 0; started_calls = 0; started_ret = -999;
	started_arg0 = 0;
	asm volatile("mov %0, sp" : "=r"(sp1));
	r = dl_fn(2);
	asm volatile("mov %0, sp" : "=r"(sp2));
	assert(sp1 == sp2);
	assert(r == 84);
	assert(reset_hook == 0 && reset_calls == 1);
	assert(started_calls == 1 && started_ret == 84 && started_arg0 == 2);
	assert(canary[0] == 0x1111 && canary[1] == 0x2222 &&
	       canary[2] == 0x3333 && canary[3] == 0x4444);
	printf("download hook: ret=%ld started=%d arg0=%lu calls=%d, sp/canary preserved\n",
	       r, started_ret, started_arg0, started_calls);

	/* 5: a failed download returns its error and never opens the gate. */
	install_hook(4, 0, dl_fn_neg);
	reset_calls = 0; started_calls = 0; started_ret = -999;
	started_arg0 = 0xdeadbeefUL;
	r = dl_fn_neg(4);
	assert(r == -5);
	assert(reset_calls == 1);
	assert(started_calls == 0 && started_ret == -999 &&
	       started_arg0 == 0xdeadbeefUL);
	printf("failed download: ret=%ld, dhd_started not called\n", r);

	/* 6: execute the other accepted first-instruction form for real. */
	install_hook(5, 5, ldr_first_fn);
	reset_hook = -1; reset_calls = 0;
	r = ldr_first_fn(pair);
	assert((unsigned long)r == pair[1]);
	assert(reset_hook == 5 && reset_calls == 1);
	printf("ldr prologue: ret=%lx\n", (unsigned long)r);

	puts("OK: all AArch64 trampoline tests passed");
	return 0;
}
