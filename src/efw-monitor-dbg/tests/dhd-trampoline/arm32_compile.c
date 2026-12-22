// SPDX-License-Identifier: GPL-2.0
/* Compile the ARM32 implementation extracted verbatim from the module. */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define __aligned(x) __attribute__((aligned(x)))
#define MAX_PATCH 16
typedef uint32_t u32;

static void dhd_reset(int hook)
{
	(void)hook;
}

static void dhd_started(int ret)
{
	(void)ret;
}

#include "arm32_snippet.h"

void arm32_compile_test(void)
{
	if (movable(tramp_tmpl[0]) && arm_b(0x1000, tramp[0]))
		tramp_fill(tramp[0], 0, tramp_tmpl[13], 0x2000);
}
