// SPDX-License-Identifier: GPL-2.0
/* Hook targets, compiled separately so their callers cannot exploit local
 * interprocedural clobber or constant-propagation information. */

__attribute__((noinline)) static long dummy(long v)
{
	return v;
}

/* Pin the argument registers so gcc cannot hoist their uses above the
 * prologue. The second barrier prevents a tail call. */
__attribute__((noinline)) long plain_fn(long a, long b, long c, long d,
				       long e, long f, long g, long h)
{
	long r;

	asm volatile("" : "+r"(a), "+r"(b), "+r"(c), "+r"(d),
			"+r"(e), "+r"(f), "+r"(g), "+r"(h));
	r = dummy(a + 2*b + 3*c + 4*d + 5*e + 6*f + 7*g + 8*h);
	asm volatile("" : "+r"(r));
	return r;
}

__attribute__((noinline)) long x8_echo(void)
{
	long v, r;

	asm volatile("mov %0, x8" : "=r"(v));
	r = dummy(v);
	asm volatile("" : "+r"(r));
	return r;
}

int dl_fn(int x);

__attribute__((noinline)) int dl_fn_neg(int x)
{
	int r;

	asm volatile("" : "+r"(x));
	r = dummy(-x - 1);
	asm volatile("" : "+r"(r));
	return r;
}

__asm__(
".pushsection .text\n"
".align 2\n"

/* Exact first instruction of A20's dhd_bus_download_firmware. */
".globl dl_fn\n"
".type dl_fn, %function\n"
"dl_fn:\n"
"\tstp x29, x30, [sp, #-144]!\n"
"\tmov x29, sp\n"
"\tmov w1, #42\n"
"\tmul w0, w0, w1\n"
"\tldp x29, x30, [sp], #144\n"
"\tret\n"

/* Tail entry keeps the caller's x30 and supplies a known x8. */
".globl call_x8_echo\n"
".type call_x8_echo, %function\n"
"call_x8_echo:\n"
"\tldr x8, =0xfeedface\n"
"\tb x8_echo\n"

/* Save the real frame, then present a sentinel x29 to the hooked function. */
".globl call_x29_echo\n"
".type call_x29_echo, %function\n"
"call_x29_echo:\n"
"\tstp x29, x30, [sp, #-16]!\n"
"\tldr x29, =0x123456789abcdef0\n"
"\tbl x29_echo\n"
"\tldp x29, x30, [sp], #16\n"
"\tret\n"

/* Its first instruction must observe that sentinel after dhd_reset returns. */
".globl x29_echo\n"
".type x29_echo, %function\n"
"x29_echo:\n"
"\tstp x29, x30, [sp, #-16]!\n"
"\tmov x0, x29\n"
"\tldp x29, x30, [sp], #16\n"
"\tret\n"

/* A PC-independent ldr immediate is the other relocatable prologue shape. */
".globl ldr_first_fn\n"
".type ldr_first_fn, %function\n"
"ldr_first_fn:\n"
"\tldr x0, [x0, #8]\n"
"\tret\n"
".popsection\n"
);
