/* SPDX-License-Identifier: GPL-2.0 */
/*
 * efw_monitor_dbg: an MMIO tracer that runs on the Broadcom Cortex-A7, inside the
 * stock firmware, to record every access the ARM makes to a watched region
 * (the d11 register window) during init.
 *
 * It is appended to the firmware image and reached through two patched
 * vector-table words; tools/patch_fw.py does the patching and fills the
 * parameter block below, so no ARM toolchain is needed to retarget it.
 *
 * How an access is traced. The host cannot drive this core's debug unit
 * (there is no CoreSight behind the axi2apb bridge), so the watchpoint runs
 * in monitor mode and the Data Abort is serviced here. A watchpointed access
 * does not complete -- the architecture returns to the instruction that made
 * it -- so resuming re-triggers. Rather than decode and emulate every
 * load/store encoding the firmware might use, this steps over the access:
 *
 *   Data Abort     disarm the watchpoint, note PC/DFAR/Rt/width, set
 *                  breakpoint 0 on the next instruction, return to the
 *                  faulting one so it executes for real
 *   Prefetch Abort it has now executed, so R[Rt] holds the value -- the
 *                  value stored, or the value loaded -- write the record,
 *                  disarm the breakpoint, re-arm the watchpoint, resume
 *
 * Two exceptions per access instead of one, but correct for every encoding:
 * the only decoding is the instruction width and Rt, which is the same two
 * cases for all the load/store forms (16-bit: Rt = bits[2:0]; 32-bit:
 * Rt = hw2 bits[15:12]).
 *
 * Record, 4 words:  +0 PC   +4 address (DFAR)   +8 value
 *                   +12 width | Rt<<8 | first instruction halfword<<16
 * The host has the firmware image, so the PC is enough to recover the rest.
 *
 * Ring: +0 magic  +4 head (free-running record counter)  +8 dropped
 *       +12 mask  then the records. The producer never blocks; the host
 *       detects loss from head advancing more than the capacity.
 *
 * Faults that are not debug events chain to the firmware's own handlers.
 *
 * Known gaps: FIQ is not masked on abort entry, so an access made by an FIQ
 * handler while we are inside ours is missed; the d11 microcode's own SHM
 * accesses are invisible to a watchpoint; an access whose instruction writes
 * PC would leave the breakpoint unreached and tracing stops there.
 */
	.syntax unified
	.cpu cortex-a7
	.thumb

	.equ P_MAGIC,		0
	.equ P_WATCH_BASE,	4
	.equ P_WATCH_CTRL,	8
	.equ P_RING,		12
	.equ P_RING_MASK,	16
	.equ P_ORIG_DABT,	20
	.equ P_ORIG_PABT,	24
	.equ P_FW_ENTRY,	28
	.equ S_PC,		32
	.equ S_ADDR,		36
	.equ S_RT,		40
	.equ S_WIDTH,		44

	.equ RING_HEAD,		4
	.equ RING_DROPPED,	8
	.equ RING_MASK_OFF,	12
	.equ RING_RECORDS,	16

	.section .start, "ax"
	.global _start
_start:
params:
	.word 0x4d574645	/* 'EFWM', patcher fills the rest */
p_watch_base:	.word 0		/* DBGWVR0 */
p_watch_ctrl:	.word 0		/* DBGWCR0 */
p_ring:		.word 0		/* ring base, absolute */
p_ring_mask:	.word 0		/* records - 1 */
p_orig_dabt:	.word 0		/* firmware's Data Abort handler, Thumb bit set */
p_orig_pabt:	.word 0		/* firmware's Prefetch Abort handler, ditto */
p_fw_entry:	.word 0		/* firmware entry to continue to, ditto */
scratch:
	.word 0			/* +32 PC of the access in flight */
	.word 0			/* +36 its address */
	.word 0			/* +40 its Rt */
	.word 0			/* +44 its width */

	.align 3
	.space 128
stack_top:

/* The reset word at address 0 branches here, before the firmware's startup.
 * Nothing is live yet: no stack, no vector table at 0. The firmware installs
 * that table as its very first action, and it carries our two hooks. */
	.global tramp
	.type tramp, %function
tramp:
	adr	r7, params

	adr	r0, stack_top		/* Abort mode is where both handlers run */
	cps	#0x17
	mov	sp, r0
	cps	#0x13
	isb

	movs	r0, #0
	mcr	p14, 0, r0, c1, c0, 4	/* DBGOSLAR: clear the OS Lock */
	isb

	ldr	r1, [r7, #P_RING]	/* publish an empty ring */
	ldr	r0, [r7, #P_MAGIC]
	str	r0, [r1, #0]
	movs	r0, #0
	str	r0, [r1, #RING_HEAD]
	str	r0, [r1, #RING_DROPPED]
	ldr	r0, [r7, #P_RING_MASK]
	str	r0, [r1, #RING_MASK_OFF]
	dsb

	movs	r0, #0
	mcr	p14, 0, r0, c0, c0, 5	/* DBGBCR0 off */
	ldr	r0, [r7, #P_WATCH_BASE]
	mcr	p14, 0, r0, c0, c0, 6	/* DBGWVR0 */
	ldr	r0, [r7, #P_WATCH_CTRL]
	mcr	p14, 0, r0, c0, c0, 7	/* DBGWCR0 */
	mrc	p14, 0, r0, c0, c2, 2	/* DBGDSCRext */
	orr	r0, r0, #0x8000		/* MDBGen: monitor-mode debug */
	mcr	p14, 0, r0, c0, c2, 2
	isb

	ldr	r0, [r7, #P_FW_ENTRY]
	bx	r0

/* Vector +0x10. The access has NOT happened yet. */
	.global dabt
	.type dabt, %function
dabt:
	push	{r0-r12}
	adr	r7, params
	mrc	p15, 0, r0, c5, c0, 0	/* DFSR */
	and	r1, r0, #0xf
	ubfx	r2, r0, #10, #1
	orr	r1, r1, r2, lsl #4
	cmp	r1, #2			/* 0b00010: debug event */
	bne	9f

	mrc	p15, 0, r0, c6, c0, 0	/* DFAR holds the watched address */
	str	r0, [r7, #S_ADDR]
	sub	r1, lr, #8		/* the faulting instruction */
	str	r1, [r7, #S_PC]

	ldrh	r2, [r1]
	movw	r3, #0xe800
	cmp	r2, r3
	bhs	1f
	and	r0, r2, #7		/* 16-bit: Rt = bits[2:0] */
	movs	r3, #2
	b	2f
1:
	ldrh	r0, [r1, #2]		/* 32-bit: Rt = hw2 bits[15:12] */
	ubfx	r0, r0, #12, #4
	movs	r3, #4
2:
	str	r0, [r7, #S_RT]
	str	r3, [r7, #S_WIDTH]

	movs	r0, #0
	mcr	p14, 0, r0, c0, c0, 7	/* watchpoint off, so the retry runs */

	add	r0, r1, r3		/* breakpoint on the next instruction */
	bic	r1, r0, #3
	mcr	p14, 0, r1, c0, c0, 4	/* DBGBVR0 */
	tst	r0, #2
	ite	eq
	moveq	r1, #0x67		/* E, PMC=11, BAS=0b0011 */
	movne	r1, #0x187		/* E, PMC=11, BAS=0b1100 */
	mcr	p14, 0, r1, c0, c0, 5	/* DBGBCR0 */
	isb
	pop	{r0-r12}
	subs	pc, lr, #8		/* re-run the access, now unwatched */
9:
	pop	{r0-r12}
	ldr.w	pc, p_orig_dabt

/* Vector +0x0c. The access HAS happened, so R[Rt] carries its value. */
	.global pabt
	.type pabt, %function
pabt:
	push	{r0-r12}
	adr	r7, params
	mrc	p15, 0, r0, c5, c0, 1	/* IFSR */
	and	r1, r0, #0xf
	ubfx	r2, r0, #10, #1
	orr	r1, r1, r2, lsl #4
	cmp	r1, #2
	bne	9f

	ldr	r6, [r7, #P_RING]
	ldr	r1, [r6, #RING_HEAD]
	ldr	r2, [r6, #RING_MASK_OFF]
	and	r2, r2, r1
	add	r2, r6, r2, lsl #4
	add	r2, r2, #RING_RECORDS

	ldr	r0, [r7, #S_PC]
	str	r0, [r2, #0]
	ldr	r0, [r7, #S_ADDR]
	str	r0, [r2, #4]

	ldr	r3, [r7, #S_RT]		/* value: R[Rt], as the access left it */
	cmp	r3, #12
	bhi	3f
	ldr	r0, [sp, r3, lsl #2]
	b	4f
3:
	movs	r0, #0			/* Rt is sp/lr/pc: not recorded */
4:
	str	r0, [r2, #8]

	ldr	r0, [r7, #S_WIDTH]	/* width | Rt<<8 | hw1<<16 */
	orr	r0, r0, r3, lsl #8
	ldr	r3, [r7, #S_PC]
	ldrh	r3, [r3]
	orr	r0, r0, r3, lsl #16
	str	r0, [r2, #12]

	adds	r1, r1, #1
	str	r1, [r6, #RING_HEAD]
	dsb

	movs	r0, #0
	mcr	p14, 0, r0, c0, c0, 5	/* breakpoint off */
	ldr	r0, [r7, #P_WATCH_BASE]
	mcr	p14, 0, r0, c0, c0, 6
	ldr	r0, [r7, #P_WATCH_CTRL]
	mcr	p14, 0, r0, c0, c0, 7	/* watchpoint back on */
	isb
	pop	{r0-r12}
	subs	pc, lr, #4		/* run the instruction we broke on */
9:
	pop	{r0-r12}
	ldr.w	pc, p_orig_pabt

