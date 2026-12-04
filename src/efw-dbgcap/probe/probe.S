/* SPDX-License-Identifier: GPL-2.0 */
/*
 * efw_dbgcap probe: a position-independent bare-metal Thumb-2 blob that runs
 * on the Broadcom CA7 (Cortex-A7) and reads its own debug capability
 * registers through CP14/CP15. The code is the cr4_dbgcap one plus the
 * watchpoint test below; these encodings are the same on ARMv7-A and -R.
 *
 * Part 1, the capability read. In order, each stored to a result block the
 * host reads back through BAR2, where the blob was loaded:
 *   MIDR          (CP15 c0,c0,0)  -- confirm this really is the A7
 *   DBGDIDR       (CP14 c0,c0,0)  -- debug arch version, #breakpoints,
 *                                    #watchpoints: the headline capability
 *   DBGDRAR       (CP14 c1,c0,0)  -- address of the debug ROM table, i.e.
 *                                    whether/where a CoreSight ROM exists
 *   DBGDSAR       (CP14 c2,c0,0)  -- this component's offset from that ROM
 *   DBGDSCR       (CP14 c0,c1,0)  -- debug status/control (monitor/halt bits)
 *   DBGAUTHSTATUS (CP14 c7,c14,6) -- whether debug is authorised (DBGEN...)
 *   DBGOSLSR      (CP14 c1,c1,4)  -- OS Lock status: must be clear before
 *                                    breakpoints/watchpoints can be used
 * status is set OK at the end of part 1, so part 2 cannot cost us these.
 *
 * Part 2, the watchpoint test. The host cannot reach this core's debug unit
 * over the APB (efw_dbgapb found no CoreSight behind axi2apb), so a trace has
 * to run in monitor mode, inside the core: a watchpoint raises a Data Abort
 * that a handler here services. This part measures whether that works and
 * how, which is what a tracer has to be built on:
 *   - unlock the OS Lock, arm watchpoint 0 on an 8-byte cell in the result
 *     block, set DBGDSCRext.MDBGen, read DBGDSCRext back (did MDBGen stick?)
 *   - prime the cell with 0xAAAAAAAA BEFORE arming, then store 0x55555555
 *   - the Data Abort vector lands in wp_abort, which records DFAR, DBGWFAR,
 *     DFSR, LR_abt, SPSR_abt and the cell's value as seen inside the handler,
 *     disarms the watchpoint, EMULATES the store (decoding the instruction at
 *     LR-8) and resumes at the next instruction with the watchpoint re-armed
 *   - a second watched store and a watched load follow, so wp_hits == 3 with
 *     emu_fail == 0 shows the loop holds for both directions
 *
 * Two things the architecture already settles, which this measures rather
 * than discovers, because a tracer is built on them:
 *   - The access does NOT complete: a precise Watchpoint debug event behaves
 *     as a precise Data Abort and the preferred return is the instruction
 *     that made the access, so returning re-executes and re-triggers. Linux
 *     (arch/arm/kernel/hw_breakpoint.c) steps over it with a mismatch
 *     breakpoint for exactly this reason. So the cell should read 0xAAAAAAAA
 *     in the handler. 0x55555555 would mean this core does otherwise.
 *   - DFAR is UNKNOWN on a watchpoint debug event in ARMv7, which is why
 *     Linux once limited itself to a single watchpoint; the address belongs
 *     in DBGWFAR, deprecated and RES0 from v7.1 Debug on. This core reports
 *     debug-arch 0x5 (v7.1), so both may be useless and a tracer has to
 *     decode the instruction at the faulting PC instead. Both are recorded.
 *   - LR_abt - wp_pc: the actual Data Abort link-register offset in Thumb.
 *   - SCTLR.TE and the CPSR mode at entry: whether exceptions are taken in
 *     Thumb, and whether the core really resets into Supervisor mode (the
 *     abort-mode stack is set up with cps #0x17 / cps #0x13 on that premise).
 *
 * It is position-independent: every reference is PC-relative (adr) or a
 * relative branch (b.w), no absolute address and no literal pool, so it runs
 * correctly wherever its bytes sit. The host loads it at rambase and puts at
 * address 0 (tcm+0) a Thumb B.W to rambase, as brcmfmac does with the stock
 * firmware's first word; _start must be 32-byte aligned, since it becomes
 * VBAR. The host reads the result block at rambase + (result - _start).
 *
 * Robustness: before each step it writes a progress number; VBAR points at
 * its own vector table, so an access that UNDEFs (debug locked or absent)
 * lands in the fault handler, which writes a distinct status instead of
 * hanging. So "debug is gated" comes back as data, not as a dead core.
 *
 * State: Thumb. The stock 4366 firmware's first word, which the core runs at
 * reset, is a Thumb B.W, so the A7 resets into Thumb.
 *
 * Result block (words), read back by the host:
 *   +0  status   0=not run, 0xDEB0CAFE=ok, 0xDEADF401=exception during probe
 *   +4  MIDR   +8 DBGDIDR  +12 DBGDRAR  +16 DBGDSAR  +20 DBGDSCR
 *   +24 DBGAUTHSTATUS   +28 progress (which step was in flight on a fault)
 *   +32 DBGOSLSR  +36 SCTLR  +40 CPSR at entry  +44 DBGDSCRext readback
 *   +48 wp_status (0=not reached, 0xDEB0BEEF=done)  +52 wp_hits
 *   +56 DFAR  +60 DFSR  +64 LR_abt  +68 SPSR_abt
 *   +72 cell in handler  +76 cell after  +80 wp_pc
 *   +84 DBGWFAR before  +88 DBGWFAR in the handler  +92 emu_fail
 *   +96 cell (8-byte aligned, the watched doubleword)
 *   +104 backplane address to read (host writes)  +108 what we read there
 */
	.syntax unified
	.cpu cortex-a7
	.thumb

	.equ R_STATUS,		0
	.equ R_MIDR,		4
	.equ R_DBGDIDR,		8
	.equ R_DBGDRAR,		12
	.equ R_DBGDSAR,		16
	.equ R_DBGDSCR,		20
	.equ R_AUTHSTATUS,	24
	.equ R_PROGRESS,	28
	.equ R_OSLSR,		32
	.equ R_SCTLR,		36
	.equ R_CPSR,		40
	.equ R_DSCREXT,		44
	.equ R_WP_STATUS,	48
	.equ R_WP_HITS,		52
	.equ R_DFAR,		56
	.equ R_DFSR,		60
	.equ R_LR_ABT,		64
	.equ R_SPSR_ABT,	68
	.equ R_CELL_IN,		72
	.equ R_CELL_AFTER,	76
	.equ R_WP_PC,		80
	.equ R_WFAR,		84
	.equ R_WFAR_IN,		88
	.equ R_EMU_FAIL,	92
	.equ R_CELL,		96
	.equ R_BP_ADDR,		104
	.equ R_BP_VAL,		108

	.section .start, "ax"
	.global _start
_start:
vectors:
	b.w	reset		/* +0x00 reset  */
	b.w	fault		/* +0x04 undef  */
	b.w	fault		/* +0x08 svc    */
	b.w	fault		/* +0x0c pabort */
	b.w	wp_abort	/* +0x10 dabort */
	nop.w			/* +0x14 (rsvd) */
	b.w	fault		/* +0x18 irq    */
	b.w	fault		/* +0x1c fiq    */

reset:
	adr	r0, vectors
	mcr	p15, 0, r0, c12, c0, 0	/* VBAR = our base: catch our own faults */
	isb

	adr	r7, result

	movs	r0, #1
	str	r0, [r7, #R_PROGRESS]
	mrc	p15, 0, r1, c0, c0, 0	/* MIDR */
	str	r1, [r7, #R_MIDR]

	movs	r0, #2
	str	r0, [r7, #R_PROGRESS]
	mrc	p14, 0, r2, c0, c0, 0	/* DBGDIDR */
	str	r2, [r7, #R_DBGDIDR]

	movs	r0, #3
	str	r0, [r7, #R_PROGRESS]
	mrc	p14, 0, r3, c1, c0, 0	/* DBGDRAR[31:0] */
	str	r3, [r7, #R_DBGDRAR]

	movs	r0, #4
	str	r0, [r7, #R_PROGRESS]
	mrc	p14, 0, r4, c2, c0, 0	/* DBGDSAR[31:0] */
	str	r4, [r7, #R_DBGDSAR]

	movs	r0, #5
	str	r0, [r7, #R_PROGRESS]
	mrc	p14, 0, r5, c0, c1, 0	/* DBGDSCR (internal view) */
	str	r5, [r7, #R_DBGDSCR]

	movs	r0, #6
	str	r0, [r7, #R_PROGRESS]
	mrc	p14, 0, r6, c7, c14, 6	/* DBGAUTHSTATUS */
	str	r6, [r7, #R_AUTHSTATUS]

	movs	r0, #7
	str	r0, [r7, #R_PROGRESS]
	mrc	p14, 0, r1, c1, c1, 4	/* DBGOSLSR */
	str	r1, [r7, #R_OSLSR]

	movs	r0, #8
	str	r0, [r7, #R_PROGRESS]
	mrc	p14, 0, r1, c0, c6, 0	/* DBGWFAR: RES0 on v7.1 Debug */
	str	r1, [r7, #R_WFAR]

	movs	r0, #9
	str	r0, [r7, #R_PROGRESS]
	mrc	p15, 0, r1, c1, c0, 0	/* SCTLR: bit30 TE */
	str	r1, [r7, #R_SCTLR]
	mrs	r1, cpsr		/* mode we reset into */
	str	r1, [r7, #R_CPSR]

	dsb
	movw	r6, #0xCAFE
	movt	r6, #0xDEB0
	str	r6, [r7, #R_STATUS]	/* part 1 is safe from here on */

/* --- part 2: does a monitor-mode watchpoint work, and how? ------------- */

	movs	r0, #10
	str	r0, [r7, #R_PROGRESS]
	ldr	r0, [r7, #R_BP_ADDR]	/* host-supplied; 0 means skip */
	cbz	r0, 1f
	ldr	r0, [r0]		/* does the A7 see the backplane the
					   same way the host does? */
	str	r0, [r7, #R_BP_VAL]
1:
	movs	r0, #11
	str	r0, [r7, #R_PROGRESS]
	adr	r0, stack_top		/* abort mode needs a stack to push to */
	cps	#0x17
	mov	sp, r0
	cps	#0x13
	isb

	movs	r0, #12
	str	r0, [r7, #R_PROGRESS]
	movs	r0, #0
	mcr	p14, 0, r0, c1, c0, 4	/* DBGOSLAR = 0: clear the OS Lock */
	isb

	movs	r0, #13
	str	r0, [r7, #R_PROGRESS]
	movw	r0, #0xAAAA		/* prime the cell before it is watched */
	movt	r0, #0xAAAA
	str	r0, [r7, #R_CELL]
	dsb

	movs	r0, #14
	str	r0, [r7, #R_PROGRESS]
	add	r0, r7, #R_CELL
	mcr	p14, 0, r0, c0, c0, 6	/* DBGWVR0 = &cell */
	movw	r0, #0x1fff		/* DBGWCR0: E, PAC=11, LSC=11, BAS=0xff */
	mcr	p14, 0, r0, c0, c0, 7
	isb

	movs	r0, #15
	str	r0, [r7, #R_PROGRESS]
	mrc	p14, 0, r0, c0, c2, 2	/* DBGDSCRext */
	orr	r0, r0, #0x8000		/* MDBGen */
	mcr	p14, 0, r0, c0, c2, 2
	isb
	mrc	p14, 0, r0, c0, c2, 2
	str	r0, [r7, #R_DSCREXT]	/* readback: did MDBGen stick? */

	movs	r0, #16
	str	r0, [r7, #R_PROGRESS]
	adr	r0, wp_store
	str	r0, [r7, #R_WP_PC]
	movw	r1, #0x5555
	movt	r1, #0x5555
	dsb
	movw	r5, #0x5A5A
	movt	r5, #0x5A5A
wp_store:
	str	r1, [r7, #R_CELL]	/* watched access #1 */
	dsb
wp_store2:
	str	r5, [r7, #R_CELL]	/* watched access #2: does the loop hold? */
	dsb
	ldr	r0, [r7, #R_CELL]
	str	r0, [r7, #R_CELL_AFTER]

	movs	r0, #0			/* disarm, whether or not it fired */
	mcr	p14, 0, r0, c0, c0, 7
	isb

	dsb
	movw	r6, #0xBEEF
	movt	r6, #0xDEB0
	str	r6, [r7, #R_WP_STATUS]
done:
	b	done

fault:
	adr	r7, result
	movw	r6, #0xF401
	movt	r6, #0xDEAD
	str	r6, [r7, #R_STATUS]	/* status = exception during probe */
	dsb
fspin:
	b	fspin

/* Data Abort: the watchpoint, in monitor mode. Records the first hit only,
 * then disarms the watchpoint so a re-executed access cannot loop, and
 * returns to the faulting instruction (LR-8, the architectural Data Abort
 * offset). Uses the abort-mode stack set up in reset. */
wp_abort:
	push	{r0-r12}		/* frame[i] = the aborted context's Ri */
	adr	r0, result
	ldr	r1, [r0, #R_WP_HITS]
	adds	r1, r1, #1
	str	r1, [r0, #R_WP_HITS]

	movs	r2, #0			/* disarm before the handler itself
					   touches memory: an unexpected
					   watchpoint in here would corrupt
					   DFSR and LR_abt */
	mcr	p14, 0, r2, c0, c0, 7
	isb

	cmp	r1, #1
	bne	1f
	mrc	p15, 0, r2, c6, c0, 0	/* DFAR: UNKNOWN on ARMv7 watchpoints */
	str	r2, [r0, #R_DFAR]
	mrc	p15, 0, r2, c5, c0, 0	/* DFSR: FS says debug event */
	str	r2, [r0, #R_DFSR]
	mrc	p14, 0, r2, c0, c6, 0	/* DBGWFAR, RES0 from v7.1 Debug */
	str	r2, [r0, #R_WFAR_IN]
	mov	r2, lr
	str	r2, [r0, #R_LR_ABT]
	mrs	r2, spsr
	str	r2, [r0, #R_SPSR_ABT]
	ldr	r2, [r0, #R_CELL]	/* did the store land before we got here? */
	str	r2, [r0, #R_CELL_IN]
1:
	/* Emulate the access, rather than step over it: the architecture has
	   no way to resume an access the watchpoint stopped, so the handler
	   performs it and resumes at the NEXT instruction. One exception per
	   access instead of two. Decoded here: the 16-bit Thumb
	   STR/LDR rT,[rN,#imm5*4], which is what the test uses; a load also
	   has to be delivered into its destination register, which is why
	   the whole frame is spilled. Anything else falls through to 2f and
	   the mismatch-breakpoint path a real tracer needs. */
	sub	r2, lr, #8		/* the faulting instruction */
	ldrh	r3, [r2]
	lsrs	r2, r3, #11
	cmp	r2, #0x0c		/* 0b01100: STR (immediate), T1 */
	beq	3f
	cmp	r2, #0x0d		/* 0b01101: LDR (immediate), T1 */
	bne	2f

	ubfx	r1, r3, #6, #5		/* imm5 */
	ubfx	r2, r3, #3, #3		/* rN */
	and	r3, r3, #7		/* rT */
	ldr	r2, [sp, r2, lsl #2]	/* R[rN] */
	add	r2, r2, r1, lsl #2
	ldr	r2, [r2]		/* the read the firmware asked for */
	str	r2, [sp, r3, lsl #2]	/* deliver it to R[rT] on return */
	b	4f
3:
	ubfx	r1, r3, #6, #5		/* imm5 */
	ubfx	r2, r3, #3, #3		/* rN */
	and	r3, r3, #7		/* rT */
	ldr	r2, [sp, r2, lsl #2]	/* R[rN] */
	add	r2, r2, r1, lsl #2
	ldr	r3, [sp, r3, lsl #2]	/* R[rT] */
	str	r3, [r2]		/* the write the firmware asked for */
4:
	dsb

	add	r0, r0, #R_CELL		/* re-arm, then resume past the access */
	mcr	p14, 0, r0, c0, c0, 6
	movw	r0, #0x1fff
	mcr	p14, 0, r0, c0, c0, 7
	isb
	pop	{r0-r12}
	subs	pc, lr, #6		/* LR-8 + 2: next instruction, T1 */
2:
	movs	r1, #1			/* cannot emulate: leave it disarmed */
	str	r1, [r0, #R_EMU_FAIL]
	dsb
	pop	{r0-r12}
	subs	pc, lr, #8

	.align 3
	.space 128
stack_top:

	.align 3
result:
	.word 0		/* +0  status  */
	.word 0		/* +4  MIDR    */
	.word 0		/* +8  DBGDIDR */
	.word 0		/* +12 DBGDRAR */
	.word 0		/* +16 DBGDSAR */
	.word 0		/* +20 DBGDSCR */
	.word 0		/* +24 DBGAUTHSTATUS */
	.word 0		/* +28 progress */
	.word 0		/* +32 DBGOSLSR */
	.word 0		/* +36 SCTLR */
	.word 0		/* +40 CPSR at entry */
	.word 0		/* +44 DBGDSCRext readback */
	.word 0		/* +48 wp_status */
	.word 0		/* +52 wp_hits */
	.word 0		/* +56 DFAR */
	.word 0		/* +60 DFSR */
	.word 0		/* +64 LR_abt */
	.word 0		/* +68 SPSR_abt */
	.word 0		/* +72 cell as seen in the handler */
	.word 0		/* +76 cell after the store */
	.word 0		/* +80 wp_pc */
	.word 0		/* +84 DBGWFAR before any watchpoint */
	.word 0		/* +88 DBGWFAR as read in the handler */
	.word 0		/* +92 emu_fail: handler met an encoding it cannot emulate */
	.word 0		/* +96 cell, watched */
	.word 0		/* +100 high half of the watched doubleword */
	.word 0		/* +104 backplane address the host asks us to read */
	.word 0		/* +108 what this core reads there */
