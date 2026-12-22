/* SPDX-License-Identifier: GPL-2.0 */
/*
 * efw_monitor_dbg: an MMIO tracer that runs on the Broadcom Cortex-A7, inside the
 * stock firmware, and records every access the ARM makes to the watched
 * regions (the d11 register window, and up to three more).
 *
 * tools/patch_fw.py appends it to the firmware image, reserves the ring past
 * it by moving the start of the firmware's heap, points the reset word at
 * tramp and the Prefetch/Data Abort vectors at pabt/dabt, and fills the
 * parameter block below.
 *
 * A watchpointed access does not complete and resuming re-triggers it, so
 * each access is stepped over with a breakpoint on the next instruction:
 *
 *   Data Abort      note PC, DFAR, instruction, Rt and Rt2; disarm the
 *                   watchpoints; arm breakpoint 0 on the next instruction;
 *                   return to the access with IRQ and FIQ masked, so it runs
 *                   for real and nothing else runs before the breakpoint
 *   Prefetch Abort  R[Rt] and R[Rt2] now hold the values stored or loaded:
 *                   append the record, disarm the breakpoint, restore the
 *                   IRQ/FIQ masks, re-arm the watchpoints, resume
 *
 * Breakpoint debug events are generated whether or not the instruction passes
 * its condition code, so the step completes inside IT blocks too. The one
 * access it cannot step is a load that writes PC.
 *
 * Record, 5 words:  +0 PC, bit 0 set for Thumb   +4 address (DFAR)
 *                   +8 R[Rt] after the access    +12 the instruction (both
 *                   halfwords for Thumb-2)       +16 R[Rt2] after the access
 * Rt2 is where LDRD/STRD keep it (hw2[11:8] for Thumb-2, Rt + 1 for ARM),
 * whatever the instruction; Thumb-16 and registers past r12 record 0. The host
 * decodes size, direction and the real Rt and Rt2 from the instruction.
 *
 * A gap record, PC 0xffffffff, stands where accesses were not recorded since
 * the record before it:  +4 how many were dropped   +8 how many were skipped
 * +12 the object select (d11+0x160) as it was then.
 *
 * Accesses to the data port of d11's object window (0x164-0x167) are skipped
 * while bit N of p_skip_sel is set for the select N in d11+0x160 (bits 16-23):
 * the ucode uploads, whose words the image holds. 0x160 itself is recorded.
 *
 * The ring never overwrites. With p_block 0 a record that finds it full is
 * dropped; otherwise the tracer polls tail up to p_block times, with IRQ and
 * FIQ masked, before it drops. The host advances tail.
 *
 * Overrides: p_ovr holds up to four rules that change the value a load gives
 * the firmware. A rule matches a single-register load from its address, and
 * if it has a select address, only while the last value seen there (load or
 * store), ANDed with its mask, equals its select value: the address/data
 * pairs of the radio and PHY registers. The first rule that matches sets
 * R[Rt] = ((R[Rt] + add) & keep) | or before the code resumes. The record
 * holds the new value; an override record follows it, PC 0xfffffffe:
 * +4 address   +8 the value the load really gave   +12 the new value
 * +16 the rule's number. The ring header counts every override; a gap record's
 * +16 says how many of the accesses it stands for had one.
 */
	.syntax unified
	.cpu cortex-a7
	.thumb

	.equ P_MAGIC,		0
	.equ P_RING,		4
	.equ P_RING_MASK,	8
	.equ P_ORIG_DABT,	12
	.equ P_ORIG_PABT,	16
	.equ P_FW_ENTRY,	20
	.equ P_WATCH,		24	/* 4 x { DBGWVRn, DBGWCRn }, as the .irp below */
	.equ P_SKIP_SEL,	56
	.equ P_BLOCK,		60
	.equ P_OVR,		64	/* 4 rules of 8 words, as O_* below */
	.equ P_OVR_END,		192
	.equ S_PC,		192
	.equ S_ADDR,		196
	.equ S_INSN,		200
	.equ S_RT,		204
	.equ S_RT2,		208
	.equ S_BP,		212
	.equ S_IF,		216
	.equ S_OBJSEL,		220
	.equ S_PDROP,		224
	.equ S_PSKIP,		228
	.equ S_REAL,		232
	.equ S_OVR,		236
	.equ S_POVR,		240
	.equ P_STACK_TOP,	244	/* absolute Abort stack, filled by patcher */

	.equ O_ADDR,		0	/* the load's address; 0 ends the table */
	.equ O_SEL,		4	/* select address, 0 for none */
	.equ O_SELMASK,		8
	.equ O_SELVAL,		12
	.equ O_KEEP,		16
	.equ O_ADD,		20
	.equ O_OR,		24
	.equ O_LATCH,		28	/* last value seen at O_SEL */

	.equ R_MAGIC,		0
	.equ R_HEAD,		4
	.equ R_TAIL,		8
	.equ R_DROPPED,		12
	.equ R_MASK,		16
	.equ R_STEP,		20
	.equ R_DSCR,		24
	.equ R_AUTH,		28
	.equ R_SKIPPED,		32
	.equ R_WAITS,		36
	.equ R_WAITMAX,		40
	.equ R_OVERRIDES,	44
	.equ R_RECORDS,		48

	.equ OBJ_ADDR,		0x160	/* d11's object window: select and address */
	.equ OBJ_DATA,		0x164	/* its data port, 0x164-0x167 */
	.equ GAP,		0xffffffff
	.equ OVR,		0xfffffffe

	.section .start, "ax"
	.global _start
_start:
	.global params, p_ring, p_ring_mask
	.global p_orig_dabt, p_orig_pabt, p_fw_entry, p_watch, p_watch_end
	.global p_skip_sel, p_block, p_ovr, p_ovr_end, p_stack_top, stack_top
params:		.word 0x324d4645	/* 'EFM2'; the patcher fills the rest */
p_ring:		.word 0			/* ring header, absolute */
p_ring_mask:	.word 0			/* records - 1 */
p_orig_dabt:	.word 0			/* firmware's handlers and entry, Thumb bit set */
p_orig_pabt:	.word 0
p_fw_entry:	.word 0
p_watch:	.space 4 * 8		/* DBGWVRn, DBGWCRn; DBGWCRn 0 leaves it unused */
p_watch_end:
p_skip_sel:	.word 0			/* object selects whose data port is skipped */
p_block:	.word 0			/* polls of a full ring before a drop, 0: none */
p_ovr:		.space 4 * 32		/* override rules, as O_*; O_ADDR 0 ends them */
p_ovr_end:
		.word 0			/* S_PC   access in flight */
		.word 0			/* S_ADDR */
		.word 0			/* S_INSN */
		.word 0			/* S_RT */
		.word 0			/* S_RT2 */
		.word 0			/* S_BP   address the breakpoint is armed on, 0 if none */
		.word 0			/* S_IF   SPSR I/F bits of the interrupted code */
		.word 0			/* S_OBJSEL  last value seen at d11+0x160 */
		.word 0			/* S_PDROP   dropped since the last record */
		.word 0			/* S_PSKIP   skipped since the last record */
		.word 0			/* S_REAL    the value the access left in R[Rt] */
		.word 0			/* S_OVR     rule number + 1 that replaced it, 0: none */
		.word 0			/* S_POVR    overridden, not recorded, since the last record */
p_stack_top:	.word 0			/* absolute stack_top, filled by patcher */

	.align 3
	.space 128
stack_top:

/* The stock handlers clobber SP_abt while building their SVC exception frame,
 * and the patched vectors are live before tramp's one-time stack setup. Load
 * our stack pointer directly from its absolute parameter on every entry. This
 * preserves r0-r12 and NZCV and needs no usable Abort stack before the push.
 */
	.macro abort_entry pc_bias
	cpsid	if
.Lload_sp\@:
	ldr.w	sp, [pc, #(p_stack_top - .Lload_sp\@ - \pc_bias)]
	push	{r0-r12}
	adr	r7, params
	.endm

/* The reset word branches here before the firmware's startup, which sets up
 * the FIQ, IRQ and SVC stacks but not Abort's: the handlers use this one. */
	.global tramp
	.type tramp, %function
tramp:
	adr	r7, params
	adr	r0, stack_top
	cps	#0x17
	mov	sp, r0
	cps	#0x13
	isb

	movw	r0, #0x31aa		/* ~CORESIGHT_UNLOCK: clear the OS Lock */
	movt	r0, #0x3a53
	mcr	p14, 0, r0, c1, c0, 4	/* DBGOSLAR */
	isb
	movs	r0, #0
	mcr	p14, 0, r0, c0, c7, 0	/* DBGVCR: no vector catch */
	isb
	str	r0, [r7, #S_BP]
	str	r0, [r7, #S_PDROP]
	str	r0, [r7, #S_PSKIP]
	str	r0, [r7, #S_POVR]
	mvn	r1, #0			/* no select seen yet: none is skipped */
	str	r1, [r7, #S_OBJSEL]
	add	r1, r7, #P_OVR		/* no select seen yet: no latch matches */
	add	r2, r7, #P_OVR_END
1:	ldr	r0, [r1, #O_SELVAL]
	mvns	r0, r0
	str	r0, [r1, #O_LATCH]
	adds	r1, r1, #32
	cmp	r1, r2
	blo	1b
	movs	r0, #0
	.irp	i, 0, 1, 2, 3, 4, 5	/* the A7 has six breakpoints */
	mcr	p14, 0, r0, c0, c\i, 4	/* DBGBVRn */
	mcr	p14, 0, r0, c0, c\i, 5	/* DBGBCRn */
	.endr
	.irp	i, 0, 1, 2, 3		/* the A7 has four watchpoints */
	mcr	p14, 0, r0, c0, c\i, 6	/* DBGWVRn */
	mcr	p14, 0, r0, c0, c\i, 7	/* DBGWCRn */
	.endr
	isb
	mrc	p14, 0, r0, c0, c1, 0	/* DBGDSCRint */
	orr	r0, r0, #0x8000		/* MDBGen: monitor-mode debug */
	mcr	p14, 0, r0, c0, c2, 2	/* DBGDSCRext */
	isb
	.irp	i, 0, 1, 2, 3
	ldr	r0, [r7, #P_WATCH + 8 * \i]
	mcr	p14, 0, r0, c0, c\i, 6	/* DBGWVRn */
	ldr	r0, [r7, #P_WATCH + 8 * \i + 4]
	mcr	p14, 0, r0, c0, c\i, 7	/* DBGWCRn */
	.endr
	isb

	ldr	r1, [r7, #P_RING]	/* publish an empty ring, magic last */
	movs	r0, #0
	str	r0, [r1, #R_HEAD]
	str	r0, [r1, #R_TAIL]
	str	r0, [r1, #R_DROPPED]
	str	r0, [r1, #R_STEP]
	str	r0, [r1, #R_SKIPPED]
	str	r0, [r1, #R_WAITS]
	str	r0, [r1, #R_WAITMAX]
	str	r0, [r1, #R_OVERRIDES]
	ldr	r0, [r7, #P_RING_MASK]
	str	r0, [r1, #R_MASK]
	mrc	p14, 0, r0, c0, c1, 0	/* did MDBGen stick */
	str	r0, [r1, #R_DSCR]
	mrc	p14, 0, r0, c7, c14, 6	/* DBGAUTHSTATUS: is debug allowed at all */
	str	r0, [r1, #R_AUTH]
	dsb
	ldr	r0, [r7, #P_MAGIC]
	str	r0, [r1, #R_MAGIC]
	dsb

	ldr	r0, [r7, #P_FW_ENTRY]
	bx	r0

/* Vector +0x10. The access has NOT happened yet. FIQ is not masked on abort
 * entry; it is masked first, so nothing can nest a Data Abort over LR_abt. */
	.global dabt
	.type dabt, %function
dabt:
	abort_entry 4			/* LDR at ...0: literal PC is instruction + 4 */
	mrc	p15, 0, r0, c5, c0, 0	/* DFSR */
	and	r1, r0, #0xf
	ubfx	r2, r0, #10, #1
	orr	r1, r1, r2, lsl #4
	cmp	r1, #2			/* 0b00010: debug event, i.e. the watchpoint */
	bne	.Ldabt_chain

	mrc	p15, 0, r0, c6, c0, 0	/* DFAR holds the watched address */
	str	r0, [r7, #S_ADDR]
	sub	r1, lr, #8		/* the access */
	mrs	r4, spsr
	tst	r4, #0x20
	beq	.Ldabt_arm

	ldrh	r2, [r1]
	movw	r3, #0xe800
	cmp	r2, r3
	bhs	.Ldabt_t32
	and	r0, r2, #7		/* Thumb-16: Rt = [2:0] ... */
	and	r3, r2, #0xf000
	cmp	r3, #0x9000
	beq	.Ldabt_rt_hi
	and	r3, r2, #0xf800
	cmp	r3, #0x4800
	bne	.Ldabt_t16
.Ldabt_rt_hi:
	ubfx	r0, r2, #8, #3		/* ... or [10:8] for SP- and PC-relative */
.Ldabt_t16:
	mov	r8, #15			/* no Rt2 */
	add	r5, r1, #2
	b	.Ldabt_thumb
.Ldabt_t32:
	ldrh	r3, [r1, #2]
	orr	r2, r2, r3, lsl #16
	lsrs	r0, r3, #12		/* Thumb-32: Rt = hw2[15:12] */
	ubfx	r8, r3, #8, #4		/* Rt2 = hw2[11:8] */
	add	r5, r1, #4
.Ldabt_thumb:
	orr	r1, r1, #1
	tst	r5, #2
	ite	eq
	moveq	r6, #0x67		/* DBGBCR: E, PMC=11, BAS=0b0011 */
	movwne	r6, #0x187		/* BAS=0b1100: the upper halfword */
	b	.Ldabt_step
.Ldabt_arm:
	ldr	r2, [r1]
	ubfx	r0, r2, #12, #4		/* ARM: Rt = [15:12] */
	add	r8, r0, #1		/* Rt2 = Rt + 1 */
	add	r5, r1, #4
	movw	r6, #0x1e7		/* BAS=0b1111 */
.Ldabt_step:
	str	r1, [r7, #S_PC]
	str	r2, [r7, #S_INSN]
	str	r0, [r7, #S_RT]
	str	r8, [r7, #S_RT2]
	str	r5, [r7, #S_BP]

	movs	r0, #0
	.irp	i, 0, 1, 2, 3
	mcr	p14, 0, r0, c0, c\i, 7	/* watchpoints off, so the retry runs */
	.endr
	bic	r0, r5, #3
	mcr	p14, 0, r0, c0, c0, 4	/* DBGBVR0: the next instruction */
	mcr	p14, 0, r6, c0, c0, 5	/* DBGBCR0 */
	ldr	r0, [r7, #P_RING]
	str	r1, [r0, #R_STEP]

	and	r0, r4, #0xc0
	str	r0, [r7, #S_IF]
	orr	r4, r4, #0xc0		/* the access runs with IRQ and FIQ masked */
	msr	spsr_fsxc, r4
	isb
	pop	{r0-r12}
	subs	pc, lr, #8

.Ldabt_chain:				/* not ours: the firmware's handler, F as on entry */
	mrs	r0, spsr
	tst	r0, #0x40
	bne	1f
	cpsie	f
1:	pop	{r0-r12}
	ldr.w	pc, p_orig_dabt

/* After r10 polls of a full ring: count a wait, and the longest. Inline:
 * lr holds the aborted code's return address. Clobbers r0. */
	.macro	waited
	cmp	r10, #0
	beq	9f
	ldr	r0, [r6, #R_WAITS]
	adds	r0, r0, #1
	str	r0, [r6, #R_WAITS]
	ldr	r0, [r6, #R_WAITMAX]
	cmp	r10, r0
	it	hi
	strhi	r10, [r6, #R_WAITMAX]
9:
	.endm

/* Vector +0x0c. If this is the breakpoint we armed, the access HAS happened. */
	.global pabt
	.type pabt, %function
pabt:
	abort_entry 2			/* LDR at ...2: literal PC is instruction + 2 */
	mrc	p15, 0, r0, c5, c0, 1	/* IFSR */
	and	r1, r0, #0xf
	ubfx	r2, r0, #10, #1
	orr	r1, r1, r2, lsl #4
	cmp	r1, #2
	bne	.Lpabt_chain
	sub	r0, lr, #4
	ldr	r1, [r7, #S_BP]
	cmp	r0, r1			/* a BKPT, or a step that is not ours */
	bne	.Lpabt_chain

	ldr	r3, [r7, #S_RT]
	cmp	r3, #12
	ite	ls
	ldrls	r4, [sp, r3, lsl #2]	/* value: R[Rt], as the access left it */
	movhi	r4, #0			/* Rt is sp/lr/pc: not recorded */
	ldr	r3, [r7, #S_RT2]
	cmp	r3, #12
	ite	ls
	ldrls	r8, [sp, r3, lsl #2]
	movhi	r8, #0

	ldr	r6, [r7, #P_RING]
	str	r4, [r7, #S_REAL]
	movs	r0, #0
	str	r0, [r7, #S_OVR]

	/* Overrides. The first rule that matches changes r4 and the stacked
	 * R[Rt]; then every rule that watches this address as its select
	 * notes the real value. r9: the rule */
	ldr	r0, [r7, #S_ADDR]
	add	r9, r7, #P_OVR
.Lovr_rule:
	ldr	r1, [r9, #O_ADDR]
	cmp	r1, #0
	beq	.Lovr_end
	cmp	r1, r0
	bne	.Lovr_latch
	ldr	r1, [r7, #S_OVR]
	cmp	r1, #0
	bne	.Lovr_latch		/* an earlier rule replaced it */
	ldr	r1, [r9, #O_SEL]
	cmp	r1, #0
	beq	1f
	ldr	r1, [r9, #O_LATCH]
	ldr	r2, [r9, #O_SELMASK]
	ands	r1, r1, r2
	ldr	r2, [r9, #O_SELVAL]
	cmp	r1, r2
	bne	.Lovr_latch
1:	ldr	r3, [r7, #S_RT]
	cmp	r3, #12
	bhi	.Lovr_latch

	/* Only a load of one register, as the host decodes it: a store's
	 * register must stay as it is */
	ldr	r1, [r7, #S_PC]
	ldr	r2, [r7, #S_INSN]
	tst	r1, #1
	beq	.Lovr_arm
	uxth	r1, r2
	cmp	r1, #0xe800
	bhs	.Lovr_t32
	and	r2, r1, #0xf800
	cmp	r2, #0x6800		/* LDR, LDRB, LDRH immediate */
	beq	.Lovr_apply
	cmp	r2, #0x7800
	beq	.Lovr_apply
	cmp	r2, #0x8800
	beq	.Lovr_apply
	lsrs	r2, r1, #12
	cmp	r2, #5
	bne	.Lovr_latch
	ubfx	r2, r1, #9, #3		/* STR STRH STRB LDRSB LDR LDRH LDRB LDRSH */
	cmp	r2, #3
	bhs	.Lovr_apply
	b	.Lovr_latch
.Lovr_t32:
	lsrs	r2, r1, #9
	cmp	r2, #0x7c		/* 1111 100x: load/store single */
	bne	.Lovr_latch
	tst	r1, #0x10		/* L */
	bne	.Lovr_apply
	b	.Lovr_latch
.Lovr_arm:
	and	r1, r2, #0x0c100000
	cmp	r1, #0x04100000		/* LDR, LDRB */
	bne	2f
	tst	r2, #0x02000000
	beq	.Lovr_apply
	tst	r2, #0x10		/* bits 25 and 4: a media instruction */
	beq	.Lovr_apply
	b	.Lovr_latch
2:	movw	r5, #0x0090
	movt	r5, #0x0e10
	ands	r1, r2, r5
	movw	r5, #0x0090
	movt	r5, #0x0010
	cmp	r1, r5			/* LDRH, LDRSB, LDRSH ... */
	bne	.Lovr_latch
	tst	r2, #0x60		/* ... not a multiply or SWP */
	beq	.Lovr_latch

.Lovr_apply:
	ldr	r1, [r9, #O_ADD]
	add	r4, r4, r1
	ldr	r1, [r9, #O_KEEP]
	and	r4, r4, r1
	ldr	r1, [r9, #O_OR]
	orr	r4, r4, r1
	str	r4, [sp, r3, lsl #2]	/* what the interrupted code gets */
	sub	r1, r9, r7
	sub	r1, r1, #P_OVR
	lsrs	r1, r1, #5
	adds	r1, r1, #1
	str	r1, [r7, #S_OVR]
	ldr	r1, [r6, #R_OVERRIDES]
	adds	r1, r1, #1
	str	r1, [r6, #R_OVERRIDES]
.Lovr_latch:
	ldr	r1, [r9, #O_SEL]
	cmp	r1, r0
	bne	3f
	ldr	r1, [r7, #S_REAL]
	str	r1, [r9, #O_LATCH]
3:	adds	r9, r9, #32
	add	r1, r7, #P_OVR_END
	cmp	r9, r1
	blo	.Lovr_rule
.Lovr_end:

	/* Skip the object window's data port while the select is one of
	 * p_skip_sel's; the select is noted at .Lpabt_done */
	ldr	r0, [r7, #S_ADDR]
	ldr	r1, [r7, #P_WATCH]	/* DBGWVR0: d11's base */
	subs	r0, r0, r1
	subs	r0, r0, #OBJ_DATA
	cmp	r0, #3
	bhi	.Lpabt_record
	ldr	r0, [r7, #S_OBJSEL]
	ubfx	r0, r0, #16, #8
	movs	r1, #1
	lsls	r1, r1, r0		/* 0 for a select past 31 */
	ldr	r2, [r7, #P_SKIP_SEL]
	tst	r1, r2
	beq	.Lpabt_record
	ldr	r0, [r7, #S_PSKIP]
	adds	r0, r0, #1
	str	r0, [r7, #S_PSKIP]
	ldr	r0, [r6, #R_SKIPPED]
	adds	r0, r0, #1
	str	r0, [r6, #R_SKIPPED]
	b	.Lpabt_lost

	/* r5: the slots needed, one more for a gap record before this one
	 * and one more for an override record after it */
.Lpabt_record:
	ldr	r0, [r7, #S_PDROP]
	ldr	r1, [r7, #S_PSKIP]
	orrs	r0, r0, r1
	ite	eq
	moveq	r5, #1
	movne	r5, #2
	ldr	r0, [r7, #S_OVR]
	cmp	r0, #0
	it	ne
	addne	r5, r5, #1
	ldr	r3, [r7, #P_RING_MASK]
	adds	r3, r3, #1		/* capacity */
	ldr	r9, [r7, #P_BLOCK]
	mov	r10, #0			/* polls */
.Lpabt_room:
	ldr	r1, [r6, #R_HEAD]
	ldr	r2, [r6, #R_TAIL]
	subs	r2, r1, r2
	subs	r2, r3, r2		/* free slots */
	cmp	r2, r5
	bge	.Lpabt_fits
	cmp	r10, r9
	bhs	.Lpabt_full
	add	r10, r10, #1
	b	.Lpabt_room

.Lpabt_full:
	waited
	ldr	r0, [r7, #S_PDROP]
	adds	r0, r0, #1
	str	r0, [r7, #S_PDROP]
	ldr	r0, [r6, #R_DROPPED]
	adds	r0, r0, #1
	str	r0, [r6, #R_DROPPED]
.Lpabt_lost:				/* dropped or skipped: count its override */
	ldr	r0, [r7, #S_OVR]
	cmp	r0, #0
	beq	.Lpabt_done
	ldr	r0, [r7, #S_POVR]
	adds	r0, r0, #1
	str	r0, [r7, #S_POVR]
	b	.Lpabt_done

/* r2 = the address of slot r1; r3 holds the ring mask */
	.macro	slot
	and	r2, r1, r3
	add	r2, r2, r2, lsl #2	/* 20-byte records */
	add	r2, r6, r2, lsl #2
	add	r2, r2, #R_RECORDS
	.endm

.Lpabt_fits:
	waited
	ldr	r3, [r7, #P_RING_MASK]
	ldr	r0, [r7, #S_PDROP]
	ldr	r2, [r7, #S_PSKIP]
	orrs	r0, r0, r2
	beq	2f
	slot				/* the gap record */
	mvn	r0, #0			/* GAP */
	ldr	r9, [r7, #S_PDROP]
	ldr	r10, [r7, #S_PSKIP]
	ldr	r11, [r7, #S_OBJSEL]
	ldr	r12, [r7, #S_POVR]
	stm	r2, {r0, r9, r10, r11, r12}
	mov	r12, #0
	str	r12, [r7, #S_PDROP]
	str	r12, [r7, #S_PSKIP]
	str	r12, [r7, #S_POVR]
	adds	r1, r1, #1
2:	slot
	ldr	r0, [r7, #S_PC]
	ldr	r3, [r7, #S_ADDR]
	ldr	r5, [r7, #S_INSN]
	stm	r2, {r0, r3, r4, r5, r8}
	adds	r1, r1, #1
	ldr	r12, [r7, #S_OVR]
	cmp	r12, #0
	beq	3f
	ldr	r3, [r7, #P_RING_MASK]
	slot				/* the override record */
	mvn	r0, #1			/* OVR */
	ldr	r9, [r7, #S_ADDR]
	ldr	r10, [r7, #S_REAL]
	mov	r11, r4
	sub	r12, r12, #1
	stm	r2, {r0, r9, r10, r11, r12}
	adds	r1, r1, #1
3:	dsb
	str	r1, [r6, #R_HEAD]	/* all the records at once */

.Lpabt_done:
	ldr	r0, [r7, #S_ADDR]	/* the select, once a gap before it has it */
	ldr	r1, [r7, #P_WATCH]
	subs	r0, r0, r1
	cmp	r0, #OBJ_ADDR
	itt	eq
	ldreq	r0, [r7, #S_REAL]
	streq	r0, [r7, #S_OBJSEL]
	movs	r0, #0
	str	r0, [r6, #R_STEP]
	str	r0, [r7, #S_BP]
	mcr	p14, 0, r0, c0, c0, 5	/* breakpoint off */

	mrs	r1, spsr		/* the interrupted code's own IRQ/FIQ masks */
	bic	r1, r1, #0xc0
	ldr	r0, [r7, #S_IF]
	orr	r1, r1, r0
	msr	spsr_fsxc, r1

	.irp	i, 0, 1, 2, 3
	ldr	r0, [r7, #P_WATCH + 8 * \i + 4]
	mcr	p14, 0, r0, c0, c\i, 7	/* watchpoints back on, DBGWVRn untouched */
	.endr
	isb
	pop	{r0-r12}
	subs	pc, lr, #4		/* run the instruction we broke on */

.Lpabt_chain:
	mrs	r0, spsr
	tst	r0, #0x40
	bne	1f
	cpsie	f
1:	pop	{r0-r12}
	ldr.w	pc, p_orig_pabt
