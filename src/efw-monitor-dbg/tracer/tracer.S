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
 * whatever the instruction; Thumb-16 and PC record 0. SP and LR are those of
 * the interrupted mode. The host decodes size, direction and the real Rt and
 * Rt2 from the instruction.
 *
 * The tracer's own records have a PC with bits 31:28 set, which no code has:
 *
 *   0xffffffff  gap: accesses not recorded since the record before it
 *               +4 dropped  +8 skipped  +12 the object select (d11+0x160)
 *               +16 how many of them had an override
 *   0xfffffffe  override, after the load it changed: +4 address
 *               +8 the value the load really gave  +12 the new value
 *               +16 the rule's number
 *   0xfeEQAAAA  DMA descriptor, newly posted: E (bit 23) 0 transmit, 1 AQM
 *               engine, Q (bits 22:16) the queue (d11+0xc0), AAAA the low
 *               half of its address; +4..+16 its four words
 *   0xfcRRLLLL  the copy of a frame, after its last transmit descriptor:
 *               R the reason (TXC_*), LLLL bytes copied; +4 the frame length
 *               halfword of the TX header  +8 the bytes of the frame past
 *               p_txd_hdr, by its descriptors  +12 frame control | the
 *               802.11 header's length << 16 (0 unless R is 0)  +16 the
 *               address of its first descriptor
 *   0xfd00OOOO  16 bytes of that copy from offset OOOO, as in memory
 *
 * Accesses to the data port of d11's object window (0x164-0x167) are skipped
 * while bit N of p_skip_sel is set for the select N in d11+0x160 (bits 16-23):
 * the ucode uploads, whose words the image holds. 0x160 itself is recorded.
 *
 * The ring never overwrites. With p_block 0 a group of records that finds it
 * full is dropped; otherwise the tracer polls tail up to p_block times, with
 * IRQ and FIQ masked, before it drops. The host advances tail.
 *
 * Overrides: p_ovr holds up to four rules that change the value a load gives
 * the firmware. A rule matches a single-register load from its address, and
 * if it has a select address, only while the last value seen there (load or
 * store), ANDed with its mask, equals its select value: the address/data
 * pairs of the radio and PHY registers. The first rule that matches sets
 * R[Rt] = ((R[Rt] + add) & keep) | or before the code resumes. The record
 * holds the new value; an override record follows it. The ring header counts
 * every override.
 *
 * DMA (p_txd bit 0): d11+0xc0 (b67's B67_MMIO_INDQSEL) selects a queue. Its
 * transmit engine is at d11+0x80 and its AQM engine at d11+0xa0, each with
 * b43's 64-bit DMA registers: B43_DMA64_TXINDEX (+0x04), the address of the
 * descriptor past the last one posted (low 16 bits compared), and
 * B43_DMA64_TXRINGLO (+0x08), the ring's address. A store to TXINDEX
 * records the descriptors (struct b43_dmadesc64) from the one past the last
 * TXINDEX to the new one, at most p_txd_max; B43_DMA64_DCTL0_DTABLEEND wraps
 * to the ring's start.
 * With p_txd bit 1 the first p_txd_bytes bytes of each frame's first
 * transmit buffer are copied: the TX header up to p_txd_hdr, then the 802.11
 * header with its addresses set to zero, nothing after it. Only when the TX
 * header's frame length (p_txd_flen) is the frame's bytes past p_txd_hdr + 4
 * (+ up to 16 of a MIC or ICV) is p_txd_hdr taken to be the start of the
 * 802.11 header; else no byte is copied.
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
	.equ P_TXD,		192	/* bit 0 descriptors, bit 1 frame copies */
	.equ P_TXD_MAX,		196
	.equ P_TXD_BYTES,	200
	.equ P_TXD_HDR,		204
	.equ P_TXD_FLEN,	208
	.equ P_TXD_LIM,		212	/* bytes of a buffer read, at most */
	.equ P_RAM_LO,		216
	.equ P_RAM_HI,		220
	.equ P_STACK_TOP,	224	/* absolute Abort stack, filled by patcher */

/* The scratch state lives after pabt, not between the parameter block and
 * the Abort stack. The A20 fails its native boot abort with the merged
 * dabt/pabt entries at 0x5c0/0x6c4; keep them in the proven sub-0x400 r17
 * region while retaining EFM3. All offsets remain relative to params (r7).
 * Write each expression in full: older GNU as resolves chained forward .equ
 * aliases incorrectly (an alias can become just its constant addend). */
	.equ S_PC,		efm3_state - params
	.equ S_ADDR,		efm3_state - params + 4
	.equ S_INSN,		efm3_state - params + 8
	.equ S_RT,		efm3_state - params + 12
	.equ S_RT2,		efm3_state - params + 16
	.equ S_BP,		efm3_state - params + 20
	.equ S_IF,		efm3_state - params + 24
	.equ S_OBJSEL,		efm3_state - params + 28
	.equ S_PDROP,		efm3_state - params + 32
	.equ S_PSKIP,		efm3_state - params + 36
	.equ S_REAL,		efm3_state - params + 40
	.equ S_OVR,		efm3_state - params + 44
	.equ S_POVR,		efm3_state - params + 48
	.equ S_LDST,		efm3_state - params + 52
	.equ S_INDQ,		efm3_state - params + 56
	.equ S_WTAG,		efm3_state - params + 60
	.equ S_WNEW,		efm3_state - params + 64
	.equ S_WNEWF,		efm3_state - params + 68
	.equ S_WFS,		efm3_state - params + 72
	.equ S_WSUM,		efm3_state - params + 76
	.equ S_CFLEN,		efm3_state - params + 80
	.equ S_CMPDU,		efm3_state - params + 84
	.equ S_CFC,		efm3_state - params + 88
	.equ S_CAEND,		efm3_state - params + 92
	.equ S_CA4,		efm3_state - params + 96
	.equ S_CPAD,		efm3_state - params + 100
	.equ T_LAST,		efm3_state - params + 104	/* 2 x 32 queues */
	.equ T_BASE,		efm3_state - params + 360	/* the ring's start */
	.equ S_BUF,		efm3_state - params + 616	/* 192-byte frame copy */
	.equ S_BUF_END,		efm3_state - params + 808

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
	.equ R_TXD_LOST,	48	/* descriptors and frame copies not recorded */
	.equ R_RECORDS,		52

	.equ OBJ_ADDR,		0x160	/* d11's object window: select and address */
	.equ OBJ_DATA,		0x164	/* its data port, 0x164-0x167 */
	.equ INDQSEL,		0x0c0	/* b67's B67_MMIO_INDQSEL */
	.equ XMT_PTR,		0x084	/* transmit engine, B43_DMA64_TXINDEX */
	.equ XMT_ADDR,		0x088	/* and B43_DMA64_TXRINGLO */
	.equ AQM_PTR,		0x0a4
	.equ AQM_ADDR,		0x0a8
	.equ D_EOT,		0x10000000	/* B43_DMA64_DCTL0_DTABLEEND */
	.equ D_EOF,		0x40000000	/* B43_DMA64_DCTL0_FRAMEEND */
	.equ D_SOF,		0x80000000	/* B43_DMA64_DCTL0_FRAMESTART */
	.equ GAP,		0xffffffff
	.equ OVR,		0xfffffffe

	.equ TXC_OK,		0	/* TX header and 802.11 header, masked */
	.equ TXC_RAM,		1	/* buffer not in RAM: nothing copied */
	.equ TXC_FLEN,		2	/* frame length does not fit: nothing */
	.equ TXC_FC,		3	/* 802.11 header not understood: TX header only */
	.equ TXC_SPLIT,		4	/* 802.11 header not in this buffer: TX header only */

	.section .start, "ax"
	.global _start
_start:
	.global params, p_ring, p_ring_mask
	.global p_orig_dabt, p_orig_pabt, p_fw_entry, p_watch, p_watch_end
	.global p_skip_sel, p_block, p_ovr, p_ovr_end, p_stack_top, stack_top
	.global p_txd, p_txd_max, p_txd_bytes, p_txd_hdr, p_txd_flen, p_txd_lim
	.global p_ram_lo, p_ram_hi
params:		.word 0x334d4645	/* 'EFM3'; the patcher fills the rest */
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
p_txd:		.word 0
p_txd_max:	.word 0			/* descriptors recorded per TXINDEX store */
p_txd_bytes:	.word 0			/* bytes of a frame copied, at most */
p_txd_hdr:	.word 0			/* where the 802.11 header starts in the buffer */
p_txd_flen:	.word 0			/* where the TX header's frame length is */
p_txd_lim:	.word 0
p_ram_lo:	.word 0			/* buffers and descriptors are read only here */
p_ram_hi:	.word 0
p_stack_top:	.word 0			/* absolute stack_top, filled by patcher */
		.space 20		/* keep stack_top/tramp at r17's offset 0x178 */

	.align 3
	.space 128
stack_top:

/* The stock handlers clobber SP_abt while building their SVC exception frame,
 * and the patched vectors are live before tramp's one-time stack setup. Load
 * our stack pointer directly from its absolute parameter on every entry. This
 * preserves r0-r12 and NZCV and needs no usable Abort stack before the push.
 */
/* Both vector labels are 4-byte aligned, so cpsid is at +0 and the literal
 * load at +2: its Thumb PC base is align(.Lload_sp + 4, 4) = .Lload_sp + 2. */
	.macro abort_entry with_lr=0
	cpsid	if
.Lload_sp\@:
	ldr.w	sp, [pc, #(p_stack_top - .Lload_sp\@ - 2)]
	.if \with_lr
	push	{r0-r12, lr}
	.else
	push	{r0-r12}
	.endif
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
	add	r1, r7, #S_PC		/* all state 0, the tables too */
	add	r2, r7, #S_BUF_END
2:	str	r0, [r1], #4
	cmp	r1, r2
	blo	2b
	mvn	r1, #0			/* no select seen yet: none is skipped */
	str	r1, [r7, #S_OBJSEL]
	str	r1, [r7, #S_INDQ]	/* no queue selected: no DMA recorded */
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
	str	r0, [r1, #R_TXD_LOST]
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
	.balign 4
	.global dabt
	.type dabt, %function
dabt:
	abort_entry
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

/* After r10 polls of a full ring: count a wait, and the longest. Clobbers r0. */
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

/* Write five registers (not r2 or r3) to slot r1 and step r1. */
	.macro	emit w0, w1, w2, w3, w4
	ldr	r3, [r7, #P_RING_MASK]
	and	r2, r1, r3
	add	r2, r2, r2, lsl #2	/* 20-byte records */
	add	r2, r6, r2, lsl #2
	add	r2, r2, #R_RECORDS
	str	\w0, [r2]
	str	\w1, [r2, #4]
	str	\w2, [r2, #8]
	str	\w3, [r2, #12]
	str	\w4, [r2, #16]
	adds	r1, r1, #1
	.endm

	.macro	count reg, base, off	/* [base + off] += 1; clobbers reg */
	ldr	\reg, [\base, #\off]
	adds	\reg, \reg, #1
	str	\reg, [\base, #\off]
	.endm

/* Vector +0x0c. If this is the breakpoint we armed, the access HAS happened.
 * The registers of the interrupted code are on the stack, r0 first, then LR. */
	.balign 4
	.global pabt
	.type pabt, %function
pabt:
	abort_entry 1
	mrc	p15, 0, r0, c5, c0, 1	/* IFSR */
	and	r1, r0, #0xf
	ubfx	r2, r0, #10, #1
	orr	r1, r1, r2, lsl #4
	cmp	r1, #2
	bne	.Lpabt_chain
	ldr	r0, [sp, #13 * 4]
	sub	r0, r0, #4
	ldr	r1, [r7, #S_BP]
	cmp	r0, r1			/* a BKPT, or a step that is not ours */
	bne	.Lpabt_chain

	ldr	r3, [r7, #S_RT]
	bl	regval			/* value: R[Rt], as the access left it */
	mov	r4, r0
	ldr	r3, [r7, #S_RT2]
	bl	regval
	mov	r8, r0

	ldr	r6, [r7, #P_RING]
	str	r4, [r7, #S_REAL]
	movs	r0, #0
	str	r0, [r7, #S_OVR]
	bl	ldst
	str	r0, [r7, #S_LDST]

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
	ldr	r1, [r7, #S_LDST]	/* only a load of one register: a store's */
	cmp	r1, #2			/* register must stay as it is */
	bne	.Lovr_latch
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
	count	r1, r6, R_OVERRIDES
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
	bhi	.Lrecord
	ldr	r0, [r7, #S_OBJSEL]
	ubfx	r0, r0, #16, #8
	movs	r1, #1
	lsls	r1, r1, r0		/* 0 for a select past 31 */
	ldr	r2, [r7, #P_SKIP_SEL]
	tst	r1, r2
	beq	.Lrecord
	count	r0, r7, S_PSKIP
	count	r0, r6, R_SKIPPED
	b	.Lunrec

	/* The access, after a gap if one is pending, and its override */
.Lrecord:
	movs	r0, #1
	ldr	r1, [r7, #S_OVR]
	cmp	r1, #0
	it	ne
	addne	r0, r0, #1
	bl	reserve
	cmp	r0, #0
	bne	.Lwrite
	count	r0, r7, S_PDROP
	count	r0, r6, R_DROPPED
.Lunrec:				/* dropped or skipped: count its override */
	ldr	r0, [r7, #S_OVR]
	cmp	r0, #0
	beq	.Ltxd
	count	r0, r7, S_POVR
	b	.Ltxd

.Lwrite:
	ldr	r0, [r7, #S_PC]
	ldr	r9, [r7, #S_ADDR]
	ldr	r10, [r7, #S_INSN]
	emit	r0, r9, r4, r10, r8
	ldr	r12, [r7, #S_OVR]
	cmp	r12, #0
	beq	2f
	mvn	r0, #1			/* override */
	ldr	r10, [r7, #S_REAL]
	mov	r11, r4
	sub	r12, r12, #1
	emit	r0, r9, r10, r11, r12
2:	dsb
	str	r1, [r6, #R_HEAD]	/* all the records at once */

	/* DMA: the queue select, a ring's address, and a TXINDEX store, which
	 * posts descriptors */
.Ltxd:
	ldr	r0, [r7, #P_TXD]
	tst	r0, #1
	beq	.Lpabt_done
	ldr	r0, [r7, #S_LDST]
	cmp	r0, #1
	bne	.Lpabt_done
	ldr	r0, [r7, #S_ADDR]
	ldr	r1, [r7, #P_WATCH]
	subs	r0, r0, r1
	ldr	r4, [r7, #S_REAL]	/* the value stored */
	cmp	r0, #INDQSEL
	bne	1f
	str	r4, [r7, #S_INDQ]
	b	.Lpabt_done
1:	movs	r2, #0
	cmp	r0, #XMT_PTR
	beq	.Lptr
	cmp	r0, #XMT_ADDR
	beq	.Lbase
	movs	r2, #1
	cmp	r0, #AQM_PTR
	beq	.Lptr
	cmp	r0, #AQM_ADDR
	bne	.Lpabt_done
.Lbase:
	bl	txq
	cmp	r8, #0
	beq	.Lpabt_done
	str	r4, [r8]		/* nothing posted yet */
	str	r4, [r8, #T_BASE - T_LAST]
	b	.Lpabt_done
.Lptr:
	bl	txq
	cmp	r8, #0
	bne	1f
	count	r0, r6, R_TXD_LOST
	b	.Lpabt_done
1:	str	r3, [r7, #S_WTAG]
	uxth	r0, r4
	str	r0, [r7, #S_WNEW]
	ldr	r1, [r8, #T_BASE - T_LAST]
	lsrs	r2, r1, #16		/* the new TXINDEX's full address, from the ring's */
	orr	r2, r0, r2, lsl #16
	cmp	r2, r1
	it	lo
	addlo	r2, r2, #0x10000
	str	r2, [r7, #S_WNEWF]
	ldr	r4, [r8]		/* r4: the descriptor, r5: how many */
	movs	r5, #0
	str	r5, [r7, #S_WFS]
.Lwalk:
	uxth	r0, r4
	ldr	r1, [r7, #S_WNEW]
	cmp	r0, r1
	beq	.Lwalk_end
	ldr	r1, [r7, #P_TXD_MAX]
	cmp	r5, r1
	bhs	.Lwalk_lost
	tst	r4, #15
	bne	.Lwalk_lost
	ldr	r0, [r7, #P_RAM_LO]
	cmp	r4, r0
	blo	.Lwalk_lost
	ldr	r0, [r7, #P_RAM_HI]
	subs	r0, r0, #16
	cmp	r4, r0
	bhi	.Lwalk_lost
	movs	r0, #1
	bl	reserve
	cmp	r0, #0
	bne	2f
	count	r0, r6, R_TXD_LOST
	b	3f
2:	ldr	r0, [r7, #S_WTAG]
	uxth	r9, r4
	orr	r0, r0, r9
	ldr	r9, [r4]
	ldr	r10, [r4, #4]
	ldr	r11, [r4, #8]
	ldr	r12, [r4, #12]
	emit	r0, r9, r10, r11, r12
	dsb
	str	r1, [r6, #R_HEAD]
3:	ldr	r0, [r7, #S_WTAG]	/* a frame's copy: transmit engine only */
	tst	r0, #0x00800000
	bne	4f
	ldr	r0, [r7, #P_TXD]
	tst	r0, #2
	beq	4f
	ldr	r9, [r4]
	tst	r9, #D_SOF
	beq	5f
	str	r4, [r7, #S_WFS]
	movs	r0, #0
	str	r0, [r7, #S_WSUM]
5:	ldr	r0, [r7, #S_WFS]
	cmp	r0, #0
	beq	4f
	ldr	r10, [r4, #4]
	ubfx	r10, r10, #0, #15	/* b67's B67_DMA64_DCTL1_BYTECNT */
	ldr	r0, [r7, #S_WSUM]
	add	r0, r0, r10
	str	r0, [r7, #S_WSUM]
	tst	r9, #D_EOF
	beq	4f
	bl	txcopy
	movs	r0, #0
	str	r0, [r7, #S_WFS]
4:	adds	r5, r5, #1
	ldr	r0, [r4]
	tst	r0, #D_EOT
	ite	ne
	ldrne	r4, [r8, #T_BASE - T_LAST]
	addeq	r4, r4, #16
	b	.Lwalk
.Lwalk_lost:
	count	r0, r6, R_TXD_LOST
.Lwalk_end:
	ldr	r0, [r7, #S_WNEWF]
	str	r0, [r8]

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
	pop	{r0-r12, lr}
	subs	pc, lr, #4		/* run the instruction we broke on */

.Lpabt_chain:
	mrs	r0, spsr
	tst	r0, #0x40
	bne	1f
	cpsie	f
1:	pop	{r0-r12, lr}
	ldr.w	pc, p_orig_pabt

	.balign 8
efm3_state:
	.space S_BUF_END - S_PC	/* S_* and T_*: state, set by tramp */

/* r3: a register number -> r0: its value in the interrupted code; SP and LR
 * from that code's mode. Clobbers r1, r2. Called from pabt's body only: the
 * stacked registers are at sp. */
regval:
	cmp	r3, #12
	bhi	1f
	ldr	r0, [sp, r3, lsl #2]
	bx	lr
1:	movs	r0, #0
	cmp	r3, #14
	bhi	9f			/* PC */
	mrs	r1, spsr
	and	r1, r1, #0x1f
	cmp	r1, #0x10		/* User: System's registers */
	it	eq
	moveq	r1, #0x1f
	cmp	r1, #0x1f
	beq	2f
	cmp	r1, #0x11		/* FIQ, IRQ, Supervisor */
	blo	9f
	cmp	r1, #0x13
	bls	2f
	cmp	r1, #0x1b		/* Undefined; not Abort, Monitor or Hyp */
	bne	9f
2:	mrs	r2, cpsr
	bic	r0, r2, #0x1f
	orr	r0, r0, r1
	msr	cpsr_c, r0
	isb
	cmp	r3, #13
	ite	eq
	moveq	r0, sp
	movne	r0, lr
	msr	cpsr_c, r2
	isb
9:	bx	lr

/* -> r0: 1 a store of one register, 2 a load of one, 0 anything else
 * (LDRD, STRD, LDM, STM). Clobbers r1, r2. */
ldst:
	ldr	r1, [r7, #S_PC]
	ldr	r2, [r7, #S_INSN]
	tst	r1, #1
	beq	.Lls_arm
	uxth	r1, r2
	cmp	r1, #0xe800
	bhs	.Lls_t32
	lsrs	r2, r1, #11		/* STR/LDR, STRB/LDRB, STRH/LDRH immediate */
	sub	r0, r2, #0x0c		/* and SP-relative: 0x6000-0x9fff, L bit 11 */
	cmp	r0, #7
	bhi	1f
	and	r0, r2, #1
	adds	r0, r0, #1
	bx	lr
1:	cmp	r2, #0x09		/* LDR literal */
	beq	.Lls_load
	lsrs	r2, r1, #12
	cmp	r2, #5
	bne	.Lls_none
	ubfx	r2, r1, #9, #3		/* STR STRH STRB LDRSB LDR LDRH LDRB LDRSH */
	cmp	r2, #3
	bhs	.Lls_load
	b	.Lls_store
.Lls_t32:
	lsrs	r2, r1, #9
	cmp	r2, #0x7c		/* 1111 100x: load/store single */
	bne	.Lls_none
	tst	r1, #0x10		/* L */
	bne	.Lls_load
	b	.Lls_store
.Lls_arm:
	and	r1, r2, #0x0c000000
	cmp	r1, #0x04000000		/* LDR, LDRB, STR, STRB */
	bne	2f
	tst	r2, #0x02000000
	beq	3f
	tst	r2, #0x10		/* bits 25 and 4: a media instruction */
	bne	.Lls_none
3:	tst	r2, #0x00100000
	bne	.Lls_load
	b	.Lls_store
2:	movw	r1, #0x0090
	movt	r1, #0x0e00
	ands	r1, r2, r1
	cmp	r1, #0x90		/* extra load/store ... */
	bne	.Lls_none
	tst	r2, #0x60		/* ... not a multiply or SWP */
	beq	.Lls_none
	tst	r2, #0x00100000
	bne	.Lls_load		/* LDRH, LDRSB, LDRSH */
	ubfx	r1, r2, #5, #2
	cmp	r1, #1			/* STRH; LDRD and STRD are two */
	beq	.Lls_store
.Lls_none:
	movs	r0, #0
	bx	lr
.Lls_store:
	movs	r0, #1
	bx	lr
.Lls_load:
	movs	r0, #2
	bx	lr

/* r0: records needed, not counting a gap -> r0: 1 with room, r1 the head,
 * after the gap if one was pending; 0 if the ring stayed full. Clobbers
 * r2, r3, r9-r12. */
reserve:
	mov	r12, r0
	ldr	r0, [r7, #S_PDROP]
	ldr	r1, [r7, #S_PSKIP]
	orrs	r0, r0, r1
	it	ne
	addne	r12, r12, #1
	ldr	r3, [r7, #P_RING_MASK]
	adds	r3, r3, #1		/* capacity */
	ldr	r9, [r7, #P_BLOCK]
	mov	r10, #0			/* polls */
1:	ldr	r1, [r6, #R_HEAD]
	ldr	r2, [r6, #R_TAIL]
	subs	r2, r1, r2
	subs	r2, r3, r2		/* free slots */
	cmp	r2, r12
	bge	2f
	cmp	r10, r9
	bhs	3f
	add	r10, r10, #1
	b	1b
3:	waited
	movs	r0, #0
	bx	lr
2:	waited
	ldr	r0, [r7, #S_PDROP]
	ldr	r2, [r7, #S_PSKIP]
	orrs	r0, r0, r2
	beq	4f
	mvn	r0, #0			/* GAP */
	ldr	r9, [r7, #S_PDROP]
	ldr	r10, [r7, #S_PSKIP]
	ldr	r11, [r7, #S_OBJSEL]
	ldr	r12, [r7, #S_POVR]
	emit	r0, r9, r10, r11, r12
	movs	r0, #0
	str	r0, [r7, #S_PDROP]
	str	r0, [r7, #S_PSKIP]
	str	r0, [r7, #S_POVR]
4:	movs	r0, #1
	bx	lr

/* r2: 0 transmit, 1 AQM -> r8: its T_LAST entry for the queue selected, 0
 * if none or past 31; r3: the tag of its descriptor records. Clobbers r0, r1. */
txq:
	ldr	r0, [r7, #S_INDQ]
	cmp	r0, #32
	bhs	1f
	orr	r1, r0, r2, lsl #5
	add	r8, r7, #T_LAST
	add	r8, r8, r1, lsl #2
	lsls	r3, r0, #16
	orr	r3, r3, r2, lsl #23
	orr	r3, r3, #0xfe000000
	bx	lr
1:	movs	r8, #0
	bx	lr

/* r2: frame control -> r0: the 802.11 header's length, 0 if not understood;
 * the addresses are at 4 up to r1, and 6 bytes at r3 if r3 is not 0.
 * Clobbers r12. 802.11-2020 9.3. */
hdrlen:
	movs	r3, #0
	and	r12, r2, #3		/* protocol version */
	cmp	r12, #0
	bne	9f
	ubfx	r12, r2, #2, #2		/* type */
	cmp	r12, #1
	beq	.Lh_ctl
	movs	r0, #24			/* management and data: A1 A2 A3 */
	movs	r1, #22
	cmp	r12, #0
	bne	1f
	tst	r2, #0x8000		/* management +HTC */
	it	ne
	addne	r0, r0, #4
	bx	lr
1:	cmp	r12, #2
	bne	9f			/* extension */
	and	r12, r2, #0x300
	cmp	r12, #0x300		/* to and from DS: A4 */
	itt	eq
	moveq	r3, #24
	addeq	r0, r0, #6
	tst	r2, #0x80		/* QoS data: QoS control ... */
	beq	2f
	adds	r0, r0, #2
	tst	r2, #0x8000		/* ... and +HTC */
	it	ne
	addne	r0, r0, #4
2:	bx	lr
.Lh_ctl:
	ubfx	r12, r2, #4, #4		/* subtype */
	cmp	r12, #7			/* control wrapper */
	beq	9f
	movs	r0, #10			/* CTS, ACK: RA */
	movs	r1, #10
	cmp	r12, #12
	beq	2b
	cmp	r12, #13
	beq	2b
	movs	r0, #16			/* the others: RA TA ... */
	movs	r1, #16
	cmp	r12, #8			/* ... BAR: control and SSC */
	it	eq
	moveq	r0, #20
	bx	lr
9:	movs	r0, #0
	bx	lr

/* The copy of the frame whose first descriptor is S_WFS and whose bytes
 * S_WSUM counts: records TXC_* and the bytes, masked. Keeps r4, r5, r8. */
txcopy:
	push	{r4, r5, r8, lr}
	ldr	r4, [r7, #S_WFS]
	ldr	r9, [r4, #4]
	ubfx	r9, r9, #0, #15		/* bytes in this buffer */
	ldr	r10, [r4, #8]
	ldr	r11, [r4, #12]
	movs	r0, #0
	str	r0, [r7, #S_CFLEN]
	str	r0, [r7, #S_CFC]
	str	r0, [r7, #S_CPAD]
	mov	r8, r0			/* bytes copied */
	ldr	r0, [r7, #S_WSUM]
	ldr	r1, [r7, #P_TXD_HDR]
	subs	r0, r0, r1
	str	r0, [r7, #S_CMPDU]

	movs	r5, #TXC_RAM		/* the buffer, in RAM, below 4 GiB */
	cmp	r11, #0
	bne	.Lc_report
	ldr	r0, [r7, #P_RAM_LO]
	cmp	r10, r0
	blo	.Lc_report
	ldr	r0, [r7, #P_RAM_HI]
	cmp	r10, r0
	bhs	.Lc_report
	subs	r0, r0, r10
	ldr	r1, [r7, #P_TXD_LIM]
	cmp	r0, r1
	blo	.Lc_report

	movs	r5, #TXC_FLEN		/* frame length = bytes past the header + FCS */
	ldr	r0, [r7, #S_CMPDU]	/* (+ 4, 8, 12, 16 of an ICV or MIC) */
	cmp	r0, #0
	blt	.Lc_report
	ldr	r1, [r7, #P_TXD_FLEN]
	ldrb	r2, [r10, r1]
	adds	r1, r1, #1
	ldrb	r3, [r10, r1]
	orr	r2, r2, r3, lsl #8
	str	r2, [r7, #S_CFLEN]
	adds	r0, r0, #4
	subs	r2, r2, r0
	cmp	r2, #16
	bhi	.Lc_report
	tst	r2, #3
	bne	.Lc_report

	ldr	r8, [r7, #P_TXD_HDR]	/* the TX header at least */
	cmp	r8, r9
	it	hi
	movhi	r8, r9
	movs	r5, #TXC_SPLIT
	ldr	r0, [r7, #P_TXD_HDR]
	adds	r1, r0, #2
	cmp	r1, r9
	bhi	.Lc_copy
	ldrb	r2, [r10, r0]
	adds	r0, r0, #1
	ldrb	r3, [r10, r0]
	orr	r2, r2, r3, lsl #8	/* frame control */
	bl	hdrlen
	cmp	r0, #0
	bne	1f
	movs	r5, #TXC_FC
	b	.Lc_copy
1:	ldr	r12, [r7, #P_TXD_HDR]
	add	r12, r12, r0
	cmp	r12, r9
	bhi	.Lc_copy
	movs	r5, #TXC_OK
	mov	r8, r12
	orr	r0, r2, r0, lsl #16
	str	r0, [r7, #S_CFC]
	str	r1, [r7, #S_CAEND]
	str	r3, [r7, #S_CA4]

.Lc_copy:
	ldr	r0, [r7, #P_TXD_BYTES]
	cmp	r8, r0
	it	hi
	movhi	r8, r0
	add	r11, r7, #S_BUF
	movs	r0, #0
1:	cmp	r0, r8
	bhs	2f
	ldrb	r1, [r10, r0]
	strb	r1, [r11, r0]
	adds	r0, r0, #1
	b	1b
2:	movs	r1, #0			/* zero to the end of the last record */
3:	tst	r0, #15
	beq	4f
	strb	r1, [r11, r0]
	adds	r0, r0, #1
	b	3b
4:	str	r0, [r7, #S_CPAD]
	cmp	r5, #TXC_OK
	bne	.Lc_report
	ldr	r0, [r7, #P_TXD_HDR]	/* the addresses to 0 */
	add	r11, r11, r0
	ldr	r2, [r7, #S_CAEND]
	movs	r0, #4
5:	cmp	r0, r2
	bhs	6f
	strb	r1, [r11, r0]
	adds	r0, r0, #1
	b	5b
6:	ldr	r0, [r7, #S_CA4]
	cmp	r0, #0
	beq	.Lc_report
	adds	r2, r0, #6
7:	strb	r1, [r11, r0]
	adds	r0, r0, #1
	cmp	r0, r2
	blo	7b

.Lc_report:
	ldr	r0, [r7, #S_CPAD]
	lsrs	r0, r0, #4
	adds	r0, r0, #1
	bl	reserve
	cmp	r0, #0
	bne	1f
	count	r0, r6, R_TXD_LOST
	pop	{r4, r5, r8, pc}
1:	orr	r0, r8, r5, lsl #16
	orr	r0, r0, #0xfc000000
	ldr	r9, [r7, #S_CFLEN]
	ldr	r10, [r7, #S_CMPDU]
	ldr	r11, [r7, #S_CFC]
	ldr	r12, [r7, #S_WFS]
	emit	r0, r9, r10, r11, r12
	movs	r4, #0
	ldr	r5, [r7, #S_CPAD]
2:	cmp	r4, r5
	bhs	3f
	add	r12, r7, #S_BUF
	add	r12, r12, r4
	ldr	r9, [r12]
	ldr	r10, [r12, #4]
	ldr	r11, [r12, #8]
	ldr	r12, [r12, #12]
	orr	r0, r4, #0xfd000000
	emit	r0, r9, r10, r11, r12
	adds	r4, r4, #16
	b	2b
3:	dsb
	str	r1, [r6, #R_HEAD]
	pop	{r4, r5, r8, pc}
