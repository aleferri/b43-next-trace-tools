/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Decode of the A32 loads/stores wlmmio_patch.py hands to wlmmio_emulate():
 * LDR, STR, LDRB, STRB, LDRH, STRH; offset, pre-indexed ([Rn, off]!) or
 * post-indexed ([Rn], off) addressing; immediate or (shifted) register
 * offset; base not sp/pc (and not Rt/Rm when written back).
 *
 * Pure functions on u32: wlmmio.c uses them in the kernel, test_insn.c
 * natively against the site table.
 */
#ifndef WLMMIO_INSN_H
#define WLMMIO_INSN_H

#define WLMMIO_PSR_N	(1u << 31)
#define WLMMIO_PSR_Z	(1u << 30)
#define WLMMIO_PSR_C	(1u << 29)
#define WLMMIO_PSR_V	(1u << 28)

struct wlmmio_access {
	u32 va;
	u32 new_base;	/* value Rn takes when wb */
	u8 width;	/* 1, 2, 4 */
	u8 load;
	u8 rt;
	u8 rn;
	u8 wb;		/* base register written back */
};

static inline bool wlmmio_cond_pass(u32 cond, u32 psr)
{
	bool n = psr & WLMMIO_PSR_N, z = psr & WLMMIO_PSR_Z;
	bool c = psr & WLMMIO_PSR_C, v = psr & WLMMIO_PSR_V;
	bool r;

	switch (cond >> 1) {
	case 0: r = z; break;			/* EQ/NE */
	case 1: r = c; break;			/* CS/CC */
	case 2: r = n; break;			/* MI/PL */
	case 3: r = v; break;			/* VS/VC */
	case 4: r = c && !z; break;		/* HI/LS */
	case 5: r = n == v; break;		/* GE/LT */
	case 6: r = !z && n == v; break;	/* GT/LE */
	default: return true;			/* AL */
	}
	return (cond & 1) ? !r : r;
}

static inline u32 wlmmio_shift(u32 v, u32 type, u32 imm, u32 psr)
{
	switch (type) {
	case 0:					/* LSL */
		return v << imm;
	case 1:					/* LSR, #0 means #32 */
		return imm ? v >> imm : 0;
	case 2:					/* ASR, #0 means #32 */
		return (u32)((s32)v >> (imm ? imm : 31));
	default:				/* ROR, #0 means RRX */
		if (imm)
			return (v >> imm) | (v << (32 - imm));
		return (v >> 1) | ((psr & WLMMIO_PSR_C) ? (1u << 31) : 0);
	}
}

/* @regs: r0..r14 by number (sp and pc never appear: wlmmio_patch.py refuses them) */
static inline void wlmmio_decode(u32 insn, const u32 *regs, u32 psr,
				 struct wlmmio_access *a)
{
	u32 rn = (insn >> 16) & 0xf, rm = insn & 0xf, off, moved;
	bool pre = insn & (1u << 24), wback = insn & (1u << 21);

	a->rt = (insn >> 12) & 0xf;
	a->rn = rn;
	a->load = !!(insn & (1u << 20));
	if ((insn & 0x0c000000) == 0x04000000) {
		a->width = (insn & (1u << 22)) ? 1 : 4;
		off = (insn & (1u << 25)) ?
			wlmmio_shift(regs[rm], (insn >> 5) & 3, (insn >> 7) & 0x1f, psr) :
			insn & 0xfff;
	} else {
		a->width = 2;
		off = (insn & (1u << 22)) ? ((insn >> 4) & 0xf0) | (insn & 0xf) : regs[rm];
	}
	moved = regs[rn] + ((insn & (1u << 23)) ? off : -off);
	a->va = pre ? moved : regs[rn];
	a->wb = !pre || wback;
	a->new_base = moved;
}

#endif /* WLMMIO_INSN_H */
