/* SPDX-License-Identifier: GPL-2.0 */
/*
 * lastmmio: the last register accesses of a driver, kept in memory that
 * outlives the reset after a hang. The driver is built with this header in
 * front of each of its sources (KCFLAGS=-include...), none of them changes.
 */
#ifndef LASTMMIO_H
#define LASTMMIO_H
#ifndef __ASSEMBLY__

#include <linux/io.h>
#include <linux/types.h>

/* The value of a read until it ends */
#define LASTMMIO_PENDING	0xffffdeadU

void __iomem *lastmmio_note(const volatile void __iomem *io, u32 val,
			    bool write);
void lastmmio_done(void __iomem *entry, const volatile void __iomem *io,
		   u32 val);

#ifndef LASTMMIO_MODULE

/*
 * The functions are defined while readl() and the others are still the
 * kernel's, and take their names afterwards.
 */
#define LASTMMIO_READ(name, type)					\
static __always_inline type lastmmio_##name(const volatile void __iomem *io) \
{									\
	void __iomem *entry = lastmmio_note(io, LASTMMIO_PENDING, false); \
	type val = name((void __iomem *)io);				\
									\
	lastmmio_done(entry, io, val);					\
	return val;							\
}

#define LASTMMIO_WRITE(name, type)					\
static __always_inline void lastmmio_##name(type val,			\
					    volatile void __iomem *io)	\
{									\
	lastmmio_note(io, val, true);					\
	name(val, (void __iomem *)io);					\
}

LASTMMIO_READ(readb, u8)
LASTMMIO_READ(readw, u16)
LASTMMIO_READ(readl, u32)
LASTMMIO_WRITE(writeb, u8)
LASTMMIO_WRITE(writew, u16)
LASTMMIO_WRITE(writel, u32)
LASTMMIO_READ(ioread8, u8)
LASTMMIO_READ(ioread16, u16)
LASTMMIO_READ(ioread32, u32)
LASTMMIO_WRITE(iowrite8, u8)
LASTMMIO_WRITE(iowrite16, u16)
LASTMMIO_WRITE(iowrite32, u32)

#undef readb
#undef readw
#undef readl
#undef writeb
#undef writew
#undef writel
#undef ioread8
#undef ioread16
#undef ioread32
#undef iowrite8
#undef iowrite16
#undef iowrite32
#define readb(io)		lastmmio_readb(io)
#define readw(io)		lastmmio_readw(io)
#define readl(io)		lastmmio_readl(io)
#define writeb(val, io)		lastmmio_writeb(val, io)
#define writew(val, io)		lastmmio_writew(val, io)
#define writel(val, io)		lastmmio_writel(val, io)
#define ioread8(io)		lastmmio_ioread8(io)
#define ioread16(io)		lastmmio_ioread16(io)
#define ioread32(io)		lastmmio_ioread32(io)
#define iowrite8(val, io)	lastmmio_iowrite8(val, io)
#define iowrite16(val, io)	lastmmio_iowrite16(val, io)
#define iowrite32(val, io)	lastmmio_iowrite32(val, io)

#endif /* LASTMMIO_MODULE */
#endif /* __ASSEMBLY__ */
#endif /* LASTMMIO_H */
