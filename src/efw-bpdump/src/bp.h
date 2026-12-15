/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The chip as efw-bpdump reaches it: its PCI configuration space, BAR0, and
 * the backplane through BAR0's first 4 KiB, a window that configuration
 * register 0x80 points.
 */
#ifndef BP_H
#define BP_H

#include <stdint.h>

#define BP_BAR0_SIZE	0x8000u
#define BP_WIN_SIZE	0x1000u

#define BP_EWIN		-1	/* the window does not move there */
#define BP_EBUS		-2	/* the chip answered the read with an error */

/* Open the PCI function BDF (0000:01:00.0); 0, or -1 with a message. */
int bp_open(const char *bdf);
/* Point the window back where it was and let go of the function. */
void bp_close(void);

/* The configuration space as sysfs gives it: up to max bytes, or -1. */
int bp_cfg(uint8_t *buf, int max);
/* sysfs' resource file, the BARs' ranges, one per line. */
int bp_resources(char *buf, int max);

/* A backplane word: 0, BP_EWIN or BP_EBUS. */
int bp_rd(uint32_t addr, uint32_t *val);
int bp_wr(uint32_t addr, uint32_t val);
/* A BAR0 word at off, wherever the window points: 0 or BP_EBUS. */
int bp_bar0(uint32_t off, uint32_t *val);

#endif
