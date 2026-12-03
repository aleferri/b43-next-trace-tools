#!/usr/bin/env python3
# Rebuild src/probe_blob.h from probe.bin. From this directory, with any ARM
# binutils (e.g. the SDK's staging_dir/toolchain-*/bin/arm-openwrt-linux-*):
#   $CROSS-as -mcpu=cortex-a7 -mthumb probe.S -o probe.o
#   $CROSS-ld -T probe.ld probe.o -o probe.elf
#   $CROSS-objcopy -O binary probe.elf probe.bin
#   python3 gen_blob.py
import os, struct, sys
here=os.path.dirname(os.path.abspath(__file__))
b=open(os.path.join(here,'probe.bin'),'rb').read()
if len(b)%4: sys.exit("probe.bin not word-aligned")
w=struct.unpack('<%dI'%(len(b)//4), b)
out=['/* SPDX-License-Identifier: GPL-2.0 */',
 '/* Generated from probe/probe.S by probe/gen_blob.py. Do not edit. */',
 '#ifndef PROBE_BLOB_H','#define PROBE_BLOB_H','#include <linux/types.h>','',
 'static const u32 probe_blob[] = {']
for i in range(0,len(w),4):
    out.append('\t'+', '.join('0x%08x'%x for x in w[i:i+4])+',')
out+=['};','',
 '#define PROBE_RESULT_OFF   0x%x'%(len(b)-112),
 '#define PROBE_R_STATUS     0','#define PROBE_R_MIDR       4',
 '#define PROBE_R_DBGDIDR    8','#define PROBE_R_DBGDRAR    12',
 '#define PROBE_R_DBGDSAR    16','#define PROBE_R_DBGDSCR    20',
 '#define PROBE_R_AUTHSTATUS 24','#define PROBE_R_PROGRESS   28',
 '#define PROBE_R_OSLSR      32','#define PROBE_R_SCTLR      36',
 '#define PROBE_R_CPSR       40','#define PROBE_R_DSCREXT    44',
 '#define PROBE_R_WP_STATUS  48','#define PROBE_R_WP_HITS    52',
 '#define PROBE_R_DFAR       56','#define PROBE_R_DFSR       60',
 '#define PROBE_R_LR_ABT     64','#define PROBE_R_SPSR_ABT   68',
 '#define PROBE_R_CELL_IN    72','#define PROBE_R_CELL_AFTER 76',
 '#define PROBE_R_WP_PC      80','#define PROBE_R_WFAR       84',
 '#define PROBE_R_WFAR_IN    88','#define PROBE_R_EMU_FAIL   92',
 '#define PROBE_R_CELL       96','#define PROBE_R_BP_ADDR    104',
 '#define PROBE_R_BP_VAL     108',
 '#define PROBE_R_END        112',
 '#define PROBE_STATUS_OK    0xDEB0CAFEu','#define PROBE_STATUS_FAULT 0xDEADF401u',
 '#define PROBE_WP_DONE      0xDEB0BEEFu',
 '#define PROBE_CELL_PRIMED  0xAAAAAAAAu','#define PROBE_CELL_STORED  0x55555555u',
 '#define PROBE_SIZE         %d'%len(b),'','#endif']
open(os.path.join(here,'..','src','probe_blob.h'),'w').write('\n'.join(out)+'\n')
print("probe_blob.h: %d words"%len(w))
