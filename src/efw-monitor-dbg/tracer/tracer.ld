/* The blob is position-independent: every reference is PC-relative and the
   absolute addresses it needs live in the parameter block. Link at 0. */
ENTRY(tramp)
SECTIONS { . = 0; .start : { *(.start) } /DISCARD/ : { *(.ARM.*) *(.comment) } }
