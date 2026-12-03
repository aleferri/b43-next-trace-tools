/* Link the probe at 0; it is position-independent, so the load base is free.
   Keep .start first so _start/vectors are at offset 0 (the reset entry). */
ENTRY(_start)
SECTIONS { . = 0; .start : { *(.start) } /DISCARD/ : { *(.ARM.*) *(.comment) } }
