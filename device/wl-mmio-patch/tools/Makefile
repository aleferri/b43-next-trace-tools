# Host checks of the emulator's decode.
#
#   make check                   the decoders on a made up capture, and the
#                                condition codes, against the ARM ARM table
#   make check MODULE=wl.ko      also, on every patchable site of a module:
#                                mmioscan.py's decode against capstone, and
#                                wlmmio_insn.h against capstone's addresses
#
# The checks of a module need capstone and pyelftools.

CFLAGS ?= -O2 -Wall -Wextra
CFLAGS += -I..
PYTHON ?= python3

check: test_cond test_insn
	$(PYTHON) test_ops.py
	./test_cond
ifneq ($(MODULE),)
	$(PYTHON) check_decode.py $(MODULE)
	$(PYTHON) test_insn.py $(MODULE) | ./test_insn
endif

test_cond test_insn: %: %.c ../wlmmio_insn.h
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f test_cond test_insn

.PHONY: check clean
