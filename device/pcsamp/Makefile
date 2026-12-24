# Out of tree, against the kernel of the device:
#
#   make KDIR=/path/to/kernel ARCH=arm CROSS_COMPILE=arm-linux-gnueabi-

obj-m := pcsamp.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PYTHON ?= python3

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

check:
	$(PYTHON) tools/test_pcprof.py

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all check clean
