# Out of tree, against the kernel the vendor modules run on, with its
# Module.symvers:
#
#   make KDIR=/path/to/kernel ARCH=arm CROSS_COMPILE=arm-linux-gnueabi- -j
#
# tools/ holds the patcher, the decoder and the host checks:
#   make -C tools check [MODULE=wl.ko]

obj-m := wlmmio.o

KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

check:
	$(MAKE) -C tools check

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	$(MAKE) -C tools clean

.PHONY: all check clean
