# Out of tree, against the kernel of the device:
#
#   make KDIR=/path/to/kernel ARCH=arm CROSS_COMPILE=arm-linux-gnueabi-

obj-m := lastmmio.o

KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all clean
