# Out of OpenWrt, against a configured kernel tree:
#   make KDIR=/path/to/kernel ARCH=arm64 CROSS_COMPILE=aarch64-linux-android-
KDIR ?= /lib/modules/$(shell uname -r)/build

modules clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) $@
