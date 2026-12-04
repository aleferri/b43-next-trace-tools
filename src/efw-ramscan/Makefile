include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=efw-ramscan
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0

include $(INCLUDE_DIR)/package.mk

define KernelPackage/efw-ramscan
  SUBMENU:=Other modules
  TITLE:=Find unused dongle RAM on a Broadcom PCIe chip
  DEPENDS:=@PCI_SUPPORT @TARGET_bcm53xx
  FILES:=$(PKG_BUILD_DIR)/efw_ramscan.ko
endef

define KernelPackage/efw-ramscan/description
 Checksums the dongle's RAM through BAR2 twice while the firmware runs and
 reports which pages changed, which are constant and which are still zero.
 Read-only, and meant to run with brcmfmac loaded. See README.
endef

define Build/Prepare
	$(call Build/Prepare/Default)
	$(CP) $(CURDIR)/../efw-common/. $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

$(eval $(call KernelPackage,efw-ramscan))
