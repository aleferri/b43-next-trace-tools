include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=efw-dbgcap
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0

include $(INCLUDE_DIR)/package.mk

define KernelPackage/efw-dbgcap
  SUBMENU:=Other modules
  TITLE:=Broadcom CA7 debug-capability probe loader
  DEPENDS:=@PCI_SUPPORT @(TARGET_bcm53xx||TARGET_bcm4908)
  FILES:=$(PKG_BUILD_DIR)/efw_dbgcap.ko
endef

define KernelPackage/efw-dbgcap/description
 Loads a small probe into the code RAM of a Broadcom PCIe chip's ARM Cortex-A7, runs it
 and reports the core's debug capability registers (DBGDIDR, DBGDRAR, ...).
 Writes to the chip and takes over the A7: never autoloaded, refuses to run
 while a driver is bound. See README.
endef

define Build/Prepare
	$(call Build/Prepare/Default)
	$(CP) $(CURDIR)/../efw-common/. $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

$(eval $(call KernelPackage,efw-dbgcap))
