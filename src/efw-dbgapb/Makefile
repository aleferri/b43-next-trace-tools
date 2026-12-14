include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=efw-dbgapb
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0

include $(INCLUDE_DIR)/package.mk

define KernelPackage/efw-dbgapb
  SUBMENU:=Other modules
  TITLE:=Host-side Broadcom CA7 debug read over axi2apb
  DEPENDS:=@PCI_SUPPORT @(TARGET_bcm53xx||TARGET_bcm4908)
  FILES:=$(PKG_BUILD_DIR)/efw_dbgapb.ko
endef

define KernelPackage/efw-dbgapb/description
 Reads the ARM Cortex-A7's debug registers from the host, through the chip's
 axi2apb bridge, by walking the CoreSight ROM table. It follows only addresses
 the chip declares and only reads, unless bringup=1 is given to bring the A7
 and the bridge out of reset. Refuses to run while a driver is bound. The
 host-side counterpart of efw-dbgcap. See README.
endef

define Build/Prepare
	$(call Build/Prepare/Default)
	$(CP) $(CURDIR)/../efw-common/. $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

$(eval $(call KernelPackage,efw-dbgapb))
