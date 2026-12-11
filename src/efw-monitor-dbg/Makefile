include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=efw-monitor-dbg
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0

include $(INCLUDE_DIR)/package.mk

define KernelPackage/efw-monitor-dbg
  SUBMENU:=Other modules
  TITLE:=Drain the MMIO trace from a patched Broadcom firmware
  DEPENDS:=@PCI_SUPPORT @TARGET_bcm53xx
  FILES:=$(PKG_BUILD_DIR)/efw_monitor_dbg.ko
endef

define KernelPackage/efw-monitor-dbg/description
 Drains, through BAR2, the ring buffer that a firmware patched with
 tools/patch_fw.py fills with one record per d11 register access, and serves
 it as text on debugfs. Runs with brcmfmac or dhd loaded. See README.
endef

define Build/Prepare
	$(call Build/Prepare/Default)
	$(CP) $(CURDIR)/../efw-common/. $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

$(eval $(call KernelPackage,efw-monitor-dbg))
