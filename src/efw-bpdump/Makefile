include $(TOPDIR)/rules.mk

PKG_NAME:=efw-bpdump
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0

include $(INCLUDE_DIR)/package.mk

define Package/efw-bpdump
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=Dump the backplane of a Broadcom PCIe chip
  DEPENDS:=@PCI_SUPPORT
endef

define Package/efw-bpdump/description
 Reads a Broadcom PCIe chip's backplane through the BAR0 window from
 userspace: the EROM, the cores' registers and agents, the PMU's tables, the
 ROM. Writes only the window and the PMU's table selectors, and puts them
 back. Refuses to run while a driver is bound. See README.
endef

define Build/Prepare
	$(call Build/Prepare/Default)
	$(CP) $(CURDIR)/src/. $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/../efw-common/erom_walk.c $(CURDIR)/../efw-common/erom_walk.h $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -Wall \
		-include $(PKG_BUILD_DIR)/uapi_compat.h -o $(PKG_BUILD_DIR)/efw-bpdump \
		$(PKG_BUILD_DIR)/efw_bpdump.c $(PKG_BUILD_DIR)/bp_sysfs.c \
		$(PKG_BUILD_DIR)/erom_walk.c
endef

define Package/efw-bpdump/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/efw-bpdump $(1)/usr/sbin/
endef

$(eval $(call BuildPackage,efw-bpdump))
