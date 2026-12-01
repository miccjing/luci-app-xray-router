# SPDX-License-Identifier: Apache-2.0
include $(TOPDIR)/rules.mk

PKG_VERSION:=2026.12.1
PKG_RELEASE:=5
PKG_LICENSE:=Apache-2.0

LUCI_TITLE:=LuCI support for exray
LUCI_DEPENDS:=+luci-base +rpcd +jsonfilter +exray
LUCI_PKGARCH:=all

define Build/Prepare/luci-app-exray
	chmod 0755 $(PKG_BUILD_DIR)/root/usr/libexec/rpcd/luci.exray
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot scanner
