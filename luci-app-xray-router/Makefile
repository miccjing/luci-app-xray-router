# SPDX-License-Identifier: Apache-2.0
include $(TOPDIR)/rules.mk

PKG_VERSION:=2026.12.1
PKG_RELEASE:=24
PKG_LICENSE:=Apache-2.0

LUCI_TITLE:=LuCI support for Xray Router
LUCI_DEPENDS:=+luci-base +jsonfilter +xray-router +flock +coreutils-timeout
LUCI_PKGARCH:=all

define Build/Prepare/luci-app-xray-router
	chmod 0755 $(PKG_BUILD_DIR)/root/usr/libexec/rpcd/luci.xray-router
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot scanner
