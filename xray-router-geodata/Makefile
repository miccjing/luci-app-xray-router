# SPDX-License-Identifier: GPL-3.0-only
#
# Copyright (C) 2021-2022 ImmortalWrt.org

include $(TOPDIR)/rules.mk

PKG_NAME:=xray-router-geodata
PKG_VERSION:=2026.11.26
PKG_RELEASE:=1
PKG_LICENSE:=CC-BY-SA-4.0 AND MIT

include $(INCLUDE_DIR)/package.mk

GEOIP_VER:=202611260018
GEOIP_FILE:=xray-router-geoip.dat.$(GEOIP_VER)
define Download/geoip
  URL:=https://github.com/Loyalsoldier/geoip/releases/download/$(GEOIP_VER)/
  URL_FILE:=geoip.dat
  FILE:=$(GEOIP_FILE)
  HASH:=9dc8e7de8db8300ce27b606f4a30632265713d2f33bcc568c0d2c44c825c8687
endef

GEOSITE_VER:=202611262204
GEOSITE_FILE:=xray-router-geosite.dat.$(GEOSITE_VER)
define Download/geosite
  URL:=https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/$(GEOSITE_VER)/
  URL_FILE:=geosite.dat
  FILE:=$(GEOSITE_FILE)
  HASH:=3f0a3587c23ad94855c839bf5429ffbd7aba752d14757f2ebc340cb262395624
endef

$(eval $(call Download,geoip))
$(eval $(call Download,geosite))

define Package/xray-router-geodata
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=IP Addresses and Names
  TITLE:=GeoIP and GeoSite databases for Xray Router
  PKGARCH:=all
endef

define Build/Compile
endef

define Package/xray-router-geodata/install
	$(INSTALL_DIR) $(1)/usr/share/xray-router/geodata
	$(INSTALL_DATA) $(DL_DIR)/$(GEOIP_FILE) $(1)/usr/share/xray-router/geodata/geoip.dat
	$(INSTALL_DATA) $(DL_DIR)/$(GEOSITE_FILE) $(1)/usr/share/xray-router/geodata/geosite.dat
endef

$(eval $(call BuildPackage,xray-router-geodata))
