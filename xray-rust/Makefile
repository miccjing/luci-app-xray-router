include $(TOPDIR)/rules.mk

PKG_NAME:=xray-rust
PKG_VERSION:=0.10.1
PKG_RELEASE:=1
PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/aimalygin/xray-rust.git
PKG_SOURCE_VERSION:=de84fd94b9fd41d1b8bd0e692c43c33bbc6c1b15
PKG_SOURCE:=$(PKG_NAME)-$(PKG_SOURCE_VERSION).tar.gz
PKG_SOURCE_SUBDIR:=$(PKG_NAME)-$(PKG_SOURCE_VERSION)
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_SOURCE_SUBDIR)
PKG_MIRROR_HASH:=ca485d56000049322054712639da45b8480dcd75dc4100c08371a30fca0f5cb0
PKG_LICENSE:=MPL-2.0
PKG_LICENSE_FILES:=LICENSE
PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

define Package/xray-rust
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Xray Rust proxy core
  DEPENDS:=+libgcc
endef

define Build/Compile
	$(call Build/Compile/Cargo,crates/xray-cli)
endef

$(eval $(call RustBinPackage,xray-rust))
$(eval $(call BuildPackage,xray-rust))
