include $(TOPDIR)/rules.mk

PKG_NAME:=xray-rust
PKG_VERSION:=0.11.0
PKG_RELEASE:=1
PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/aimalygin/xray-rust.git
PKG_SOURCE_VERSION:=fbe58be6056c8ab8417e651dd7fef9e4ffdfbbbb
PKG_SOURCE:=$(PKG_NAME)-$(PKG_SOURCE_VERSION).tar.gz
PKG_SOURCE_SUBDIR:=$(PKG_NAME)-$(PKG_SOURCE_VERSION)
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_SOURCE_SUBDIR)
PKG_MIRROR_HASH:=f52456726ab7bbee11abe137967ca3c0bfc051fe096575aa66a738a37462a7d9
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
