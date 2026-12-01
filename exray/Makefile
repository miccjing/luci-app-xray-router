include $(TOPDIR)/rules.mk

PKG_NAME:=exray
PKG_VERSION:=2026.12.1
PKG_RELEASE:=3
PKG_LICENSE:=Apache-2.0
PKG_BUILD_DEPENDS:=rust/host
ifneq ($(EXRAY_PREBUILT),)
PKG_BUILD_DEPENDS:=
endif
PKG_BUILD_PARALLEL:=1
EXRAY_RUSTUP_BIN?=$(HOME)/.cargo/bin
EXRAY_EBPF_OBJECT?=$(PKG_BUILD_DIR)/ebpf-target/bpfel-unknown-none/release/exray-ebpf

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

define Package/exray
  SECTION:=net
  CATEGORY:=Network
  TITLE:=exray proxy manager
  DEPENDS:=+xray-core +xray-rust +kmod-tun +kmod-sched-core +kmod-sched-bpf +uci +firewall4 +v2ray-geoip +v2ray-geosite
endef

define Package/exray/conffiles
/etc/config/exray
endef

ifneq ($(EXRAY_PREBUILT),)
define Build/Compile
	$(INSTALL_DIR) $(PKG_INSTALL_DIR)/bin
	$(INSTALL_BIN) $(EXRAY_PREBUILT) $(PKG_INSTALL_DIR)/bin/exray
endef
else
# Build the locked workspace directly so Cargo can reuse its resolved registry cache.
define Build/Compile
	+cd $(PKG_BUILD_DIR) && $(CARGO_PKG_VARS) cargo build --locked --release $(if $(filter --jobserver%,$(PKG_JOBS)),,-j1)
	$(INSTALL_DIR) $(PKG_INSTALL_DIR)/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/$(RUSTC_TARGET_ARCH)/release/exray $(PKG_INSTALL_DIR)/bin/exray
endef
endif

define Build/Prepare
	$(call Build/Prepare/Default)
	$(CP) ./Cargo.toml ./Cargo.lock ./src $(PKG_BUILD_DIR)/
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/ebpf
	$(CP) ./ebpf/Cargo.toml ./ebpf/Cargo.lock ./ebpf/rust-toolchain.toml ./ebpf/src $(PKG_BUILD_DIR)/ebpf/
endef

ifeq ($(origin EXRAY_EBPF_OBJECT),file)
define Build/Compile/eBPF
	test -x "$(EXRAY_RUSTUP_BIN)/cargo" && test -x "$(EXRAY_RUSTUP_BIN)/bpf-linker"
	cd $(PKG_BUILD_DIR)/ebpf && env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS RUSTC="$(EXRAY_RUSTUP_BIN)/rustc" PATH="$(EXRAY_RUSTUP_BIN):/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" $(if $(EXRAY_EBPF_TOOLCHAIN),RUSTUP_TOOLCHAIN="$(EXRAY_EBPF_TOOLCHAIN)") CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER="$(EXRAY_RUSTUP_BIN)/bpf-linker" "$(EXRAY_RUSTUP_BIN)/cargo" build --locked --release -Z build-std=core --target bpfel-unknown-none --target-dir "$(PKG_BUILD_DIR)/ebpf-target"
endef
Hooks/Compile/Post += Build/Compile/eBPF
endif

define Package/exray/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d $(1)/usr/lib/exray $(1)/etc/config $(1)/etc/uci-defaults
	$(INSTALL_DIR) $(1)/usr/share/nftables.d
	$(CP) ./files/nftables/chain-pre ./files/nftables/ruleset-post $(1)/usr/share/nftables.d/
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/exray $(1)/usr/bin/
	$(INSTALL_BIN) ./files/exray.init $(1)/etc/init.d/exray
	$(INSTALL_CONF) ./files/exray.config $(1)/etc/config/exray
	$(INSTALL_BIN) ./files/exray.defaults $(1)/etc/uci-defaults/90-exray
	$(INSTALL_DATA) $(EXRAY_EBPF_OBJECT) $(1)/usr/lib/exray/exray-ebpf.o
endef

$(eval $(call BuildPackage,exray))
