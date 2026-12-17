include $(TOPDIR)/rules.mk

PKG_NAME:=xray-router
PKG_VERSION:=2026.12.1
PKG_RELEASE:=22
PKG_LICENSE:=Apache-2.0
PKG_BUILD_DEPENDS:=rust/host
ifneq ($(XRAY_ROUTER_PREBUILT),)
PKG_BUILD_DEPENDS:=
endif
PKG_BUILD_PARALLEL:=1
XRAY_ROUTER_RUSTUP_BIN?=$(if $(wildcard $(DL_DIR)/xray-nightly/toolchain/bin/bpf-linker),$(DL_DIR)/xray-nightly/toolchain/bin,$(HOME)/.cargo/bin)
XRAY_ROUTER_EBPF_OBJECT?=$(PKG_BUILD_DIR)/ebpf-target/bpfel-unknown-none/release/xray-router-ebpf

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

define Package/xray-router
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Xray Router transparent proxy manager
  DEPENDS:=+xray-rust +curl +ca-bundle +uci +firewall4 +xray-router-geodata $(if $(filter 1,$(XRAY_ROUTER_E5_BUILTIN_KERNEL)),,+kmod-tun +kmod-sched-core +kmod-sched-bpf)
endef

define Package/xray-router/conffiles
/etc/config/xray-router
endef

ifneq ($(XRAY_ROUTER_PREBUILT),)
define Build/Compile
	$(INSTALL_DIR) $(PKG_INSTALL_DIR)/bin
	$(INSTALL_BIN) $(XRAY_ROUTER_PREBUILT) $(PKG_INSTALL_DIR)/bin/xray-router
endef
else
# Build the locked workspace directly so Cargo can reuse its resolved registry cache.
define Build/Compile
	+cd $(PKG_BUILD_DIR) && $(CARGO_PKG_VARS) cargo build --locked --release $(if $(filter --jobserver%,$(PKG_JOBS)),,-j1)
	$(INSTALL_DIR) $(PKG_INSTALL_DIR)/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/$(RUSTC_TARGET_ARCH)/release/xray-router $(PKG_INSTALL_DIR)/bin/xray-router
endef
endif

define Build/Prepare
	$(call Build/Prepare/Default)
	$(CP) ./Cargo.toml ./Cargo.lock ./src $(PKG_BUILD_DIR)/
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/ebpf
	$(CP) ./ebpf/Cargo.toml ./ebpf/Cargo.lock ./ebpf/rust-toolchain.toml ./ebpf/src $(PKG_BUILD_DIR)/ebpf/
endef

ifeq ($(origin XRAY_ROUTER_EBPF_OBJECT),file)
define Build/Compile/eBPF
	test -x "$(XRAY_ROUTER_RUSTUP_BIN)/cargo" && test -x "$(XRAY_ROUTER_RUSTUP_BIN)/bpf-linker"
	cd $(PKG_BUILD_DIR)/ebpf && env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS CARGO_HOME="$(DL_DIR)/cargo" RUSTC="$(XRAY_ROUTER_RUSTUP_BIN)/rustc" PATH="$(XRAY_ROUTER_RUSTUP_BIN):/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" $(if $(XRAY_ROUTER_EBPF_TOOLCHAIN),RUSTUP_TOOLCHAIN="$(XRAY_ROUTER_EBPF_TOOLCHAIN)") CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER="$(XRAY_ROUTER_RUSTUP_BIN)/bpf-linker" "$(XRAY_ROUTER_RUSTUP_BIN)/cargo" build --locked --release -Z build-std=core --target bpfel-unknown-none --target-dir "$(PKG_BUILD_DIR)/ebpf-target"
endef
Hooks/Compile/Post += Build/Compile/eBPF
endif

define Package/xray-router/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d $(1)/usr/lib/xray-router $(1)/etc/config $(1)/etc/uci-defaults
	$(INSTALL_DIR) $(1)/usr/share/nftables.d
	$(CP) ./files/nftables/chain-pre ./files/nftables/ruleset-post $(1)/usr/share/nftables.d/
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/xray-router $(1)/usr/bin/
	$(INSTALL_BIN) ./files/xray-router.init $(1)/etc/init.d/xray-router
	$(INSTALL_CONF) ./files/xray-router.config $(1)/etc/config/xray-router
	$(INSTALL_BIN) ./files/xray-router.defaults $(1)/etc/uci-defaults/90-xray-router
	$(INSTALL_DATA) $(XRAY_ROUTER_EBPF_OBJECT) $(1)/usr/lib/xray-router/xray-router-ebpf.o
endef

$(eval $(call BuildPackage,xray-router))
