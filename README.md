# eXray for OpenWrt

把本目录放到 OpenWrt 或 ImmortalWrt 源码树的 `package/package-exray/`。

| 包 | 用途 |
| --- | --- |
| [exray](exray/README.md) | Rust 服务、TCX LAN 接管、DNS 与规则配置 |
| [luci-app-exray](luci-app-exray/README.md) | 节点、分流、DNS、日志和运行状态界面 |
| [xray-rust](xray-rust/Makefile) | 固定版本的上游核心和本地交叉编译补丁 |

在固件源码根目录运行 `make menuconfig`，选择 `luci-app-exray`，再按需编译：

```sh
make package/package-exray/xray-rust/compile -j1 V=s
make package/package-exray/exray/compile -j1 V=s
make package/package-exray/luci-app-exray/compile -j1 V=s
```

构建 eBPF 对象需要 Rustup 管理的 nightly、`rust-src` 和 `bpf-linker`。工具链版本见 [rust-toolchain.toml](exray/ebpf/rust-toolchain.toml)。

以各包 Makefile 为版本与依赖的来源。内核模块须与目标固件匹配。构建目录、固件包和本机配置留在 Git 之外。eXray 与 LuCI 源码采用 Apache-2.0。xray-rust 上游采用 MPL-2.0，源码在构建时按 Makefile 下载。

配置使用现行 UCI 格式。订阅存放在独立的 `config subscription` 节，分流和 DNS 使用独立的规则节。旧版全局订阅、DNS 和跟随本表 default 的配置需在升级前改成现行格式。
