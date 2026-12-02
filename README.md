# eXray for OpenWrt

eXray 是 OpenWrt / ImmortalWrt 的 **LAN 透明代理与 DNS 分流套件**。在 LuCI 配置节点与规则后，路由器可以按规则将局域网连接直连、送往指定代理节点或阻断，客户端可以沿用原来的网络设置。

TCX 负责在指定 LAN 接口接管流量和提前放行可确定的直连连接，其余需要分流判断的流量交给 Rust TUN 和 xray-rust。DNS 规则独立决定查询上游和出口。LuCI 的「服务 → eXray」集中提供节点与订阅、分流、DNS 缓存、定时切换、状态和日志。

把本目录放到 OpenWrt 或 ImmortalWrt 源码树的 `package/package-exray/`。

| 包 | 用途 |
| --- | --- |
| [exray](exray/README.md) | Rust 服务、TCX LAN 接管、DNS 与规则配置 |
| [luci-app-exray](luci-app-exray/README.md) | 节点、分流、DNS、日志和运行状态界面 |
| [xray-rust](xray-rust/Makefile) | 固定版本的上游核心和本地交叉编译补丁 |
| [v2ray-geodata](v2ray-geodata/Makefile) | 构建 GeoIP 和 GeoSite 数据包，供 IP 分类和域名规则匹配 |

在固件源码根目录运行 `make menuconfig`，选择 `luci-app-exray`，再按需编译：

```sh
make package/package-exray/xray-rust/compile -j1 V=s
make package/package-exray/exray/compile -j1 V=s
make package/package-exray/luci-app-exray/compile -j1 V=s
```

构建 eBPF 对象需要 Rustup 管理的 nightly、`rust-src` 和 `bpf-linker`。工具链版本见 [rust-toolchain.toml](exray/ebpf/rust-toolchain.toml)。

以各包 Makefile 为版本与依赖的来源。内核模块须与目标固件匹配。构建目录、固件包和本机配置留在 Git 之外。eXray 与 LuCI 源码采用 Apache-2.0。xray-rust 上游采用 MPL-2.0，源码在构建时按 Makefile 下载。

配置使用现行 UCI 格式。订阅存放在独立的 `config subscription` 节，分流和 DNS 使用独立的规则节。旧版全局订阅、DNS 和跟随本表 default 的配置需在升级前改成现行格式。
