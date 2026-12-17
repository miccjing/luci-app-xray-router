# Xray Router for OpenWrt

Xray Router 是 OpenWrt / ImmortalWrt 的 **LAN 透明代理与 DNS 分流套件**。在 LuCI 配置节点与规则后，路由器可以按规则将局域网连接直连、送往指定代理节点或阻断，客户端可以沿用原来的网络设置。

TCX 负责在指定 LAN 接口接管流量和提前放行可确定的直连连接，其余需要分流判断的流量交给 Rust TUN 和 xray-rust。DNS 规则独立决定查询上游和出口。LuCI 的「服务 → Xray Router」集中提供节点与订阅、分流、DNS 缓存、定时切换、状态和日志。

把本目录放到 OpenWrt 或 ImmortalWrt 源码树的 `package/luci-app-xray-router/`。

| 包 | 用途 |
| --- | --- |
| [xray-router](xray-router/README.md) | Rust 服务、TCX LAN 接管、DNS 与规则配置 |
| [luci-app-xray-router](luci-app-xray-router/README.md) | 节点、分流、DNS、日志和运行状态界面 |
| [xray-rust](xray-rust/Makefile) | 固定版本的上游核心和本地交叉编译补丁 |
| [xray-router-geodata](xray-router-geodata/Makefile) | 独立提供 GeoIP 和 GeoSite，安装到 `/usr/share/xray-router/geodata/` |

在固件源码根目录运行 `make menuconfig`，选择 `luci-app-xray-router`，再按需编译：

```sh
make package/luci-app-xray-router/xray-rust/compile -j1 V=s
make package/luci-app-xray-router/xray-router/compile -j1 V=s
make package/luci-app-xray-router/luci-app-xray-router/compile -j1 V=s
```

构建 eBPF 对象需要 Rustup 管理的 nightly、`rust-src` 和 `bpf-linker`。工具链版本见 [rust-toolchain.toml](xray-router/ebpf/rust-toolchain.toml)。

以各包 Makefile 为版本与依赖的来源。内核模块须与目标固件匹配。构建目录、固件包和本机配置留在 Git 之外。Xray Router 与 LuCI 源码采用 Apache-2.0。xray-rust 上游采用 MPL-2.0，源码在构建时按 Makefile 下载。

运行配置保存在 `/etc/config/xray-router`，服务通过 `/etc/init.d/xray-router` 管理。LuCI 入口为 `/admin/services/xray-router`，订阅使用独立的 `config subscription` 节。

### DNS 默认规则与升级

新安装按顺序使用两条智能双 DNS 规则。引导 DNS 为 `223.5.5.5:53`，监听端口为 `1053`，缓存上限为 512 条。

| 匹配 | 主 DNS | 备用 DNS | 公共 DNS 出口 |
| --- | --- | --- | --- |
| `geosite:cn` | `https://doh.pub/dns-query` | Local | 直连 |
| 其余域名 | `https://1.1.1.1/dns-query` | `https://8.8.8.8/dns-query` | 默认代理 |

Local 使用本机 dnsmasq，独立于代理出口。智能模式会根据近期表现选择先查询的上游。要禁用备用 DNS，请选择 Disabled。

升级会保留已有 UCI 配置。旧版使用空主 DNS 表示本地解析的规则，请在升级前将 `upstream` 显式设为 `localhost`。订阅快照仅从 `/etc/xray-router/subscriptions/` 读取，手动导入仍用 `/etc/xray-router/imported.json`。旧版订阅缺失时需重新更新，旧指纹引用需在节点、分流和定时切换设置中重新选择。
