# xray-router

服务由 procd 管理。启用透明接管时，TCX 挂到配置的 LAN 接口。可以安全提前判定的直连流量在内核放行，需要继续判定的流量进入由 xray-rust 处理的 TUN。DNS、节点与分流从 `/etc/config/xray-router` 读取。

- `src/ebpf.rs`、`ebpf/`、`src/ip_direct.rs` 管理 TCX 接管和有序的 IP 直连判断。
- `src/rust_tun.rs` 管理 Rust 核心的 TUN 接入。
- `src/dns.rs`、`src/dns_transport.rs`、`src/dns_cache.rs` 分别处理 DNS 规则、上游传输和缓存。
- `files/xray-router.config` 是打包默认配置，`files/xray-router.init` 是 procd 服务脚本。

部署后先运行 `xray-router check`，再通过 `logread -e xray-router` 检查启动日志。更改接管路径后，从有线 LAN 分别验证 TCP/UDP 的 IPv4 和 IPv6，以及 DNS 与路由器管理地址的可达性。构建方式见 [项目说明](../README.md)。
