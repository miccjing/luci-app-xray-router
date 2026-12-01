# luci-app-exray

exray 的 OpenWrt LuCI 前端。当前包含「服务 → exray」运行概览、基础设置和只读状态 RPC。

概览读取 procd 的 exray 服务状态，并检查 Xray Core 可执行文件。基础设置保存到 `exray.main`，目前提供 `enabled` 和 `ipv6` 两个开关。后端尚未实现，保存设置不会启动服务或改变转发。后端接入时应读取上述 UCI 字段，并通过 procd 注册名为 `exray` 的服务。

状态方法为 `luci.exray.status`，仅返回 `installed`、`registered`、`running` 和 `xray_installed`。权限限于此方法和 exray 自己的 UCI 配置。

更新：已新增节点 JSON 编辑、节点选择、本地 SOCKS 端口、TUN 接口模式、
Xray 路由规则和启动/停止/重启/校验接口。配套 Rust 后端位于相邻的
`package/exray`。上述初版说明中的“后端尚未实现”仅描述最初版本；
当前实现边界和构建方式以 `package/exray/README.md` 为准。

订阅、DNS 引擎、eBPF 接管、连接与流量统计仍未实现。

在 ImmortalWrt 源码树下构建：

```sh
make package/luci-app-exray/compile V=s
```
