# luci-app-xray-router

通过 LuCI 的「服务 → Xray Router」管理服务、节点与订阅、分流、DNS 和日志。界面通过 rpcd 对象 `luci.xray-router` 与后端通信，持久设置使用 `/etc/config/xray-router`。

## 运行设置

- DNS 设置可调整缓存容量，范围为 0–8192 条，默认 512。填 0 关闭缓存。页面可刷新有效条目数和本次服务运行期间的查询命中率，也可清空当前缓存。
- 概览同时显示防火墙配置的流量分载模式、fw4 当前加载的分载规则和 TCX 接管接口。硬件规则已加载时，硬件实际卸载的连接仍需另行验证。

本包依赖 `luci-base`、`jsonfilter` 和 `xray-router`。固件构建见 [项目说明](../README.md)。
