# 独立DNS监控默认关闭且与流量统计分离

- 状态：已采纳
- 关联约束：INV-013、INV-014、INV-028
- 关联坑点：[../pitfalls/DNS监控与流量统计边界.md](../pitfalls/DNS监控与流量统计边界.md)

## 背景

原 C# 6.0/6.5 使用 Npcap 流量捕获旁路解析 DNS 绕过与 TTL。Rust 流量统计已有硬约束：字节与包计数唯一口径为 Npcap 且只解析包头不读载荷（INV-013、INV-014）。用户明确选择 DNS TTL 追踪应作为独立可选的 DNS 监控、默认关闭。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：新增 `dnsmon` 纯逻辑 crate 与 `DnsMonitorService` 独立 Npcap 会话，默认 `enabled=false`；只解析 UDP/53 响应元数据与端口 53/853 绕过元数据，统计只在内存；独立状态文件 `%ProgramData%\WinAppGuard\dns-monitor\state.json` 只存启用开关与最大记录数量；新增 `query.dns-monitor`（Read）与 `write.dns-monitor.configure`（Write） | 不改变流量统计口径、SQLite 累计与暂停/清空语义；默认零抓包、零线程；独立启停与隐私确认 | 多一个抓包会话与内存状态；不解析 TCP DNS 与 CNAME 语义；重启后计数归零 |
| B：复用 `TrafficService` 的抓包线程与聚合器，把 DNS 统计并入流量模块 | 少一个会话与线程 | 耦合暂停/清空/采样生命周期；DNS 解析进入流量主路径，破坏唯一口径与最简解析边界 |
| C：不单独监控，只在流量页展示 DNS 端口流量 | 无额外代码 | 缺少 C# 6.0/6.5 的 DNS 绕过计数与 TTL 追踪可见性 |

## 结论与理由

选择 A：独立会话与独立内存统计可以保证流量统计的字节口径不被混入，默认关闭又不增加抓包句柄与隐私面。`StatusPayload` 只追加健康字段并由 serde 默认值兼容旧服务；Npcap 缺失或抓包失败时降级为 `last_error` 而不崩溃；DNS 监控只解析元数据，不保存原始报文与载荷。

当需要持久化 DNS 统计、解析 TCP DNS 或 CNAME 语义、或要把 DNS 计数并入流量口径时，必须先修订 INV-013、INV-014、INV-028 并更新文档与测试再重新评估；当 Npcap 会话数量成为资源瓶颈时评估共享只读会话方案。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../独立DNS监控.md](../独立DNS监控.md)
- 核心文件：`crates/dnsmon/src/dns.rs:parse_dns_response`、`crates/dnsmon/src/frame.rs:observe_frame`、`crates/svc/src/dns_monitor.rs:DnsMonitorService`、`crates/contracts/src/dnsmon.rs:DnsMonitorSettingsDto`、`crates/svc/src/router/handlers_rules.rs:register_dns_monitor_handlers`
