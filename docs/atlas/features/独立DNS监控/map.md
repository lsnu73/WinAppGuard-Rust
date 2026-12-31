# 隐性依赖与模块拓扑

## 模块

### dnsmon  `crates/dnsmon/`

- 职责：独立可选 DNS 监控纯逻辑：系统 DNS 枚举缓存、DNS 绕过计数、UDP/53 DNS 响应元数据解析（QNAME/QTYPE/A/AAAA 最小 TTL）与 TTL 聚合。
- 对外暴露：`BypassDetector`、`FlowObservation`、`system_dns_servers`、`parse_dns_response`、`TtlTracker`、`parse_frame`、`observe_frame`。
- 关键依赖：`svc` → `dnsmon` → `contracts` + `windows-sys`；不直接打开 Npcap 会话或写状态/WFP。
- 隐性牵连：修改 DNS 解析安全上限或 TTL 判定（短 <=60s、suspicious 规则、可配置域名上限）会影响 `DnsMonitorService` 统计与健康/DNS 页；`system_dns_servers` 刷新周期（1 分钟）影响绕过判定；不得把 TTL 统计并入 `traffic` 字节口径（见 INV-028）。
- 相关约束：[INV-028](../../invariants.md)
- 代码索引：见 [独立DNS监控.md](独立DNS监控.md)
- 易错点：见 [pitfalls/DNS监控与流量统计边界.md](pitfalls/DNS监控与流量统计边界.md)
- 决策依据：见 [decisions/独立DNS监控默认关闭且与流量统计分离.md](decisions/独立DNS监控默认关闭且与流量统计分离.md)

### 独立DNS监控链路  `crates/dnsmon/`、`crates/svc/src/dns_monitor.rs`、`crates/ui/src/app.rs`

- 职责：独立 Npcap 会话采集 DNS 绕过/TTL 元数据，经 IPC 与健康页/DNS 安全页展示。
- 隐性牵连：`crates/dnsmon` 纯逻辑、`crates/svc/src/dns_monitor.rs` 独立 Npcap 会话、`crates/svc/src/module.rs:ServiceShared.dns_monitor` 与 `crates/svc/src/runtime.rs` 注册、`crates/svc/src/router.rs` 命令/状态、`crates/ui/src/app/pages/lan_security.rs`、`crates/ui/src/app/pages/health.rs` 必须同步；不得修改 `traffic` 字节口径或落原始报文，见 [INV-028](../../invariants.md)。
- 相关约束：[INV-028](../../invariants.md)
- 代码索引：见 [独立DNS监控.md](独立DNS监控.md)
- 决策依据：见 [decisions/独立DNS监控默认关闭且与流量统计分离.md](decisions/独立DNS监控默认关闭且与流量统计分离.md)
