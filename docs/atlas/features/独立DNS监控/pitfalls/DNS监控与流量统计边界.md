# DNS监控与流量统计边界

- 影响范围：独立 DNS 监控（`crates/dnsmon`、`crates/svc/src/dns_monitor.rs`）与流量统计（`crates/traffic`、`crates/svc/src/traffic.rs`）；混用会让流量字节/包计数或 SQLite 累计失真，或把 DNS 报文载荷落盘。
- 复现条件：修改流量或状态代码时把 DNS 监控计数并入 `TrafficAggregator`、`traffic_programs` 表或流量页字段；或为复用抓包让 DNS 监控共享 `TrafficService` 的会话/聚合器；或在 `parse_dns_response` 增加载荷解析与持久化。

## 表象

流量页或 `traffic_programs` 出现非 Npcap 包头统计来源的字节；DNS 监控计数被写入 SQLite 或 `traffic_*` 表；畸形 DNS 响应使解析器循环、越界或 panic。

## 根因

DNS 监控与流量统计都从 Npcap 抓包获取 UDP/53 数据，若为省一个会话而复用同一线程、聚合器或 DTO，计数会自然流入流量口径；`parse_dns_response` 处理不受信任的网络报文，压缩指针、标签长度与回答数没有上限时会形成循环或超长分配。

## 已采用的修复

- `crates/svc/src/dns_monitor.rs:DnsMonitorService` 使用独立 `NpcapSession`（BPF 只匹配 53/853 端口，snaplen 1024）与独立内存统计，不写 SQLite；`%ProgramData%\WinAppGuard\dns-monitor\state.json` 只保存 `settings.enabled` 与 `settings.maxRecords`。
- `crates/dnsmon/src/dns.rs:parse_dns_response` 只接受 UDP/53 且 QR=1 的响应，解析 QNAME/QTYPE 与 A/AAAA 最小 TTL，并对压缩指针、标签/名称长度与回答数设上限；不解析 TCP DNS 与 CNAME 语义。
- `StatusPayload` 的 `dns_*` 字段与流量字段分开且带 serde 默认值，旧服务缺字段时降级。

## 复发防护

- 单测 `crates/dnsmon/src/dns.rs:rejects_malformed_payloads_safely`、`rejects_reserved_label_type_and_oversized_names`、`rejects_queries_and_empty_sections`、`rejects_response_without_a_or_aaaa_answers` 守住解析边界；`crates/svc/src/dns_monitor/tests.rs:malformed_frames_are_ignored_without_panics` 与 `default_disabled_query_is_lightweight` 守住服务入口。
- INV-013、INV-014、INV-028 把唯一口径、只解析元数据、默认关闭写成硬约束。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../独立DNS监控.md](../独立DNS监控.md)
- 触发位置：`crates/dnsmon/src/dns.rs:parse_dns_response`、`crates/dnsmon/src/frame.rs:parse_frame`、`crates/svc/src/dns_monitor.rs:DnsMonitorService`
