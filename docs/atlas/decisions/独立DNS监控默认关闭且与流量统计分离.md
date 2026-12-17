# 独立 DNS 监控默认关闭且与流量统计分离

- 日期：2026-12-17
- 状态：已采纳

## 背景

原 C# 6.0/6.5 使用 Npcap 流量捕获旁路解析 DNS 绕过与 TTL。Rust 版已有“流量统计唯一口径 Npcap 且只解析包头不读载荷”的硬约束（INV-013/INV-014），且用户明确选择 DNS TTL 追踪应作为“独立可选 DNS 监控，默认关闭”。

## 决策

- 新增 `dnsmon` 纯逻辑 crate 与 `DnsMonitorService` 独立 Npcap 会话，设置默认 `enabled=false`；开启前需显式确认。
- DNS 监控只解析 UDP/53 响应的域名/TTL（及端口 53/853 绕过元数据），不保存原始报文/载荷，计数仅在内存。
- 独立状态文件 `dns-monitor/state.json` 只保存启用开关；不写入流量统计 SQLite/内存聚合，也不改变流量页的 PPS/字节口径。
- 命令 `query.dns-monitor`（Read）与 `write.dns-monitor.configure`（Write）加入声明命令表；`StatusPayload` 仅追加健康字段并 serde 默认兼容旧服务。

## 影响

- 默认不增加抓包句柄/线程与隐私面；Npcap 缺失时降级为 `last_error`。
- 健康度页与 DNS 安全页可显示绕过/TTL 统计；开启后仍保持流量统计独立口径。
- 若未来要把 DNS 统计持久化或合并流量口径，必须重新评审 INV-014/INV-028 并更新文档与测试。
