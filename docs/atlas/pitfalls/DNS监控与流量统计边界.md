# DNS 监控与流量统计边界

- 状态：已记录

DNS 监控（`crates/dnsmon` + `crates/svc/src/dns_monitor.rs`）与流量统计（`crates/traffic` + `crates/svc/src/traffic.rs`）是两个独立 Npcap 会话：

- 流量统计只解析报文头与长度、不读载荷，字节/包计数唯一口径为流量统计；DNS 监控的绕过计数与 TTL 域名数不得并入流量统计字节或 SQLite 流量累计。
- DNS 监控默认关闭，开启后只解析 UDP/53 响应元数据（域名、QTYPE、A/AAAA 最小 TTL）与 53/853 端口绕过元数据，不保存原始报文/载荷；其统计只在内存中，重启归零。
- 独立状态文件 `dns-monitor/state.json` 只保存启用开关；修改/新增解析字段时必须检查 `crates/dnsmon/src/dns.rs` 的安全上限（压缩指针循环、标签/名称长度、回答数）和 `INV-028`。
- 不要在 `StatusPayload` 中把 DNS 监控计数与流量统计字段混用；旧服务缺字段由 serde 默认值降级。
