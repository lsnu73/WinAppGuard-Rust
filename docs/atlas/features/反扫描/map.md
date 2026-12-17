# 隐性依赖与模块拓扑

## 模块

### antiscan  `crates/antiscan/`

- 职责：TCP SYN/UDP/ICMP 报文头解析（VLAN/原始 IP/IPv6 扩展头，拒绝分片）、本机单播地址枚举、UDP 监听端口表与探针去重、扫描检测滑动窗口/冷却分析；不执行 I/O 或启动线程（Windows 枚举 API 除外）。
- 对外暴露：`Sensitivity`、`Alert`（含 protocol/probe_count）、`AntiScanAnalyzer`、`ProbeProtocol`、`InboundProbe`、`parse_probe_packet`、`parse_syn_packet`、`ProbeDeduplicator`、`UdpListenerTable`、`local_ip_addresses`。
- 关键依赖：`svc` → `antiscan`；只依赖标准库与 `windows-sys`（IpHelper），不依赖 `wfp`/`npcap`/`svc`。
- 隐性牵连：修改阈值（TCP/UDP/ICMP 标准/保守）、时间窗、协议冷却键或 UDP 安全阀会直接影响 `AntiScanService` 告警与自动封禁触发；修改 `parse_probe_packet` 的 VLAN/IPv6 扩展头/分片处理会影响 TCP/UDP/ICMP 识别漏报；`UdpListenerTable` 过滤决定 UDP 目标端口是否计数；`Alert` 字段需与 `crates/contracts/src/security.rs:AntiScanEventDto` 映射保持同步。
- 相关约束：[INV-016](../../invariants.md)、[INV-017](../../invariants.md)
- 代码索引：见 [README.md](README.md)
- 易错点：见 [pitfalls/入站IP封禁层与地址族校验.md](../../pitfalls/入站IP封禁层与地址族校验.md)
- 决策依据：见 [decisions/反扫描与局域网检测独立抓包会话且默认关闭.md](../../decisions/反扫描与局域网检测独立抓包会话且默认关闭.md)

### 反扫描UDP/ICMP链路  `crates/antiscan/src/`、`crates/svc/src/antiscan.rs`

- 职责：UDP/ICMP 探针解析、去重、协议冷却与自动封禁触发。
- 隐性牵连：`crates/antiscan/src/{packet,analyzer,dedup,udp_listeners}.rs` 与 `crates/svc/src/antiscan.rs` 的 BPF、UDP 监听表刷新、安全阀与协议冷却键必须同步；`Alert.protocol/probe_count` 与 `crates/contracts/src/security.rs:AntiScanEventDto` 映射一致；修改任一协议阈值/去重窗口需同步 antiscan 与服务测试。
- 相关约束：[INV-016](../../invariants.md)、[INV-017](../../invariants.md)
- 代码索引：见 [README.md](README.md)
