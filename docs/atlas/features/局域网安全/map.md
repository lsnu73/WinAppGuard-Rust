# 隐性依赖与模块拓扑

## 模块

### lan  `crates/lan/`

- 职责：解析局域网二层/邻居/名称解析帧，维护有界设备表、OUI 厂商、信任/基线状态与四类安全分析器；提供 ARP 缓存读取、虚拟网卡过滤、网关/DHCP 环境快照与后台主动扫描。
- 对外暴露：`LanAnalyzer`、`LanDevice`、`LanEventDraft`、`vendor_for_mac`、`arp_cache_entries`、`is_virtual_adapter`、`snapshot_environment`、`scan_lan`、`enumerate_hosts`、`canonical_trust_token`。
- 关键依赖：`svc` → `lan`；只依赖标准库、`serde` 与 `windows-sys`（IpHelper/Ndis），不依赖 `npcap`/`wfp`/`svc`。
- 隐性牵连：修改帧解析或分析器基线/冷却会影响 `LanService` 事件与自动封禁；修改 `LanDevice`/`LanEventDraft` 字段会影响服务状态序列化与 DTO 映射；`is_virtual_adapter` 同时影响抓包选卡与主动扫描/环境枚举；`scan_lan` 的并发/停止标志影响后台线程生命周期；修改设备表上限/淘汰会影响状态文件与界面设备页；trusted 标记与 MAC 信任抑制由 `crates/svc/src/lan.rs` 计算。
- 相关约束：[INV-016](../../invariants.md)、[INV-017](../../invariants.md)
- 代码索引：见 [README.md](README.md)
- 易错点：见 [pitfalls/入站IP封禁层与地址族校验.md](../../pitfalls/入站IP封禁层与地址族校验.md)
- 决策依据：见 [decisions/反扫描与局域网检测独立抓包会话且默认关闭.md](../../decisions/反扫描与局域网检测独立抓包会话且默认关闭.md)

### 局域网简化点链路  `crates/lan/src/{environment,scan}.rs`、`crates/svc/src/lan.rs`

- 职责：虚拟网卡过滤、网关/DHCP 只读快照、后台单飞主动扫描与 trusted 标记计算。
- 隐性牵连：`crates/lan/src/{environment,scan}.rs` 与 `crates/svc/src/lan.rs` 虚拟网卡过滤、后台单飞扫描、网关/DHCP 快照与 trusted 计算必须同步；`LanView` 新字段 serde 默认兼容旧服务；`SCAN_LAN` 已改为立即返回 `scanning=true`，调用方/测试需按异步生命周期处理。
- 相关约束：[INV-030](../../invariants.md)
- 代码索引：见 [README.md](README.md)
- 决策依据：见 [decisions/局域网简化点主动扫描后台化与虚拟网卡过滤.md](decisions/局域网简化点主动扫描后台化与虚拟网卡过滤.md)
