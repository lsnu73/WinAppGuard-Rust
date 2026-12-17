# 反扫描

- 最后校验：2026-12-17（@ `master`）
- 状态：已上线

## 1. 业务需求

- 使用角色：本机桌面用户、管理员。
- 使用场景：在防护页“反扫描”子页开启检测后，监控入站 TCP SYN/UDP/ICMP Echo 扫描行为，查看事件与租约封禁，配置敏感度、UDP/ICMP 开关、自动封禁、封禁时长与允许名单，手动解除封禁或清空事件。
- 解决的问题：端口扫描常由多源端口/多本机地址的 SYN、UDP 探测或 ICMP Echo 触发，需要滑动窗口阈值、协议级冷却、去重、UDP 监听端口过滤与丢包安全阀避免误报和刷屏；封禁必须可过期、可解除、可在服务重启后只恢复未到期记录，而不能依赖持久 WFP 过滤器。
- 成功标准：默认关闭不启动抓包；开启且 Npcap 可用时按标准/保守阈值识别 TCP/UDP/ICMP 事件（UDP 仅统计有活动监听端口的目标）；高危事件在自动封禁开启且不在允许名单时写入临时入站封禁并设置到期；重启恢复未到期封禁、停止清除动态过滤器；Npcap 缺失或权限失败时状态明确并降级。

## 2. 入口与调用链

- 领域分析：`crates/antiscan/src/analyzer.rs:AntiScanAnalyzer::observe` 维护来源 IP 的 60 秒端口窗口、10 秒快速窗口与唯一本机地址集合；标准阈值 20/50/10s20/10/30（保守为 2 倍）产出 `Alert`，同级 10 分钟冷却，升级到 high 可突破冷却；忽略回环、组播、未指定来源。
- 报文解析：`crates/antiscan/src/packet.rs:parse_probe_packet` 解析 Ethernet（含 VLAN）或 raw IP → IPv4/IPv6（扩展头，拒绝分片）→ TCP/UDP/ICMP/ICMPv6；TCP 仅 SYN=1 ACK=0，ICMP 仅 Echo Request（type 8/128），`parse_syn_packet` 保留为 TCP 入口；`crates/antiscan/src/local_ip.rs:local_ip_addresses` 枚举本机单播地址，服务每 30 秒刷新并在 `crates/svc/src/antiscan.rs:AntiScanService` 中过滤目的地址。
- 领域分析补充：UDP 标准阈值 15/30 端口（快速 12）、保守 30/60/24，ICMP 标准 20/40、保守 40/80；冷却键 `source|protocol` 10 分钟；去重 TCP seq 2s、UDP 300ms、ICMP id+seq 2s（上限 4096）；UDP 监听表 `UdpListenerTable` 每 5s 刷新过滤无人监听目标端口；UDP 安全阀每 30s 丢包率 >1% 暂停 UDP 10 分钟。服务抓包：`AntiScanService::start` 在启用时检查 `npcap::npcap_info`，通过 `NpcapSession::open` 为活动非回环网卡打开包含 TCP SYN/ICMP echo/ICMPv6 echo/UDP 的 BPF 会话；线程循环 `next_packet` → `parse_probe_packet(session.datalink())` → 去重/allow list/本机地址 → `observe_probe`。
- 事件与封禁：告警转 `AntiScanEventDto`（上限 1000，id 递增）；若 `auto_block && severity=="high"` 且不在 allow list、封禁未满 32 条，则创建 `AntiScanBlockDto`，设置 `expires_unix_ms = now + ttl*60*1000`，并惰性打开动态 `WfpEngine` 调用 `add_inbound_ip_block("AntiScan", ip, WEIGHT_BLOCK, summary)`；WFP 写入失败只记日志，不丢失封禁记录。
- 持久化与恢复：状态存 %ProgramData%\WinAppGuard\antiscan\state.json schema 1（settings/events/blocks）；启动恢复未到期封禁并重加动态过滤器；维护线程每 1 秒清理到期封禁（删除对应 V4/V6 入站 key、`reset_source`），每 5 秒保存状态；停止保存状态并关闭动态引擎（过滤器自动撤销）。
- IPC 与界面：`crates/svc/src/router.rs` 注册 `query.antiscan`（Read）、`write.antiscan.configure`/`write.antiscan.release`/`write.antiscan.clear`（Write，需提权）；`crates/svc/src/builtin.rs:AntiScanModule`（order 80）启停服务；`crates/ui/src/app.rs:protection_page` 内 `AntiScan` 子页经 `spawn_antiscan_query`（`RefreshTask::AntiScan` 1500ms）刷新并显示事件、封禁与设置。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/security.rs` | IPC DTO | `AntiScanSettingsDto`、`AntiScanView`、`AntiScanConfigureRequest` | 字段与路由请求对齐 |
| `crates/contracts/src/commands.rs` | 命令声明 | `QUERY_ANTISCAN`、`CONFIGURE_ANTISCAN`、`RELEASE_ANTISCAN_BLOCK`、`CLEAR_ANTISCAN` | 读/写权限分级 |
| `crates/antiscan/src/analyzer.rs` | 扫描阈值分析 | `AntiScanAnalyzer`、`Sensitivity`、`Alert` | TCP/UDP/ICMP 阈值、协议冷却与升级 |
| `crates/antiscan/src/packet.rs` | 探针头解析 | `parse_probe_packet`、`parse_syn_packet`、`SynPacket` | Ethernet/VLAN/raw、IPv4/IPv6 扩展头、拒绝分片；不读 payload |
| `crates/antiscan/src/dedup.rs` | 探针去重 | `ProbeDeduplicator` | TCP 2s/UDP 300ms/ICMP 2s，上限 4096 |
| `crates/antiscan/src/udp_listeners.rs` | UDP 监听端口表 | `UdpListenerTable` | 5s 刷新，Windows GetExtendedUdpTable，可注入测试 |
| `crates/antiscan/src/local_ip.rs` | 本机地址枚举 | `local_ip_addresses` | GetAdaptersAddresses，失败返回空 |
| `crates/svc/src/antiscan.rs` | 服务抓包与封禁 | `AntiScanService`、`ingest_probe_for_test`、`ingest_udp_for_test`、`ingest_icmp_for_test`、`note_udp_stats`、`release_expired_for_test` | 多网卡线程、UDP 监听表/安全阀、维护线程、状态持久化 |
| `crates/wfp/src/engine.rs` | 入站封禁写入 | `WfpEngine::add_inbound_ip_block`、`inbound_ip_filter_key` | ALE_AUTH_RECV_ACCEPT V4/V6，非持久 |
| `crates/wfp/src/lib.rs` | WFP 导出 | `INBOUND_LAYERS`、`inbound_ip_filter_key` | 入站层常量 |
| `crates/svc/src/builtin.rs` | 模块适配 | `AntiScanModule` | order 80 |
| `crates/svc/src/router.rs` | IPC 路由 | `QUERY_ANTISCAN`、`RELEASE_ANTISCAN_BLOCK` | release 空值释放全部 |
| `crates/ui/src/app.rs` | 反扫描子页 | `protection_page`、`spawn_antiscan_query` | 防护页子页签，提权写操作 |
| `crates/ui/src/refresh.rs` | 刷新任务 | `RefreshTask::AntiScan` | 1500ms 节流 |

## 4. 数据流 / 关键流程

1. 服务启动 `AntiScanModule` → `AntiScanService::start`：默认关闭时不启动线程；从状态文件加载设置/事件/封禁，存在未到期封禁时尝试打开动态引擎并恢复过滤器记录对应的入站筛选器。
2. 启用抓包后，各活动非回环网卡线程只读取 SYN 头；服务过滤允许名单、本机/回环/组播/未指定来源，交给分析器判定。
3. 命中阈值产出事件并写入状态；高危且允许自动封禁时创建封禁记录并尝试写动态 WFP 入站过滤器；维护线程秒级清理到期封禁并推进持久化。
4. 界面定时查询 `query.antiscan` 渲染状态、事件与封禁；设置与解除/清空通过提权写命令提交，服务端更新分析器/过滤器/状态文件后返回最新 `AntiScanView`。

## 5. 对外接口

- IPC 命令：
  - `query.antiscan` → `AntiScanView`。
  - `write.antiscan.configure`（`AntiScanConfigureRequest`：enabled/sensitivity/detectUdp/detectIcmp/autoBlock/blockTtlMinutes/allowList）→ `AntiScanView`。
  - `write.antiscan.release`（`ValueRequest`，value 为空释放全部）→ `AntiScanView`。
  - `write.antiscan.clear` → `AntiScanView`（清空事件并释放全部封禁）。
- Rust 库：`antiscan` crate 提供 `AntiScanAnalyzer`、`parse_probe_packet`、`parse_syn_packet`、`ProbeDeduplicator`、`UdpListenerTable`、`local_ip_addresses`；`wfp` 提供入站 IP 封禁写入与键生成。
- 数据：%ProgramData%\WinAppGuard\antiscan\state.json schema 1；状态文件损坏由 `JsonStateFile` 改名备份。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_SERVICE_DATA_DIR` 覆盖服务数据目录。
- 第三方：Npcap 运行时动态加载（需安装且允许 WinPcap 兼容模式）；WFP API 动态会话。
- 数据表：无 SQLite 表；设置/事件/封禁保存在状态 JSON。

## 7. 已知限制与注意事项

- 旧 C# `%ProgramData%\WinAppGuard\antiscan\state.json`（`blockMinutes`/`allowlist`/`address`/`blockedUntilUtc`）由 `load_legacy_csharp_state` 兼容读取；服务只在状态快照相对 `last_persisted` 变化时保存，避免只读旧文件启动/停止时反复报 `拒绝访问`。
- 检测默认关闭；开启后抓 TCP SYN、UDP 与 ICMP Echo（非首分片/异常包跳过），不读取载荷；UDP 仅统计有活动监听端口的目标，丢包率 >1% 暂停 UDP 检测 10 分钟；事件含 protocol 与 probe_count；检测失败/无权限降级。
- 目的地址集合每 30 秒刷新，网卡地址快速变化时可能短暂漏判；本机地址枚举失败时服务不把任意目的视为本机，避免把出站流误判为扫描。
- 自动封禁只针对 high 级事件且未列入 allow list，封禁上限 32 条、TTL 可配置（默认 10 分钟）；WFP 写入失败时仍保留封禁记录并在日志记录错误，到期仍会清理记录。
- 租约封禁在动态会话中生效，服务停止/崩溃后过滤器撤销，重启仅重加状态文件中未到期记录；同一来源同级告警 10 分钟冷却，high 升级可突破。

- P7–P9 模块顺序调整后，`AntiScanModule` 仍为 order 80，`NetworkBlockService` 为 order 95；反扫描告警与封禁状态不受 IDS/事件链默认关闭影响，当前模块总数 18（新增 dns-monitor order 45）。
- 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。

- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-016](../../invariants.md) —— 临时封禁只用动态 WFP 会话与非持久过滤器，停止自动撤销，重启仅恢复未到期记录。
- [INV-017](../../invariants.md) —— 检测默认关闭、只解析报文头不读载荷，Npcap 缺失/权限失败降级而不崩溃。
- [INV-028](../../invariants.md) —— 独立 DNS 监控同属默认关闭、只解析元数据的检测模块。
- [INV-008](../../invariants.md) —— 反扫描写命令要求提权客户端，服务端按令牌判定。
- [INV-004](../../invariants.md) —— 受保护进程只允许放行，不能被阻止规则命中。

## 9. 设计理由

- [反扫描与局域网检测独立抓包会话且默认关闭](../../decisions/反扫描与局域网检测独立抓包会话且默认关闭.md) —— 检测功能与流量统计复用 Npcap 封装但不共享会话，默认关闭控制常驻开销。

## 10. 已知坑点

- [入站IP封禁层与地址族校验](../../pitfalls/入站IP封禁层与地址族校验.md) —— WFP 过滤规格必须允许与地址族一致的入站层，否则 `validate_spec` 会拒绝入站封禁。
