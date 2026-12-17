# 隐性依赖与模块拓扑

> 只记「改 A 会牵连谁」的认知型依赖；技术栈、目录职责、分层图归 `architecture.md`。缺信息留空或标 `?`，禁编造。

## 模块

### contracts

- 路径：`crates/contracts/`
- 职责：为 svc 与 ui 提供 IPC 帧、命令声明、权限策略表、错误码与管道客户端。
- 对外暴露：`PROTOCOL_VERSION`、`PIPE_NAME`、`SERVICE_NAME`、`DECLARED_COMMANDS`、`CommandPolicyTable`、`PipeClient`、`ServiceRequest`、`ServiceResponse`、`StatusPayload`、`RuleDto`、`RulesView`、`StrictStatusResult`、`AuditQueryResult`、`DnsQueryResult`、`ConfigIntegrityView`、`TrafficView`、`TrafficConfigRequest`、`TrafficClearResult`、`ValueRequest`、`GuardResult`、`AntiScanView`、`AntiScanConfigureRequest`、`LanView`、`LanConfigureRequest`、`LanBlockRequest`、`SecurityView`、`IdsView`、`IdsCommandRequest`、`NetworkDetectionView`、`NetworkRequest`、`IncidentsView`、`IncidentDetailView`、`IncidentCommandRequest`、`FirstRequestPromptView`、`FirstRequestPromptDecisionRequest`、`DnsMonitorView`、`DnsMonitorConfigureRequest`、`ProcessProfileDto`、`ProcessProfilesView`、`ProcessHealthDto`、`AuthChallengeResponse`、`AuthCheckResponse`。
- 关键依赖：`ui/svc` → `contracts`；`contracts` 不依赖其他业务 crate。
- 隐性牵连：修改命令名、错误码字符串、`StatusPayload` 字段、规则/记录/流量/安全 DTO 参数名或 `PROTOCOL_VERSION` 必须同步 `crates/svc/src/router.rs`、`crates/svc/src/control_plane.rs`、`crates/svc/src/selftest.rs`、`crates/contracts/src/client.rs` 与 `crates/ui/src/app.rs`，否则管道握手、各功能反序列化或写操作命令校验会静默失败；`crates/contracts/src/security.rs` DTO 被 P4/P5/P6 页面与服务端共享；ids.rs/network.rs/incidents.rs/prompt.rs/protected.rs 被 P7–P9 服务与 UI 共享；dnsmon.rs 与 process.rs 分别被独立 DNS 监控、健康度/画像页与对应路由/状态字段共享。修改 `RuleDto.remote_ip`、`StatusPayload` 新字段、`AuthEnvelope` 或签名辅助 `request_signing_bytes` 必须同步服务端验签、UI 签名器、规则导入导出与 CLI。
- 相关约束：[INV-001](invariants.md)、[INV-002](invariants.md)
- 代码索引：见 [features/控制面协议/README.md](features/控制面协议/README.md)
- 易错点：无专属条目，协议权限失败关闭要求见 [invariants.md](invariants.md)
- 决策依据：见 [decisions/协议采用v5并保留受保护模式签名位.md](decisions/协议采用v5并保留受保护模式签名位.md)

### corelib

- 路径：`crates/corelib/`
- 职责：提供路径、原子状态文件、JSONL/按天日志、单实例、时钟、TCP 连接扫描、Authenticode 签名校验、DNS 缓存读取与 DNS ETW 会话。
- 对外暴露：`AppPaths`、`JsonStateFile`、`JsonlEventLog`、`FileLog`、`SingleInstance`、`scan_tcp_connections_with_cache`、`verify_authenticode`、`read_dns_cache_snapshot`、`DnsEtwMonitor`。
- 关键依赖：`svc/ui` → `corelib`；`corelib` 不依赖 `contracts`、`wfp`、`svc`、`ui`。
- 隐性牵连：修改 `AppPaths` 默认目录或环境变量名会改变服务日志、界面设置、rules-state.json、winappguard.db、audit-settings.json、config/ 与基线文档位置，需同步 [system-resources.md](system-resources.md) 与 `crates/corelib/src/paths.rs`；修改 `port_from_raw`、进程路径缓存或 `verify_authenticode` 语义会影响连接页展示；修改 `DnsQueryEvent` 字段或 `DnsEtwMonitor` 订阅接口会影响 DNS 服务与审计；修改 `query_process_path` 公开导出会影响连接页与流量端口归属；修改 `JsonStateFile` 外壳格式会影响设置/规则/配置状态兼容；修改 `boot_time_unix_ms` 会影响「下次重启」规则到期判断。
- 隐性牵连（兼容修复）：`JsonStateFile::load` 的 BOM 剥离与 envelope 防误读影响所有 JSON 状态；旧 C# SQLite 迁移只在 `history::HistoryDb::open` 内完成，新增旧表转换需同步 `legacy_table_names`/`migrate_legacy_csharp_schema` 与 `legacy_migration_tests.rs`；只读旧文件依赖各服务 `last_persisted` 比较跳过无效保存，见 [pitfalls/旧Csharp数据库与状态文件兼容.md](pitfalls/旧Csharp数据库与状态文件兼容.md)。
- 相关约束：[INV-007](invariants.md)
- 代码索引：见 [features/状态与日志存储/README.md](features/状态与日志存储/README.md) 与 [features/界面外壳与连接扫描/README.md](features/界面外壳与连接扫描/README.md)
- 易错点：见 [pitfalls/crate命名为core导致派生宏解析失败.md](pitfalls/crate命名为core导致派生宏解析失败.md)、[pitfalls/TCP端口字节序解码错误.md](pitfalls/TCP端口字节序解码错误.md)
- 决策依据：空 —— 暂无顶层决策记录

### wfp

- 路径：`crates/wfp/`
- 职责：封装 Windows Filtering Platform，提供会话、子层、过滤器 CRUD、DACL 巡检和受保护进程校验。
- 对外暴露：`WfpEngine`、`FilterSpec`、`FilterAction`、`SUBLAYER_KEY`、`OUTBOUND_LAYERS`、`INBOUND_LAYERS`、`build_filter_key`、`ip_filter_key`、`inbound_ip_filter_key`、`program_target_filter_key`、`WEIGHT_ALLOW_TARGET`、`add_program_target_filter_scoped`、`FirstRequestSession`、`validate_program_path`、`wfp-smoke` 二进制。
- 关键依赖：`svc` 与 `rules` → `wfp`；`wfp` 只依赖 `windows-sys`、`sha2`、`thiserror`。
- 隐性牵连：修改 `crates/wfp/src/guid.rs:SUBLAYER_KEY`、`SUBLAYER_WEIGHT`、`build_filter_key` 种子格式或 `crates/wfp/src/naming.rs:DESCRIPTION_ROOT` 会导致既有持久过滤器失联且清理不到；修改 `StrictSession` 的 `strict|allow`/`strict|blockall` 键种子或权重排序会影响严格模式放行与阻止全部；修改 `crates/wfp/src/engine.rs:validate_spec_fields`/`INBOUND_LAYERS`/`add_inbound_ip_block` 会影响反扫描与局域网入站临时封禁的地址族与层校验；修改 `program_target_filter_key`/目标过滤器权重/`FirstRequestSession` 会同时影响目标 IP 规则与首次请求拦截语义（见坑点文档）；修改 `crates/wfp/src/block_events.rs` 的事件解析或回调语义会影响审计拦截记录；修改 `PIPE_SDDL` 在 `svc` 而非本 crate，但 `wfp::dacl` 的 SDDL 解析被控制面复用。
- 相关约束：[INV-004](invariants.md)、[INV-005](invariants.md)、[INV-006](invariants.md)
- 代码索引：见 [features/WFP过滤封装/README.md](features/WFP过滤封装/README.md)
- 易错点：见 [pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md](pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md)、[pitfalls/入站IP封禁层与地址族校验.md](pitfalls/入站IP封禁层与地址族校验.md)
- 决策依据：见 [decisions/WFP过滤器使用确定性键与V4V6事务.md](decisions/WFP过滤器使用确定性键与V4V6事务.md)

### rules

- 路径：`crates/rules/`
- 职责：规则领域模型、规则名、到期/作用域编码、分组清理、导入导出校验、文件夹快照扫描与严格模式放行规划。
- 对外暴露：`Rule`、`RuleBook`、`RuleExpiry`、`RuleScope`、`RuleExportDocument`、`plan_strict_permitted`、`scan_folder_exe`、`Rule::new_program_target`、`RuleBook::add_program_target`、`build_program_rule_name_target`。
- 关键依赖：`svc` → `rules`；`rules` 依赖 `contracts` 与 `wfp::validate_program_path`，不打开 WFP 会话。
- 隐性牵连：修改 `Rule` 序列化字段（含 `remote_ip`）会改变 rules-state.json schema 1 与导出 `RemoteIp` 字段，需同步 `RuleManager`/WFP 后端/UI 规则页兼容；修改规则名生成或 `RuleExpiry::encode` 格式会改变服务端规则名/过滤器键与导出文件；修改 `RuleScope` 解析需兼容旧 4 段标记。
- 相关约束：[INV-004](invariants.md)、[INV-010](invariants.md)
- 代码索引：见 [features/规则管理与严格模式/README.md](features/规则管理与严格模式/README.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/规则元数据由服务端状态文件权威保存.md](decisions/规则元数据由服务端状态文件权威保存.md)

### history

- 路径：`crates/history/`
- 职责：SQLite 审计/DNS/流量累计仓储，提供表结构初始化、分页筛选查询、清空、按天数/条数裁剪、流量累计覆盖保存与损坏库备份重建。
- 对外暴露：`HistoryDb`、`HistoryError`、`SCHEMA_VERSION`（v2）、`upsert_incident`、`get_incident`、`query_incidents`、`prune_incidents`、`clear_incidents`。
- 关键依赖：`svc` → `history` → `contracts` + `rusqlite`；界面不依赖本 crate。
- 隐性牵连：修改表结构或 schema 版本会影响已存在的 `winappguard.db`，当前 v1→v2 幂等迁移已加事件链三表，新增表必须继续幂等迁移；修改查询字段/排序会同步影响 `AuditService::query`、`DnsService::query` 与 UI 记录页；修改 `traffic_programs`/`traffic_adapters` 列会影响流量累计跨重启恢复；`open_in_memory` 用于服务打开磁盘库失败时的降级路径。
- 相关约束：[INV-011](invariants.md)
- 代码索引：见 [features/审计与DNS记录/README.md](features/审计与DNS记录/README.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/历史数据库统一服务端写入.md](decisions/历史数据库统一服务端写入.md)

### configguard

- 路径：`crates/configguard/`
- 职责：只读采集 hosts/代理/PAC/WinHTTP/策略/DNS 配置，归一化 hosts，维护基线与观察值并产生变化事件。
- 对外暴露：`collect_snapshot`、`normalize_hosts`、`ConfigAnalyzer`、`ConfigState`、`ConfigEntry`、`ConfigChange`、`ConfigItem`。
- 关键依赖：`svc` → `configguard`；只依赖 `serde` 与只读注册表 Win32 API，不依赖该 workspace 其他 crate。
- 隐性牵连：修改 `ConfigEntry`/`ConfigState` 序列化字段会影响 config/state.json schema 1；修改 `KIND_*` 名称或 scope 规则会使既有基线与当前项 key 不匹配；修改冷却时间会影响事件频率。
- 相关约束：[INV-012](invariants.md)
- 代码索引：见 [features/本机配置完整性/README.md](features/本机配置完整性/README.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/本机配置完整性只告警不回滚.md](decisions/本机配置完整性只告警不回滚.md)

### npcap

- 路径：`crates/npcap/`
- 职责：定位/校验 Npcap、动态加载 wpcap 函数、枚举设备、提供可复用抓包会话与 TCP/UDP 报文头解析。
- 对外暴露：`npcap_info`、`NpcapInfo`、`NpcapLibrary`、`NpcapDevice`、`NpcapSession`、`CapturedPacket`、`packet::parse_packet`。
- 关键依赖：`svc` → `npcap`；`npcap` 只依赖 Windows API 动态加载，不依赖其它业务 crate；流量统计、反扫描、局域网安全通过 `svc` 各自打开独立 `NpcapSession` 复用该封装。
- 隐性牵连：修改 `is_active_non_loopback`/`PCAP_IF_*` 会直接影响流量、反扫描与局域网网卡选择（见 pitfall）；修改 `parse_packet` 会影响流量统计；修改 `NpcapSession` 接口会影响流量、反扫描与局域网三处抓包线程。
- 相关约束：[INV-013](invariants.md)、[INV-014](invariants.md)
- 代码索引：见 [features/流量统计/README.md](features/流量统计/README.md)
- 易错点：见 [pitfalls/Npcap设备flags常量与实机相反.md](pitfalls/Npcap设备flags常量与实机相反.md)
- 决策依据：见 [decisions/流量统计唯一口径使用Npcap.md](decisions/流量统计唯一口径使用Npcap.md)

### traffic

- 路径：`crates/traffic/`
- 职责：维护本地 TCP/UDP 端口归属表、程序/网卡流量聚合、实时速率与 5 分钟曲线、累计加载/导出。
- 对外暴露：`PortOwnerTable`、`PortOwner`、`resolve_endpoint`、`TrafficAggregator`、`TrafficRates`。
- 关键依赖：`svc` → `traffic` → `npcap` + `corelib` + `contracts`；不直接访问 SQLite 或启动线程。
- 隐性牵连：修改 `PortOwnerTable` 端口匹配/端口冲突规则会影响程序归属与 `unattributed`；修改 `TrafficAggregator` 桶数量/键格式会影响 5 分钟曲线、排序与持久化恢复；修改 DTO 字段需同步 `crates/contracts/src/traffic.rs` 与 `crates/svc/src/traffic.rs`。
- 相关约束：[INV-013](invariants.md)、[INV-014](invariants.md)
- 代码索引：见 [features/流量统计/README.md](features/流量统计/README.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/流量统计唯一口径使用Npcap.md](decisions/流量统计唯一口径使用Npcap.md)、[decisions/流量累计写入SQLite而曲线仅驻留内存.md](decisions/流量累计写入SQLite而曲线仅驻留内存.md)、[decisions/流量归属基于本地端口表.md](decisions/流量归属基于本地端口表.md)

### antiscan

- 路径：`crates/antiscan/`
- 职责：TCP SYN/UDP/ICMP 报文头解析（VLAN/原始 IP/IPv6 扩展头，拒绝分片）、本机单播地址枚举、UDP 监听端口表与探针去重、扫描检测滑动窗口/冷却分析；不执行 I/O 或启动线程（Windows 枚举 API 除外）。
- 对外暴露：`Sensitivity`、`Alert`（含 protocol/probe_count）、`AntiScanAnalyzer`、`ProbeProtocol`、`InboundProbe`、`parse_probe_packet`、`parse_syn_packet`、`ProbeDeduplicator`、`UdpListenerTable`、`local_ip_addresses`。
- 关键依赖：`svc` → `antiscan`；只依赖标准库与 `windows-sys`（IpHelper），不依赖 `wfp`/`npcap`/`svc`。
- 隐性牵连：修改阈值（TCP/UDP/ICMP 标准/保守）、时间窗、协议冷却键或 UDP 安全阀会直接影响 `AntiScanService` 告警与自动封禁触发；修改 `parse_probe_packet` 的 VLAN/IPv6 扩展头/分片处理会影响 TCP/UDP/ICMP 识别漏报；`UdpListenerTable` 过滤决定 UDP 目标端口是否计数；`Alert` 字段需与 `crates/contracts/src/security.rs:AntiScanEventDto` 映射保持同步。
- 相关约束：[INV-016](invariants.md)、[INV-017](invariants.md)
- 代码索引：见 [features/反扫描/README.md](features/反扫描/README.md)
- 易错点：见 [pitfalls/入站IP封禁层与地址族校验.md](pitfalls/入站IP封禁层与地址族校验.md)
- 决策依据：见 [decisions/反扫描与局域网检测独立抓包会话且默认关闭.md](decisions/反扫描与局域网检测独立抓包会话且默认关闭.md)

### lan

- 路径：`crates/lan/`
- 职责：解析局域网二层/邻居/名称解析帧，维护有界设备表、OUI 厂商、信任/基线状态与四类安全分析器；提供 ARP 缓存读取、虚拟网卡过滤、网关/DHCP 环境快照与后台主动扫描。
- 对外暴露：`LanAnalyzer`、`LanDevice`、`LanEventDraft`、`vendor_for_mac`、`arp_cache_entries`、`is_virtual_adapter`、`snapshot_environment`、`scan_lan`、`enumerate_hosts`、`canonical_trust_token`。
- 关键依赖：`svc` → `lan`；只依赖标准库、`serde` 与 `windows-sys`（IpHelper/Ndis），不依赖 `npcap`/`wfp`/`svc`。
- 隐性牵连：修改帧解析或分析器基线/冷却会影响 `LanService` 事件与自动封禁；修改 `LanDevice`/`LanEventDraft` 字段会影响服务状态序列化与 DTO 映射；`is_virtual_adapter` 同时影响抓包选卡与主动扫描/环境枚举；`scan_lan` 的并发/停止标志影响后台线程生命周期；修改设备表上限/淘汰会影响状态文件与界面设备页；trusted 标记与 MAC 信任抑制由 `crates/svc/src/lan.rs` 计算。
- 相关约束：[INV-016](invariants.md)、[INV-017](invariants.md)
- 代码索引：见 [features/局域网安全/README.md](features/局域网安全/README.md)
- 易错点：见 [pitfalls/入站IP封禁层与地址族校验.md](pitfalls/入站IP封禁层与地址族校验.md)
- 决策依据：见 [decisions/反扫描与局域网检测独立抓包会话且默认关闭.md](decisions/反扫描与局域网检测独立抓包会话且默认关闭.md)

### dnsmon

- 路径：`crates/dnsmon/`
- 职责：独立可选 DNS 监控纯逻辑：系统 DNS 枚举缓存、DNS 绕过计数、UDP/53 DNS 响应元数据解析（QNAME/QTYPE/A/AAAA 最小 TTL）与 TTL 聚合。
- 对外暴露：`BypassDetector`、`FlowObservation`、`system_dns_servers`、`parse_dns_response`、`TtlTracker`、`parse_frame`、`observe_frame`。
- 关键依赖：`svc` → `dnsmon` → `contracts` + `windows-sys`；不直接打开 Npcap 会话或写状态/WFP。
- 隐性牵连：修改 DNS 解析安全上限或 TTL 判定（短 <=60s、suspicious 规则）会影响 `DnsMonitorService` 统计与健康/DNS 页；`system_dns_servers` 刷新周期（1 分钟）影响绕过判定；不得把 TTL 统计并入 `traffic` 字节口径（见 INV-028）。
- 相关约束：[INV-028](invariants.md)
- 代码索引：见 [features/独立DNS监控/README.md](features/独立DNS监控/README.md)
- 易错点：见 [pitfalls/DNS监控与流量统计边界.md](pitfalls/DNS监控与流量统计边界.md)
- 决策依据：见 [decisions/独立DNS监控默认关闭且与流量统计分离.md](decisions/独立DNS监控默认关闭且与流量统计分离.md)

### svc

- 路径：`crates/svc/`
- 职责：Windows 服务入口、SCM 生命周期、模块宿主、控制面管道服务器、命令路由与自检。
- 对外暴露：`svc.exe` CLI、Windows 服务 `WinAppGuardSvc`、`ServiceRuntime`、`ModuleHost`、`CommandRouter`。
- 关键依赖：`svc` → `contracts` + `corelib` + `wfp` + `rules` + `history` + `configguard` + `npcap` + `traffic` + `antiscan` + `lan`；`ui` 通过控制面管道依赖 `svc` 的协议行为。
- 隐性牵连：内置模块当前 18 个（storage 1、wfp 10、process 15、rules 20、audit 30、dns 40、dns-monitor 45、config-integrity 50、traffic 60、new-program-guard 70、antiscan 80、lan 90、network-block 95、first-request-guard 97、ids 100、network 110、incidents 115、control-plane 120），修改模块名称或 order 会影响 `status.modules`、自检输出和 `ui` 状态栏模块摘要；修改 `ControlPlaneServer::start`、`client_permissions`、受保护签名验证或 `PIPE_SDDL` 会影响管道权限、写命令/Alert 判定与停止唤醒；修改 `CommandRouter::new` 注册集合会触发 `CommandPolicyTable::validate_against` 启动失败；修改 `RuleManager` 状态字段会改变 rules-state.json 兼容；`RulesModule` 维护线程周期决定到期与锁网撤销；`ServiceShared` 中 `HistoryDb`/`SettingsStore`/新程序守卫/反扫描/局域网服务的路径与打开失败回退会同时影响记录页、防护页与临时封禁状态；`TrafficService`/`AntiScanService`/`LanService`/`DnsMonitorService`/`ProcessService`/`NetworkDetectionService`/`IdsService`/`IncidentService`/`FirstRequestGuardService`/`NetworkBlockService` 的线程与持久化生命周期会直接影响对应页面数据、句柄/子进程占用和动态 WFP 过滤器；`protected` 配置损坏会使 control-plane 启动失败；修改 `apply_first_request_decision`/目标过滤器会影响首次请求规则语义；修改 `historian v2` 表结构需保持幂等迁移。
- 相关约束：[INV-003](invariants.md)、[INV-001](invariants.md)、[INV-002](invariants.md)、[INV-008](invariants.md)、[INV-015](invariants.md)、[INV-016](invariants.md)、[INV-017](invariants.md)
- 代码索引：见 [features/服务运行时/README.md](features/服务运行时/README.md)
- 易错点：见 [pitfalls/入站IP封禁层与地址族校验.md](pitfalls/入站IP封禁层与地址族校验.md)
- 决策依据：见 [decisions/服务模块失败隔离与有限重启.md](decisions/服务模块失败隔离与有限重启.md)、[decisions/规则元数据由服务端状态文件权威保存.md](decisions/规则元数据由服务端状态文件权威保存.md)、[decisions/提权写命令通过UAC助手复用同一管道协议.md](decisions/提权写命令通过UAC助手复用同一管道协议.md)、[decisions/历史数据库统一服务端写入.md](decisions/历史数据库统一服务端写入.md)、[decisions/审计域名推测与DNS ETW分开.md](decisions/审计域名推测与DNS ETW分开.md)、[decisions/本机配置完整性只告警不回滚.md](decisions/本机配置完整性只告警不回滚.md)、[decisions/流量统计唯一口径使用Npcap.md](decisions/流量统计唯一口径使用Npcap.md)、[decisions/流量累计写入SQLite而曲线仅驻留内存.md](decisions/流量累计写入SQLite而曲线仅驻留内存.md)、[decisions/流量归属基于本地端口表.md](decisions/流量归属基于本地端口表.md)、[decisions/新程序临时阻止复用提权写路径.md](decisions/新程序临时阻止复用提权写路径.md)、[decisions/反扫描与局域网检测独立抓包会话且默认关闭.md](decisions/反扫描与局域网检测独立抓包会话且默认关闭.md)

### ui

- 路径：`crates/ui/`
- 职责：egui 桌面外壳（14 页）、连接页、健康度/程序画像页、新程序提醒/首次请求弹窗、规则/严格模式页、记录/DNS/流量/防护（配置完整性/反扫描/局域网安全）页、IDS/网络检测/事件链页、IP 归属后台查询与设置、CLI/doctor/诊断包、受保护签名器初始化、状态栏、刷新调度、提权调用、托盘（原版 app.ico）、主题（跟随系统/浅/深）与本地化。
- 对外暴露：`ui.exe` 图形入口与 `--check` 无窗口自检。
- 关键依赖：`ui` → `contracts` + `corelib`；后台调用控制面查询与提权写命令读取/修改 `svc` 状态；新程序记录本地读写 first-seen-programs.json，不直连服务端状态或 WFP；IP 归属查询（`ip_ownership.rs`）仅在设置显式开启后连接固定 `whois.cymru.com:43` 且只发送公网 IP。
- 隐性牵连：修改 `WagApp` 的页面（新增 Health/Profiles 与首次请求卡片）、连接字段/表头排序/铺满列宽、`p1::filtered_connections`/`sort_summaries`、新程序页表单、规则页表单或记录/DNS/配置/流量/防护/事件链查询参数会同时影响渲染与纯逻辑测试；修改 `UiSettings` 字段（含 IP 归属默认关闭与旧 RawSettings 兼容）会改变 settings.json 语义；修改 `ThemeMode`/旧 dark 兼容与系统主题读取会影响设置 schema 与主题单测；修改 icon.rs 解码或 `assets/app.ico` 会影响窗口/托盘图标；修改 cli.rs 参数/退出码/JSON 信封/诊断包会影响 CLI 与集成测试；修改 `NewProgramStore`/`NewProgramRecord` 字段会改变 first-seen-programs.json schema 与提醒冷却语义；修改 `UiRefreshScheduler` 间隔（新增 Profiles 3000ms、DnsMonitor 2000ms）会影响各页刷新频率；修改 `ip_ownership.rs` 的 `is_queryable`/请求格式/缓存会影响隐私边界与 tooltip 测试；修改 `elevation::send_command`（含 forbidden/unauthorized 回退 UAC）会同时影响规则、新程序、首次请求、安全类写操作与 `svc --elevated-ipc` 请求文件格式；修改受保护签名器初始化会影响所有控制面请求；修改自启命令格式会影响 HKCU Run 项；修改 `theme` 字体候选或 `i18n` 文案键需要同步单测与语言表；界面 DTO 解析必须与 `crates/contracts/src/records.rs`、traffic.rs、security.rs、ids.rs、network.rs、incidents.rs、prompt.rs、protected.rs 保持同步（路径均位于 `crates/contracts/src/`）。
- 相关约束：[INV-007](invariants.md)、[INV-015](invariants.md)
- 代码索引：见 [features/界面外壳与连接扫描/README.md](features/界面外壳与连接扫描/README.md)、[features/新程序联网提醒/README.md](features/新程序联网提醒/README.md)、[features/反扫描/README.md](features/反扫描/README.md)、[features/局域网安全/README.md](features/局域网安全/README.md)、[features/健康度与程序画像/README.md](features/健康度与程序画像/README.md)、[features/独立DNS监控/README.md](features/独立DNS监控/README.md)、[features/IP归属查询/README.md](features/IP归属查询/README.md)
- 易错点：见 [pitfalls/界面连接搜索匹配不到大写状态.md](pitfalls/界面连接搜索匹配不到大写状态.md)
- 决策依据：见 [decisions/连接页本地扫描与统一刷新调度.md](decisions/连接页本地扫描与统一刷新调度.md)、[decisions/提权写命令通过UAC助手复用同一管道协议.md](decisions/提权写命令通过UAC助手复用同一管道协议.md)、[decisions/历史数据库统一服务端写入.md](decisions/历史数据库统一服务端写入.md)、[decisions/本机配置完整性只告警不回滚.md](decisions/本机配置完整性只告警不回滚.md)、[decisions/新程序临时阻止复用提权写路径.md](decisions/新程序临时阻止复用提权写路径.md)、[decisions/反扫描与局域网检测独立抓包会话且默认关闭.md](decisions/反扫描与局域网检测独立抓包会话且默认关闭.md)、[decisions/独立DNS监控默认关闭且与流量统计分离.md](decisions/独立DNS监控默认关闭且与流量统计分离.md)、[decisions/IP归属默认关闭且仅发送公网IP.md](decisions/IP归属默认关闭且仅发送公网IP.md)、[decisions/局域网简化点主动扫描后台化与虚拟网卡过滤.md](decisions/局域网简化点主动扫描后台化与虚拟网卡过滤.md)
### protected

- 路径：`crates/protected/`
- 职责：ECDSA P-256 CNG 密钥/签名验签、DPAPI 用户级加密、所有者 ACL/SDDL、ProtectedStore 配置/密钥生命周期与旧 C# 配置/PKCS#8 兼容。
- 对外暴露：`ProtectedStore`、`ProtectedModeConfig`、`KeyMaterial`、`OwnerSigner`、`dpapi_protect/unprotect`、`sign_with_private_key`、`verify_with_public_key`、`current_user_sid`、`apply_owner_only_acl`、`owner_pipe_sddl`。
- 关键依赖：`svc` 与 `ui` → `protected`；`protected` 依赖 `contracts::RequestSigner` 与 `windows-sys` 密码学/安全 API。
- 隐性牵连：修改 `ProtectedModeConfig` 字段/序列化、指纹长度或密钥 blob 格式会破坏旧 C# 配置与已生成密钥（见坑点）；`owner_pipe_sddl` 变更会改变受保护管道 DACL；`request_signing_bytes`/签名格式变更会同时影响客户端与服务端验签。
- 相关约束：[INV-018](invariants.md)、[INV-008](invariants.md)
- 代码索引：见 [features/受保护模式与交付/README.md](features/受保护模式与交付/README.md)
- 易错点：见 [pitfalls/旧版受保护模式配置与PKCS8私钥兼容.md](pitfalls/旧版受保护模式配置与PKCS8私钥兼容.md)
- 决策依据：见 [decisions/受保护模式失败关闭与旧版配置兼容.md](decisions/受保护模式失败关闭与旧版配置兼容.md)

### ids

- 路径：`crates/ids/`
- 职责：FlowCollector、beaconing/scan/lateral/DNS 滑动窗口规则、抑制匹配、ThreatFox CSV IOC 库。
- 对外暴露：`IdsAnalyzer`、`FlowObservation`、`DnsObservation`、`IdsFinding`、`ThreatFoxIocStore`、`IocMatch`。
- 关键依赖：`svc` → `ids` → `contracts` + `serde`；不依赖 `wfp`/`npcap`/线程。
- 隐性牵连：修改阈值/冷却/系统进程排除会影响告警噪声与自动封禁策略；修改 `IdsFinding`/DTO 字段映射会同时影响 ids_service.rs 与 UI/CLI；IOC CSV 解析兼容性影响 ThreatFox 数据加载。
- 相关约束：[INV-021](invariants.md)
- 代码索引：见 [features/IDS检测/README.md](features/IDS检测/README.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/检测模块默认关闭与轮询降级.md](decisions/检测模块默认关闭与轮询降级.md)

### netdetect

- 路径：`crates/netdetect/`
- 职责：eve.json 解析/增量读取、规则分类与拼接/yaml 渲染、网络封禁目标校验。
- 对外暴露：`parse_eve_line`、`read_eve_new`、`rule_category_for`、`build_rules_plan`、`write_active_rules`、`render_suricata_yaml`、`validate_network_block`。
- 关键依赖：`svc` → `netdetect` → `contracts`；不启动进程/不写 WFP。
- 隐性牵连：修改分类/规则拼接/文件偏移行为会影响 `NetworkDetectionService` 告警与状态；修改 `validate_network_block` 会影响网络封禁与 IDS 封禁目标校验。
- 相关约束：[INV-021](invariants.md)、[INV-016](invariants.md)
- 代码索引：见 [features/网络检测/README.md](features/网络检测/README.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/检测模块默认关闭与轮询降级.md](decisions/检测模块默认关闭与轮询降级.md)

### processmon

- 路径：`crates/processmon/`
- 职责：Toolhelp32 进程快照表与轮询监视器、LOLBin 匹配、程序画像存储与原子保存、进程路径查询、健康度事件计数。
- 对外暴露：`ProcessTable`、`ProcessMonitor`（`delivered_events`/`dropped_events`）、`ProcessEvent`、`LolbinMatcher`、`ProgramProfileStore`（`set_lolbin_rule`）、`query_process_paths`。
- 关键依赖：`svc` → `processmon` → `windows-sys`；不依赖 ETW/WFP。
- 隐性牵连：修改轮询间隔/事件差分/PID 复用处理会影响事件链与 IDS 流归属；`ProgramProfile` 字段（含可选 `lolbin_rule`）改动影响 program-profiles.json 与程序画像页，旧 JSON 必须保持可读；LOLBin 规则改动同时影响事件链 Story 与画像 LOLBin 字段；事件计数用于 `ProcessService::health` 与健康度页。
- 相关约束：[INV-019](invariants.md)、[INV-021](invariants.md)
- 代码索引：见 [features/事件链/README.md](features/事件链/README.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/检测模块默认关闭与轮询降级.md](decisions/检测模块默认关闭与轮询降级.md)

### incidents

- 路径：`crates/incidents/`
- 职责：有界 TelemetryBus、三条 Story IncidentEngine、裁决与 JSON/Markdown 导出。
- 对外暴露：`TelemetryBus`、`TelemetryEvent`、`IncidentEngine`、`IncidentEngineOptions`、`verdict_incident`、`export_incident_json`、`export_incident_markdown`。
- 关键依赖：`svc` → `incidents` → `contracts` + `serde`；不直接访问 SQLite。
- 隐性牵连：修改事件枚举/引擎 Story/上限会影响 incident_service.rs 消费、SQLite v2 写入与 UI 展示；`command_line` 不得加入 DTO/持久化字段；裁决格式需与 UI 导出匹配。
- 相关约束：[INV-019](invariants.md)、[INV-011](invariants.md)
- 代码索引：见 [features/事件链/README.md](features/事件链/README.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/检测模块默认关闭与轮询降级.md](decisions/检测模块默认关闭与轮询降级.md)
### 本轮旧版修复项的跨模块牵连

- 严格模式范围：`crates/rules/src/strict.rs` 的 `StrictAllowEntry`/plan 与 `crates/wfp/src/strict.rs:StrictAllowItem`/`StrictSession` 必须同步修改；`crates/svc/src/rules.rs` 负责转换与刷新；任何新增 RuleScope/过滤条件都需同时改两处与 `admin_wfp` 集成测试。
- 规则篡改巡检：`FirewallBackend` 新增 `rule_present/sublayer_present/ensure_sublayer_present`，WFP 后端过滤器 key 规则变化（如 `RuleAllowOnlyBlock`/`RuleAllowTarget`）必须同步 `rule_present` 期望 key，否则会把正常规则误判缺失并反复重建；`RulesModule` 每 10 秒调用 `check_tamper`。
- 流量采样：`crates/contracts/src/traffic.rs:TrafficStatusDto` 与 `crates/svc/src/traffic.rs` 的 `wire_packets/wire_pps/sample_factor` 必须同步；UI `traffic_page` 读取 `status.sampled`；修改 `observe_parsed` 字节缩放/包计数语义需同步流量聚合与测试。
- 审计迁移：`crates/history/src/lib.rs:migrate_audit_jsonl` 的 payload 必须保持 `crates/contracts/src/records.rs:AuditEventDto` 可反序列化；`crates/svc/src/records.rs:AuditService::new_with_audit_dirs`、`crates/svc/src/module.rs:ServiceShared` 注入的 audit/backup 目录与 `crates/svc/src/migration.rs` 必须一致；`svc --migrate` 后旧文件在 audit/backup。
- ThreatFox 运维：`crates/ids/src/ioc.rs` 的 `bad_lines`/allowlist 需与 `crates/contracts/src/ids.rs:IdsStatusDto` 新字段及 `crates/svc/src/ids_service.rs` 映射同步；`crates/netdetect/src/rules.rs:with_threatfox_datasets` 的 sid/路径需与 `crates/svc/src/network_detect.rs` 读取的 `threatfox/` 文件一致。
- 受保护模式安装：`crates/svc/src/main.rs` 的 `install/repair/rotate/reset/uninstall` 依赖 `protected` crate 的成对原子 store、`interactive_session_sid`/`is_current_process_elevated` 与 `crates/svc/src/scm.rs:service_dacl_sddl`/`set_service_owner_only_dacl`；修改任一账户/SDDL/回滚语义需同步测试。
- 状态文件并发：`crates/corelib/src/state_file.rs` 路径锁/唯一临时文件是 `rules/history/configguard/ui` 等所有 JSON 状态的共同基础；`crates/processmon/src/profile.rs` 自行实现同样唯一临时名但无全局锁；修改文件名约定需检查 `.tmp-*` 清理与迁移测试。

### 本轮新增功能的跨模块牵连

- 反扫描 UDP/ICMP：`crates/antiscan/src/{packet,analyzer,dedup,udp_listeners}.rs` 与 `crates/svc/src/antiscan.rs` 的 BPF、UDP 监听表刷新、安全阀与协议冷却键必须同步；`Alert.protocol/probe_count` 与 `crates/contracts/src/security.rs:AntiScanEventDto` 映射一致；修改任一协议阈值/去重窗口需同步 antiscan 与服务测试。
- 健康度/程序画像：`crates/contracts/src/process.rs` DTO、`crates/svc/src/process.rs:{health,query_profiles}`、`crates/svc/src/router.rs` 状态字段与 `crates/ui/src/app.rs` 两页必须同步；`ProgramProfile.lolbin_rule` 序列化需兼容旧 JSON；`StatusPayload` 新字段只能追加并保持 serde 默认。
- IP 归属：`crates/ui/src/ip_ownership.rs` 是唯一外连点，`UiSettings` 默认关闭与 `ownership_tooltip` 调用约束见 [INV-029](invariants.md)；新增任何外连/归属入口必须先过 `is_queryable` 与用户确认。
- 独立 DNS 监控：`crates/dnsmon` 纯逻辑、`crates/svc/src/dns_monitor.rs` 独立 Npcap 会话、`crates/svc/src/module.rs:ServiceShared.dns_monitor` 与 `crates/svc/src/runtime.rs` 注册、`crates/svc/src/router.rs` 命令/状态、`crates/ui/src/app.rs` DNS 安全/健康页必须同步；不得修改 `traffic` 字节口径或落原始报文，见 [INV-028](invariants.md)。
- 局域网简化点：`crates/lan/src/{environment,scan}.rs` 与 `crates/svc/src/lan.rs` 虚拟网卡过滤、后台单飞扫描、网关/DHCP 快照与 trusted 计算必须同步；`LanView` 新字段 serde 默认兼容旧服务；`SCAN_LAN` 已改为立即返回 `scanning=true`，调用方/测试需按异步生命周期处理。
