# 隐性依赖与模块拓扑

> 只记「改 A 会牵连谁」的认知型依赖；技术栈、目录职责、分层图归 `architecture.md`。缺信息留空或标 `?`，禁编造。

## 模块

### contracts

- 路径：`crates/contracts/`
- 职责：为 svc 与 ui 提供 IPC 帧、命令声明、权限策略表、错误码、公共 IP 范围解析、功能总控 DTO 与管道客户端。
- 对外暴露：`PROTOCOL_VERSION`、`PIPE_NAME`、`SERVICE_NAME`、`DECLARED_COMMANDS`、`CommandPolicyTable`、`PipeClient`、`ServiceRequest`、`ServiceResponse`、`StatusPayload`、`ModuleStatus.enabled`、`RuleDto`、`RulesView`、`RulePolicyRequest`、`RuleSetEnabledRequest`、`RuleConflictDto`、`IpRangeEntry`、`parse_ip_range_entry`、`ip_ranges_overlap`、`TOGGLEABLE_FEATURES`、`FeatureSwitchRequest`、`FeatureSwitchResult`、`StrictStatusResult`、`AuditQueryResult`、`DnsQueryResult`、`ConfigIntegrityView`、`TrafficView`、`TrafficConfigRequest`、`TrafficClearResult`、`ValueRequest`、`GuardResult`、`AntiScanView`、`AntiScanConfigureRequest`、`LanView`、`LanConfigureRequest`、`LanBlockRequest`、`SecurityView`、`IdsView`、`IdsCommandRequest`、`NetworkDetectionView`、`NetworkRequest`、`IncidentsView`、`IncidentDetailView`、`IncidentCommandRequest`、`FirstRequestPromptView`、`FirstRequestPromptDecisionRequest`、`DnsMonitorView`、`DnsMonitorConfigureRequest`、`ProcessProfileDto`、`ProcessProfilesView`、`NetworkPermissionDto`、`NetworkPermissionsView`、`ProcessHealthDto`、`TrafficDeviceDto`、`AuthChallengeResponse`、`AuthCheckResponse`。
- 关键依赖：`ui/svc` → `contracts`；`contracts` 不依赖其他业务 crate。
- 隐性牵连：修改命令名、错误码字符串、`StatusPayload` 字段、规则/记录/流量/安全 DTO 参数名或 `PROTOCOL_VERSION` 必须同步 `crates/svc/src/router.rs`、`crates/svc/src/control_plane.rs`、`crates/svc/src/selftest.rs`、`crates/contracts/src/client.rs` 与 `crates/ui/src/app.rs`，否则管道握手、各功能反序列化或写操作命令校验会静默失败；`crates/contracts/src/security.rs` DTO 被 P4/P5/P6 页面与服务端共享；ids.rs/network.rs/incidents.rs/prompt.rs/protected.rs 被 P7–P9 服务与 UI 共享；dnsmon.rs 与 process.rs 分别被独立 DNS 监控、健康度/画像页与对应路由/状态字段共享；features.rs 的 `TOGGLEABLE_FEATURES` 必须与服务端 `feature_control.rs` 映射和模块 `feature_enabled` 实现同步；iprange.rs 的解析与重叠判断被策略规则模型、冲突检测、服务端过滤器展开与 UI 输入校验共用；`crates/contracts/src/client.rs:PipeClient::is_pipe_available` 被服务单实例探测复用，修改其连接/错误判定会同时影响控制台与 SCM 重复启动检测。修改 `RuleDto.remote_ip`/策略扩展字段、`StatusPayload` 新字段、`AuthEnvelope` 或签名辅助 `request_signing_bytes` 必须同步服务端验签、UI 签名器、规则导入导出与 CLI。
- 相关约束：[INV-001](invariants.md)、[INV-002](invariants.md)、[INV-034](invariants.md)
- 代码索引：见 [features/控制面协议/控制面协议.md](features/控制面协议/控制面协议.md)、[features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md)、[features/审计与DNS记录/审计与DNS记录.md](features/审计与DNS记录/审计与DNS记录.md)、[features/流量统计/流量统计.md](features/流量统计/流量统计.md)、[features/独立DNS监控/独立DNS监控.md](features/独立DNS监控/独立DNS监控.md)
- 易错点：无专属条目，协议权限失败关闭要求见 [invariants.md](invariants.md)
- 决策依据：见 [decisions/协议采用v5并保留受保护模式签名位.md](decisions/协议采用v5并保留受保护模式签名位.md)

### corelib

- 路径：`crates/corelib/`
- 职责：提供路径、原子状态文件、JSONL/按天日志、单实例、时钟、TCP 连接扫描、Authenticode 签名校验、PE 版本资源公司名读取、DNS 缓存读取与 DNS ETW 会话。
- 对外暴露：`AppPaths`、`JsonStateFile`、`JsonlEventLog`、`FileLog`、`SingleInstance`、`scan_tcp_connections_with_cache`、`verify_authenticode`、`file_company_name`、`read_dns_cache_snapshot`、`DnsEtwMonitor`。
- 关键依赖：`svc/ui` → `corelib`；`corelib` 不依赖 `contracts`、`wfp`、`svc`、`ui`。
- 隐性牵连：修改 `AppPaths` 默认目录或环境变量名会改变服务日志、界面设置、rules-state.json、winappguard.db、audit-settings.json、config/ 与基线文档位置，需同步 [system-resources.md](system-resources.md) 与 `crates/corelib/src/paths.rs`；修改 `port_from_raw`、进程路径缓存、`verify_authenticode` 或 `file_company_name` 语义会影响连接页展示与进程公司悬浮提示；修改 `DnsQueryEvent` 字段或 `DnsEtwMonitor` 订阅接口会影响 DNS 服务与审计；修改 `query_process_path` 公开导出会影响连接页与流量端口归属；修改 `JsonStateFile` 外壳格式会影响设置/规则/配置状态兼容；修改 `boot_time_unix_ms` 会影响「下次重启」规则到期判断；修改 `SingleInstance::acquire`/`acquire_global` 的命名空间与互斥体语义会影响服务跨会话单实例与控制台重复启动判断。
- 隐性牵连（兼容修复）：`JsonStateFile::load` 的 BOM 剥离与 envelope 防误读影响所有 JSON 状态；旧 C# SQLite 迁移只在 `history::HistoryDb::open` 内完成，新增旧表转换需同步 `legacy_table_names`/`migrate_legacy_csharp_schema` 与 `legacy_migration_tests.rs`；只读旧文件依赖各服务 `last_persisted` 比较跳过无效保存，见 [pitfalls/旧Csharp数据库与状态文件兼容.md](features/审计与DNS记录/pitfalls/旧Csharp数据库与状态文件兼容.md)。
- 相关约束：[INV-007](invariants.md)
- 代码索引：见 [features/状态与日志存储/状态与日志存储.md](features/状态与日志存储/状态与日志存储.md) 与 [features/界面外壳与连接扫描/界面外壳与连接扫描.md](features/界面外壳与连接扫描/界面外壳与连接扫描.md)
- 易错点：见 [pitfalls/crate命名为core导致派生宏解析失败.md](features/状态与日志存储/pitfalls/crate命名为core导致派生宏解析失败.md)、[pitfalls/TCP端口字节序解码错误.md](features/界面外壳与连接扫描/pitfalls/TCP端口字节序解码错误.md)
- 决策依据：空 —— 暂无顶层决策记录

### wfp

- 路径：`crates/wfp/`
- 职责：封装 Windows Filtering Platform，提供会话、子层、过滤器 CRUD、DACL 巡检和受保护进程校验。
- 对外暴露：`WfpEngine`、`FilterSpec`（含 `local_port_range`/`with_local_port_range`）、`FilterAction`、`SUBLAYER_KEY`、`OUTBOUND_LAYERS`、`INBOUND_LAYERS`、`build_filter_key`、`ip_filter_key`、`inbound_ip_filter_key`、`program_target_filter_key`、`WEIGHT_ALLOW_TARGET`、`add_program_target_filter_scoped`、`FirstRequestSession`、`validate_program_path`、`wfp-smoke` 二进制。
- 关键依赖：`svc` 与 `rules` → `wfp`；`wfp` 只依赖 `windows-sys`、`sha2`、`thiserror`。
- 隐性牵连：修改 `crates/wfp/src/guid.rs:SUBLAYER_KEY`、`SUBLAYER_WEIGHT`、`build_filter_key` 种子格式或 `crates/wfp/src/naming.rs:DESCRIPTION_ROOT` 会导致既有持久过滤器失联且清理不到；修改 `StrictSession` 的 `strict|allow`/`strict|blockall` 键种子或权重排序会影响严格模式放行与阻止全部；修改 `crates/wfp/src/engine/specs.rs:validate_spec_fields`/`INBOUND_LAYERS`/`add_inbound_ip_block` 会影响反扫描与局域网入站临时封禁的地址族与层校验；修改 `crates/wfp/src/engine/specs.rs:ipv4_wfp_value` 或 IPv4 `FWP_UINT32` 条件编码会同时影响局域网范围放行、目标 IP 规则与 IP 封禁；修改 `FilterSpec.local_port_range` 或远端/本地端口映射会同时影响策略规则展开与 WFP 条件校验；修改 `program_target_filter_key`/目标过滤器权重/`FirstRequestSession` 会同时影响目标 IP 规则与首次请求拦截语义（见坑点文档）；修改 `crates/wfp/src/block_events.rs` 的事件解析、回调语义或网络事件收集选项会影响审计拦截记录与首次请求弹窗；修改 `FilterSpec::ip_range`/范围条件或 `FirstRequestSession` 的 LAN 范围列表会同时影响白名单局域网放行与环境判断；修改 `PIPE_SDDL` 在 `svc` 而非本 crate，但 `wfp::dacl` 的 SDDL 解析被控制面复用。
- 相关约束：[INV-004](invariants.md)、[INV-005](invariants.md)、[INV-006](invariants.md)、[INV-031](invariants.md)、[INV-034](invariants.md)
- 代码索引：见 [features/WFP过滤封装/WFP过滤封装.md](features/WFP过滤封装/WFP过滤封装.md)、[features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md)、[features/首次联网拦截询问/首次联网拦截询问.md](features/首次联网拦截询问/首次联网拦截询问.md)、[features/反扫描/反扫描.md](features/反扫描/反扫描.md)、[features/审计与DNS记录/审计与DNS记录.md](features/审计与DNS记录/审计与DNS记录.md)
- 易错点：见 [pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md](pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md)、[pitfalls/入站IP封禁层与地址族校验.md](pitfalls/入站IP封禁层与地址族校验.md)、[pitfalls/WFP网络事件订阅未启用事件收集导致0x80320013.md](pitfalls/WFP网络事件订阅未启用事件收集导致0x80320013.md)、[pitfalls/WFP事件进程路径为NT设备路径需先转盘符.md](pitfalls/WFP事件进程路径为NT设备路径需先转盘符.md)、[pitfalls/IPv4过滤条件字节序颠倒导致局域网放行匹配公网.md](pitfalls/IPv4过滤条件字节序颠倒导致局域网放行匹配公网.md)
- 决策依据：见 [decisions/WFP过滤器使用确定性键与V4V6事务.md](features/WFP过滤封装/decisions/WFP过滤器使用确定性键与V4V6事务.md)

### rules

- 路径：`crates/rules/`
- 职责：规则领域模型（含通用策略规则与冲突检测）、规则名、到期/作用域编码、分组清理、导入导出校验、文件夹快照扫描与严格模式放行规划。
- 对外暴露：`Rule`、`RuleBook`、`RuleAction`、`RuleDirection`、`RuleKind`、`RuleExpiry`、`RuleScope`、`RuleExportDocument`、`Rule::new_policy`、`Rule::new_program_target`、`RuleBook::add_program_target`、`detect_conflicts`、`plan_strict_permitted`、`scan_folder_exe`、`build_program_rule_name_target`、`build_policy_rule_name`、`normalize_rule_name`、`normalize_rule_comment`。
- 关键依赖：`svc` → `rules`；`rules` 依赖 `contracts`（含 `iprange`）与 `wfp::validate_program_path`，不打开 WFP 会话。
- 隐性牵连：修改 `Rule` 序列化字段（含 `remote_ip` 与策略扩展 `programs`/`all_programs`/`remote_ips`/`scopes`/`direction`/`comment`）会改变 rules-state.json schema 1、导出字段与 IPC `RuleDto`，需同步 `RuleManager`/WFP 后端/UI 规则页兼容；修改规则名生成（含 `PolicyAllow`/`PolicyBlock` 前缀）、策略展开或冲突检测会改变服务端规则名/过滤器键、冲突提示与导出文件；修改 `RuleScope` 解析需兼容旧 4 段标记；策略方向语义需同步 `crates/svc/src/rules.rs:policy_rule_specs`、`crates/rules/src/strict.rs` 与 UI 规则标签。
- 相关约束：[INV-004](invariants.md)、[INV-010](invariants.md)、[INV-034](invariants.md)
- 代码索引：见 [features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md)、[features/首次联网拦截询问/首次联网拦截询问.md](features/首次联网拦截询问/首次联网拦截询问.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/规则元数据由服务端状态文件权威保存.md](decisions/规则元数据由服务端状态文件权威保存.md)、[features/规则管理与严格模式/decisions/策略规则按条件展开且阻止优先.md](features/规则管理与严格模式/decisions/策略规则按条件展开且阻止优先.md)

### history

- 路径：`crates/history/`
- 职责：SQLite 审计/DNS/流量累计仓储，提供表结构初始化、分页筛选查询、清空、按天数/条数裁剪、流量累计覆盖保存与损坏库备份重建。
- 对外暴露：`HistoryDb`、`HistoryError`、`SCHEMA_VERSION`（v2）、`upsert_incident`、`get_incident`、`query_incidents`、`prune_incidents`、`clear_incidents`。
- 关键依赖：`svc` → `history` → `contracts` + `rusqlite`；界面不依赖本 crate。
- 隐性牵连：修改表结构或 schema 版本会影响已存在的 `winappguard.db`，当前 v1→v2 幂等迁移已加事件链三表，新增表必须继续幂等迁移；修改查询字段/排序会同步影响 `AuditService::query`、`DnsService::query` 与 UI 记录页；修改 `traffic_programs`/`traffic_adapters` 列会影响流量累计跨重启恢复；`open_in_memory` 用于服务打开磁盘库失败时的降级路径。
- 相关约束：[INV-011](invariants.md)
- 代码索引：见 [features/审计与DNS记录/审计与DNS记录.md](features/审计与DNS记录/审计与DNS记录.md)、[features/流量统计/流量统计.md](features/流量统计/流量统计.md)、[features/事件链/事件链.md](features/事件链/事件链.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/历史数据库统一服务端写入.md](decisions/历史数据库统一服务端写入.md)

### npcap

- 路径：`crates/npcap/`
- 职责：定位/校验 Npcap、动态加载 wpcap 函数、枚举设备、提供可复用抓包会话与 TCP/UDP 报文头解析。
- 对外暴露：`npcap_info`、`NpcapInfo`、`NpcapLibrary`、`NpcapDevice`、`NpcapSession`、`CapturedPacket`、`packet::parse_packet`。
- 关键依赖：`svc` → `npcap`；`npcap` 只依赖 Windows API 动态加载，不依赖其它业务 crate；流量统计、反扫描、局域网安全通过 `svc` 各自打开独立 `NpcapSession` 复用该封装。
- 隐性牵连：修改 `is_active_non_loopback`/`PCAP_IF_*` 会直接影响流量、反扫描与局域网网卡选择（见 pitfall）；修改 `parse_packet` 会影响流量统计；修改 `NpcapSession` 接口会影响流量、反扫描与局域网三处抓包线程。
- 相关约束：[INV-013](invariants.md)、[INV-014](invariants.md)
- 代码索引：见 [features/流量统计/流量统计.md](features/流量统计/流量统计.md)、[features/反扫描/反扫描.md](features/反扫描/反扫描.md)、[features/局域网安全/局域网安全.md](features/局域网安全/局域网安全.md)
- 易错点：见 [pitfalls/Npcap设备flags常量与实机相反.md](features/流量统计/pitfalls/Npcap设备flags常量与实机相反.md)
- 决策依据：见 [decisions/流量统计唯一口径使用Npcap.md](decisions/流量统计唯一口径使用Npcap.md)

### svc

- 路径：`crates/svc/`
- 职责：Windows 服务入口、SCM 生命周期、模块宿主、控制面管道服务器、命令路由与自检。
- 对外暴露：`svc.exe` CLI、Windows 服务 `WinAppGuardSvc`、`ServiceRuntime`、`ModuleHost`、`CommandRouter`。
- 关键依赖：`svc` → `contracts` + `corelib` + `wfp` + `rules` + `history` + `configguard` + `npcap` + `traffic` + `antiscan` + `lan`；`ui` 通过控制面管道依赖 `svc` 的协议行为。
- 隐性牵连：内置模块当前 18 个（storage 1、wfp 10、process 15、rules 20、audit 30、dns 40、dns-monitor 45、config-integrity 50、traffic 60、new-program-guard 70、antiscan 80、lan 90、network-block 95、first-request-guard 97、ids 100、network 110、incidents 115、control-plane 120），修改模块名称或 order 会影响 `status.modules`、自检输出和 `ui` 状态栏模块摘要；修改 `ControlPlaneServer::start`、`client_permissions`、受保护签名验证或 `PIPE_SDDL` 会影响管道权限、写命令/Alert 判定与停止唤醒；修改 `CommandRouter::new` 注册集合（含 `handlers_features.rs:register_feature_handlers`）会触发 `CommandPolicyTable::validate_against` 启动失败；修改 `RuleManager` 状态字段或策略规则保存/启停/冲突列表会改变 rules-state.json 兼容及 UI 规则页；`crates/svc/src/feature_control.rs:set_feature_enabled` 必须与 `crates/contracts/src/features.rs:TOGGLEABLE_FEATURES`、各模块 `feature_enabled` 与配置接口保持同步，否则开关命令报错或状态与行为不一致；`RulesModule` 维护线程周期决定到期与锁网撤销；`ServiceShared` 中 `HistoryDb`/`SettingsStore`/新程序守卫/反扫描/局域网服务的路径与打开失败回退会同时影响记录页、防护页与临时封禁状态；`TrafficService`/`AntiScanService`/`LanService`/`DnsMonitorService`/`ProcessService`/`NetworkDetectionService`/`IdsService`/`IncidentService`/`FirstRequestGuardService`/`NetworkBlockService` 的线程与持久化生命周期会直接影响对应页面数据、句柄/子进程占用和动态 WFP 过滤器；新增 `ServiceModule::runtime_status`/`feature_enabled` 与 `ModuleState::Disabled/Idle` 后，修改任一功能模块开关、采集状态或错误字段会改变健康度状态与功能总控按钮；`ProcessService::query_network_permissions` 聚合画像、first_request 与规则状态（含策略整出站规则），修改任一来源会改变联网权限页面；`protected` 配置损坏会使 control-plane 启动失败；修改 `apply_first_request_decision`/目标过滤器会影响首次请求规则语义；修改 `historian v2` 表结构需保持幂等迁移。
- 相关约束：[INV-001](invariants.md)、[INV-002](invariants.md)、[INV-003](invariants.md)、[INV-008](invariants.md)、[INV-015](invariants.md)、[INV-016](invariants.md)、[INV-017](invariants.md)、[INV-032](invariants.md)、[INV-034](invariants.md)
- 代码索引：见 [features/服务运行时/服务运行时.md](features/服务运行时/服务运行时.md)、[features/控制面协议/控制面协议.md](features/控制面协议/控制面协议.md)、[features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md)、[features/审计与DNS记录/审计与DNS记录.md](features/审计与DNS记录/审计与DNS记录.md)、[features/健康度与程序画像/健康度与程序画像.md](features/健康度与程序画像/健康度与程序画像.md)
- 易错点：见 [pitfalls/入站IP封禁层与地址族校验.md](pitfalls/入站IP封禁层与地址族校验.md)
- 决策依据：见 [decisions/服务模块失败隔离与有限重启.md](features/服务运行时/decisions/服务模块失败隔离与有限重启.md)、[decisions/规则元数据由服务端状态文件权威保存.md](decisions/规则元数据由服务端状态文件权威保存.md)、[features/规则管理与严格模式/decisions/策略规则按条件展开且阻止优先.md](features/规则管理与严格模式/decisions/策略规则按条件展开且阻止优先.md)、[decisions/提权写命令通过UAC助手复用同一管道协议.md](decisions/提权写命令通过UAC助手复用同一管道协议.md)、[decisions/历史数据库统一服务端写入.md](decisions/历史数据库统一服务端写入.md)、[decisions/审计域名推测与DNS ETW分开.md](features/审计与DNS记录/decisions/审计域名推测与DNS ETW分开.md)、[decisions/本机配置完整性只告警不回滚.md](decisions/本机配置完整性只告警不回滚.md)、[decisions/流量统计唯一口径使用Npcap.md](decisions/流量统计唯一口径使用Npcap.md)、[decisions/流量累计写入SQLite而曲线仅驻留内存.md](decisions/流量累计写入SQLite而曲线仅驻留内存.md)、[decisions/流量归属基于本地端口表.md](features/流量统计/decisions/流量归属基于本地端口表.md)、[decisions/新程序临时阻止复用提权写路径.md](decisions/新程序临时阻止复用提权写路径.md)、[decisions/反扫描与局域网检测独立抓包会话且默认关闭.md](decisions/反扫描与局域网检测独立抓包会话且默认关闭.md)

### ui

- 路径：`crates/ui/`
- 职责：egui 桌面外壳（12 页）、连接页、规则页（含旧式程序/IP 规则编辑）、健康度功能总控与联网权限页、首次请求弹窗、记录/DNS/流量/防护/IDS/网络检测/事件链页、设置页（受保护模式按钮开关、启动权限、IP 隐私气泡确认、Markdown 软件更新、导出/导入配置与测试数据清理）、关闭行为选择/关闭确认直接退出/普通权限非强制提醒与页面错误通知、统一输入框清空图标、服务离线指引与启动服务、IP 归属与离线地图详情弹窗、CLI/doctor/诊断包、受保护签名器初始化、状态栏、刷新调度、通用表格、提权调用、托盘权限显示与管理员重启、主题与本地化。
- 对外暴露：`ui.exe` 图形入口与 `--check` 无窗口自检。
- 关键依赖：`ui` → `contracts` + `corelib` + `processmon`（规则页读取运行进程快照）；后台调用控制面查询与提权写命令读取/修改 `svc` 状态；联网权限页只调用 `query.network-permissions` 与规则写命令，不直连服务端状态、WFP 或旧 first-seen-programs.json；规则页的“浏览文件…”通过 `crates/ui/src/file_dialog.rs:pick_executable_file` 调用 Win32 系统文件对话框；IP 归属与地理位置查询（`ip_ownership.rs` 与 `ip_geo.rs`）仅在设置显式开启后连接固定 `whois.cymru.com:43` 与 `ipwho.is:443` 且只发送公网 IP，离线地图只读内嵌数据；规则自动下载（`download.rs`）只在网络检测页点击按钮时连接固定 `rules.emergingthreats.net:443`，下载链接经 `shell_ops.rs:open_url` 交系统浏览器；软件更新（`update.rs`）只在设置页点击检查/下载时连接占位 GitHub Releases API 与资产地址，不自动检查或静默安装。
- 隐性牵连：修改 `WagApp` 的页面（无页名标题、独立视口弹窗、隐藏主窗口重绘驱动）、规则页 `RuleEditorState`/页签弹窗/进程选择窗口/系统文件对话框与冲突面板、健康度功能总控按钮与 `background.rs:spawn_feature_toggle`/`reset_feature_input_sync`、连接字段/表头排序/列显示与最小宽度、`TablePlan`/通用表格渲染、`p1::filtered_connections`/`sort_summaries`、联网权限筛选右键、记录/DNS/配置/流量/防护/事件链查询参数会同时影响渲染与纯逻辑测试；修改 `UiSettings` 字段（含 IP 归属默认关闭、`close_action` 取值 `minimize_to_tray`/`close`/`exit_directly`、`run_as_admin` 启动权限与旧 RawSettings 兼容）会改变 settings.json 语义；修改 `UiSettings` 旧新程序字段仅作兼容且固定写回 false；修改 `design::text_input_inner`/输入框组件会影响全站清空图标位置与过滤触发；修改 `confirm_popup_open` 会影响 IP 隐私与受保护模式确认；修改 `parse_config_export`/`build_config_export_json` 或 `pick_save_file` 会同时影响导出文件格式、导入配置与提权命令调用（INV-035）；修改 `privilege_advice_open`/`privilege_advice_modal`/`should_auto_elevate`/`run_as_admin_enabled` 会改变启动提权与普通权限提醒（见启动默认不提权决策）；修改 `exit_prompt_modal`/`close_choice_modal`/`close_confirm_modal`/关闭请求处理会改变窗口最小化、直接退出与 `close_action` 持久化；修改 `status_bar` 离线分支/`start_service_elevated`/`run_svc_command` 会影响服务恢复、受保护模式开关与 UAC 路径；修改 `tray.rs`/`relaunch_self_elevated_restart`/`--elevated-restart`/`hide_console_window` 会影响托盘权限显示与管理员重启接管单实例；修改 `ThemeMode`/旧 dark 兼容与系统主题读取会影响设置 schema 与主题单测；修改 icon.rs 解码或 `assets/app.ico` 会影响窗口/托盘图标；修改 cli.rs 参数/退出码/JSON 信封/诊断包会影响 CLI 与集成测试；旧 `new_programs` UI 模块已删除，不再读写 first-seen-programs.json；修改 `UiRefreshScheduler` 间隔（页面任务统一 5000ms、FirstRequestPrompt 1000ms）会影响各页刷新频率；修改 `ip_ownership.rs` 的 `is_queryable`/请求格式/缓存或 `ip_geo.rs` 的固定主机/解析/缓存会影响隐私边界、tooltip 与详情测试；修改 `ip_detail` 状态、`ip_detail_layout` 或 `ip_map_view` 会影响详情弹窗尺寸、开关与地图视图复位；`ip_detail_from_first_request` 决定详情走主窗口 Modal 还是首次联网弹窗的独立视口，首次请求错误状态 `first_request_action_error` 必须显示在弹窗内而不是主界面 toast；修改 `crates/ui/src/ip_geo/map.rs`/`crates/ui/src/ip_geo/detail.rs`/内嵌地图数据需同步投影、绘制假设与地图单测；修改 `file_dialog.rs:pick_file`/`pick_save_file`、`download.rs:download_et_rules_with_progress`、`shell_ops.rs:open_url` 或网络检测诊断面板需同步 `write.ids.import-ioc`/`write.network-detection.import-rules` 参数与状态诊断字段；`download.rs:fetch_https_text`/`download_https_to_file` 同时服务规则下载与软件更新，修改超时、重定向、错误分类或中断判定会同时影响 ET Open 下载与更新包下载；修改 `update.rs:UPDATE_RELEASE_API_URL`/`parse_release_json`/`parse_markdown`/`parse_https_url`/错误文案或设置页更新面板需同步 `interfaces.md` GitHub Releases API 条目、更新测试与发布工作流资产命名；修改 `crates/netdetect/src/rules.rs:install_rules_source` 的映射/解压限制会影响规则导入与自动下载链路；修改 `elevation::send_command`（含 forbidden/unauthorized 回退 UAC）会同时影响规则、新程序、首次请求、安全类写操作与 `svc --elevated-ipc` 请求文件格式；修改受保护签名器初始化或 `--enable-protected-mode`/`--disable-protected-mode` 会影响所有控制面请求与所有者边界；修改自启命令格式会影响 HKCU Run 项；修改 `theme` 字体候选或 `i18n` 文案键需要同步单测与语言表；界面 DTO 解析必须与 `crates/contracts/src/{rules,features,iprange,records,traffic,security,ids,network,incidents,prompt,protected}.rs` 保持同步。
- 相关约束：[INV-007](invariants.md)、[INV-015](invariants.md)、[INV-031](invariants.md)、[INV-032](invariants.md)、[INV-034](invariants.md)
- 代码索引：见 [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md)、[软件更新](features/软件更新/软件更新.md)、[规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md)、[新程序联网提醒](features/新程序联网提醒/新程序联网提醒.md)、[反扫描](features/反扫描/反扫描.md)、[局域网安全](features/局域网安全/局域网安全.md)、[健康度与程序画像](features/健康度与程序画像/健康度与程序画像.md)、[独立DNS监控](features/独立DNS监控/独立DNS监控.md)、[IP归属查询](features/IP归属查询/IP归属查询.md)
- 易错点：见 [pitfalls/界面连接搜索匹配不到大写状态.md](features/界面外壳与连接扫描/pitfalls/界面连接搜索匹配不到大写状态.md)、[pitfalls/连接刷新清空签名缓存导致签名闪烁.md](features/界面外壳与连接扫描/pitfalls/连接刷新清空签名缓存导致签名闪烁.md)、[pitfalls/弹窗底栏使用with_layout撑满剩余高度.md](features/界面外壳与连接扫描/pitfalls/弹窗底栏使用with_layout撑满剩余高度.md)
- 决策依据：见 [decisions/连接页本地扫描与统一刷新调度.md](features/界面外壳与连接扫描/decisions/连接页本地扫描与统一刷新调度.md)、[decisions/页面错误统一使用通知并按切入页面重报.md](features/界面外壳与连接扫描/decisions/页面错误统一使用通知并按切入页面重报.md)、[features/软件更新/decisions/软件更新检查使用GitHubRelease且地址占位.md](features/软件更新/decisions/软件更新检查使用GitHubRelease且地址占位.md)、[features/规则管理与严格模式/decisions/策略规则按条件展开且阻止优先.md](features/规则管理与严格模式/decisions/策略规则按条件展开且阻止优先.md)、[decisions/提权写命令通过UAC助手复用同一管道协议.md](decisions/提权写命令通过UAC助手复用同一管道协议.md)、[decisions/历史数据库统一服务端写入.md](decisions/历史数据库统一服务端写入.md)、[decisions/本机配置完整性只告警不回滚.md](decisions/本机配置完整性只告警不回滚.md)、[decisions/新程序临时阻止复用提权写路径.md](decisions/新程序临时阻止复用提权写路径.md)、[decisions/反扫描与局域网检测独立抓包会话且默认关闭.md](decisions/反扫描与局域网检测独立抓包会话且默认关闭.md)、[decisions/独立DNS监控默认关闭且与流量统计分离.md](features/独立DNS监控/decisions/独立DNS监控默认关闭且与流量统计分离.md)、[decisions/IP归属默认关闭且仅发送公网IP.md](features/IP归属查询/decisions/IP归属默认关闭且仅发送公网IP.md)、[decisions/地理位置改用ipwho.is并使用离线矢量地图.md](features/IP归属查询/decisions/地理位置改用ipwho.is并使用离线矢量地图.md)、[decisions/缺失组件数据诊断与补全策略.md](decisions/缺失组件数据诊断与补全策略.md)、[decisions/局域网简化点主动扫描后台化与虚拟网卡过滤.md](features/局域网安全/decisions/局域网简化点主动扫描后台化与虚拟网卡过滤.md)

### netdetect

- 路径：`crates/netdetect/`
- 职责：eve.json 解析/增量读取、规则分类与拼接/yaml 渲染、ET Open 规则包解压导入、网络封禁目标校验。
- 对外暴露：`parse_eve_line`、`read_eve_new`、`rule_category_for`、`build_rules_plan`、`write_active_rules`、`render_suricata_yaml`、`validate_network_block`、`rule_category_for_source_name`、`install_rules_source`。
- 关键依赖：`svc` → `netdetect` → `contracts` + `flate2`；不启动进程/不写 WFP。
- 隐性牵连：修改分类/规则拼接/文件偏移行为会影响 `NetworkDetectionService` 告警与状态；`install_rules_source` 的 ET 文件名映射、解压大小限制与临时目录替换必须与 `write.network-detection.import-rules` 及界面下载结果一致，否则规则导入失败或覆盖错误分类；修改 `validate_network_block` 会影响网络封禁与 IDS 封禁目标校验。
- 相关约束：[INV-021](invariants.md)、[INV-016](invariants.md)
- 代码索引：见 [features/网络检测/网络检测.md](features/网络检测/网络检测.md)、[features/IDS检测/IDS检测.md](features/IDS检测/IDS检测.md)
- 易错点：见 [pitfalls/外部组件缺失只显示未加载或停止.md](pitfalls/外部组件缺失只显示未加载或停止.md)
- 决策依据：见 [decisions/检测模块默认关闭与轮询降级.md](decisions/检测模块默认关闭与轮询降级.md)、[decisions/缺失组件数据诊断与补全策略.md](decisions/缺失组件数据诊断与补全策略.md)

### processmon

- 路径：`crates/processmon/`
- 职责：Toolhelp32 进程快照表与轮询监视器、LOLBin 匹配、程序画像存储与原子保存、进程路径查询、健康度事件计数。
- 对外暴露：`ProcessTable`、`ProcessMonitor`（`delivered_events`/`dropped_events`）、`ProcessEvent`、`LolbinMatcher`、`ProgramProfileStore`（`set_lolbin_rule`）、`query_process_paths`、`snapshot_processes`。
- 关键依赖：`svc` → `processmon` → `windows-sys`；`ui` 依赖 `processmon::snapshot_processes` 为规则页进程选择窗口提供运行中进程；不依赖 ETW/WFP。
- 隐性牵连：修改轮询间隔/事件差分/PID 复用处理会影响事件链与 IDS 流归属；`ProgramProfile` 字段（含可选 `lolbin_rule`）改动影响 program-profiles.json 与联网权限页面展示，旧 JSON 必须保持可读；LOLBin 规则改动同时影响事件链 Story 与画像 LOLBin 字段；事件计数用于 `ProcessService::health` 与健康度页；`snapshot_processes` 的返回结构或路径过滤变化会同时影响规则页进程选择窗口。
- 相关约束：[INV-019](invariants.md)、[INV-021](invariants.md)
- 代码索引：见 [features/事件链/事件链.md](features/事件链/事件链.md)、[features/IDS检测/IDS检测.md](features/IDS检测/IDS检测.md)、[features/健康度与程序画像/健康度与程序画像.md](features/健康度与程序画像/健康度与程序画像.md)、[features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/检测模块默认关闭与轮询降级.md](decisions/检测模块默认关闭与轮询降级.md)

### ThreatFox 运维（跨 IDS 与网络检测）

- 路径：`crates/ids/src/ioc.rs`、`crates/netdetect/src/rules.rs`
- 职责：ThreatFox IOC 库加载/坏行统计/白名单过滤，以及 threatfox dataset 规则拼接。
- 关键依赖：`crates/svc/src/ids_service.rs` 与 `crates/svc/src/network_detect.rs` 读取同一组 `threatfox/` 文件。
- 隐性牵连：`crates/ids/src/ioc.rs` 的 `bad_lines`/allowlist 需与 `crates/contracts/src/ids.rs:IdsStatusDto` 新字段及 `crates/svc/src/ids_service.rs` 映射同步；`crates/netdetect/src/rules.rs:with_threatfox_datasets` 的 sid/路径需与 `crates/svc/src/network_detect.rs` 读取的 `threatfox/` 文件一致。
- 相关约束：[INV-025](invariants.md)
- 代码索引：见 [features/IDS检测/IDS检测.md](features/IDS检测/IDS检测.md)、[features/网络检测/网络检测.md](features/网络检测/网络检测.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/检测模块默认关闭与轮询降级.md](decisions/检测模块默认关闭与轮询降级.md)

### 状态文件并发（跨模块）

- 路径：`crates/corelib/src/state_file.rs`、`crates/processmon/src/profile.rs`
- 职责：同进程同一路径 JSON 状态文件读写串行化与唯一临时文件原子保存。
- 隐性牵连：`crates/corelib/src/state_file.rs` 路径锁/唯一临时文件是 `rules/history/configguard/ui` 等所有 JSON 状态的共同基础；`crates/processmon/src/profile.rs` 自行实现同样唯一临时名但无全局锁；修改文件名约定需检查 `.tmp-*` 清理与迁移测试。
- 相关约束：[INV-026](invariants.md)、[INV-007](invariants.md)
- 代码索引：见 [features/状态与日志存储/状态与日志存储.md](features/状态与日志存储/状态与日志存储.md)、[features/本机配置完整性/本机配置完整性.md](features/本机配置完整性/本机配置完整性.md)
- 易错点：见 [features/状态与日志存储/pitfalls/状态文件并发写与临时文件同PID冲突.md](features/状态与日志存储/pitfalls/状态文件并发写与临时文件同PID冲突.md)
- 决策依据：见 [features/状态与日志存储/decisions/状态文件按路径加锁与唯一临时文件.md](features/状态与日志存储/decisions/状态文件按路径加锁与唯一临时文件.md)
