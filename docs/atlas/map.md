# 隐性依赖与模块拓扑

> 只记「改 A 会牵连谁」的认知型依赖；技术栈、目录职责、分层图归 `architecture.md`。缺信息留空或标 `?`，禁编造。

## 模块

### contracts

- 路径：`crates/contracts/`
- 职责：为 svc 与 ui 提供 IPC 帧、命令声明、权限策略表、错误码与管道客户端。
- 对外暴露：`PROTOCOL_VERSION`、`PIPE_NAME`、`SERVICE_NAME`、`DECLARED_COMMANDS`、`CommandPolicyTable`、`PipeClient`、`ServiceRequest`、`ServiceResponse`、`StatusPayload`、`RuleDto`、`RulesView`、`StrictStatusResult`、`AuditQueryResult`、`DnsQueryResult`、`ConfigIntegrityView`、`TrafficView`、`TrafficConfigRequest`、`TrafficClearResult`。
- 关键依赖：`ui/svc` → `contracts`；`contracts` 不依赖其他业务 crate。
- 隐性牵连：修改命令名、错误码字符串、`StatusPayload` 字段、规则/记录 DTO 参数名或 `PROTOCOL_VERSION` 必须同步 `crates/svc/src/router.rs`、`crates/svc/src/control_plane.rs`、`crates/svc/src/selftest.rs`、`crates/contracts/src/client.rs` 与 `crates/ui/src/app.rs`，否则管道握手、规则/审计/DNS 反序列化或写操作命令校验会静默失败。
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
- 相关约束：[INV-007](invariants.md)
- 代码索引：见 [features/状态与日志存储/README.md](features/状态与日志存储/README.md) 与 [features/界面外壳与连接扫描/README.md](features/界面外壳与连接扫描/README.md)
- 易错点：见 [pitfalls/crate命名为core导致派生宏解析失败.md](pitfalls/crate命名为core导致派生宏解析失败.md)、[pitfalls/TCP端口字节序解码错误.md](pitfalls/TCP端口字节序解码错误.md)
- 决策依据：空 —— 暂无顶层决策记录

### wfp

- 路径：`crates/wfp/`
- 职责：封装 Windows Filtering Platform，提供会话、子层、过滤器 CRUD、DACL 巡检和受保护进程校验。
- 对外暴露：`WfpEngine`、`FilterSpec`、`FilterAction`、`SUBLAYER_KEY`、`build_filter_key`、`validate_program_path`、`wfp-smoke` 二进制。
- 关键依赖：`svc` 与 `rules` → `wfp`；`wfp` 只依赖 `windows-sys`、`sha2`、`thiserror`。
- 隐性牵连：修改 `crates/wfp/src/guid.rs:SUBLAYER_KEY`、`SUBLAYER_WEIGHT`、`build_filter_key` 种子格式或 `crates/wfp/src/naming.rs:DESCRIPTION_ROOT` 会导致既有持久过滤器失联且清理不到；修改 `StrictSession` 的 `strict|allow`/`strict|blockall` 键种子或权重排序会影响严格模式放行与阻止全部；修改 `crates/wfp/src/block_events.rs` 的事件解析或回调语义会影响审计拦截记录；修改 `PIPE_SDDL` 在 `svc` 而非本 crate，但 `wfp::dacl` 的 SDDL 解析被控制面复用。
- 相关约束：[INV-004](invariants.md)、[INV-005](invariants.md)、[INV-006](invariants.md)
- 代码索引：见 [features/WFP过滤封装/README.md](features/WFP过滤封装/README.md)
- 易错点：见 [pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md](pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md)
- 决策依据：见 [decisions/WFP过滤器使用确定性键与V4V6事务.md](decisions/WFP过滤器使用确定性键与V4V6事务.md)

### rules

- 路径：`crates/rules/`
- 职责：规则领域模型、规则名、到期/作用域编码、分组清理、导入导出校验、文件夹快照扫描与严格模式放行规划。
- 对外暴露：`Rule`、`RuleBook`、`RuleExpiry`、`RuleScope`、`RuleExportDocument`、`plan_strict_permitted`、`scan_folder_exe`。
- 关键依赖：`svc` → `rules`；`rules` 依赖 `contracts` 与 `wfp::validate_program_path`，不打开 WFP 会话。
- 隐性牵连：修改 `Rule` 序列化字段会改变 rules-state.json schema 1 内容，需同步 `RuleManager` 持久化与导入导出兼容；修改规则名生成或 `RuleExpiry::encode` 格式会改变服务端规则名/过滤器键与导出文件；修改 `RuleScope` 解析需兼容旧 4 段标记。
- 相关约束：[INV-004](invariants.md)、[INV-010](invariants.md)
- 代码索引：见 [features/规则管理与严格模式/README.md](features/规则管理与严格模式/README.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/规则元数据由服务端状态文件权威保存.md](decisions/规则元数据由服务端状态文件权威保存.md)

### history

- 路径：`crates/history/`
- 职责：SQLite 审计/DNS/流量累计仓储，提供表结构初始化、分页筛选查询、清空、按天数/条数裁剪、流量累计覆盖保存与损坏库备份重建。
- 对外暴露：`HistoryDb`、`HistoryError`、`SCHEMA_VERSION`。
- 关键依赖：`svc` → `history` → `contracts` + `rusqlite`；界面不依赖本 crate。
- 隐性牵连：修改表结构或 schema 版本会影响已存在的 `winappguard.db`，需提供迁移；修改查询字段/排序会同步影响 `AuditService::query`、`DnsService::query` 与 UI 记录页；修改 `traffic_programs`/`traffic_adapters` 列会影响流量累计跨重启恢复；`open_in_memory` 用于服务打开磁盘库失败时的降级路径。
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
- 关键依赖：`traffic` 与 `svc` → `npcap`；只依赖 Windows API 动态加载，不依赖其它业务 crate；未来 P5/P6 复用同一会话封装。
- 隐性牵连：修改 `is_active_non_loopback`/`PCAP_IF_*` 会直接影响流量网卡选择（见 pitfall）；修改 `parse_packet` 会同时影响流量统计与后续 P5/P6 协议分析；修改 `NpcapSession` 接口会影响流量抓包线程。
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

### svc

- 路径：`crates/svc/`
- 职责：Windows 服务入口、SCM 生命周期、模块宿主、控制面管道服务器、命令路由与自检。
- 对外暴露：`svc.exe` CLI、Windows 服务 `WinAppGuardSvc`、`ServiceRuntime`、`ModuleHost`、`CommandRouter`。
- 关键依赖：`svc` → `contracts` + `corelib` + `wfp` + `rules` + `history` + `configguard` + `npcap` + `traffic`；`ui` 通过控制面管道依赖 `svc` 的协议行为。
- 隐性牵连：修改内置模块名称或 order 会影响 `status.modules`、自检输出和 `ui` 状态栏模块摘要；修改 `ControlPlaneServer::start`、`client_permissions` 或 `PIPE_SDDL` 会影响管道权限、写命令提权判定与停止唤醒；修改 `CommandRouter::new` 注册集合会触发 `CommandPolicyTable::validate_against` 启动失败；修改 `RuleManager` 状态字段会改变 rules-state.json 兼容；`RulesModule` 维护线程周期决定到期与锁网撤销；`ServiceShared` 中 `HistoryDb`/`SettingsStore` 的路径与打开失败回退会同时影响审计、DNS、配置完整性与流量累计；`TrafficService` 的抓包线程/维护线程生命周期、端口归属刷新与持久化周期会直接影响流量页数据与句柄占用。
- 相关约束：[INV-003](invariants.md)、[INV-001](invariants.md)、[INV-002](invariants.md)
- 代码索引：见 [features/服务运行时/README.md](features/服务运行时/README.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/服务模块失败隔离与有限重启.md](decisions/服务模块失败隔离与有限重启.md)、[decisions/规则元数据由服务端状态文件权威保存.md](decisions/规则元数据由服务端状态文件权威保存.md)、[decisions/提权写命令通过UAC助手复用同一管道协议.md](decisions/提权写命令通过UAC助手复用同一管道协议.md)、[decisions/历史数据库统一服务端写入.md](decisions/历史数据库统一服务端写入.md)、[decisions/审计域名推测与DNS ETW分开.md](decisions/审计域名推测与DNS ETW分开.md)、[decisions/本机配置完整性只告警不回滚.md](decisions/本机配置完整性只告警不回滚.md)、[decisions/流量统计唯一口径使用Npcap.md](decisions/流量统计唯一口径使用Npcap.md)、[decisions/流量统计唯一口径使用Npcap.md](decisions/流量统计唯一口径使用Npcap.md)、[decisions/流量累计写入SQLite而曲线仅驻留内存.md](decisions/流量累计写入SQLite而曲线仅驻留内存.md)、[decisions/流量归属基于本地端口表.md](decisions/流量归属基于本地端口表.md)

### ui

- 路径：`crates/ui/`
- 职责：egui 桌面外壳、连接页、规则/严格模式页、记录/DNS/流量/防护页、状态栏、刷新调度、提权调用、托盘、主题与本地化。
- 对外暴露：`ui.exe` 图形入口与 `--check` 无窗口自检。
- 关键依赖：`ui` → `contracts` + `corelib`；后台调用控制面 `status` 读取 `svc` 状态。
- 隐性牵连：修改 `WagApp` 的页面、连接字段、`p1::filtered_connections`、规则页表单或记录/DNS/配置页查询参数会同时影响渲染与纯逻辑测试；修改 `UiRefreshScheduler` 间隔会影响状态、规则、连接、审计、DNS、配置完整性与流量刷新频率；修改流量页程序过滤/字节格式化/曲线归一化会影响流量表格与图表；修改 `elevation::send_command` 会同时影响写操作与 `svc --elevated-ipc` 请求文件格式；修改自启命令格式会影响 HKCU Run 项；修改 `theme` 字体候选或 `i18n` 文案键需要同步单测与语言表；界面 DTO 解析必须与 `crates/contracts/src/records.rs` 保持同步。
- 相关约束：[INV-007](invariants.md)
- 代码索引：见 [features/界面外壳与连接扫描/README.md](features/界面外壳与连接扫描/README.md)
- 易错点：见 [pitfalls/界面连接搜索匹配不到大写状态.md](pitfalls/界面连接搜索匹配不到大写状态.md)
- 决策依据：见 [decisions/连接页本地扫描与统一刷新调度.md](decisions/连接页本地扫描与统一刷新调度.md)、[decisions/提权写命令通过UAC助手复用同一管道协议.md](decisions/提权写命令通过UAC助手复用同一管道协议.md)、[decisions/历史数据库统一服务端写入.md](decisions/历史数据库统一服务端写入.md)、[decisions/本机配置完整性只告警不回滚.md](decisions/本机配置完整性只告警不回滚.md)
