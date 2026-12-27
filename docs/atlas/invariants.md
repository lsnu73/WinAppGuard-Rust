# 不可违反的硬约束

> 一条约束 = 一行带唯一编号断言 + 违反代价 + 强制点；无代码强制标「⚠️ 此条暂无代码强制，属口头约定」；修订原因写条目内「修订缘由」。编号全局唯一，下沉不重排。

- **INV-001** 协议命令声明集合、注册 Handler 集合与模块名必须精确对账，未在协议中声明的命令禁止执行。
  - 违反代价：未声明命令可能被 Router 调用或声明与实现漂移，导致权限策略失效或 UI 调用未知接口时行为不可预测。
  - 强制点：`crates/contracts/src/policy.rs:CommandPolicyTable::validate_against`；`crates/svc/src/router.rs:CommandRouter::validate` 在 `CommandRouter::new` 启动期拒绝缺失、重复或模块不一致的注册。
  - 代码索引：见 [features/控制面协议/控制面协议.md](features/控制面协议/控制面协议.md)
  - 修订缘由：空 —— 未修订

- **INV-002** 权限判定采用失败关闭：客户端身份未明确授予某访问等级时必须拒绝该命令。
  - 违反代价：未提权或无所有者的调用方可能执行写命令或新程序隔离命令，造成权限提升或绕过防火墙规则。
  - 强制点：`crates/contracts/src/policy.rs:ClientPermissions::allows` 对未知等级无放行分支，`ClientPermissions::interactive_user` 只置 `interactive=true`；`crates/svc/src/router.rs:CommandRouter::dispatch` 在调用 Handler 前检查权限并返回 `Unauthorized`。
  - 代码索引：见 [features/控制面协议/控制面协议.md](features/控制面协议/控制面协议.md)
  - 修订缘由：空 —— 未修订

- **INV-003** 控制面命名管道必须只授予 SYSTEM 与 Administrators 完全控制、交互用户仅读写，并拒绝远程客户端连接。
  - 违反代价：本机普通用户可修改管道 DACL 或删除管道，或远端主机可连接控制面并尝试调用命令。
  - 强制点：`crates/svc/src/control_plane.rs:PIPE_SDDL` 定义 `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`，`crates/svc/src/control_plane.rs:accept_loop` 在 `CreateNamedPipeW` 使用该安全描述符与 `PIPE_REJECT_REMOTE_CLIENTS`。
  - 代码索引：见 [features/服务运行时/服务运行时.md](features/服务运行时/服务运行时.md)
  - 修订缘由：空 —— 未修订

- **INV-004** 受保护进程只允许创建放行规则，禁止创建阻止规则。
  - 违反代价：用户或界面误阻止系统关键进程或 WinAppGuard 自身后可能断网、蓝屏或无法再通过界面解除拦截。
  - 强制点：`crates/wfp/src/protection.rs:validate_program_path` 在 `for_blocking=true` 时调用 `protected_reason` 并返回 `ProtectedProcess`；`crates/wfp/src/engine/specs.rs:program_filter_specs` 仅对 `FilterAction::Block` 传入阻止校验。
  - 代码索引：见 [features/WFP过滤封装/WFP过滤封装.md](features/WFP过滤封装/WFP过滤封装.md)
  - 修订缘由：空 —— 未修订

- **INV-005** 持久化 WFP 对象只能在非动态会话且持久子层已存在时创建；动态会话禁止创建持久化对象。
  - 违反代价：在动态会话中请求持久对象会触发 WFP 事务不兼容错误或对象随会话消失，持久规则无法在服务重启后保留。
  - 强制点：`crates/wfp/src/engine.rs:WfpEngine::ensure_persistent_allowed` 检查 `self.dynamic` 与 `read_sublayer().persistent`，失败返回 `DynamicSessionPersistentObject` 或 `InvalidFilter`；`add_filter`、`add_program_filter` 写入前调用。
  - 代码索引：见 [features/WFP过滤封装/WFP过滤封装.md](features/WFP过滤封装/WFP过滤封装.md)
  - 修订缘由：空 —— 未修订

- **INV-006** 本程序 WFP 子层 GUID、子层权重、过滤器描述前缀与确定性键格式必须保持兼容，不得随意修改。
  - 违反代价：修改后既有持久过滤器会挂到旧子层或描述匹配失败，清理逻辑无法枚举和删除旧规则，系统可能残留不可见拦截。
  - 强制点：`crates/wfp/src/guid.rs:SUBLAYER_KEY`、`SUBLAYER_WEIGHT`、`build_filter_key` 与 `crates/wfp/src/naming.rs:DESCRIPTION_ROOT` 固定常量；`crates/wfp/src/engine.rs:list_our_filters` 按 `SUBLAYER_KEY` 过滤且 `remove_filters_with_prefix` 按描述前缀匹配。
  - 代码索引：见 [features/WFP过滤封装/WFP过滤封装.md](features/WFP过滤封装/WFP过滤封装.md)
  - 修订缘由：空 —— 未修订

- **INV-007** 状态文件损坏时必须改名保留备份且禁止静默覆盖；保存必须使用同目录临时文件、`sync_all` 与重命名覆盖目标。
  - 违反代价：损坏文件被默认值覆盖会永久丢失用户配置；直接截断写入在中途崩溃时会留下半截 JSON，下次启动再次损坏。
  - 强制点：`crates/corelib/src/state_file.rs:JsonStateFile::backup_corrupt` 把坏文件改名为 `.corrupt-<timestamp>`，`JsonStateFile::save` 写 `<文件>.tmp-<pid>` 后 `fs::rename`；`crates/corelib/src/state_file.rs` 单测覆盖损坏、空文件、旧 schema 与未来 schema。
  - 代码索引：见 [features/状态与日志存储/状态与日志存储.md](features/状态与日志存储/状态与日志存储.md)
  - 修订缘由：空 —— 未修订

- **INV-008** 规则、严格模式、审计、DNS、配置完整性、流量统计、新程序守卫、反扫描、局域网安全、IDS、网络检测、事件链、首次请求提示与受保护模式生命周期写命令只允许按策略授权的客户端调用，服务端必须依据管道客户端进程令牌、SID 与受保护签名判定，不得信任客户端自报。
  - 违反代价：普通权限进程可修改或清空防火墙规则、关闭严格模式、配置检测/封禁、创建临时阻止或篡改事件链裁决，导致防护被任意绕过。
  - 强制点：`crates/contracts/src/commands.rs:DECLARED_COMMANDS` 将全部 `write.*` 标记为 `AccessLevel::Write`（含 `write.ids.*`/`write.network-detection.*`/`write.incident.*`/`write.first-request-prompt.configure`），`alert.ids.*`/`alert.network.*`/`write.first-request-prompt.decide` 标记为 `AccessLevel::Alert`，两条 guard 命令标记为 `OwnerTemporaryWfp`；`crates/contracts/src/policy.rs:ClientPermissions::allows` 中 `Write` 与 `Alert` 允许 `elevated || owner`、`OwnerTemporaryWfp` 仅 `owner`；`crates/svc/src/control_plane.rs:authorize_and_dispatch` 通过 `GetNamedPipeClientProcessId`、`OpenProcessToken`、`TokenElevation` 与客户端 SID 生成权限（普通模式提权映射 owner；受保护模式仅匹配所有者 SID 且验签通过才置 owner），`dispatch_with_permissions` 失败关闭并对非 `Read` 命令写 `WAG-OP-001`/`WAG-OP-002` 操作日志；受保护模式所有非 challenge 请求须过 nonce+ECDSA 验签（`crates/svc/src/control_plane.rs:verify_request_auth`）。
  - 代码索引：见 [features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md)、[features/控制面协议/控制面协议.md](features/控制面协议/控制面协议.md)、[features/受保护模式与交付/受保护模式与交付.md](features/受保护模式与交付/受保护模式与交付.md)
  - 修订缘由：P2/P3 扩展记录/流量，P4–P6 扩展检测安全，P7–P9 扩展 IDS/网络检测/事件链/首次请求与受保护模式授权；受保护模式所有者验签通过后可免提权执行 Write 类命令，所有非 Read 用户操作记录统一操作日志。

- **INV-009** 严格模式与临时锁网必须只存在于动态 WFP 会话且不写入持久化状态；服务停止或会话关闭必须自动撤销。
  - 违反代价：落盘的严格模式会在服务重启后意外断网，用户无法通过预期路径恢复；进程崩溃残留持久阻止规则会让系统无法上网。
  - 强制点：`crates/wfp/src/strict.rs:StrictSession` 使用 `WfpEngine::open(true)` 动态会话且所有规格 `persistent=false`，Drop 关闭引擎；`crates/svc/src/rules.rs:RuleManager` 的 strict 与 lockdown 只保存在内存字段；`crates/svc/src/builtin.rs:RulesModule::stop` 停止维护线程并随运行时关闭模块。
  - 代码索引：见 [features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md)
  - 修订缘由：空 —— 未修订

- **INV-010** 规则输入必须统一校验：添加/导入/文件夹规则只接受存在且为 `.exe` 的完整路径，阻止规则不得命中受保护进程；文件夹只做 `.exe` 快照且最多 2000 条、不跟随符号链接、拒绝 UNC；导入文档必须在修改状态前整份校验。
  - 违反代价：非法或受保护目标进入 WFP 可导致系统断网或误拦自身；超大或坏文件导入会造成半导入状态或界面卡死。
  - 强制点：`crates/rules/src/model.rs:Rule::new_program` 调 `wfp::validate_program_path`；`crates/rules/src/folder.rs:scan_folder_exe` 与 `MAX_FOLDER_RULES`；`crates/rules/src/export.rs:parse_export_document` 与 `RuleBook::import` 先全量校验再提交；`crates/wfp/src/protection.rs:validate_program_path`。
  - 代码索引：见 [features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md)
  - 修订缘由：空 —— 未修订

- **INV-011** 历史数据库只允许服务进程读写，界面必须通过 IPC 查询；数据库损坏时必须把原文件改名为 `.corrupt-<timestamp>` 后重建，禁止静默覆盖。
  - 违反代价：界面直连 SQLite 会造成多进程锁竞争、权限与路径越层；坏库被直接覆盖会永久丢失历史审计与 DNS 记录。
  - 强制点：`crates/history/src/lib.rs:HistoryDb::open` 唯一打开入口与 `backup_corrupt` 改名逻辑；`crates/svc/src/module.rs:ServiceShared` 只在服务内打开数据库；`crates/ui/src/app/pages/logs.rs:logs_page` 与 `dns_page` 只调用 `query.audit`/`query.dns`。
  - 代码索引：见 [features/审计与DNS记录/审计与DNS记录.md](features/审计与DNS记录/审计与DNS记录.md)
  - 修订缘由：空 —— 未修订

- **INV-012** 本机配置完整性只读采集系统配置并只告警，不得自动修改或回滚任何系统配置；基线只能由显式 `rebaseline` 命令更新。
  - 违反代价：自动回滚可能覆盖用户或企业策略造成断网或配置损坏，且服务需要本不需要的系统写权限。
  - 强制点：`crates/configguard/src/lib.rs:collect_snapshot` 只调用只读文件/注册表 API；`ConfigAnalyzer::compare` 只更新内存观察值与返回变化事件；`crates/svc/src/config_integrity.rs:ConfigIntegrityService::rebaseline` 是唯一调用 `set_baseline` 的命令入口。
  - 代码索引：见 [features/本机配置完整性/本机配置完整性.md](features/本机配置完整性/本机配置完整性.md)
  - 修订缘由：空 —— 未修订

- **INV-013** 流量统计的字节与包计数唯一口径为 Npcap 抓包解析，不得在 ETW 流路径上累加字节或混用多套口径。
  - 违反代价：同一页面数字来源不一致、短连接漏计或与网卡实际吞吐偏差，后续 IDS/事件链引用流量基线会失真。
  - 强制点：`crates/svc/src/traffic.rs:TrafficService` 只通过 `crates/npcap/src/session.rs:NpcapSession` 与 `crates/npcap/src/packet.rs:parse_packet` 产生流量计数；`crates/traffic/src/aggregator.rs:TrafficAggregator` 只接受 `observe` 的 Npcap 包事实；`crates/contracts/src/traffic.rs:TrafficProgramDto` 来源固定为 Npcap。
  - 代码索引：见 [features/流量统计/流量统计.md](features/流量统计/流量统计.md)
  - 修订缘由：空 —— 未修订

- **INV-014** 流量统计只解析报文头与长度，不读取或保存载荷内容；无法归属本地端口的流量必须归入 `unattributed`，不得猜测或伪造 PID。
  - 违反代价：读取或保存载荷会侵犯用户隐私并增加数据泄露面；伪造归属会把流量算错程序，误导用户封禁或放行决策。
  - 强制点：`crates/npcap/src/packet.rs:parse_packet` 只返回协议、源/目的 IP 与端口；`crates/npcap/src/session.rs:NpcapSession::open` 默认 snaplen=192；`crates/traffic/src/owner.rs:resolve_endpoint` 未命中本地端口表时返回 `None` 由聚合器归入 `unattributed`。
  - 代码索引：见 [features/流量统计/流量统计.md](features/流量统计/流量统计.md)
  - 修订缘由：空 —— 未修订

- **INV-015** 联网权限页必须展示服务端聚合的规则、首次请求记录与程序画像状态；禁止恢复界面本地 `first-seen-programs.json` 作为联网审批记录，禁止继续生成新程序提醒队列或自动阻止队列。
  - 违反代价：界面本地记录与服务端规则/首次请求历史会产生不一致状态，导致用户看到错误的允许或禁止结论并越过统一权限来源。
  - 强制点：`crates/svc/src/process.rs:build_network_permissions` 为唯一状态聚合点；`crates/svc/src/router/handlers_lan.rs:register_process_handlers` 通过 `query.network-permissions` 暴露；`crates/ui/src/main.rs` 已移除 `new_programs` 模块、`crates/ui/src/app.rs` 已移除本地新程序存储与提醒队列，白名单操作只通过 `write.rules.addProgram`/`write.rules.deleteForProgram`。
  - 代码索引：见 [features/联网权限/联网权限.md](features/联网权限/联网权限.md)
  - 修订缘由：原新程序本地记录与提醒页面已下线，页面合并为联网权限并由服务端聚合状态。

- **INV-016** 新程序隔离、反扫描与局域网安全的临时阻止/封禁只能使用动态 WFP 会话与非持久过滤器，服务停止或会话关闭必须自动撤销；状态文件只保存封禁记录用于重启恢复未到期项，不得将临时过滤器写成持久对象；受保护进程禁止被阻止。
  - 违反代价：落盘或跨会话保留临时阻止会在服务异常/重启后留下不可见拦截，用户无法通过界面预期路径解除；允许阻止受保护进程会造成断网或无法自我恢复。
  - 强制点：`crates/svc/src/new_programs.rs:NewProgramGuardService` 使用 `WfpEngine::open(true)` 与 `persistent=false`，`block` 先调 `wfp::validate_program_path(value, true)`；`crates/svc/src/antiscan.rs:AntiScanService` 与 `crates/svc/src/lan.rs:LanService` 仅经 `add_inbound_ip_block`（内部 `persistent=false`）写动态引擎，停止时释放引擎，重启只恢复未到期 `blocks` 记录；`crates/wfp/src/engine.rs:WfpEngine::ensure_persistent_allowed` 拒绝动态会话写持久对象。
  - 代码索引：见 [features/新程序联网提醒/新程序联网提醒.md](features/新程序联网提醒/新程序联网提醒.md)、[features/反扫描/反扫描.md](features/反扫描/反扫描.md)、[features/局域网安全/局域网安全.md](features/局域网安全/局域网安全.md)
  - 修订缘由：空 —— 未修订

- **INV-017** 反扫描与局域网检测默认关闭，开启后只解析报文头与协议头，不读取或保存 TCP 载荷；Npcap 缺失、网卡打开失败或 WFP 写入失败必须降级为状态/日志而不崩溃；局域网安全只告警与临时阻断，不修改系统网络配置，基线与信任列表只能由显式命令更新。
  - 违反代价：默认开启会持续占用抓包句柄与内存；读取载荷扩大隐私面；失败即崩溃会拖垮服务；自动改网络配置或基线会掩盖真实变化并可能造成断网。
  - 强制点：`crates/contracts/src/security.rs:AntiScanSettingsDto` 与 `crates/contracts/src/security.rs:LanSettingsDto` 默认 `enabled=false`；`crates/antiscan/src/packet.rs:parse_syn_packet` 只解析到 TCP 头，`crates/lan/src/packet.rs` 不解析 TCP 载荷；`crates/svc/src/antiscan.rs:AntiScanService::start` 与 `crates/svc/src/lan.rs:LanService::start` 在 Npcap 不可用时记录 `last_error` 且不启动线程，WFP 失败仅记日志；`crates/lan/src/analyzer.rs:LanAnalyzer::reset_baseline` 只能经 `write.lan.reset-baseline`/`write.ipv6-security.reset-baseline` 调用，信任列表只经 trust/untrust 命令修改。
  - 代码索引：见 [features/反扫描/反扫描.md](features/反扫描/反扫描.md)、[features/局域网安全/局域网安全.md](features/局域网安全/局域网安全.md)
  - 修订缘由：空 —— 未修订


- **INV-018** 受保护模式配置存在但损坏、指纹不匹配或验证失败时必须失败关闭（不创建可用控制管道、拒绝请求）；仅所有者 SID 且带未使用且未过期 nonce 的 ECDSA P-256 签名请求可执行命令；私钥与 DPAPI blob 不得进入日志、诊断包或临时文件；卸载始终删除受保护密钥与配置（即使 `--keep-data`）。
  - 违反代价：配置损坏时降级为无保护模式或接受重放/伪造签名会让其他本地账户绕过所有者边界修改防火墙与系统行为；泄露私钥或诊断包携带密钥会彻底破坏受保护模式。
  - 强制点：`crates/svc/src/module.rs:ServiceShared::with_rules` 记录 `protected_error`，`crates/svc/src/builtin.rs:ControlPlaneModule` 在错误时启动失败；`crates/svc/src/control_plane.rs:verify_request_auth` 校验客户端 SID、`AuthNonceStore::consume` 一次性 nonce 与 `ProtectedRuntime::verify_bytes`，失败返回 `Unauthorized` 并计数；`crates/ui/src/cli.rs` 诊断包不读取 `protected-mode`；`crates/svc/src/main.rs` 卸载路径调用 `ProtectedStore::remove`。
  - 代码索引：见 [features/受保护模式与交付/受保护模式与交付.md](features/受保护模式与交付/受保护模式与交付.md)
  - 修订缘由：空 —— 未修订

- **INV-019** 事件链的 TelemetryBus 与引擎队列/进程上下文/pending/事件链/节点/边必须有界并统计丢弃；命令行原文只在内存使用不得写入 SQLite/DTO/导出；事件链保留 30 天且最多 5000 条，裁决只能经显式命令更新。
  - 违反代价：无界队列/事件链在高事件率下耗尽内存；命令行落库或导出会泄露密码/令牌等敏感参数；无限保留会撑大本地数据库。
  - 强制点：`crates/incidents/src/bus.rs:TelemetryBus::new` 限制 priority/bulk 容量并对满队列 DropWrite 计数；`crates/incidents/src/engine.rs:IncidentEngine` 限制活跃 200/进程 4096/节点 200/边 500/pending 1024；`ProcessEvent`/`TelemetryEvent` 不序列化 `command_line`；`crates/svc/src/incident_service.rs:IncidentService::start` 调用 `history.prune_incidents(30, 5000)`；`crates/incidents/src/export.rs:verdict_incident` 为唯一裁决写入入口。
  - 代码索引：见 [features/事件链/事件链.md](features/事件链/事件链.md)
  - 修订缘由：空 —— 未修订

- **INV-020** 首次联网提示决策命令只允许提权客户端或受保护模式所有者（`AccessLevel::Alert`）；目标 IP 规则必须同时约束程序路径与合法非 loopback/组播/未指定远端地址；`allow_target` 只写入目标高权重放行并由默认拦截阻止其余流量，`block`/`block_target` 仅移除已有规则且不得创建黑名单规则；守卫会话必须在 block 事件订阅成功后才启用，停止/关闭时必须撤销且不得遗留无提示拦截。
  - 违反代价：权限过宽会让任意本地进程静默改规则；“仅允许目标”若改为放行整程序会让策略失效；拒绝联网写成黑名单规则会偏离白名单语义并在解除后仍残留拦截；先启用会话再订阅失败会造成断网且无弹窗；错误目标或权重会让程序全通/全断。
  - 强制点：`crates/contracts/src/commands.rs:DECLARED_COMMANDS` 将 `DECIDE_FIRST_REQUEST_PROMPT` 声明为 `AccessLevel::Alert`；`crates/svc/src/rules/manager.rs:RuleManager::apply_first_request_decision` 替换该程序既有规则并映射决策（拒绝不写黑名单）；`crates/wfp/src/engine/filters.rs:add_program_target_filter_scoped` 拒绝非法目标且只写目标协议族层；`crates/wfp/src/first_request.rs:FirstRequestSession` 使用 `WEIGHT_BLOCK_ALL`、`WEIGHT_ALLOW` 与 `WEIGHT_ALLOW_TARGET`；`crates/svc/src/first_request.rs:FirstRequestGuardService::start_runtime` 先订阅后启动会话，失败清理并置 `active=false`。
  - 代码索引：见 [features/首次联网拦截询问/首次联网拦截询问.md](features/首次联网拦截询问/首次联网拦截询问.md)
  - 修订缘由：白名单防火墙改造后 `allow_target` 不再写 `RuleAllowOnlyBlock`，拒绝决策只移除程序规则；`subscribe_block_events` 需先启用网络事件收集。

- **INV-021** IDS 与网络被动检测默认关闭，外部分析引擎/规则缺失或无权限时必须降级为状态与日志而不阻断控制面；检测只处理协议元数据/告警记录，不读取或保存载荷；告警仅提供手动封禁入口，不得自动创建持久拦截。
  - 违反代价：默认开启会常驻占用内存/句柄/子进程并违背低内存目标；缺组件崩溃会拖垮防火墙核心；保存载荷侵犯隐私；自动封禁会造成误断网且无用户确认。
  - 强制点：`crates/svc/src/ids_service.rs:IdsService` 默认 `IdsSettingsDto.enabled=false` 且无启用时不评估；`crates/svc/src/network_detect.rs:NetworkDetectionService` 默认 `NetworkDetectionSettingsDto.enabled=false`，Suricata exe 或规则缺失仅保持停止与诊断字段、不写 `last_error`；`crates/svc/src/network_block.rs:NetworkBlockService` 仅在显式 `write.network-detection.block`/`write.ids.block` 时写动态 WFP 过滤器；`crates/svc/src/process.rs:ProcessService` 仅观察 TCP 元数据；`crates/netdetect/src/eve.rs:parse_eve_line` 只解析告警元数据字段。
  - 代码索引：见 [features/IDS检测/IDS检测.md](features/IDS检测/IDS检测.md)、[features/网络检测/网络检测.md](features/网络检测/网络检测.md)
  - 修订缘由：空 —— 未修订

- **INV-022** 严格模式放行必须按白名单范围匹配：同一程序存在任意范围允许规则或属于 extras 时才可整程序放行，否则仅放行规则声明的协议/远端端口范围；`remote_ip` 目标允许规则不得扩大为整程序放行。规则篡改巡检不得在读取 WFP 失败或规则版本变化时重建，重建 Allow 后必须刷新严格模式会话且失败保留旧会话。
  - 违反代价：范围白名单被放大为整程序放行会造成安全回归；篡改巡检误判或删除新规则会破坏正在生效的规则；严格模式会话不同步会让旧白名单继续生效。
  - 强制点：`crates/rules/src/strict.rs:plan_strict_entries` 实现 Any 覆盖/范围去重/跳过 `remote_ip`；`crates/wfp/src/strict.rs:StrictSession::build_specs` 对非 Any 项写 `with_scope(protocol, port_range)`；`crates/svc/src/rules/manager.rs:RuleManager::check_tamper` 在锁外检查、锁内校验 revision 后补建并刷新严格模式。
  - 代码索引：见 [features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md)
  - 修订缘由：空 —— 未修订

- **INV-023** 流量统计仅在采样前的真实捕获 PPS 超过 20 万时启用 1/2/4/8/16 采样，采样期间命中包字节按 factor 放大且 `TrafficStatusDto.sampled=true`，界面必须明确标注估算；PPS 回落到阈值以下、清空或停止后恢复精确并复位采样状态。
  - 违反代价：用采样后的 PPS 决策会周期性振荡或长期错误估算；不标注估算/不放大字节会误导用户与后续流量分析。
  - 强制点：`crates/svc/src/traffic.rs:sample_factor_for_pps` 阈值规则；`crates/svc/src/traffic.rs:TrafficService::query_at` 优先用 `wire_pps` 并输出 `sampled`；`crates/ui/src/app/pages/traffic.rs:traffic_page` 在 sampled 时显示采样估算提示与 `PPS ~`。
  - 代码索引：见 [features/流量统计/流量统计.md](features/流量统计/流量统计.md)
  - 修订缘由：空 —— 未修订

- **INV-024** 旧审计 JSONL 导入 SQLite 必须一次性事务提交并写 `audit_jsonl_migrated` 标记，坏行计数不中断其他行；事务失败整体回滚且不写标记/不移动文件；提交后源文件移到 backup，失败保留源文件并登记 backup_pending；迁移幂等且不受审计开关影响。
  - 违反代价：重复导入产生重复记录；失败时丢源文件或写半截数据会永久丢失历史；迁移依赖审计开启会导致关闭审计的用户无法升级。
  - 强制点：`crates/history/src/history/audit.rs:HistoryDb::migrate_audit_jsonl` 事务/meta/备份实现；`crates/svc/src/records/audit.rs:AuditService::new_with_audit_dirs` 在构造时调用迁移；`crates/svc/src/migration.rs:run_legacy_migration` 复用并记录导入结果。
  - 代码索引：见 [features/审计与DNS记录/审计与DNS记录.md](features/审计与DNS记录/审计与DNS记录.md)
  - 修订缘由：空 —— 未修订

- **INV-025** ThreatFox IOC 加载失败必须保留旧库、旧阈值与旧坏行统计；域名/URL 主机名匹配必须过滤硬白名单；坏行计数不得把注释/空行/表头/低置信度过滤/白名单跳过算作坏行；网络检测在 `threatfox-ips.txt` 与 `threatfox-domains.b64` 都存在时追加 3 条 dataset 规则，缺失时只输出注释不影响基础规则。
  - 违反代价：重载损坏清空旧库会让 IDS 静默失效；未过滤白名单会造成系统更新/证书/CDN 误报；dataset 规则在不完整数据下加载会报错或漏报。
  - 强制点：`crates/ids/src/ioc.rs:ThreatFoxIocStore::install_parsed` 成功后整体替换、失败不修改旧字段并维护 `bad_lines`；`load_csv` 流式解析不保留 CSV 原文仅记录来源路径，`clear` 释放索引；`is_allowlisted` 应用于域名与 URL host；`crates/netdetect/src/rules.rs:RulesPlan::with_threatfox_datasets` 仅在两个文件都存在时追加 `sid:9300001..9300003`；`crates/svc/src/ids_service.rs:IdsService::query` 输出 bad_lines/last_attempt/dataset 状态。
  - 代码索引：见 [features/IDS检测/IDS检测.md](features/IDS检测/IDS检测.md)、[features/网络检测/网络检测.md](features/网络检测/网络检测.md)
  - 修订缘由：空 —— 未修订

- **INV-026** 进程内同一规范化路径的 JSON 状态文件读写必须串行化，保存必须使用每进程唯一临时文件（`.tmp-<pid>-<序号>`）并原子重命名；不同路径可并行，损坏文件仍改名 `.corrupt-*` 保留。
  - 违反代价：同进程多线程写同一路径会撞同名临时文件/丢更新或损坏；全局共享临时名会互相覆盖。
  - 强制点：`crates/corelib/src/state_file.rs:JsonStateFile::save` 与 `load` 通过全局路径锁表串行化并用唯一临时文件；`crates/processmon/src/profile.rs:ProgramProfileStore::save` 同样使用唯一临时文件；并发测试验证无损坏/无临时残留。
  - 代码索引：见 [features/状态与日志存储/状态与日志存储.md](features/状态与日志存储/状态与日志存储.md)
  - 修订缘由：空 —— 未修订

- **INV-027** 受保护模式安装、修复、密钥轮换/重置必须检查提权账户与交互登录账户是否一致（不一致需显式 `--allow-owner-mismatch`），密钥/配置成对原子提交且失败回滚，服务 DACL 为 SYSTEM+所有者完全控制、Administrators 仅查询/启动/读控制；受保护安装任一步失败必须回滚已安装服务与新建密钥；卸载服务删除失败不得删除密钥/数据，卸载（含 `--keep-data`）必须删除密钥并移除启动项。
  - 违反代价：跨账户安装会把所有者悄悄变成另一个管理员；半安装/失配密钥导致服务无法启动且残留；卸载失败仍删数据会留下不可用服务；残留密钥破坏“卸载即清除”承诺。
  - 强制点：`crates/svc/src/main.rs:install_with_options` 与 `decide_owner_mismatch` 做账户检查与失败回滚；`crates/protected/src/store.rs:ProtectedStore::install_new_identity` 成对临时文件/备份回滚；`crates/svc/src/scm.rs:service_dacl_sddl` 与 `set_service_owner_only_dacl`；`crates/svc/src/main.rs:uninstall_with_options` 仅在服务移除成功后清理并在 keep-data 下移除 Run 项。
  - 代码索引：见 [features/受保护模式与交付/受保护模式与交付.md](features/受保护模式与交付/受保护模式与交付.md)
  - 修订缘由：空 —— 未修订

- **INV-028** 独立 DNS 监控必须默认关闭且与流量统计分离：只有显式开启并确认后才启动独立 Npcap 会话；仅解析 UDP/53 DNS 响应与 53/853 绕过元数据，不保存原始报文或载荷，统计只驻留内存；不得并入流量统计字节口径；写命令需提权或受保护模式所有者签名。
  - 违反代价：默认开启会增加常驻抓包句柄/线程与隐私面；保存报文或混入流量口径会破坏隐私边界与统计一致性。
  - 强制点：`crates/contracts/src/dnsmon.rs:DnsMonitorSettingsDto` 默认 `enabled=false`；`crates/svc/src/dns_monitor.rs:DnsMonitorService::start` 未启用不启动线程；`crates/dnsmon/src/dns.rs` 仅元数据解析；`crates/contracts/src/commands.rs:CONFIGURE_DNS_MONITOR` 为 Write；`crates/svc/src/dns_monitor.rs` 仅持久化开关到 `%ProgramData%\WinAppGuard\dns-monitor\state.json`。
  - 代码索引：见 [features/独立DNS监控/独立DNS监控.md](features/独立DNS监控/独立DNS监控.md)
  - 修订缘由：由用户选择“独立可选 DNS 监控，默认关闭”。

- **INV-029** IP 归属与地理位置查询默认关闭且必须显式确认开启；只允许连接固定 `whois.cymru.com:43`（TCP，公网 IP 字符串，每批最多 50 个）与 `ipwho.is:443`（HTTPS，单个公网 IP），不得发送进程/路径/PID/端口或私网信息；私有、回环、链路本地、CGNAT、组播与保留地址必须在本地判定 `LocalOnly` 且不出网；地图必须由内嵌数据本地绘制，不得请求瓦片或静态图；查询不得阻塞 UI。
  - 违反代价：默认外连、发送内网地址或新增地图请求会泄露主机拓扑与查看位置；UI 阻塞会卡死界面。
  - 强制点：`crates/ui/src/app.rs:UiSettings` 默认 `ip_ownership_enabled=false` 且设置页需确认；`crates/ui/src/ip_ownership.rs:is_queryable` 过滤非公网地址、`build_request` 仅 IP、`IpOwnershipService` 后台 worker 与 2000 条缓存；`crates/ui/src/ip_geo.rs:IpGeoService::lookup_or_enqueue` 复用 `is_queryable`、`parse_geo_response` 校验响应、`https_get` 固定主机；`crates/ui/src/ip_geo/map.rs:paint_map` 只读 `detail_map` 与内嵌国家数据；`crates/ui/src/app/format.rs:remote_ip_cell`、`ownership_tooltip` 与 `crates/ui/src/app/pages/ip_detail.rs:ip_detail_modal` 关闭时不调用查询。
  - 代码索引：见 [features/IP归属查询/IP归属查询.md](features/IP归属查询/IP归属查询.md)
  - 修订缘由：由用户选择“默认关闭、用户显式开启”；新增 ipwho.is 地理位置来源、离线矢量地图与详情弹窗后同步固定主机列表、地图本地绘制要求与展示入口强制点。

- **INV-030** 局域网主动扫描必须后台单飞执行并可停止，按每适配器最多 1024 主机枚举、250ms 探测/并发 32；扫描与抓包必须排除虚拟网卡（Hyper-V/vEthernet/VMware/VirtualBox/WSL/Docker/loopback/Bluetooth/Npcap Loopback，VPN 保留）；网关/DHCP 快照只读采集，不修改系统网络配置；设备/网关/DHCP 的 trusted 标记由信任列表计算，受信任 MAC 抑制 DHCP 告警/自动封禁。
  - 违反代价：同步扫描阻塞控制面/界面；无界枚举或抓虚拟网卡造成资源消耗与重复发现；自动修改网络配置会断网。
  - 强制点：`crates/lan/src/environment.rs:is_virtual_adapter`、`snapshot_environment`；`crates/lan/src/scan.rs:scan_lan`/`enumerate_hosts`；`crates/svc/src/lan.rs:LanService::scan/scan_stop/stop` 及 `scanning` 状态、单飞线程；`set_scan_provider_for_test` 供测试注入。
  - 代码索引：见 [features/局域网安全/局域网安全.md](features/局域网安全/局域网安全.md)
  - 修订缘由：补齐 C# 6.x 局域网简化点并避免阻塞。

- **INV-031** 白名单防火墙必须默认开启并默认拦截除内置系统进程与持久 Allow 规则外的全部出站；不自动将在线程序基线化；局域网流量由 `allow_lan` 设置决定（默认关闭），开启时仅额外放行定义的局域网/本机范围；关闭防火墙开关必须停止动态 block-all 会话与事件订阅使白名单失效，停止/关闭不得遗留动态过滤器。
  - 违反代价：基线自动放行或默认关闭会违背白名单策略；LAN 无条件放行会绕过用户设置；开关语义反转会在关闭后仍断网或开启后不拦截；动态过滤器未撤销会在服务停止/崩溃后留下不可见网络阻断。
  - 强制点：`crates/svc/src/first_request.rs:FirstRequestGuardService::start_runtime/configure`；`crates/wfp/src/first_request.rs:FirstRequestSession::start/refresh`、`lan_ipv4_ranges`、`lan_ipv6_ranges`；`crates/contracts/src/prompt.rs:FirstRequestPromptConfigureRequest.allow_lan`；`crates/svc/src/first_request.rs:FirstRequestGuardService::handle_block_event_inner` 对 `allow_lan` 与内置路径的跳过判断。
  - 代码索引：见 [features/首次联网拦截询问/首次联网拦截询问.md](features/首次联网拦截询问/首次联网拦截询问.md)
  - 修订缘由：由用户要求防火墙改为白名单默认拦截、支持开关与局域网策略。

- **INV-032** 模块健康状态必须区分宿主状态与功能状态：功能开关关闭必须返回 `Disabled`，功能启用但未采集返回 `Idle`，启用且存在错误或未就绪返回 `Degraded`，宿主线程未运行才返回 `Stopped`；界面与状态栏不得把关闭功能显示为运行中或已停止。
  - 违反代价：关闭功能仍显示运行中会误导用户以为检测或采集仍在工作；把功能关闭显示为已停止会让用户误以为服务进程或模块线程已退出；状态语义模糊会妨碍排障与模块恢复判断。
  - 强制点：`crates/svc/src/module.rs:ServiceModule::runtime_status` 与 `ModuleHost::snapshot` 在宿主 Running 时叠加功能状态；`crates/contracts/src/protocol.rs:ModuleState` 包含 `Disabled` 与 `Idle`；`crates/svc/src/builtin.rs:TrafficModule::runtime_status`、`crates/svc/src/dns_monitor.rs:DnsMonitorModule::runtime_status`、`crates/svc/src/first_request.rs:FirstRequestGuardModule::runtime_status`、`crates/svc/src/ids_service.rs:IdsModule::runtime_status`、`crates/svc/src/network_detect.rs:NetworkDetectionModule::runtime_status` 按开关与采集状态返回明确状态。
  - 代码索引：见 [features/健康度与程序画像/健康度与程序画像.md](features/健康度与程序画像/健康度与程序画像.md)
  - 修订缘由：健康度页需明确区分已关闭、未采集、运行异常与服务停止。


- **INV-033** 测试数据清理必须通过提权写命令 `write.cleanup.test-data` 执行；服务端清空各模块数据并删除服务数据目录生成文件时必须保留 `protected-mode` 目录与 `winappguard.db*` 文件，界面本地清理必须保留 `settings.json`；清理前必须先停止 IDS 与网络检测运行态。
  - 违反代价：直接删除受保护模式目录或密钥会让服务无法验签并破坏所有者边界；删除运行中的 SQLite 文件会造成数据库损坏或后续写入失败；删除界面设置会丢失用户语言与主题偏好；未停子进程就删除网络检测目录会留下文件占用并导致清理失败。
  - 强制点：`crates/contracts/src/commands.rs:DECLARED_COMMANDS` 将 `CLEANUP_TEST_DATA` 声明为 Write；`crates/svc/src/router/handlers_detect.rs:register_cleanup_handlers` 依次清空模块数据、停止 IDS/网络检测后调用 `cleanup_service_files`；`crates/svc/src/router.rs:cleanup_service_files` 跳过 `protected-mode` 与 `winappguard.db*`；`crates/ui/src/app/background.rs:should_preserve_local_data_file` 保留 `settings.json`。
  - 代码索引：见 [features/测试数据清理/测试数据清理.md](features/测试数据清理/测试数据清理.md)
  - 修订缘由：空 —— 未修订。

- **INV-034** 策略规则必须在写入 WFP 前整条校验并展开：程序、IP 范围、协议端口与方向组合数不得超过上限；IP 条目支持单地址、CIDR 与起止范围并拒绝回环、组播、未指定地址及越界范围；排除 IP 仅策略规则可用，按同地址族区间差集扣除且扣除后不得为空，过滤器上限与冲突判定按剩余范围计算；阻止动作及仅出站/仅入站允许规则不得针对受保护进程；仅出站或仅入站允许规则必须生成反方向阻止过滤器；策略允许与阻止冲突时阻止优先并把冲突返回给界面。
  - 违反代价：巨大的组合会把 WFP 与内存拖垮；非法网段会命中错误流量；受保护进程被阻止可能导致系统异常或无法解除拦截；冲突时允许覆盖阻止会放宽防火墙策略；静默覆盖冲突会让用户无法判断实际生效行为。
  - 强制点：`crates/contracts/src/iprange.rs:parse_ip_range_entry`、`crates/rules/src/model.rs:Rule::new_policy`、`crates/rules/src/conflicts.rs:detect_conflicts`、`crates/svc/src/rules.rs:policy_rule_specs`、`crates/svc/src/rules/manager.rs:RuleManager::save_policy`。
  - 代码索引：见 [features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md)
  - 修订缘由：新增通用策略规则、方向限制、多 IP/端口与冲突提示后固化边界。

- **INV-035** 导出导入规则与配置必须使用 `WinAppGuard.Export` v1 封装并校验 `format` 与 `version`；导出内容不得包含受保护模式配置、所有者私钥或数据库文件；规则导入与防火墙配置修改必须经提权写命令 `write.rules.import` 与 `write.first-request-prompt.configure` 执行，界面偏好由用户在打开文件后本地校验应用。
  - 违反代价：导出密钥或数据库会让备份文件泄露所有者身份与历史数据；不校验格式/版本会把任意 JSON 当成规则或配置执行；绕过提权命令会破坏服务端权限边界与规则状态权威性。
  - 强制点：`crates/ui/src/app/labels.rs:build_config_export_json` 仅写入规则文档与白名单配置字段；`crates/ui/src/app/labels.rs:parse_config_export` 校验 `format`/`version` 与规则文档格式；`crates/ui/src/app/background.rs:spawn_import_configuration` 经 `elevation::send_command` 调用 `write.rules.import` 与 `write.first-request-prompt.configure`。
  - 代码索引：见 [features/测试数据清理/测试数据清理.md](features/测试数据清理/测试数据清理.md)
  - 修订缘由：用户要求“导出/清理”面板支持自选目录导出并新增导入规则与配置。
