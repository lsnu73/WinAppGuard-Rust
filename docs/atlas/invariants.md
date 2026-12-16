# 不可违反的硬约束

> 一条约束 = 一行带唯一编号断言 + 违反代价 + 强制点；无代码强制标「⚠️ 此条暂无代码强制，属口头约定」；修订原因写条目内「修订缘由」。编号全局唯一，下沉不重排。

- **INV-001** 协议命令声明集合、注册 Handler 集合与模块名必须精确对账，未在协议中声明的命令禁止执行。
  - 违反代价：未声明命令可能被 Router 调用或声明与实现漂移，导致权限策略失效或 UI 调用未知接口时行为不可预测。
  - 强制点：`crates/contracts/src/policy.rs:CommandPolicyTable::validate_against`；`crates/svc/src/router.rs:CommandRouter::validate` 在 `CommandRouter::new` 启动期拒绝缺失、重复或模块不一致的注册。
  - 代码索引：见 [features/控制面协议/README.md](features/控制面协议/README.md)
  - 修订缘由：空 —— 未修订

- **INV-002** 权限判定采用失败关闭：客户端身份未明确授予某访问等级时必须拒绝该命令。
  - 违反代价：未提权或无所有者的调用方可能执行写命令或新程序隔离命令，造成权限提升或绕过防火墙规则。
  - 强制点：`crates/contracts/src/policy.rs:ClientPermissions::allows` 对未知等级无放行分支，`ClientPermissions::interactive_user` 只置 `interactive=true`；`crates/svc/src/router.rs:CommandRouter::dispatch` 在调用 Handler 前检查权限并返回 `Unauthorized`。
  - 代码索引：见 [features/控制面协议/README.md](features/控制面协议/README.md)
  - 修订缘由：空 —— 未修订

- **INV-003** 控制面命名管道必须只授予 SYSTEM 与 Administrators 完全控制、交互用户仅读写，并拒绝远程客户端连接。
  - 违反代价：本机普通用户可修改管道 DACL 或删除管道，或远端主机可连接控制面并尝试调用命令。
  - 强制点：`crates/svc/src/control_plane.rs:PIPE_SDDL` 定义 `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`，`crates/svc/src/control_plane.rs:accept_loop` 在 `CreateNamedPipeW` 使用该安全描述符与 `PIPE_REJECT_REMOTE_CLIENTS`。
  - 代码索引：见 [features/服务运行时/README.md](features/服务运行时/README.md)
  - 修订缘由：空 —— 未修订

- **INV-004** 受保护进程只允许创建放行规则，禁止创建阻止规则。
  - 违反代价：用户或界面误阻止系统关键进程或 WinAppGuard 自身后可能断网、蓝屏或无法再通过界面解除拦截。
  - 强制点：`crates/wfp/src/protection.rs:validate_program_path` 在 `for_blocking=true` 时调用 `protected_reason` 并返回 `ProtectedProcess`；`crates/wfp/src/engine.rs:program_filter_specs` 仅对 `FilterAction::Block` 传入阻止校验。
  - 代码索引：见 [features/WFP过滤封装/README.md](features/WFP过滤封装/README.md)
  - 修订缘由：空 —— 未修订

- **INV-005** 持久化 WFP 对象只能在非动态会话且持久子层已存在时创建；动态会话禁止创建持久化对象。
  - 违反代价：在动态会话中请求持久对象会触发 WFP 事务不兼容错误或对象随会话消失，持久规则无法在服务重启后保留。
  - 强制点：`crates/wfp/src/engine.rs:WfpEngine::ensure_persistent_allowed` 检查 `self.dynamic` 与 `read_sublayer().persistent`，失败返回 `DynamicSessionPersistentObject` 或 `InvalidFilter`；`add_filter`、`add_program_filter` 写入前调用。
  - 代码索引：见 [features/WFP过滤封装/README.md](features/WFP过滤封装/README.md)
  - 修订缘由：空 —— 未修订

- **INV-006** 本程序 WFP 子层 GUID、子层权重、过滤器描述前缀与确定性键格式必须保持兼容，不得随意修改。
  - 违反代价：修改后既有持久过滤器会挂到旧子层或描述匹配失败，清理逻辑无法枚举和删除旧规则，系统可能残留不可见拦截。
  - 强制点：`crates/wfp/src/guid.rs:SUBLAYER_KEY`、`SUBLAYER_WEIGHT`、`build_filter_key` 与 `crates/wfp/src/naming.rs:DESCRIPTION_ROOT` 固定常量；`crates/wfp/src/engine.rs:list_our_filters` 按 `SUBLAYER_KEY` 过滤且 `remove_filters_with_prefix` 按描述前缀匹配。
  - 代码索引：见 [features/WFP过滤封装/README.md](features/WFP过滤封装/README.md)
  - 修订缘由：空 —— 未修订

- **INV-007** 状态文件损坏时必须改名保留备份且禁止静默覆盖；保存必须使用同目录临时文件、`sync_all` 与重命名覆盖目标。
  - 违反代价：损坏文件被默认值覆盖会永久丢失用户配置；直接截断写入在中途崩溃时会留下半截 JSON，下次启动再次损坏。
  - 强制点：`crates/corelib/src/state_file.rs:JsonStateFile::backup_corrupt` 把坏文件改名为 `.corrupt-<timestamp>`，`JsonStateFile::save` 写 `<文件>.tmp-<pid>` 后 `fs::rename`；`crates/corelib/src/state_file.rs` 单测覆盖损坏、空文件、旧 schema 与未来 schema。
  - 代码索引：见 [features/状态与日志存储/README.md](features/状态与日志存储/README.md)
  - 修订缘由：空 —— 未修订

- **INV-008** 规则、严格模式、审计、DNS、配置完整性、流量统计、新程序守卫、反扫描与局域网安全写命令只允许提权客户端调用，服务端必须依据管道客户端进程令牌判定提权，不得信任客户端自报。
  - 违反代价：普通权限进程可修改或清空防火墙规则、关闭严格模式、配置检测/封禁或创建临时阻止，导致防护被任意绕过。
  - 强制点：`crates/contracts/src/commands.rs:DECLARED_COMMANDS` 将 `write.rules.*`、`write.strict.*`、`write.audit.*`、`write.dns.*`、`write.config-integrity.*`、`write.traffic.*`、`write.antiscan.*`、`write.lan.*`、`write.dns-security.*`、`write.ipv6-security.*`、`write.name-resolution.*` 标记为 `AccessLevel::Write`，两条 guard 命令标记为 `OwnerTemporaryWfp`；`crates/svc/src/control_plane.rs:client_permissions` 通过 `GetNamedPipeClientProcessId`、`OpenProcessToken` 与 `TokenElevation` 生成权限（当前 `owner: elevated`）；`crates/svc/src/router.rs:CommandRouter::dispatch_with_permissions` 对未提权返回 `ErrorCode::NotElevated`。
  - 代码索引：见 [features/规则管理与严格模式/README.md](features/规则管理与严格模式/README.md)
  - 修订缘由：P2 扩展至审计、DNS 与配置完整性，P3 扩展至流量统计，P4–P6 扩展至新程序守卫、反扫描、局域网安全与分类安全视图。

- **INV-009** 严格模式与临时锁网必须只存在于动态 WFP 会话且不写入持久化状态；服务停止或会话关闭必须自动撤销。
  - 违反代价：落盘的严格模式会在服务重启后意外断网，用户无法通过预期路径恢复；进程崩溃残留持久阻止规则会让系统无法上网。
  - 强制点：`crates/wfp/src/strict.rs:StrictSession` 使用 `WfpEngine::open(true)` 动态会话且所有规格 `persistent=false`，Drop 关闭引擎；`crates/svc/src/rules.rs:RuleManager` 的 strict 与 lockdown 只保存在内存字段；`crates/svc/src/builtin.rs:RulesModule::stop` 停止维护线程并随运行时关闭模块。
  - 代码索引：见 [features/规则管理与严格模式/README.md](features/规则管理与严格模式/README.md)
  - 修订缘由：空 —— 未修订

- **INV-010** 规则输入必须统一校验：添加/导入/文件夹规则只接受存在且为 `.exe` 的完整路径，阻止规则不得命中受保护进程；文件夹只做 `.exe` 快照且最多 2000 条、不跟随符号链接、拒绝 UNC；导入文档必须在修改状态前整份校验。
  - 违反代价：非法或受保护目标进入 WFP 可导致系统断网或误拦自身；超大或坏文件导入会造成半导入状态或界面卡死。
  - 强制点：`crates/rules/src/model.rs:Rule::new_program` 调 `wfp::validate_program_path`；`crates/rules/src/folder.rs:scan_folder_exe` 与 `MAX_FOLDER_RULES`；`crates/rules/src/export.rs:parse_export_document` 与 `RuleBook::import` 先全量校验再提交；`crates/wfp/src/protection.rs:validate_program_path`。
  - 代码索引：见 [features/规则管理与严格模式/README.md](features/规则管理与严格模式/README.md)
  - 修订缘由：空 —— 未修订

- **INV-011** 历史数据库只允许服务进程读写，界面必须通过 IPC 查询；数据库损坏时必须把原文件改名为 `.corrupt-<timestamp>` 后重建，禁止静默覆盖。
  - 违反代价：界面直连 SQLite 会造成多进程锁竞争、权限与路径越层；坏库被直接覆盖会永久丢失历史审计与 DNS 记录。
  - 强制点：`crates/history/src/lib.rs:HistoryDb::open` 唯一打开入口与 `backup_corrupt` 改名逻辑；`crates/svc/src/module.rs:ServiceShared` 只在服务内打开数据库；`crates/ui/src/app.rs:logs_page` 与 `dns_page` 只调用 `query.audit`/`query.dns`。
  - 代码索引：见 [features/审计与DNS记录/README.md](features/审计与DNS记录/README.md)
  - 修订缘由：空 —— 未修订

- **INV-012** 本机配置完整性只读采集系统配置并只告警，不得自动修改或回滚任何系统配置；基线只能由显式 `rebaseline` 命令更新。
  - 违反代价：自动回滚可能覆盖用户或企业策略造成断网或配置损坏，且服务需要本不需要的系统写权限。
  - 强制点：`crates/configguard/src/lib.rs:collect_snapshot` 只调用只读文件/注册表 API；`ConfigAnalyzer::compare` 只更新内存观察值与返回变化事件；`crates/svc/src/config_integrity.rs:ConfigIntegrityService::rebaseline` 是唯一调用 `set_baseline` 的命令入口。
  - 代码索引：见 [features/本机配置完整性/README.md](features/本机配置完整性/README.md)
  - 修订缘由：空 —— 未修订

- **INV-013** 流量统计的字节与包计数唯一口径为 Npcap 抓包解析，不得在 ETW 流路径上累加字节或混用多套口径。
  - 违反代价：同一页面数字来源不一致、短连接漏计或与网卡实际吞吐偏差，后续 IDS/事件链引用流量基线会失真。
  - 强制点：`crates/svc/src/traffic.rs:TrafficService` 只通过 `crates/npcap/src/session.rs:NpcapSession` 与 `crates/npcap/src/packet.rs:parse_packet` 产生流量计数；`crates/traffic/src/aggregator.rs:TrafficAggregator` 只接受 `observe` 的 Npcap 包事实；`crates/contracts/src/traffic.rs:TrafficProgramDto` 来源固定为 Npcap。
  - 代码索引：见 [features/流量统计/README.md](features/流量统计/README.md)
  - 修订缘由：空 —— 未修订

- **INV-014** 流量统计只解析报文头与长度，不读取或保存载荷内容；无法归属本地端口的流量必须归入 `unattributed`，不得猜测或伪造 PID。
  - 违反代价：读取或保存载荷会侵犯用户隐私并增加数据泄露面；伪造归属会把流量算错程序，误导用户封禁或放行决策。
  - 强制点：`crates/npcap/src/packet.rs:parse_packet` 只返回协议、源/目的 IP 与端口；`crates/npcap/src/session.rs:NpcapSession::open` 默认 snaplen=192；`crates/traffic/src/owner.rs:resolve_endpoint` 未命中本地端口表时返回 `None` 由聚合器归入 `unattributed`。
  - 代码索引：见 [features/流量统计/README.md](features/流量统计/README.md)
  - 修订缘由：空 —— 未修订

- **INV-015** 新程序联网提醒默认关闭，只有开启后才记录新程序；首次开启必须把当前在线程序记为基线不提醒；本地记录只保存路径、首次/最近时间与已知/基线等必要字段，状态文件损坏必须备份而非覆盖。
  - 违反代价：默认开启会记录用户未要求的程序信息并增加常驻扫描负担；重复提醒会刷屏；记录过多信息会扩大隐私面；损坏文件被覆盖会丢失用户标记与历史。
  - 强制点：`crates/ui/src/app.rs:UiSettings` 默认 `new_program_mode_enabled=false`/`new_program_auto_block=false`；`crates/ui/src/new_programs.rs:NewProgramStore::enable_baseline` 标记基线，`observe_connections_when` 在模式关闭时直接返回；`NewProgramRecord` 字段限定为路径/名称/首次/最近/已知/基线/通知时间；`crates/corelib/src/state_file.rs:JsonStateFile` 负责损坏改名 `.corrupt-*` 与原子写。
  - 代码索引：见 [features/新程序联网提醒/README.md](features/新程序联网提醒/README.md)
  - 修订缘由：空 —— 未修订

- **INV-016** 新程序隔离、反扫描与局域网安全的临时阻止/封禁只能使用动态 WFP 会话与非持久过滤器，服务停止或会话关闭必须自动撤销；状态文件只保存封禁记录用于重启恢复未到期项，不得将临时过滤器写成持久对象；受保护进程禁止被阻止。
  - 违反代价：落盘或跨会话保留临时阻止会在服务异常/重启后留下不可见拦截，用户无法通过界面预期路径解除；允许阻止受保护进程会造成断网或无法自我恢复。
  - 强制点：`crates/svc/src/new_programs.rs:NewProgramGuardService` 使用 `WfpEngine::open(true)` 与 `persistent=false`，`block` 先调 `wfp::validate_program_path(value, true)`；`crates/svc/src/antiscan.rs:AntiScanService` 与 `crates/svc/src/lan.rs:LanService` 仅经 `add_inbound_ip_block`（内部 `persistent=false`）写动态引擎，停止时释放引擎，重启只恢复未到期 `blocks` 记录；`crates/wfp/src/engine.rs:WfpEngine::ensure_persistent_allowed` 拒绝动态会话写持久对象。
  - 代码索引：见 [features/新程序联网提醒/README.md](features/新程序联网提醒/README.md)、[features/反扫描/README.md](features/反扫描/README.md)、[features/局域网安全/README.md](features/局域网安全/README.md)
  - 修订缘由：空 —— 未修订

- **INV-017** 反扫描与局域网检测默认关闭，开启后只解析报文头与协议头，不读取或保存 TCP 载荷；Npcap 缺失、网卡打开失败或 WFP 写入失败必须降级为状态/日志而不崩溃；局域网安全只告警与临时阻断，不修改系统网络配置，基线与信任列表只能由显式命令更新。
  - 违反代价：默认开启会持续占用抓包句柄与内存；读取载荷扩大隐私面；失败即崩溃会拖垮服务；自动改网络配置或基线会掩盖真实变化并可能造成断网。
  - 强制点：`crates/contracts/src/security.rs:AntiScanSettingsDto` 与 `crates/contracts/src/security.rs:LanSettingsDto` 默认 `enabled=false`；`crates/antiscan/src/packet.rs:parse_syn_packet` 只解析到 TCP 头，`crates/lan/src/packet.rs` 不解析 TCP 载荷；`crates/svc/src/antiscan.rs:AntiScanService::start` 与 `crates/svc/src/lan.rs:LanService::start` 在 Npcap 不可用时记录 `last_error` 且不启动线程，WFP 失败仅记日志；`crates/lan/src/analyzer.rs:LanAnalyzer::reset_baseline` 只能经 `write.lan.reset-baseline`/`write.ipv6-security.reset-baseline` 调用，信任列表只经 trust/untrust 命令修改。
  - 代码索引：见 [features/反扫描/README.md](features/反扫描/README.md)、[features/局域网安全/README.md](features/局域网安全/README.md)
  - 修订缘由：空 —— 未修订
