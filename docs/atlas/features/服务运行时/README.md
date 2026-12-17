# 服务运行时

- 最后校验：2026-12-18（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：本机管理员、Windows 服务控制管理器、需要查询状态的桌面界面。
- 使用场景：以 Windows 服务或控制台模式启动服务，按顺序拉起存储、WFP 与控制面模块，提供状态查询并在停止时反序回收。
- 解决的问题：单个模块失败或 panic 不能阻止控制面启动，否则界面无法获取诊断状态；服务停止时命名管道和线程必须能干净退出。
- 成功标准：`svc --selftest` 通过；`status` 返回 18 个模块状态，基础模块为 `running`，功能模块按开关返回 `running`/`disabled`/`idle`/`degraded`，`wfp` 允许 `failed` 降级；`stop` 幂等且停止后管道不可连接；管理员能安装、启动、停止、卸载服务。

## 2. 入口与调用链

- 服务入口：无参数启动 `crates/svc/src/main.rs:main` → `run_service_dispatcher` → `StartServiceCtrlDispatcherW`；由 SCM 拉起时进入 `service_main`，注册 `service_ctrl_handler` 并逐步上报 `START_PENDING`、`RUNNING`、`STOP_PENDING`、`STOPPED`。
- 控制台入口：`svc --console` → `crates/svc/src/runtime.rs:run_console` 先 `SingleInstance::acquire("WinAppGuardSvc")`，再探测默认管道是否已有服务响应，随后创建 `FileLog` 与 `ServiceRuntime::start`，主线程每 250ms 轮询停止事件，Ctrl+C 或关闭事件触发停止。
- 运行时组装：`crates/svc/src/runtime.rs:ServiceRuntime::start_with_pipe` 创建 `ServiceShared`（含 `RuleManager`、`HistoryDb`、`SettingsStore`、`AuditService`、`DnsService`、`ConfigIntegrityService`、`TrafficService`、`NewProgramGuardService`、`AntiScanService`、`LanService`）、`CommandRouter::new` 校验命令表，按顺序构造 `StorageModule`（order 1）、`WfpModule`（order 10）、`RulesModule`（order 20）、`AuditModule`（order 30）、`DnsModule`（order 40）、`ConfigIntegrityModule`（order 50）、`TrafficModule`（order 60）、`NewProgramGuardModule`（order 70）、`AntiScanModule`（order 80）、`LanModule`（order 90）、`ControlPlaneModule`（order 120），交给 `crates/svc/src/module.rs:ModuleHost` 排序启动。
- 模块宿主：`ModuleHost::start` 用 `catch_unwind` 包裹每个模块的 `start`，失败或 panic 只把该模块标记为 `Failed` 并记录日志；后台 `supervisor_loop` 只重启 `restartable()` 为真的模块，默认最多 3 次、间隔 30 秒；`stop_all` 按 order 反序调用 `stop`。`ModuleHost::snapshot` 在宿主状态为 `Running` 时调用 `ServiceModule::runtime_status`，用功能开关/采集状态覆盖为 `Disabled`、`Idle` 或 `Degraded` 并返回对应详情；宿主未运行时才返回 `Stopped`。
- 控制面管道：`crates/svc/src/control_plane.rs:ControlPlaneServer::start` 解析 `PIPE_SDDL`，`accept_loop` 循环 `CreateNamedPipeW`；每次连接启动线程调用 `handle_connection`，读取一帧交给 `CommandRouter::dispatch` 并写回响应；`stop` 置停止标志并通过 `wake_accept` 建立 dummy 连接唤醒阻塞的 `ConnectNamedPipe` 后 join。
- WFP 模块：`crates/svc/src/builtin.rs:WfpModule::start` 打开 WFP 引擎并调用 `ensure_sublayer(true)`，成功后持有引擎句柄，失败只返回错误给宿主标记降级，不阻塞控制面。
- 规则模块：`crates/svc/src/builtin.rs:RulesModule::start` 调用 `RuleManager::load_and_apply` 将 rules-state.json 中的规则同步到 WFP 并启动每 500ms 检查一次的维护线程，负责到期规则清理与临时锁网撤销；失败不阻止控制面启动。
- 记录与配置模块：`AuditModule` 启动审计轮询/WFP 拦截事件订阅与保留期裁剪；`DnsModule` 启动 DNS ETW 会话与 30 秒看门狗；`ConfigIntegrityModule` 启动只读配置采集基线检查；`TrafficModule` 启动 Npcap 多网卡抓包、1 秒维护与 5 秒持久化；失败或权限不足只按模块 detail/日志反映，不阻塞控制面。
- 安全检测模块：`NewProgramGuardModule` 启停动态 WFP 临时阻止服务（停止释放动态会话）；`AntiScanModule`/`LanModule`/`DnsMonitorModule`（独立 DNS 监控，order 45）默认关闭，启用时各自检查 Npcap、打开独立网卡抓包线程与维护线程、恢复未到期动态封禁并在停止时释放动态引擎；Npcap/WFP 不可用时记录状态/日志降级，不阻止控制面启动。
- 历史仓储：`crates/svc/src/module.rs:ServiceShared` 在服务进程打开 `winappguard.db`（失败退回内存库并记录警告），界面通过 IPC 查询，不直接打开数据库。
- 写权限判定：`crates/svc/src/control_plane.rs:authorize_and_dispatch` 读取管道客户端 PID 与令牌 `TokenElevation`，未提权或读取失败时只授予交互用户权限，提权后授予写权限并置 `owner`；`handle_connection` 把权限传给 `CommandRouter::dispatch_with_permissions`。
- 自检：`crates/svc/src/selftest.rs:run_selftest` 使用系统临时目录与独立管道启动运行时，依次检查 status（基础模块 running，独立 DNS 监控/流量/反扫描/局域网/首次请求/IDS/网络检测允许 running/disabled/idle/degraded）、ping、未知命令、版本不匹配、`auth.challenge` 和停止，输出 `SELFTEST PASSED` 或失败列表。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/svc/src/main.rs` | CLI 入口与参数分发 | `main`、`run_default` | 依赖 `svc::scm`、`run_console`、`selftest` |
| `crates/svc/src/builtin.rs` | 内置模块适配 | `StorageModule`、`WfpModule`、`RulesModule`、`AuditModule`、`DnsModule`、`DnsMonitorModule`、`ConfigIntegrityModule`、`TrafficModule`、`NewProgramGuardModule`、`AntiScanModule`、`LanModule`、`ProcessModule`、`IdsModule`、`NetworkDetectionModule`、`IncidentModule`、`FirstRequestGuardModule`、`NetworkBlockModule`、`ControlPlaneModule` | 依赖 `wfp`、`rules`、`history`、`configguard`、`corelib`、`traffic`、`antiscan`、`lan`、`dnsmon` |
| `crates/svc/src/records.rs` | 审计/DNS 服务与设置存储 | `SettingsStore`、`DomainIndex`、`AuditService`、`DnsService` | 依赖 `HistoryDb`、`corelib`、`wfp` |
| `crates/svc/src/config_integrity.rs` | 本机配置完整性服务 | `ConfigIntegrityService` | 依赖 `configguard`、`JsonStateFile`、`JsonlEventLog` |
| `crates/svc/src/traffic.rs` | 流量统计服务与持久化 | `TrafficService`、`TrafficSettingsState` | 依赖 `npcap`、`traffic`、`HistoryDb` |
| `crates/svc/src/new_programs.rs` | 新程序临时阻止服务 | `NewProgramGuardService`、`block`、`release` | 动态 WFP 会话，非持久程序过滤器 |
| `crates/svc/src/antiscan.rs` | 反扫描服务与入站封禁 | `AntiScanService`、`AntiScanState`、`ingest_probe_for_test` | 依赖 `antiscan`、`npcap`、`wfp`、`JsonStateFile` |
| `crates/svc/src/dns_monitor.rs` | 独立 DNS 监控服务/模块 | `DnsMonitorService`、`DnsMonitorModule` | 默认关闭、独立 Npcap 会话、order 45 |
| `crates/svc/src/lan.rs` | 局域网安全服务与分类视图 | `LanService`、`LanState`、`security_view` | 依赖 `lan`、`npcap`、`wfp`、`JsonStateFile` |
| `crates/svc/src/rules.rs` | 服务端规则权威状态与严格模式状态机 | `RuleManager`、`FirewallBackend` | 依赖 `rules`、`wfp` 与 `JsonStateFile` |
| `crates/svc/src/elevated_ipc.rs` | 提权助手请求转发 | `run_elevated_ipc` | 复用 `PipeClient` 默认管道 |
| `crates/svc/src/module.rs` | 模块契约与宿主 | `ServiceModule`、`ServiceModule::runtime_status`、`ModuleHost`、`ServiceShared`、`HostConfig` | 负责排序、失败隔离、有限重启与功能状态快照 |
| `crates/svc/src/router.rs` | 命令路由与分发 | `CommandRouter::new`、`dispatch`、`validate` | 依赖 `contracts::policy`；启动期对账命令表 |
| `crates/svc/src/control_plane.rs` | 命名管道服务器 | `ControlPlaneServer::start`、`PIPE_SDDL`、`handle_connection`、`client_permissions` | 依赖 `contracts::protocol` 与 `wfp::dacl`；当前提权客户端 owner 置真 |
| `crates/svc/src/runtime.rs` | 运行时组装与停止事件 | `ServiceRuntime::start_with_pipe`、`stop`、`run_console` | 依赖 `StopEvent`、`SingleInstance`、`FileLog` |
| `crates/svc/src/scm.rs` | Windows 服务控制 | `service_main`、`run_service_dispatcher`、`install_service`、`uninstall_service` | 依赖 Win32 SCM API；需管理员 |
| `crates/svc/src/selftest.rs` | 端到端自检 | `run_selftest`、`run_checks` | 使用临时目录与自定义管道 |
| `crates/svc/src/lib.rs` | 模块导出 | `pub use` | 供二进制与集成测试引用 |

## 4. 数据流 / 关键流程

1. 启动时 `ServiceRuntime` 建立共享路径/日志/规则/记录/配置/流量/安全检测上下文与路由，模块宿主按 order 依次启动 storage、wfp、rules、audit、dns、config-integrity、traffic、new-program-guard、antiscan、lan，最后启动 control-plane。
2. 控制面模块最后启动，管道服务器线程开始接收请求；`status` 通过 `ServiceShared::modules_snapshot` 读取 18 个模块快照，并为有功能开关的模块叠加运行时状态。
3. 停止时 SCM 控制或控制台事件唤醒 `StopEvent`，运行时调用 `host.stop_all` 按反序停止模块，控制面关闭管道并退出线程。
4. 任何模块失败只反映在 `status.modules` 中，运行时不整体退出，日志写入 `WAG-MOD-*` 与 `WAG-SVC-*` 错误码。

## 5. 对外接口

- CLI：`svc.exe --console`、`--selftest`、`--install-service`、`--uninstall-service`、`--start-service`、`--stop-service`、`--elevated-ipc <请求文件> <响应文件>`、`--version`、`--help`。
- Windows 服务：服务名 `WinAppGuardSvc`，显示名与描述见 `crates/contracts/src/lib.rs`；服务入口依赖 SCM 分派器。
- 控制面命令：由 `crates/svc/src/router.rs` 注册 `ping`、`status`、`auth.challenge`、规则/严格模式/审计/DNS/配置完整性/流量统计/新程序守卫/反扫描/局域网安全与分类安全查询命令，契约见 `crates/contracts/src/commands.rs`、`crates/contracts/src/rules.rs`、`crates/contracts/src/records.rs`、`crates/contracts/src/traffic.rs`、`crates/contracts/src/security.rs`。

## 6. 配置与依赖

- 环境变量：`WAG_SERVICE_DATA_DIR`、`WAG_LOCAL_DATA_DIR` 经 `corelib::AppPaths::from_env` 覆盖默认数据目录；`ProgramData`、`LOCALAPPDATA` 作为系统基准目录。
- 第三方：无外部网络服务；依赖 `windows-sys` 的服务、管道、控制台与加密授权 feature。
- 数据表：无；日志依赖 `corelib::FileLog`。

## 7. 已知限制与注意事项

- 内置模块为 storage、wfp、process、rules、audit、dns、dns-monitor、config-integrity、traffic、new-program-guard、antiscan、lan、network-block、first-request-guard、ids、network、incidents、control-plane（共 18 个）；`wfp` 在无管理员权限时允许降级为 `failed`，审计 WFP 事件订阅/DNS ETW/流量/反扫描/局域网抓包失败只影响对应来源/采集状态，配置完整性只告警不修改系统，反扫描/局域网默认关闭不启动线程。功能开关关闭时模块健康快照返回 `Disabled`，启用但未采集返回 `Idle`，存在错误返回 `Degraded`；具体语义见 [健康度与程序画像](../健康度与程序画像/README.md)。
- `--elevated-ipc` 是 P1 提权助手入口，需要界面提供请求/响应临时文件路径；受保护模式所有者签名仍在 P9 实现，当前 `client_permissions` 将提权客户端映射为 owner 以执行新程序 guard 命令。
- `crates/svc/src/scm.rs` 中的安装/启动/停止/卸载没有自动化测试，因为会修改真实 SCM；需管理员验收机验证。
- 规则权威状态文件、WFP 过滤器与严格模式会话见 [规则管理与严格模式](../规则管理与严格模式/README.md)；记录层语义见 [审计与DNS记录](../审计与DNS记录/README.md)；配置完整性见 [本机配置完整性](../本机配置完整性/README.md)；流量服务语义见 [流量统计](../流量统计/README.md)；新程序守卫/反扫描/局域网服务语义见 [新程序联网提醒](../新程序联网提醒/README.md)、[反扫描](../反扫描/README.md)、[局域网安全](../局域网安全/README.md)。修改内置模块名称或 order 会影响 `status` 输出、自检和界面模块摘要，见 [map.md](../../map.md)。

- 6.x 更新：新增 `dns-monitor`（order 45，独立 DNS 监控默认关闭），模块共 18 个；`DnsMonitorModule` 与 `ServiceShared.dns_monitor` 同步注册，`selftest` 检查其状态为 running/disabled/idle/degraded。
- P7–P9 更新：模块曾扩至 17 个（新增 process 15、network-block 95、first-request-guard 97、ids 100、network 110、incidents 115）；`ServiceShared` 新增进程/网络封禁/首次请求/IDS/网络检测/事件链接口与受保护运行时/nonce；受保护配置损坏使 control-plane 失败关闭；`svc` 新增安装受保护模式、修复、轮换/重置、卸载清理、迁移与恢复命令，`selftest` 检查全部新模块 running。
- 本轮维护增强：`RulesModule` 维护线程每 10 秒调用 `RuleManager::check_tamper` 重建被外部删除的 WFP 过滤器/子层；`AuditService::new_with_audit_dirs` 在服务构造时注入 audit/backup 目录并自动迁移旧审计 JSONL 到 SQLite；`LanService` 维护线程每 60 秒清理过期运行时字典；流量服务每秒按抓包前 PPS 调整采样因子并输出 `sampled`。
## 8. 业务规则

- [INV-003](../../invariants.md) —— 控制面管道仅允许 SYSTEM/Administrators 完全控制与交互用户读写，并拒绝远程客户端。
- [INV-001](../../invariants.md) —— 服务启动时命令声明、模块与 Handler 必须完全对账。
- [INV-002](../../invariants.md) —— 路由分发按失败关闭的权限矩阵拒绝未授权命令。
- [INV-008](../../invariants.md) —— 写命令由服务端依据管道客户端令牌判定提权，未提权返回 `not_elevated`。
- [INV-009](../../invariants.md) —— 严格模式与临时锁网只使用动态 WFP 会话，服务停止自动撤销。
- [INV-011](../../invariants.md) —— 历史数据库只允许服务读写，损坏改名保留后重建。
- [INV-012](../../invariants.md) —— 本机配置完整性只读采集只告警，基线仅显式重采更新。
- [INV-013](../../invariants.md) —— 流量统计只使用 Npcap 口径。
- [INV-014](../../invariants.md) —— 流量统计只解析包头，不伪造程序归属。
- [INV-008](../../invariants.md) —— 新程序守卫、反扫描与局域网写命令同样要求提权，服务端按客户端令牌判定并失败关闭。
- [INV-015](../../invariants.md)、[INV-016](../../invariants.md)、[INV-017](../../invariants.md) —— 联网权限禁止恢复本地新程序记录、临时封禁仅动态 WFP 会话、检测只读头且默认关闭。
- [INV-032](../../invariants.md) —— 模块快照必须叠加功能状态，区分已关闭、未采集、运行异常与宿主停止。

## 9. 设计理由

- [服务模块失败隔离与有限重启](decisions/服务模块失败隔离与有限重启.md) —— 模块失败不能拖垮控制面，仅可重启模块采用 3 次/30 秒上限。
- [规则元数据由服务端状态文件权威保存](../../decisions/规则元数据由服务端状态文件权威保存.md) —— 规则模块以 rules-state.json 为权威状态。
- [提权写命令通过 UAC 助手复用同一管道协议](../../decisions/提权写命令通过UAC助手复用同一管道协议.md) —— 提权入口复用控制面协议。
- [历史数据库统一服务端写入](../../decisions/历史数据库统一服务端写入.md) —— 服务是 SQLite 唯一访问者。
- [本机配置完整性只告警不回滚](../../decisions/本机配置完整性只告警不回滚.md) —— 配置基线只用于告警与留痕。
- [流量统计唯一口径使用Npcap](../../decisions/流量统计唯一口径使用Npcap.md) —— Npcap 动态封装为唯一流量口径。
- [流量累计写入SQLite而曲线仅驻留内存](../../decisions/流量累计写入SQLite而曲线仅驻留内存.md) —— 累计跨重启保留，曲线只驻留内存。
- [新程序临时阻止复用提权写路径](../../decisions/新程序临时阻止复用提权写路径.md) —— 所有者签名落地前 guard 命令由提权客户端执行。
- [反扫描与局域网检测独立抓包会话且默认关闭](../../decisions/反扫描与局域网检测独立抓包会话且默认关闭.md) —— 检测服务各自持有 Npcap 会话并默认关闭。

## 10. 已知坑点

- [入站IP封禁层与地址族校验](../../pitfalls/入站IP封禁层与地址族校验.md) —— WFP 过滤校验必须允许同族入站层，否则反扫描/局域网临时封禁无法写入。
