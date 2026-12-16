# 隐性依赖与模块拓扑

> 只记「改 A 会牵连谁」的认知型依赖；技术栈、目录职责、分层图归 `architecture.md`。缺信息留空或标 `?`，禁编造。

## 模块

### contracts

- 路径：`crates/contracts/`
- 职责：为 svc 与 ui 提供 IPC 帧、命令声明、权限策略表、错误码与管道客户端。
- 对外暴露：`PROTOCOL_VERSION`、`PIPE_NAME`、`SERVICE_NAME`、`DECLARED_COMMANDS`、`CommandPolicyTable`、`PipeClient`、`ServiceRequest`、`ServiceResponse`、`StatusPayload`、`RuleDto`、`RulesView`、`StrictStatusResult`。
- 关键依赖：`ui/svc` → `contracts`；`contracts` 不依赖其他业务 crate。
- 隐性牵连：修改命令名、错误码字符串、`StatusPayload` 字段、规则 DTO 参数名或 `PROTOCOL_VERSION` 必须同步 `crates/svc/src/router.rs`、`crates/svc/src/control_plane.rs`、`crates/svc/src/selftest.rs`、`crates/contracts/src/client.rs` 与 `crates/ui/src/app.rs`，否则管道握手、规则反序列化或写操作命令校验会静默失败。
- 相关约束：[INV-001](invariants.md)、[INV-002](invariants.md)
- 代码索引：见 [features/控制面协议/README.md](features/控制面协议/README.md)
- 易错点：无专属条目，协议权限失败关闭要求见 [invariants.md](invariants.md)
- 决策依据：见 [decisions/协议采用v5并保留受保护模式签名位.md](decisions/协议采用v5并保留受保护模式签名位.md)

### corelib

- 路径：`crates/corelib/`
- 职责：提供路径、原子状态文件、JSONL/按天日志、单实例、时钟与 TCP 连接扫描。
- 对外暴露：`AppPaths`、`JsonStateFile`、`JsonlEventLog`、`FileLog`、`SingleInstance`、`scan_tcp_connections_with_cache`。
- 关键依赖：`svc/ui` → `corelib`；`corelib` 不依赖 `contracts`、`wfp`、`svc`、`ui`。
- 隐性牵连：修改 `AppPaths` 默认目录或环境变量名会改变服务日志、界面设置、rules-state.json 和基线文档位置，需同步 [system-resources.md](system-resources.md) 与 `crates/corelib/src/paths.rs`；修改 `port_from_raw`、进程路径缓存或 `verify_authenticode` 语义会影响连接页展示；修改 `JsonStateFile` 外壳格式会影响界面设置与规则状态兼容；修改 `boot_time_unix_ms` 会影响「下次重启」规则到期判断。
- 相关约束：[INV-007](invariants.md)
- 代码索引：见 [features/状态与日志存储/README.md](features/状态与日志存储/README.md) 与 [features/界面外壳与连接扫描/README.md](features/界面外壳与连接扫描/README.md)
- 易错点：见 [pitfalls/crate命名为core导致派生宏解析失败.md](pitfalls/crate命名为core导致派生宏解析失败.md)、[pitfalls/TCP端口字节序解码错误.md](pitfalls/TCP端口字节序解码错误.md)
- 决策依据：空 —— 暂无顶层决策记录

### wfp

- 路径：`crates/wfp/`
- 职责：封装 Windows Filtering Platform，提供会话、子层、过滤器 CRUD、DACL 巡检和受保护进程校验。
- 对外暴露：`WfpEngine`、`FilterSpec`、`FilterAction`、`SUBLAYER_KEY`、`build_filter_key`、`validate_program_path`、`wfp-smoke` 二进制。
- 关键依赖：`svc` 与 `rules` → `wfp`；`wfp` 只依赖 `windows-sys`、`sha2`、`thiserror`。
- 隐性牵连：修改 `crates/wfp/src/guid.rs:SUBLAYER_KEY`、`SUBLAYER_WEIGHT`、`build_filter_key` 种子格式或 `crates/wfp/src/naming.rs:DESCRIPTION_ROOT` 会导致既有持久过滤器失联且清理不到；修改 `StrictSession` 的 `strict|allow`/`strict|blockall` 键种子或权重排序会影响严格模式放行与阻止全部；修改 `PIPE_SDDL` 在 `svc` 而非本 crate，但 `wfp::dacl` 的 SDDL 解析被控制面复用。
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

### svc

- 路径：`crates/svc/`
- 职责：Windows 服务入口、SCM 生命周期、模块宿主、控制面管道服务器、命令路由与自检。
- 对外暴露：`svc.exe` CLI、Windows 服务 `WinAppGuardSvc`、`ServiceRuntime`、`ModuleHost`、`CommandRouter`。
- 关键依赖：`svc` → `contracts` + `corelib` + `wfp`；`ui` 通过控制面管道依赖 `svc` 的协议行为。
- 隐性牵连：修改内置模块名称或 order 会影响 `status.modules`、自检输出和 `ui` 状态栏模块摘要；修改 `ControlPlaneServer::start`、`client_permissions` 或 `PIPE_SDDL` 会影响管道权限、写命令提权判定与停止唤醒；修改 `CommandRouter::new` 注册集合会触发 `CommandPolicyTable::validate_against` 启动失败；修改 `RuleManager` 的状态字段会改变 rules-state.json 兼容和严格模式会话生命周期；`RulesModule` 维护线程周期与 `RuleManager::tick_at` 共同决定到期与锁网撤销时效。
- 相关约束：[INV-003](invariants.md)、[INV-001](invariants.md)、[INV-002](invariants.md)
- 代码索引：见 [features/服务运行时/README.md](features/服务运行时/README.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/服务模块失败隔离与有限重启.md](decisions/服务模块失败隔离与有限重启.md)、[decisions/规则元数据由服务端状态文件权威保存.md](decisions/规则元数据由服务端状态文件权威保存.md)、[decisions/提权写命令通过UAC助手复用同一管道协议.md](decisions/提权写命令通过UAC助手复用同一管道协议.md)

### ui

- 路径：`crates/ui/`
- 职责：egui 桌面外壳、连接页展示与搜索、状态栏、刷新调度、主题与本地化。
- 对外暴露：`ui.exe` 图形入口与 `--check` 无窗口自检。
- 关键依赖：`ui` → `contracts` + `corelib`；后台调用控制面 `status` 读取 `svc` 状态。
- 隐性牵连：修改 `WagApp` 的页面、连接字段、`p1::filtered_connections` 或规则页表单会同时影响渲染与纯逻辑测试；修改 `UiRefreshScheduler` 间隔会影响状态、规则与连接刷新频率；修改 `elevation::send_command` 会同时影响写操作与 `svc --elevated-ipc` 请求文件格式；修改自启命令格式会影响 HKCU Run 项；修改 `theme` 字体候选或 `i18n` 文案键需要同步单测与语言表。
- 相关约束：[INV-007](invariants.md)
- 代码索引：见 [features/界面外壳与连接扫描/README.md](features/界面外壳与连接扫描/README.md)
- 易错点：见 [pitfalls/界面连接搜索匹配不到大写状态.md](pitfalls/界面连接搜索匹配不到大写状态.md)
- 决策依据：见 [decisions/连接页本地扫描与统一刷新调度.md](decisions/连接页本地扫描与统一刷新调度.md)、[decisions/提权写命令通过UAC助手复用同一管道协议.md](decisions/提权写命令通过UAC助手复用同一管道协议.md)
