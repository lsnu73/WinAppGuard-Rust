# 规则管理与严格模式

- 最后校验：2026-12-18（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：桌面用户、管理员验收人员、服务进程。
- 使用场景：在连接页或规则页阻止/允许程序、封禁 IP、按文件夹快照批量添加、按分组管理、设置限时到期、导入导出、清空规则；开启严格模式或临时锁网并维护严格模式白名单。
- 解决的问题：只有 WFP 底层写入不够，用户需要可管理的持久规则、明确的恢复入口、定时解除与严格的临时断网能力；写规则还必须经过提权，不能由普通进程直接放宽。
- 成功标准：程序/IP/文件夹规则可增删、分组、导入导出、清空且持久化；到期规则由服务定时清理；严格模式只放行白名单、本进程与系统必需程序；临时锁网到期自动撤销会话；写命令对未提权管道客户端返回 `not_elevated`。

## 2. 入口与调用链

- IPC 命令：`crates/contracts/src/commands.rs:DECLARED_COMMANDS` 声明 `rules.list`、`rules.export` 为 Read，`write.rules.*` 与 `write.strict.*` 为 Write；DTO 见 `crates/contracts/src/rules.rs`。
- 权限入口：控制面 `crates/svc/src/control_plane.rs:handle_connection` 读取管道客户端 PID 与令牌提权状态生成 `ClientPermissions`，经 `CommandRouter::dispatch_with_permissions` 校验；未提权调用 Write 命令返回 `ErrorCode::NotElevated`。
- 提权路径：界面调用 `crates/ui/src/elevation.rs:send_command` 先直接发请求；收到 `not_elevated` 时写出请求临时 JSON，通过 PowerShell `Start-Process -Verb RunAs -Wait` 拉起同目录 `svc.exe --elevated-ipc <请求> <响应>`，助手用提权后的进程令牌向默认管道发送同一请求并把响应写回文件。
- 规则核心：`crates/rules/src/model.rs:RuleBook` 管理内存规则，支持程序/文件夹/IP 增删、按动作或分组清理、分组改名与到期清理；`Rule::new_program` 复用 `wfp::validate_program_path`，阻止受保护进程；`crates/rules/src/export.rs` 按 PascalCase 文档读写 `WinAppGuard.Rules` v1，整份校验通过后才导入；`crates/rules/src/folder.rs:scan_folder_exe` 递归快照扫描 `.exe` 上限 2000 条并拒绝 UNC/相对路径。
- 服务规则管理器：`crates/svc/src/rules.rs:RuleManager` 以 rules-state.json schema 1 为权威状态，写操作先调用 `FirewallBackend` 再持久化提交；生产后端 `WfpBackend` 调 `WfpEngine::add_program_filter_scoped`、`add_program_target_filter_scoped`、`add_ip_block` 及对应删除；`MemoryBackend` 用于无管理员测试。`RuleManager::allows_program_any` 供白名单防火墙跳过整程序 Allow 的重复提示；`apply_first_request_decision` 先清理该程序全部规则再写入决策：`allow` 写整程序 Allow，`allow_target` 只写目标 Permit（权重 `WEIGHT_ALLOW_TARGET`，旧 `RuleAllowOnlyBlock` 仅做遗留清理），`block`/`block_target` 不写黑名单规则，保留默认拦截。手动 `write.rules.addProgram` 的 `action=block` 与 `remoteIp` 仍创建阻止/目标阻止规则供连接页右键“禁止该软件联网/禁止联网到该IP”持久化使用，`load_and_apply` 不再清理这些阻止规则。
- 严格模式：`RuleManager::enable_strict` 计算 `plan_strict_permitted` 名单并调用后端 `start_strict`；`WfpBackend` 创建 `crates/wfp/src/strict.rs:StrictSession`，在动态 WFP 会话中写白名单放行过滤器（权重 `WEIGHT_ALLOW`）与双栈阻止全部过滤器（权重 `WEIGHT_BLOCK_ALL`）；Allow 规则增删后 `refresh_strict_locked` 在同一会话事务替换过滤器。
- 临时锁网：`RuleManager::lockdown` 校验 60–86400 秒，复用严格模式会话并记录内存到期时间；`crates/svc/src/builtin.rs:RulesModule` 的维护线程每 500ms 检查到期规则与锁网到期，锁网到期时丢弃动态会话并记录 `WAG-STRICT-008`。
- 定时到期：`RuleManager::tick_at` 调 `RuleBook::purge_expired`，按当前时间、开机时刻与 5 分钟容差清理 `At`/`OnNextBoot` 规则并同步删除 WFP 过滤器。
- 界面入口：`crates/ui/src/app.rs` 的连接页移除规则列与操作列，改为行右键菜单（`connection_row_context_menu`）发送“禁止该软件联网”或“禁止联网到该IP”规则写请求；原独立白名单页已移除，联网权限页通过右键菜单调用 `write.rules.addProgram`/`write.rules.deleteForProgram` 管理程序白名单，并在页顶通过 `firewall_controls` 控制防火墙开关与局域网放行；`rules.list` 与 status 并行轮询。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/rules/src/lib.rs` | 规则领域库导出 | `pub use` | 被 svc 使用，依赖 contracts/wfp |
| `crates/rules/src/model.rs` | 规则模型与规则书操作 | `Rule`、`RuleBook`、`RuleAction`、`RuleError` | 程序规则复用 WFP 路径校验 |
| `crates/rules/src/expiry.rs` | 到期编码解析与过期判断 | `RuleExpiry::encode`、`parse`、`is_expired` | 支持永久、定时、下次重启 |
| `crates/rules/src/scope.rs` | 协议与远端端口范围 | `RuleScope`、`RuleProtocol` | 编码 `tcp-443-443`，兼容旧 4 段 |
| `crates/rules/src/naming.rs` | 确定性规则名 | `build_program_rule_name`、`build_ip_rule_name` | `AppGuard_Block_*` / `Allow_*` / `BlockIp_*` |
| `crates/rules/src/export.rs` | 导入导出文档 | `RuleExportDocument`、`parse_export_document` | PascalCase；整份校验；跨页拒绝 |
| `crates/rules/src/folder.rs` | 文件夹快照扫描与批量添加 | `scan_folder_exe`、`RuleBook::add_folder` | 上限 2000；跳过受保护与已存在 |
| `crates/rules/src/strict.rs` | 严格模式放行名单规划 | `plan_strict_permitted` | 只保留存在的程序并去重 |
| `crates/svc/src/rules.rs` | 服务端规则权威管理与状态机 | `RuleManager`、`FirewallBackend`、`MemoryBackend` | 状态文件 rules-state.json schema 1 |
| `crates/svc/src/elevated_ipc.rs` | UAC 提权助手 | `run_elevated_ipc` | 读取请求文件、经管道发送、写响应文件 |
| `crates/svc/src/router.rs` | 规则与严格模式命令处理 | `register_rule_handlers`、`dispatch_with_permissions` | 映射 `RuleError` 到错误码 |
| `crates/svc/src/control_plane.rs` | 客户端提权判定 | `client_permissions` | 读客户端 PID 与令牌 `TokenElevation` |
| `crates/svc/src/builtin.rs` | 规则模块与维护线程 | `RulesModule` | order 20；定时到期与锁网撤销 |
| `crates/wfp/src/engine.rs` | 程序作用域/IP 过滤器写入 | `add_program_filter_scoped`、`add_ip_block`、`replace_filters` | 事务写入，支持协议/端口条件 |
| `crates/wfp/src/strict.rs` | 动态严格模式会话 | `StrictSession`、`normalize_programs` | 关闭引擎即撤销全部过滤器 |
| `crates/ui/src/app.rs` | 联网权限/连接页界面 | `profiles_page`、`permission_row_context_menu`、`connection_row_context_menu`、`firewall_controls` | 写入经提权路径，状态由服务返回 |
| `crates/ui/src/p1.rs` | 界面规则合成与筛选纯逻辑 | `rule_state_for`、`summarize_connections`、`expiry_display` | 单测覆盖筛选、排序、汇总与规则状态 |
| `crates/ui/src/elevation.rs` | 界面提权调用封装 | `send_command`、`elevated_script` | 依赖同目录 `svc.exe` 与 PowerShell UAC |

## 4. 数据流 / 关键流程

1. 界面读取 `rules.list` 与 `status`，得到规则列表、计数与严格模式/锁网状态。
2. 用户写操作构造参数，经控制面直接请求；返回 `not_elevated` 时由提权助手重复同一请求。
3. `RuleManager` 先校验并应用到防火墙后端，再原子写入 rules-state.json 并递增 revision；白名单变化触发严格模式会话刷新。
4. 维护线程周期清理到期规则；临时锁网到期丢弃动态会话；服务停止时模块宿主反序停止，WFP 动态会话随句柄关闭撤销。

## 5. 对外接口

- IPC 命令：`rules.list`、`rules.export`、`write.rules.addProgram`、`write.rules.addIp`、`write.rules.addFolder`、`write.rules.delete`、`write.rules.deleteForProgram`、`write.rules.deleteForGroup`、`write.rules.clearBlocklist`、`write.rules.clearWhitelist`、`write.rules.clearAll`、`write.rules.setGroup`、`write.rules.import`、`write.rules.purgeExpired`、`write.strict.enable`、`write.strict.disable`、`write.strict.refresh`、`write.strict.lockdown`。
- 导出文件格式：`WinAppGuard.Rules` v1，PascalCase 字段 `Format`/`Version`/`Scope`/`ExportedUtc`/`Rules`，单文件上限 2 MB、5000 条。
- 提权助手：`svc.exe --elevated-ipc <请求文件> <响应文件>`，由界面以 UAC 拉起。

## 6. 配置与依赖

- 环境变量：无新增；状态文件位置沿用 `AppPaths::service_state_file("rules-state.json")`，可用 `WAG_SERVICE_DATA_DIR` 覆盖根目录。
- 第三方：无外部网络服务；界面提权路径依赖 Windows PowerShell 与 UAC，规则库依赖 `sha2`、`serde_json`、`chrono` 与 `wfp`。
- 数据表：无；权威规则状态在 rules-state.json，过期时间与规则名在 JSON 内保存。

## 7. 已知限制与注意事项

- 规则篡改巡检每 10 秒对照 `RuleBook` 与 WFP/后端实际过滤器 key，缺失时按内存规则重建并刷新严格模式；读取失败或 revision 变化放弃本轮，非管理员下读取错误只日志不误建。
- 界面表单尚未暴露协议/端口作用范围输入，服务与模型支持 `scope` 且导入导出保留；旧 C# 版 WFP 过滤器与分组迁移未实现。
- 严格模式命令与动态会话后端保留，但界面已移除独立白名单页，不再提供严格模式/临时锁网按钮；程序白名单在联网权限页右键管理。
- IP 规则只支持阻止动作；导入要求程序文件当前存在，受保护进程条目会被跳过并计数。
- 提权助手要求 `ui.exe` 同目录存在 `svc.exe` 且服务在线；UAC 被取消时操作失败并显示错误。
- P2/P3 在同一控制面与提权分发上新增审计、DNS、配置完整性与流量统计命令，P4–P6 又新增新程序守卫、反扫描、局域网与分类安全命令；规则命令与这些命令共用 `CommandPolicyTable` 对账和权限检查。联网权限页的加入/移出白名单操作直接复用 `write.rules.addProgram`/`write.rules.deleteForProgram`，不单独保存白名单状态。
- 修改规则状态 schema、命令参数名或 WFP 规则过滤器键种子会牵连 svc/ui/WFP；本功能链条见 [map.md](map.md)，共享模块见 [顶层 map.md](../../map.md)。

- P7–P9 变化：规则支持可选 `remote_ip` 目标规则（Allow 仅允许目标、Block 仅阻止目标）与导出 `RemoteIp`；`RuleManager::apply_first_request_decision` 按首次请求决策替换程序规则；严格模式已改为按范围放行（见下方修复说明）。
- 本次修复严格模式范围放行与篡改巡检：`plan_strict_entries` 处理 Any 覆盖/范围去重/跳过 `remote_ip`；`RuleManager::check_tamper` 读取失败或 revision 变化不重建，重建 Allow 后刷新严格模式旧会话保留。
## 8. 业务规则

- [INV-008](../../invariants.md) —— 规则写命令必须由服务端按管道客户端令牌判定提权，未提权返回未提权错误。
- [INV-009](../../invariants.md) —— 严格模式与临时锁网只使用动态 WFP 会话，不落盘，服务停止即撤销。
- [INV-010](../../invariants.md) —— 规则输入统一校验，文件夹规则只做 `.exe` 快照且不跟随链接/UNC，导入文档整份校验。
- [INV-002](../../invariants.md) —— 权限判定失败关闭，写命令未提权时拒绝。
- [INV-004](../../invariants.md) —— 受保护进程只能放行，阻止规则在添加/导入/文件夹路径均被拒绝。
- [INV-005](../../invariants.md) —— 持久规则写入依赖持久子层，动态会话只承载严格模式非持久过滤器。
- [INV-022](../../invariants.md) —— 严格模式按范围放行、`remote_ip` 不扩大整程序；篡改巡检读取失败/revision 变化不重建并刷新严格模式。

## 9. 设计理由

- [规则元数据由服务端状态文件权威保存](../../decisions/规则元数据由服务端状态文件权威保存.md) —— 规则、分组、到期信息集中持久化，WFP 只负责执行。
- [严格模式范围放行与规则篡改自愈](decisions/严格模式范围放行与规则篡改自愈.md) —— 范围白名单不扩大整程序，周期性对账重建被删除过滤器。
- [提权写命令通过 UAC 助手复用同一管道协议](../../decisions/提权写命令通过UAC助手复用同一管道协议.md) —— 界面不内嵌管理员逻辑，提权进程复用已有命令与校验。
- [新程序临时阻止复用提权写路径](../../decisions/新程序临时阻止复用提权写路径.md) —— 新程序 guard 命令复用同一 UAC 提权通道但拥有独立动态 WFP 会话，不属于规则状态。

## 10. 已知坑点

- [WFP 非管理员时引擎打开成功但枚举被拒绝](../../pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md) —— 非管理员测试与自检必须接受分步访问拒绝。
