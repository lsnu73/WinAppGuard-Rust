# 新程序联网提醒

- 最后校验：2026-12-17（@ `master`）
- 状态：已上线

## 1. 业务需求

- 使用角色：本机桌面用户。
- 使用场景：在“新程序联网提醒”页开启监控后，查看首次联网的新程序列表、接收提醒、加入或移出白名单、标记已知、删除记录；页内同时展示白名单防火墙控制区。
- 解决的问题：未开启时新程序静默联网难以察觉；首次记录若每次启动都重新提醒会刷屏；阻止动作必须经过服务端 WFP 与会话生命周期管理，界面不能直接写 WFP。
- 成功标准：默认关闭时不记录、不提醒；开启时记录当前在线程序为提醒基线，后续新路径首次出现标为新并进入提醒队列；界面仅保留白名单/标记已知/删除操作，不再显示自动阻止与临时阻止按钮；服务端 guard 命令与动态会话能力保留兼容。

## 2. 入口与调用链

- 入口：`crates/ui/src/app.rs:new_programs_page`（`UiPage::NewPrograms`）与顶部提醒横幅；后台连接扫描结果进入 `WagApp::poll_background` → `WagApp::observe_new_programs`。
- 本地记录：`crates/ui/src/new_programs.rs:NewProgramStore` 通过 `JsonStateFile<Vec<NewProgramRecord>>` 读写 %LOCALAPPDATA%\WinAppGuard\first-seen-programs.json（schema 1，兼容旧式裸数组）；启用开关调用 `enable_baseline` 把当前在线路径记为基线，之后 `observe_connections` 仅记录新路径并更新最近时间，上限 2000 条淘汰最旧记录。
- 通知队列：`collect_due_notifications` 按单程序 24 小时去重并标记已通知，`ToastThrottle` 保证两次提醒至少间隔 10 秒；界面顶部横幅显示当前提醒并更新托盘 tooltip。
- 界面操作：新程序页表格仅提供加入/移出白名单（复用 `write.rules.addProgram`/`write.rules.deleteForProgram` 经提权路径）、标记已知、删除与清空；`new_programs_page` 内嵌 `first_request_prompt_section`（白名单防火墙开关、允许局域网流量、待处理/历史）。`WagApp::new` 固定 `new_program_auto_block=false`，旧设置字段读取但不再启用自动阻止，`pump_auto_blocks` 与 `guard.new-program.*` 命令保留兼容。
- 服务端：`crates/svc/src/new_programs.rs:NewProgramGuardService::block` 校验路径并拒绝受保护进程，惰性打开动态 `WfpEngine` 后添加描述前缀 `NewProgramGuard` 的非持久阻止过滤器；`release` 空值按前缀删除全部，否则按 `program_filter_key` 删除 V4/V6 两层；`stop`/`Drop` 关闭动态会话，过滤器随之撤销。
- 权限与模块：`crates/svc/src/builtin.rs:NewProgramGuardModule`（order 70）启停服务；`crates/svc/src/router.rs` 注册两条命令，声明策略为 `AccessLevel::OwnerTemporaryWfp`；`crates/svc/src/control_plane.rs:authorize_and_dispatch` 将 `owner` 置为 `elevated`，因此当前由提权客户端（UAC 助手/管理员）执行，普通交互用户仍被拒绝。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/security.rs` | P4/P5/P6 IPC DTO | `ValueRequest`、`GuardResult`、`AntiScanView`、`LanView`、`SecurityView` | 从 crate root 导出 |
| `crates/contracts/src/commands.rs` | 命令声明 | `GUARD_NEW_PROGRAM_BLOCK`、`GUARD_NEW_PROGRAM_RELEASE` | 两条均为 `OwnerTemporaryWfp` |
| `crates/ui/src/new_programs.rs` | 本地新程序存储与提醒逻辑 | `NewProgramStore`、`NewProgramRecord`、`ToastThrottle`、`collect_due_notifications` | 本地 JSON 状态文件，损坏备份 |
| `crates/ui/src/app.rs` | 新程序页、后台观察与白名单控制区 | `new_programs_page`、`observe_new_programs`、`first_request_prompt_section`、`firewall_controls`、`UiPage::NewPrograms` | 复用连接扫描结果与提权写通道 |
| `crates/ui/src/refresh.rs` | 连接刷新调度 | `RefreshTask::Connections` | 新程序页/模式开启时保持连接扫描 |
| `crates/svc/src/new_programs.rs` | 临时阻止服务 | `NewProgramGuardService`、`block`、`release`、`stop` | 动态 WFP 会话，非持久过滤器 |
| `crates/svc/src/builtin.rs` | 模块适配 | `NewProgramGuardModule` | order 70 |
| `crates/svc/src/router.rs` | IPC 路由 | `GUARD_NEW_PROGRAM_BLOCK`、`GUARD_NEW_PROGRAM_RELEASE` | 需提权所有者身份 |
| `crates/svc/src/control_plane.rs` | 客户端权限生成 | `client_permissions` | `owner = elevated` |
| `crates/wfp/src/engine.rs` | WFP 过滤器写入 | `add_program_filter`、`program_filter_key` | 沿用受保护进程校验 |
| `crates/wfp/src/protection.rs` | 路径保护校验 | `validate_program_path` | 阻止时拒绝受保护进程 |

## 4. 数据流 / 关键流程

1. 用户开启模式开关：界面保存 `new_program_mode_enabled` 设置，调用 `NewProgramStore::enable_baseline` 将当前在线连接路径写入 baseline，不产生提醒。
2. 后台连接扫描持续刷新；`poll_background` 收到结果后调用 `observe_new_programs`，模式关闭直接返回，开启则 `observe_connections` 合并新路径并更新最近联网时间。
3. 新记录生成后 `collect_due_notifications` 按冷却与 24 小时去重取出待提醒路径，界面显示横幅并更新托盘 tooltip；界面不再自动发送阻止命令。
4. 用户加白/移白/标记已知/删除/清空：界面修改本地 store 或发起提权写命令；白名单防火墙在服务端以动态会话拦截未放行程序并弹窗申请权限。
5. 用户关闭模式后停止记录新程序；已有本地记录保留，可继续查看、标记或删除。

## 5. 对外接口

- IPC 命令：`guard.new-program.block`、`guard.new-program.release`，请求 `ValueRequest`，响应 `GuardResult`。
- 本地文件：%LOCALAPPDATA%\WinAppGuard\first-seen-programs.json（schema 1 JSON 外壳）；设置项 `new_program_mode_enabled`、`new_program_auto_block` 存于 settings.json。
- 复用命令：`write.rules.addProgram`、`write.rules.deleteForProgram` 用于白名单操作；连接数据来自既有 TCP 扫描机制。
- 时间/提醒：`collect_due_notifications` 与 `ToastThrottle` 为纯逻辑，可在无窗口下测试。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_LOCAL_DATA_DIR` 覆盖界面数据目录，`WAG_SERVICE_DATA_DIR` 覆盖服务数据目录。
- 第三方：WFP API（经 `crates/wfp`）；UAC 提权助手（同目录 `svc.exe --elevated-ipc` 与 PowerShell）用于写命令与自动阻止。
- 数据表：无 SQLite 表；本地记录与界面设置分别落 JSON 状态文件。

## 7. 已知限制与注意事项

- 服务端 `guard.new-program.block/release` 与 `NewProgramGuardService` 仍存在并受权限策略保护，但新程序页不再提供自动阻止或手动临时阻止按钮；需要持久禁止程序联网时使用白名单页/连接页右键规则。
- 旧设置文件中的 `new_program_auto_block` 仍可反序列化，但加载时被固定为 false，不再触发自动阻止。
- 通知使用应用内顶部横幅与托盘 tooltip，未强制弹出系统托盘气泡；同一程序 24 小时不重复提醒，提醒间隔至少 10 秒。
- 本地记录只保存路径与首次/最近时间、已知/基线标记，不记录连接 IP、域名、端口或命令行；文件损坏时保留 `.corrupt-*` 备份。

- 区别新增功能：本页负责本地发现记录与提醒；“首次联网拦截询问”服务是默认开启的白名单防火墙，负责默认拦截、弹窗申请、开关与局域网放行（见 [首次联网拦截询问](../首次联网拦截询问/README.md)）。
- 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。
## 8. 业务规则

- [INV-015](../../invariants.md) —— 新程序提醒默认关闭、仅开启后记录，首次开启把在线程序记为基线，本地状态只保留必要字段且损坏备份不覆盖。
- [INV-016](../../invariants.md) —— 新程序隔离只使用动态 WFP 会话与非持久过滤器，服务停止自动撤销，受保护进程只能放行不能阻止。
- [INV-002](../../invariants.md) —— 权限判定失败关闭，未授权客户端不得执行 guard 命令。

## 9. 设计理由

- [新程序临时阻止复用提权写路径](../../decisions/新程序临时阻止复用提权写路径.md) —— 保留权限失败关闭，暂由提权客户端调用 `OwnerTemporaryWfp` 命令。
- [提权写命令通过UAC助手复用同一管道协议](../../decisions/提权写命令通过UAC助手复用同一管道协议.md) —— 写逻辑只在服务端一份，UAC 助手只搬运请求/响应。

## 10. 已知坑点

- 空 —— 本功能暂无专属坑点记录；动态过滤器生命周期与 WFP 层校验见 [入站IP封禁层与地址族校验](../../pitfalls/入站IP封禁层与地址族校验.md)。
