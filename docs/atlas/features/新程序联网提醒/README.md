# 新程序联网提醒

- 最后校验：2026-12-18（@ `master`）
- 状态：已下线

## 1. 业务需求

- 使用角色：本机桌面用户、维护人员。
- 使用场景：原“新程序联网提醒”页面已从界面移除；其“按应用查看被拦截/未允许程序并管理白名单”的职责由 [联网权限](../联网权限/README.md) 页面承担。
- 解决的问题：旧页面依赖界面本地 first-seen-programs.json 做首次发现记录与提醒，与首次请求拦截历史及程序画像重复；保留两套记录会造成状态不一致。
- 成功标准：导航不再出现“新程序联网提醒”；界面不再读写 first-seen-programs.json、不再生成新程序提醒横幅或自动阻止队列；服务端 `NewProgramGuardService` 与两条 guard 命令继续受权限策略保护并可兼容调用。

## 2. 入口与调用链

- 界面：`UiPage::NewPrograms`、`new_programs_page`、`observe_new_programs`、`pump_toasts` 与原界面新程序本地记录模块已删除；`WagApp` 不再持有新程序本地存储、提醒队列或自动阻止字段。
- 本地遗留：`settings.json` 仍可反序列化旧字段 `new_program_mode_enabled`/`new_program_auto_block`，保存时固定写 false；旧 `%LOCALAPPDATA%\WinAppGuard\first-seen-programs.json` 不主动删除也不再读取。
- 替代路径：被拦截应用的首次请求记录由 `FirstRequestGuardService` 的 pending/history 保存，程序画像由 `ProcessService` 保存；联网权限页面经 `query.network-permissions` 合并规则、画像与首次请求记录，右键调用 `write.rules.addProgram`/`write.rules.deleteForProgram` 管理白名单。
- 服务端守卫：`crates/svc/src/new_programs.rs:NewProgramGuardService::block` 校验路径并拒绝受保护进程，惰性打开动态 `WfpEngine` 后添加描述前缀 `NewProgramGuard` 的非持久阻止过滤器；`release` 空值按前缀删除全部，否则按 `program_filter_key` 删除 V4/V6 两层；`stop`/`Drop` 关闭动态会话并撤销过滤器。
- 权限与模块：`crates/svc/src/builtin.rs:NewProgramGuardModule`（order 70）启停服务；`crates/svc/src/router.rs` 注册 `guard.new-program.block`/`guard.new-program.release`，声明策略为 `AccessLevel::OwnerTemporaryWfp`；`authorize_and_dispatch` 将普通模式提权客户端映射为 owner，受保护模式按所有者验签执行。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/commands.rs` | 命令声明 | `GUARD_NEW_PROGRAM_BLOCK`、`GUARD_NEW_PROGRAM_RELEASE` | 两条均为 `OwnerTemporaryWfp`，保留兼容 |
| `crates/contracts/src/security.rs` | guard 响应 DTO | `ValueRequest`、`GuardResult` | 从 crate root 导出 |
| `crates/svc/src/new_programs.rs` | 临时阻止服务 | `NewProgramGuardService`、`block`、`release`、`stop` | 动态 WFP 会话，非持久过滤器 |
| `crates/svc/src/builtin.rs` | 模块适配 | `NewProgramGuardModule` | order 70 |
| `crates/svc/src/router.rs` | IPC 路由 | `GUARD_NEW_PROGRAM_BLOCK`、`GUARD_NEW_PROGRAM_RELEASE` | 需提权或受保护所有者身份 |
| `crates/svc/src/control_plane.rs` | 客户端权限生成 | `client_permissions` | 普通模式 owner=elevated，受保护模式验签 |
| `crates/wfp/src/engine.rs` | WFP 过滤器写入 | `add_program_filter`、`program_filter_key` | 沿用受保护进程校验 |
| `crates/wfp/src/protection.rs` | 路径保护校验 | `validate_program_path` | 阻止时拒绝受保护进程 |

## 4. 数据流 / 关键流程

1. 界面已不再主动创建新程序记录或提醒；首次请求服务在应用被默认拦截时保存 pending/history。
2. 联网权限页读取合并后的应用列表，用户右键添加或移出白名单。
3. 服务端 guard 命令仍按需创建动态 WFP 会话，阻止过滤器只存在于会话内；release 或 stop 时撤销。
4. 旧本地记录文件与旧设置字段仅保留兼容读取，不参与当前判断或提醒。

## 5. 对外接口

- IPC 命令：`guard.new-program.block`、`guard.new-program.release` 仍保留声明与注册，请求 `ValueRequest`，响应 `GuardResult`。
- 替代查询：`query.network-permissions` 返回联网权限聚合视图；白名单增删复用 `write.rules.addProgram`、`write.rules.deleteForProgram`。
- 本地文件：旧 `first-seen-programs.json` 不再写入；settings 中旧新程序字段仍可解析但保存为 false。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_LOCAL_DATA_DIR` 覆盖界面数据目录，`WAG_SERVICE_DATA_DIR` 覆盖服务数据目录。
- 第三方：WFP API 经 `crates/wfp`；UAC 提权助手用于写命令。
- 数据表：无 SQLite 表。

## 7. 已知限制与注意事项

- 旧 `first-seen-programs.json` 保留在磁盘供人工参考，不自动迁移、不自动清理。
- `guard.new-program.block/release` 在当前界面没有独立按钮，但协议与动态会话能力保留兼容；需要持久禁止应用联网时使用联网权限页或连接页右键规则。
- 新程序提醒不再有 24 小时去重、10 秒冷却或托盘计数；相关设置字段仅作为旧配置兼容。
- 与首次请求白名单防火墙的区别：本功能只定义服务端临时阻止能力，[首次联网拦截询问](../首次联网拦截询问/README.md) 负责默认拦截与实时弹窗，[联网权限](../联网权限/README.md) 负责按应用查看与白名单右键管理。

## 8. 业务规则

- [INV-015](../../invariants.md) —— 联网权限只展示服务端聚合状态，禁止恢复本地 first-seen-programs 作为审批记录。
- [INV-016](../../invariants.md) —— 新程序隔离只使用动态 WFP 会话与非持久过滤器，服务停止自动撤销，受保护进程只能放行不能阻止。
- [INV-002](../../invariants.md) —— 权限判定失败关闭，未授权客户端不得执行 guard 命令。

## 9. 设计理由

- [新程序临时阻止复用提权写路径](../../decisions/新程序临时阻止复用提权写路径.md) —— guard 命令保留失败关闭权限策略，暂由提权或受保护所有者调用。
- [程序画像改为联网权限并合并提示与白名单页面](../联网权限/decisions/程序画像改为联网权限并合并提示与白名单页面.md) —— 新程序提醒页与白名单页合并到联网权限入口。

## 10. 已知坑点

- 空 —— 本功能暂无专属坑点记录；动态过滤器生命周期见 [入站IP封禁层与地址族校验](../../pitfalls/入站IP封禁层与地址族校验.md)。
