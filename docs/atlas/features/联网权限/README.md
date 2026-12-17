# 联网权限

- 最后校验：2026-12-18（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：本机桌面用户。
- 使用场景：在“联网权限”页查看被防火墙拦截或等待审批的应用，右键加入或移出白名单；页面顶部控制白名单防火墙开关与局域网放行；按状态筛选已关闭、已允许或全部应用。
- 解决的问题：原“程序画像”页展示全部程序，无法回答“哪些应用被禁止联网”；“新程序联网提醒”与“白名单”两个独立页面分别记录提醒和维护规则，操作入口分散；右键管理白名单需要直接对应用操作。
- 成功标准：默认只显示被禁止和待审批应用；服务端聚合画像、首次请求历史与规则状态返回稳定状态；右键可经提权通道添加或移出白名单并刷新列表；实时联网申请弹窗仍可用；旧“新程序联网提醒”和“白名单”导航入口已移除。

## 2. 入口与调用链

- 入口：顶部导航 `UiPage::Profiles` 标题为“联网权限”，`crates/ui/src/app.rs:profiles_page` 渲染页面；`refresh_aux_visible` 在页面可见时按 `RefreshTask::Profiles` 5 秒节流调用 `spawn_profiles_query`。
- 查询链路：`spawn_profiles_query` 调用 `query.network-permissions` → `crates/svc/src/router.rs:register_process_handlers` 分别读取 `shared.first_request.query()`、`shared.rules.list()` 与 `shared.process.query_network_permissions()` → `crates/svc/src/process.rs:build_network_permissions` 合并 `ProgramProfileStore` 画像、首次请求 pending/history 和整程序 Allow/Block 规则。
- 状态判定：整程序 Allow 规则优先标记 `allowed`；存在 pending 标记 `pending`；无 Allow 但存在显式 Block、首次请求历史或拒绝计数标记 `blocked`；仅有画像无规则无记录标记 `observed`；排序按 pending、blocked、allowed、observed，再按最近尝试与最近运行时间倒序。
- 界面筛选：搜索按名称、路径、域名、子进程与 LOLBin 规则过滤；状态筛选默认 `blocked` 显示 pending 与 blocked，可切到 `allowed` 或 `all`；计数行显示已禁止、待审批、已允许与当前显示数量。
- 右键操作：`permission_row_context_menu` 在行响应上挂载 `container_context_menu`；未允许应用显示“添加到白名单并允许联网”，调用 `write.rules.addProgram` 的 `action=allow`；已允许应用显示“移出白名单”，调用 `write.rules.deleteForProgram` 的 `action=allow`；操作经 `flush_actions` 走提权通道，完成后强制刷新状态与页面查询。
- 防火墙控制：页面顶部调用 `firewall_controls`，通过 `write.first-request-prompt.configure` 切换防火墙开关与允许局域网流量；实时弹窗仍由 `first_request_window` 与 `RefreshTask::FirstRequestPrompt` 1 秒轮询处理。
- 页面清理：`UiPage::NewPrograms` 与 `UiPage::StrictWhitelist` 已从导航和页面分发移除；界面新程序本地记录、基线、提醒队列、自动阻止与新程序 toast 代码已删除，底层规则命令与首次请求服务保留。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/process.rs` | 联网权限 DTO | `NetworkPermissionDto`、`NetworkPermissionsView` | 字段 camelCase 且全部 serde 默认 |
| `crates/contracts/src/commands.rs` | 命令声明 | `QUERY_NETWORK_PERMISSIONS` | module process，Read |
| `crates/svc/src/process.rs` | 权限聚合 | `ProcessService::query_network_permissions`、`build_network_permissions` | 合并画像、规则与首次请求历史 |
| `crates/svc/src/router.rs` | 查询路由 | `register_process_handlers` | 读取 first_request/rules/process 三个服务 |
| `crates/svc/src/first_request.rs` | 首次请求记录 | `FirstRequestGuardService::query` | 提供 pending/history |
| `crates/svc/src/rules.rs` | 规则权威状态 | `RuleManager::list`、`allows_program_any` | 提供 Allow/Block 规则 |
| `crates/processmon/src/profile.rs` | 程序画像来源 | `ProgramProfileStore` | 补充域名、端口、子进程与 LOLBin |
| `crates/ui/src/app.rs` | 页面、筛选与右键菜单 | `profiles_page`、`spawn_profiles_query`、`permission_row_context_menu`、`firewall_controls` | 依赖 `NetworkPermissionsView` 与提权写通道 |
| `crates/ui/src/refresh.rs` | 页面刷新任务 | `RefreshTask::Profiles` | 页面可见 5000ms 节流 |
| `crates/ui/src/i18n.rs` | 导航文案与 About 描述 | `Text::NavProfiles` | 中文“联网权限”，英文“Network Permissions” |

## 4. 数据流 / 关键流程

1. 服务端读取全部程序画像、规则列表与首次请求 pending/history。
2. `build_network_permissions` 按规范化路径合并为单条应用记录，计算 `allowed`/`blocked`/`pending`/`observed` 状态、拦截次数、最近尝试和画像字段。
3. 界面按搜索词与状态筛选后渲染表格；默认“被禁止”只显示 `pending` 与 `blocked`。
4. 用户右键选择加入或移出白名单，界面发送规则写命令；规则更新后重新查询，应用在“被禁止”和“已允许”筛选间移动。

## 5. 对外接口

- IPC：`query.network-permissions`（无参数）→ `NetworkPermissionsView`；`write.rules.addProgram`、`write.rules.deleteForProgram` 用于白名单增删；`query.first-request-prompts`、`write.first-request-prompt.configure` 继续供防火墙开关与实时弹窗使用。
- 数据：沿用 `program-profiles.json`、`rules-state.json` 与 `first-request-prompts.json`；旧 `first-seen-programs.json` 不再读写。
- 定时任务：无独立定时任务，页面查询复用 UI 刷新调度器。

## 6. 配置与依赖

- 环境变量：`WAG_SERVICE_DATA_DIR`、`WAG_LOCAL_DATA_DIR` 沿用既有数据目录设置。
- 第三方：无新增；界面使用 `egui_extras` 表格与 `container_context_menu`。
- 数据表：无新增 SQLite 表；权限状态由服务端按请求实时聚合。

## 7. 已知限制与注意事项

- 默认“被禁止”筛选包含 `pending` 与 `blocked`；`observed` 仅在“全部”筛选显示，`allowed` 筛选也会展示仅有 Allow 规则但尚无画像的路径。
- 右键加入白名单只写规则，不自动关闭已存在的首次请求 pending 弹窗；弹窗仍需用户决策或稍后处理。
- 移出白名单后若应用仍有首次请求历史或显式 Block 规则，会立即回到“被禁止”筛选。
- 底层 IP/文件夹/分组/导入导出规则命令仍保留，但界面不再提供独立白名单页。
- 弹窗与防火墙开关语义见 [首次联网拦截询问](../首次联网拦截询问/README.md)；模块状态含义见 [健康度与程序画像](../健康度与程序画像/README.md)。
- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-001](../../invariants.md) —— 新增查询命令必须先声明并注册，模块归属为 process。
- [INV-002](../../invariants.md) —— 权限判定失败关闭，未授权命令不得执行。
- [INV-008](../../invariants.md) —— 白名单增删写命令必须经服务端提权判定，普通交互用户被拒绝。
- [INV-015](../../invariants.md) —— 联网权限页只展示服务端聚合状态，禁止恢复本地 first-seen-programs 作为审批记录。
- [INV-031](../../invariants.md) —— 防火墙默认拦截与局域网放行语义保持不变。

## 9. 设计理由

- [程序画像改为联网权限并合并提示与白名单页面](decisions/程序画像改为联网权限并合并提示与白名单页面.md) —— 用一个按应用维度的入口替代分散的程序画像、新程序提醒和白名单页面，保留底层规则与实时弹窗。

## 10. 已知坑点

- 空 —— 本功能暂无专属坑点记录；首次请求事件订阅相关坑点见 [首次联网拦截询问](../首次联网拦截询问/README.md) 与顶层坑点目录。
