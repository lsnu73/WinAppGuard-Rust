# 健康度与程序画像

- 最后校验：2026-12-18（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：本机桌面用户、排障人员。
- 使用场景：在“健康度”页按卡片查看进程监控、DNS 绕过与 TTL、检测摘要、模块健康与独立 DNS 监控状态；程序画像数据继续作为“联网权限”页的应用域名、端口、子进程和 LOLBin 信息来源。
- 解决的问题：原健康度页把多个指标挤在长行里且模块状态只反映宿主线程，功能关闭时仍显示运行中；排障人员无法快速区分“功能关闭”“未采集”“运行异常”和“服务已停止”。
- 成功标准：各统计区块独立分组、字段对齐；模块健康表展示模块英文名、中文名称、明确状态、重启次数与清理后的详情；模块列表在固定高度内部滚动；功能关闭显示“已关闭”而不是“运行中/已停止”；程序画像查询保持只读兼容。

## 2. 入口与调用链

- 画像与健康字段：`crates/processmon/src/profile.rs:ProgramProfile` 保存路径、首次/最近时间、运行次数、子进程、端口、域名与可选 `lolbin_rule`；`crates/processmon/src/monitor.rs` 统计事件投递与丢弃；`crates/svc/src/process.rs:ProcessService` 维护 `events_seen/events_lost/lolbin_matches`，提供 `health() -> ProcessHealthDto`、`query_profiles() -> ProcessProfilesView` 与 `query_network_permissions()`。
- 模块状态覆盖：`crates/svc/src/module.rs:ServiceModule::runtime_status` 提供功能开关导致的运行状态覆盖；`ModuleHost::snapshot` 仅在宿主状态为 `Running` 时调用该钩子，用返回的 `(ModuleState, detail)` 覆盖状态与详情。`ModuleState` 新增 `Disabled`（功能已关闭）与 `Idle`（功能已启用但未采集）。
- 各功能模块：`TrafficModule` 在 paused 时返回 `Disabled`，未采集且有错误返回 `Degraded`，否则 `Idle`；`DnsMonitorModule`、`AntiScanModule`、`LanModule`、`NetworkDetectionModule` 在 enabled=false 返回 `Disabled`，未采集按错误与状态返回 `Degraded`/`Idle`；`FirstRequestGuardModule` 在 enabled=false 返回 `Disabled`，未激活返回 `Degraded`/`Idle`；`IdsModule` 在 enabled=false 返回 `Disabled`，未启动返回 `Stopped`。
- 健康度页面：`crates/ui/src/app.rs:health_page` 读取 `StatusPayload` 与 `dns_monitor_view`；进程监控、DNS 绕过与 TTL、检测摘要三张卡片横向并排，独立 DNS 监控与模块健康各自成组；模块健康表使用 `render_plan_table_height` 按剩余高度设置 `TableBuilder::max_scroll_height`，列包含模块、中文名称、状态、重启与详情。
- 状态文案：`module_state_text` 把 `Running/Failed/Degraded/Starting/Stopped/Disabled/Idle` 映射为运行中/启动失败/运行异常/启动中/已停止/已关闭/未采集；`module_chinese_name` 映射模块英文名到中文名称；`module_detail_text` 清理详情中的布尔开关字样。
- 画像查询：`query.process.profiles` 保留只读接口与 `query_profiles` 稳定排序；界面不再直接展示全部画像，改由 [联网权限](../联网权限/README.md) 的 `query.network-permissions` 消费。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/protocol.rs` | 模块状态枚举与状态载荷 | `ModuleState`、`ModuleStatus`、`StatusPayload` | 状态字符串 `disabled`/`idle` 属于线协议 |
| `crates/contracts/src/process.rs` | 画像与健康 DTO | `ProcessProfileDto`、`ProcessProfilesView`、`ProcessHealthDto`、`NetworkPermissionDto` | 字段 camelCase，serde 默认兼容 |
| `crates/contracts/src/commands.rs` | 只读查询声明 | `QUERY_PROCESS_PROFILES`、`QUERY_NETWORK_PERMISSIONS` | module process，Read |
| `crates/processmon/src/profile.rs` | 画像存储 | `ProgramProfile.lolbin_rule`、`set_lolbin_rule` | 旧 JSON 兼容、原子保存 |
| `crates/processmon/src/monitor.rs` | 事件计数 | `delivered_events`/`dropped_events` | 同步回调计数供健康度 |
| `crates/svc/src/process.rs` | 服务统计、画像与权限查询 | `health`、`query_profiles`、`query_network_permissions` | 计数器、画像与聚合逻辑 |
| `crates/svc/src/module.rs` | 模块宿主与状态覆盖 | `ServiceModule::runtime_status`、`ModuleHost::snapshot` | 功能状态覆盖只在宿主 Running 时生效 |
| `crates/svc/src/builtin.rs` | 功能模块状态钩子 | `TrafficModule`、`AntiScanModule`、`LanModule` | 读取服务开关返回 Disabled/Idle/Degraded |
| `crates/svc/src/dns_monitor.rs` | DNS 监控模块状态 | `DnsMonitorModule::runtime_status` | 读取 DnsMonitorStatusDto |
| `crates/svc/src/first_request.rs` | 首次请求模块状态 | `FirstRequestGuardModule::runtime_status`、`module_status` | enabled/active/error |
| `crates/svc/src/ids_service.rs` | IDS 模块状态 | `IdsModule::runtime_status`、`module_status` | enabled/started |
| `crates/svc/src/network_detect.rs` | 网络检测模块状态 | `NetworkDetectionModule::runtime_status`、`module_status` | enabled/collecting/last_error |
| `crates/svc/src/antiscan.rs` | 反扫描状态读取 | `AntiScanService::module_status` | enabled/collecting/last_error |
| `crates/svc/src/lan.rs` | 局域网安全状态读取 | `LanService::module_status` | enabled/collecting/last_error |
| `crates/ui/src/app.rs` | 健康度页面、状态文案与模块中文名 | `health_page`、`module_state_text`、`module_chinese_name`、`module_detail_text`、`render_plan_table_height` | 卡片布局、内部滚动与清理详情 |
| `crates/ui/src/refresh.rs` | 刷新任务 | `RefreshTask::Profiles`、`RefreshTask::DnsMonitor` | 页面可见 5000ms 节流 |
| `crates/ui/src/i18n.rs` | 导航文案 | `Text::NavHealth` | 中英文 |
| `crates/ui/src/cli.rs` | CLI 状态展示 | `StatusPayload` 模块字段 | 兼容新状态字符串 |

## 4. 数据流 / 关键流程

1. 进程监控回调收到事件时更新画像并累计事件计数；进程表与 TCP 流轮询更新子进程、端口与域名。
2. `status` 返回 `StatusPayload`；`modules_snapshot` 遍历模块，宿主为 Running 时叠加大功能开关状态；健康度页据模块状态显示中文名称与明确状态。
3. 切换页面时 `refresh_aux_visible` 按 5 秒间隔触发 `query.process.profiles` 与 `query.dns-monitor`；联网权限页通过 `query.network-permissions` 合并使用画像数据。
4. 健康度页各卡片只读展示，不写入服务端状态文件或数据库。

## 5. 对外接口

- IPC：`status` 返回 `StatusPayload` 与 `ModuleStatus` 列表；`query.process.profiles`（无参数）→ `ProcessProfilesView`；`query.network-permissions` 见 [联网权限](../联网权限/README.md)。
- 数据：`program-profiles.json` 保存画像与可选 `lolbinRule`；`first-request-prompts.json` 保存联网申请历史供联网权限聚合。
- 不提供画像写命令；画像清空与编辑仍不在范围。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_SERVICE_DATA_DIR` 与 `WAG_LOCAL_DATA_DIR`。
- 第三方：无新增；模块状态来源于各服务自身开关与状态 DTO。
- 数据表：无新增；画像仍写入 `program-profiles.json`，状态字段兼容旧服务缺失值。

## 7. 已知限制与注意事项

- 进程事件计数基于轮询同步回调，当前 `events_lost` 通常为 0，保留字段便于未来异步化。
- 程序画像只读，最多 512 条；界面通过联网权限页展示其聚合结果，不直接编辑画像。
- `Disabled` 表示功能开关关闭且不再采集或处理；`Idle` 表示功能启用但当前未采集；`Stopped` 表示模块宿主未运行或已停止；`Degraded` 表示启用但存在错误或未就绪；三者不能混用。
- 健康度页模块表使用内部滚动，不扩展整个页面；详情列不显示 `true`/`false` 等布尔开关字样，由服务端与 UI 的 `module_detail_text` 共同清理。
- 健康度统计与联网权限查询的跨模块牵连见 [map.md](map.md) 与 [顶层 map.md](../../map.md)。

## 8. 业务规则

- [INV-019](../../invariants.md) —— 事件链不落命令行；健康度统计只读不改变持久格式语义。
- [INV-028](../../invariants.md) —— DNS 健康统计来自独立默认关闭监控，不改变流量统计口径。
- [INV-032](../../invariants.md) —— 模块健康状态必须区分宿主状态与功能状态，功能关闭、未采集、异常与停止不得混用。
- [INV-008](../../invariants.md) —— 新增查询只读，不新增写权限路径。

## 9. 设计理由

- [检测模块默认关闭与轮询降级](../../decisions/检测模块默认关闭与轮询降级.md) —— 健康度展示现有轮询与检测状态，不引入高开销 ETW。
- [程序画像改为联网权限并合并提示与白名单页面](../联网权限/decisions/程序画像改为联网权限并合并提示与白名单页面.md) —— 画像数据保留在服务端，界面入口合并到联网权限。

## 10. 已知坑点

- [模块健康只读宿主状态掩盖功能开关](../../pitfalls/模块健康只读宿主状态掩盖功能开关.md) —— 模块宿主线程存活时功能可能已关闭或暂停，快照必须叠加功能状态。
