# 健康度与程序画像

- 最后校验：2026-12-17（@ `master`）
- 状态：已上线（只读页面）

## 1. 业务需求

- 使用角色：本机桌面用户、排障人员。
- 使用场景：在新增的“健康度”页查看进程监控运行状态/表条目/事件数与丢失数/LOLBin 命中、DNS 绕过与 TTL 统计、检测摘要和模块健康；在“程序画像”页按关键字查看程序路径、首次/最近发现时间、运行次数、子进程、端口、域名与 LOLBin 规则。
- 解决的问题：补齐原 C# 6.0 的健康度页与程序画像页，把服务端已有运行统计聚合为可读只读视图。
- 成功标准：状态字段在 `StatusPayload` 可选/default 兼容旧服务；程序画像通过 IPC 查询返回稳定排序；页面只在可见时按刷新节流拉取，不直接读服务端文件或数据库。

## 2. 入口与调用链

- 画像与健康字段：`crates/processmon/src/profile.rs:ProgramProfile` 新增可选 `lolbin_rule`（serde default/skip none，兼容旧 JSON）；`ProgramProfileStore::set_lolbin_rule` 在 LOLBin 命中时更新画像；`crates/processmon/src/monitor.rs` 统计 `delivered_events`/`dropped_events`；`crates/svc/src/process.rs:ProcessService` 记录 `events_seen/events_lost/lolbin_matches`，提供 `health() -> ProcessHealthDto` 与 `query_profiles() -> ProcessProfilesView`（按 last_seen desc、路径升序稳定排序）。
- IPC 与状态：`crates/contracts/src/process.rs` 定义 DTO；`QUERY_PROCESS_PROFILES = "query.process.profiles"`（Read）在 `crates/svc/src/router.rs:register_process_handlers` 注册；`StatusPayload` 增加 `process_monitor_running/process_table_entries/process_events_seen/process_events_lost/process_lolbin_matches` 及 `dns_*` 健康字段；`crates/svc/src/selftest.rs` 增加 `dns-monitor` 模块检查。
- 界面：`crates/ui/src/app.rs` 新增 `UiPage::Health` 与 `UiPage::Profiles`（导航共 14 页，i18n `NavHealth`/`NavProfiles`）；`health_page` 读取 `StatusPayload` 与 DNS 监控视图；`profiles_page` 通过 `spawn_profiles_query` 调用 `QUERY_PROCESS_PROFILES` 并本地搜索过滤；`RefreshTask::Profiles` 3000ms、`RefreshTask::DnsMonitor` 2000ms 由 `refresh_aux_visible` 按页面可见触发。
- 程序画像写入仍来自进程事件与 TCP 流轮询（`ProcessService::start` 回调里 `observe_process`/`observe_child`/`observe_network`），不新增写命令。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/process.rs` | IPC DTO | `ProcessProfileDto`、`ProcessProfilesView`、`ProcessHealthDto` | 字段 camelCase，serde 默认兼容 |
| `crates/contracts/src/commands.rs` | 命令声明 | `QUERY_PROCESS_PROFILES` | module process, Read |
| `crates/contracts/src/protocol.rs` | 状态字段 | `StatusPayload.process_*`/`dns_*` | 旧服务缺字段默认值 |
| `crates/processmon/src/profile.rs` | 画像存储 | `ProgramProfile.lolbin_rule`、`set_lolbin_rule` | 旧 JSON 兼容、原子保存 |
| `crates/processmon/src/monitor.rs` | 事件计数 | `delivered_events`/`dropped_events` | 同步回调无队列丢弃，计数供健康度 |
| `crates/svc/src/process.rs` | 服务统计/查询 | `health`、`query_profiles` | 计数器与监控生命周期 |
| `crates/svc/src/router.rs` | 命令/状态 | `register_process_handlers`、StatusPayload 填充 | `health()`/`status()` 映射 |
| `crates/ui/src/app.rs` | 两个新页面 | `health_page`、`profiles_page`、`spawn_profiles_query` | 只读展示与搜索 |
| `crates/ui/src/refresh.rs` | 刷新任务 | `RefreshTask::Profiles`、`RefreshTask::DnsMonitor` | 按页面可见刷新 |
| `crates/ui/src/i18n.rs` | 导航文案 | `NavHealth`、`NavProfiles` | 中英文 |
| `crates/ui/src/cli.rs` | CLI 状态测试/输出 | `StatusPayload` 新字段 | 兼容解析 |

## 4. 数据流 / 关键流程

1. 进程监控回调收到 Start 事件时更新画像（含 LOLBin 规则）并累计 `events_seen/lolbin_matches`；进程表/流轮询更新端口与域名。
2. 界面状态轮询每 1.5 秒获取 `StatusPayload`，健康度页展示进程与 DNS 监控统计、模块状态。
3. 切换到程序画像页时按 3 秒节流请求 `query.process.profiles`，服务端从内存画像存储映射 DTO 返回；界面搜索过滤后表格展示，不修改任何数据。

## 5. 对外接口

- IPC：`query.process.profiles`（无参数）→ `ProcessProfilesView`；`status` 返回新增健康字段。
- 数据：`program-profiles.json` 新增可选 `lolbinRule` 字段；`%ProgramData%\WinAppGuard\dns-monitor\state.json` 仅存开关。
- 不提供画像写命令；画像清空/编辑仍不在本轮范围。

## 6. 配置与依赖

- 无新增服务/第三方依赖；程序画像使用现有 `ProcessService` 的保存周期与原子写。
- 旧 `program-profiles.json`（无 `lolbinRule`）可正常加载；`StatusPayload` 旧服务缺少新字段时 UI/CLI 通过 serde 默认值降级。

## 7. 已知限制与注意事项

- 进程事件计数基于轮询同步回调，当前 `events_lost` 恒为 0（无丢弃队列），保留字段便于未来异步化；桌面通知仍为应用内横幅。
- 程序画像只读展示，最多 512 条；界面显示路径/子进程/域名摘要，超长文本悬停查看。
- 健康度页的 DNS 监控统计来自 `StatusPayload` 或 `query.dns-monitor`；独立 DNS 监控默认关闭时相关计数为 0。

- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-019](../../invariants.md) —— 事件链不落命令行；健康度统计只读不改变持久格式语义。
- [INV-028](../../invariants.md) —— DNS 健康统计来自独立默认关闭监控，不改变流量统计口径。
- [INV-008](../../invariants.md) —— 新增命令只读（Read），不新增写权限路径。

## 9. 设计理由

- [检测模块默认关闭与轮询降级](../../decisions/检测模块默认关闭与轮询降级.md) —— 健康度展示现有轮询/检测状态，不引入高开销 ETW。

## 10. 已知坑点

- 空 —— 暂无专属坑点；修改 `ProgramProfile` 序列化字段需保持旧 JSON 兼容并同步 `query_profiles` 测试。
