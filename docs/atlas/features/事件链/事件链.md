# 事件链

- 最后校验：2026-12-17（@ `master`）
- 状态：已上线

## 1. 业务需求

- 使用角色：本机桌面用户、管理员。
- 使用场景：在“事件链”页查看由进程启动、外联/DNS、告警与阻断聚合出的多步事件链，按状态/Story/置信度筛选，查看时间线/进程树证据，标记误报/已解决/允许/阻断并导出 JSON/Markdown。
- 解决的问题：单条告警无法回答“哪个进程起头、启动了谁、连到哪里、命中了什么”；多次事件需要去重与上限约束避免风暴；命令行等敏感内容不能落库。
- 成功标准：进程/流/DNS/告警/阻断事件进入有界 TelemetryBus；IncidentEngine 单消费者生成脚本投递、LOLBin C2、阻止规避三类 Story；事件链与节点/边写入 SQLite schema v2 并按 30 天/5000 条裁剪；裁决追加 verdict 节点/边可持久化；导出不泄露命令行。

## 2. 入口与调用链

- 事件源：`crates/svc/src/process.rs:ProcessService` 发布进程启停与 TCP 轮询 Flow 事件；`crates/svc/src/incident_service.rs:IncidentService` 通过 `DnsService::add_query_observer` 订阅 DNS 事件；`NetworkBlockService`/首次请求等发布 Block 事件；`IncidentService::verdict` 发布裁决事件；IDS 告警可通过服务发布 Alert。
- 总线与引擎：`crates/incidents/src/bus.rs:TelemetryBus` 用有界 priority/bulk 双队列（默认 2048/8192，满时 DropWrite）统计 published/dropped；`crates/incidents/src/engine.rs:IncidentEngine::handle_event` 单消费者维护进程上下文、pending 与候选，按三条 Story（`script_delivery`/`lolbin_c2`/`block_evasion`）生成 `IncidentDto`，节点/边上限 200/500、活跃上限 200、10 分钟去重窗口、pending 90 秒、进程保留 2 小时；命令行只在内存使用不进入 DTO/数据库。
- 服务线程：`IncidentService::start` 启动 250ms 维护线程，分别 drain priority/bulk 交给引擎，返回的新建/更新事件链调用 `HistoryDb::upsert_incident` 持久化；每 30 秒 `HistoryDb::prune_incidents(30, 5000)`；设置保存 incident-settings.json schema 1；stop 保存并停止线程。
- 存储：`crates/history/src/lib.rs` schema v2 幂等迁移创建 `incidents`/`incident_nodes`/`incident_edges`；`query_incidents` 返回摘要列表（筛选 status/story/minConfidence/limit），`get_incident` 返回含节点/边的详情。
- 裁决与导出：`IncidentService::verdict` 解析 `false_positive/allowed/blocked/resolved`，调用 `crates/incidents/src/export.rs:verdict_incident` 追加 verdict 节点/边并更新 status/dismiss_reason 后写库；界面用 `export_incident_json`/`export_incident_markdown` 导出到本地 exports 目录。
- IPC/界面：路由器注册 `query.incidents`、`query.incident`（Read）、`write.incident.configure`、`write.incident.verdict`（Write）；`crates/ui/src/app.rs` 的 `incidents_page` 按 `RefreshTask::Incidents` 3s 刷新，支持时间线/进程树切换、Story 开关与高置信度应用内横幅/托盘 tooltip 提醒。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/incidents.rs` | 事件链 DTO 与请求 | `IncidentDto`、`IncidentNodeDto`、`IncidentEdgeDto`、`IncidentsView`、`IncidentCommandRequest` | camelCase，默认过滤结构 |
| `crates/incidents/src/bus.rs` | 有界事件总线 | `TelemetryBus`、`TelemetryBusStats` | 双队列、丢弃计数 |
| `crates/incidents/src/engine.rs` | 三条 Story 引擎 | `IncidentEngine`、`TelemetryEvent`、`IncidentEngineOptions` | 单消费者、上限与去重 |
| `crates/incidents/src/export.rs` | 裁决与导出 | `verdict_incident`、`export_incident_json`、`export_incident_markdown` | 不输出命令行 |
| `crates/svc/src/incident_service.rs` | 事件链服务 | `IncidentService`、`IncidentModule` | 总线消费、SQLite 持久化、设置 |
| `crates/history/src/lib.rs` | SQLite v2 仓储 | `upsert_incident`、`get_incident`、`query_incidents`、`prune_incidents` | 幂等迁移 v1→v2 |
| `crates/svc/src/process.rs` | 进程/流事件源 | `ProcessService` | 轮询 ProcessMonitor 与 TCP 表 |
| `crates/svc/src/router.rs` | 事件链命令路由 | `register_incident_handlers` | 写命令需提权 |
| `crates/ui/src/app.rs` | 事件链页面 | `incidents_page` | 时间线/进程树、裁决、导出 |

## 4. 数据流 / 关键流程

1. 服务启动 `IncidentModule`：加载 incident-settings.json，构造引擎与总线，订阅 DNS 观察者并启动维护线程。
2. 各生产者 publish 事件进入双队列；线程 drain 后交给 `IncidentEngine::handle_event`，新/变更 IncidentDto 写入 SQLite v2。
3. 周期裁剪按 30 天/5000 条删除最旧事件链；停止模块时线程退出。
4. 界面查询列表与详情，用户裁决/改 Story 开关经提权写命令更新状态与数据库；导出在界面本地生成 JSON/Markdown 文件。

## 5. 对外接口

- IPC：`query.incidents`（`IncidentsQuery`/Null → `IncidentsView`）、`query.incident`（`IncidentQueryRequest` → `IncidentDetailView`）、`write.incident.configure`（`IncidentCommandRequest` → `IncidentsView`）、`write.incident.verdict`（→ `IncidentDetailView`）。
- Rust 库：`incidents::{TelemetryBus, IncidentEngine, IncidentEngineOptions, verdict_incident, export_incident_json, export_incident_markdown}`。
- 数据：SQLite `winappguard.db` 的 `incidents`/`incident_nodes`/`incident_edges`；设置 incident-settings.json。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_SERVICE_DATA_DIR`。
- 第三方：无外部依赖；进程/流事件来自轮询而非 ETW。
- 数据表：`incidents`、`incident_nodes`、`incident_edges`（schema v2，保留 v1 审计/DNS/流量表）。

## 7. 已知限制与注意事项

- 进程与流量上下文由轮询生成，时间精度与父子归因不如 Kernel-Process/Kernel-Network ETW；`ProcessInfo.command_line` 当前为空且不落库。
- 阻止规避 Story 是近似判断（外联不等同连接成功），边标记 `uncertain`、置信度低于其他 Story；DNS 只作为证据节点/边，不单独触发 Story。
- 高置信度提醒使用应用内横幅 + 托盘 tooltip，未实现 C# 的系统交互式 Toast；事件链保留 30 天/5000 条。
- 事件链页与 IDS/网络检测一样依赖服务端状态，服务离线时只显示错误不缓存历史。

- 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。

- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-019](../../invariants.md) —— 事件链命令行不落库，总线/进程/节点/边/事件链均有界，保留 30 天/5000 条。
- [INV-011](../../invariants.md) —— 事件链只在服务端写入 SQLite，界面通过 IPC 查询，损坏库改名备份后重建。
- [INV-007](../../invariants.md) —— 事件链设置与状态文件损坏备份不覆盖。

## 9. 设计理由

- [检测模块默认关闭与轮询降级](../../decisions/检测模块默认关闭与轮询降级.md) —— 事件链接入轮询事件源，外部/ETW 组件缺失不阻断核心服务。
- [历史数据库统一服务端写入](../../decisions/历史数据库统一服务端写入.md) —— 事件链与审计/DNS/流量同库，仅服务访问。

## 10. 已知坑点

- 空 —— 本功能暂无专属坑点记录。
