# IDS

- 最后校验：2027-01-01（@ `master`）
- 状态：已上线

## 1. 业务需求

- 使用角色：本机桌面用户、管理员。
- 使用场景：在 IDS 页开启/关闭行为检测，查看 beaconing、端口/主机扫描、内网横向与 DNS 异常告警，确认、抑制、清空告警或对告警远端做临时封禁。
- 解决的问题：纯防火墙规则看不到周期性外联、扫描、横向等行为；手工串联 flow/DNS/IOC 证据成本高；检测自身必须默认关闭并避免误报刷屏。
- 成功标准：默认关闭；启用后流与 DNS 观察经滑动窗口规则产出带证据告警；告警持久化跨重启保留、可按保留期裁剪；确认/抑制/清空与临时封禁生效且写命令需权限；ThreatFox IOC 可流式加载匹配且不常驻 CSV 原文，关闭 IDS 时释放 IOC 索引，缺失时显示期望路径、下载链接与 CSV 文件选择导入入口，不崩溃；IOC 面板按 `ioc_loaded`、`enabled`、`ioc_enabled` 与 `ioc_file_exists` 区分隐藏、IDS 未启用、IOC 规则未勾选、文件缺失与文件无可用条目，IDS 未启用时不显示解析失败提示。

## 2. 入口与调用链

- 观察入口：`crates/svc/src/process.rs:ProcessService` 的 2s TCP 连接轮询把新连接映射为 `ids::FlowObservation` 调用 `IdsService::observe_flow`，同时发布事件链 `TelemetryEvent::Flow`；`crates/svc/src/records/dns.rs:DnsService::add_query_observer` 订阅 DNS ETW 事件，`IncidentModule` 将查询映射为 `ids::DnsObservation` 调用 `IdsService::observe_dns`。
- 分析与告警：`crates/ids/src/analyzer.rs:IdsAnalyzer::observe_flow`/`observe_dns` 更新有界 FlowCollector 与窗口；`IdsService` 维护线程每 2s 调 `IdsAnalyzer::evaluate(now, &suppressions, ioc)` 获取 `IdsFinding`，转为 `contracts::IdsAlertDto`（id 递增、时间、远端/本地字段、endpoint_kind）追加到状态并裁剪到 1000 条/保留期后保存 ids/state.json。
- 规则：`beaconing`（10 分钟 ≥6 次、4s–5min 间隔、抖动/字节阈值、排除系统进程与常见噪声端口）、`scan`（出站 TCP 60s 同主机 ≥15 端口或同非 80/443 端口 ≥15 主机，30 端点升 high）、`lateral`（10 分钟 ≥3 台内网主机的 445/3389/5985/135/139）、`dns`（同 PID+父域 ≥20 子域/≥10 长域名/失败率 ≥70%，识别常见双后缀）、`ioc`（ThreatFox CSV IP/域名匹配）；统一 30 分钟冷却，支持 conservative 阈值与抑制规则。
- IOC：`crates/ids/src/ioc.rs:ThreatFoxIocStore::load_csv` 用 `BufReader` 流式读取 `threatfox/full.csv`（存在时），按最低置信度过滤、URL 提取域名、私有 IP 跳过；文件加载只记录 `source_path`，不保留整份 CSV 原文；`CsvParser` 逐行解析并只保存共享 `Arc<str>` 的 `threat_type` 与 `confidence`，map 键即 IOC 值，解析后收缩 HashMap；`load_csv_str` 仅用于内存文本加载并保留 `last_text` 供 `reload`；`reload` 优先按 `source_path` 重新读取文件，内存文本加载则重解析 `last_text`；`clear` 释放索引与来源缓存；文件缺失按未加载处理且不记录 `ioc_last_error`，`IdsStatusDto` 通过 `ioc_expected_path`/`ioc_file_exists` 暴露原因；`IdsService::import_ioc` 先以临时 `ThreatFoxIocStore` 校验来源 CSV 与最低置信度，再把文件原子替换到 `threatfox/full.csv` 并 `load_ioc`，失败保留旧库与旧文件。
- 写路径与封禁：`IdsService::configure` 规范化设置并重载 IOC/分析器，关闭 IDS 时调用 `ThreatFoxIocStore::clear` 释放 IOC 索引并清除 IOC 错误，重新启用后按需加载；当设置启用而维护线程未启动时自动调用 `IdsService::start()` 恢复采集；`ack` 单条或全部确认；`suppress` 新增或移除抑制；`clear` 清空告警（保留抑制）；`block_alert` 调 `crates/svc/src/network_block.rs:NetworkBlockService::add` 建动态 WFP 出站封禁并更新告警状态 `blocked`。
- IPC/界面：`crates/svc/src/router.rs` 注册 `query.ids.alerts`（Read）、`write.ids.*`（Write）、`alert.ids.ack/ack-all/suppress/clear`（Alert）；`crates/ui/src/app/pages/ids.rs:ids_page` 按 `RefreshTask::Ids` 轮询，设置/确认/抑制/清空/封禁经提权通道（受保护模式所有者可直接免 UAC）；设置项拆分为“敏感度”“保留”并带 tooltip，检测项与 IOC 置信度带 tooltip；“临时封禁分钟”位于搜索工具栏一行；告警与抑制规则使用面板标题左侧页签切换并在表格内纵向滚动，页面不包外层滚动；告警表“规则”列经 `crates/ui/src/app/labels.rs:ids_rule_label` 把规则代号映射为中文名并与 `rule_name` 一起参与搜索匹配；告警表与抑制规则表无“操作”列，右键菜单分别经 `crates/ui/src/app/menus.rs:ids_alert_context_menu` 标记已读/临时封禁、经 `ids_suppression_context_menu` 删除抑制规则；`crates/ui/src/app/labels.rs:ioc_panel_state` 把 IOC 区域状态判定为 `IocPanelState::Hidden`、`IdsDisabled`、`RuleDisabled`、`MissingFile` 或 `NoEntries`：`ioc_loaded=true` 时隐藏，`enabled=false` 时提示 IDS 尚未启用，`ioc_enabled=false` 时提示 IOC 规则未勾选，启用且规则勾选时按 `ioc_file_exists` 显示文件缺失或解析无可用条目；IOC 文件缺失或无可解析条目时状态条显示「未加载」，同时 `ids_page` 渲染「IOC 数据缺失」面板，显示 `ioc_expected_path`，提供「打开 ThreatFox 下载页面」按钮，链接为 `https://threatfox.abuse.ch/export/#csv`，以及「选择已下载的 CSV 文件」文件选择器；选择后经 `write.ids.import-ioc` 提交 `sourcePath`。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/ids.rs` | IPC DTO 与请求 | `IdsSettingsDto`、`IdsAlertDto`、`IdsSuppressionDto`、`IdsStatusDto`、`IdsCommandRequest` | camelCase，默认字段兼容空 payload；状态含 `iocExpectedPath`/`iocFileExists`，请求含 `sourcePath` |
| `crates/ids/src/analyzer.rs` | 流/DNS 规则引擎 | `IdsAnalyzer`、`FlowObservation`、`DnsObservation`、`IdsFinding` | 纯内存滑动窗口与冷却 |
| `crates/ids/src/ioc.rs` | ThreatFox IOC | `ThreatFoxIocStore`、`IocMatch`、`CsvParser` | 流式读取 CSV 不保留原文；紧凑 `IocEntry` 共享威胁类型；失败保留旧库；`clear` 释放索引 |
| `crates/svc/src/ids_service.rs` | IDS 服务与持久化 | `IdsService`、`IdsModule`、`import_ioc` | ids/state.json，默认 disabled，2s 评估；导入前校验并保留旧库；关闭 IDS 时清空 IOC 库 |
| `crates/svc/src/process.rs` | 流观察生产者 | `ProcessService`、`find_pid_by_path` | 轮询 TCP 表生成 FlowObservation |
| `crates/svc/src/network_block.rs` | 告警临时封禁 | `NetworkBlockService::add` | 动态 WFP 会话，非持久 |
| `crates/svc/src/records.rs` | DNS 观察订阅 | `DnsService::add_query_observer` | 转发 DnsEtwMonitor 事件 |
| `crates/svc/src/router.rs` | IDS 命令路由 | `register_ids_handlers` | alert.* 使用 Alert 权限；import-ioc 为 Write |
| `crates/svc/src/router/handlers_detect.rs` | IDS 清理与路由 | `register_cleanup_handlers`、`register_ids_handlers` | 清理前记录 IDS 运行态，清理后恢复启动 |
| `crates/ui/src/app/pages/ids.rs` | IDS 页面 | `ids_page`、告警/抑制界面 | 告警“规则”列只显示中文名，代号留在悬浮提示；`RefreshTask::Ids` 2000ms；IOC 区域状态由 `crates/ui/src/app/labels.rs:ioc_panel_state` 判定并区分 IDS 未启用、IOC 规则未勾选、文件缺失与无可用条目；页签、表内滚动与右键操作；IOC 缺失原因面板、下载链接与 CSV 导入 |
| `crates/ui/src/file_dialog.rs` | 通用文件选择器 | `pick_file`、`pick_executable_file` | 为 IOC CSV 与规则包提供过滤模式 |
| `crates/ui/src/shell_ops.rs` | 系统外壳调用 | `open_url` | 打开 ThreatFox 导出链接与规则下载链接 |
| `crates/ui/src/app/menus.rs` | IDS 行右键菜单 | `ids_alert_context_menu`、`ids_suppression_context_menu` | 告警已读/封禁、抑制删除 |
| `crates/ui/src/app/tooltips.rs` | IDS 提示文案 | `tip_text` | 检测项、IOC 与统计指标说明 |

## 4. 数据流 / 关键流程

1. 服务启动 `IdsModule` → `IdsService::start`：加载 ids/state.json；默认 `enabled=false` 不评估也不加载 IOC；启用时以流式解析尝试加载 ThreatFox IOC 并启动维护线程；`IdsService::configure` 在启用且维护线程未运行时自动重新启动线程，关闭时清空 IOC 库释放内存。
2. ProcessService 轮询连接表与 DnsService 订阅把观察写入分析器；维护线程周期评估，命中规则且未被抑制/冷却的 finding 转告警入库。
3. 用户确认/抑制/清空/封禁通过路由调用服务方法：修改状态并原子保存；封禁写入动态 WFP 并随服务停止自动清除。
4. 界面每 2 秒查询 `query.ids.alerts` 展示状态/设置/告警/抑制；配置变化写回后立即反映在后续评估。
5. 缺少 IOC 时界面先按 `ioc_panel_state` 区分 IDS 未启用与 IOC 规则未勾选并显示对应提示；启用且勾选 IOC 时展示原因、期望路径与下载导入入口；用户选择已下载 CSV 后经 `write.ids.import-ioc` 校验并替换 `threatfox/full.csv`，服务重新加载 IOC 并返回最新视图。

## 5. 对外接口

- IPC：`query.ids.alerts`、`write.ids.configure`、`write.ids.ack`、`write.ids.suppress`、`write.ids.clear`、`write.ids.block`、`write.ids.import-ioc`、`alert.ids.ack`、`alert.ids.ack-all`、`alert.ids.suppress`、`alert.ids.clear`，均使用 `IdsView`/`IdsCommandRequest`；`write.ids.import-ioc` 的 `sourcePath` 指向用户选择的 CSV。
- Rust 库：`ids::{IdsAnalyzer, FlowObservation, DnsObservation, IdsFinding, ThreatFoxIocStore}`。
- 数据：%ProgramData%\WinAppGuard\ids\state.json schema 1；ThreatFox 源文件位于 `%ProgramData%\WinAppGuard\threatfox\full.csv`（可选）。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_SERVICE_DATA_DIR`。
- 第三方：无运行时外部 API；IOC 来自本地 CSV，不做运行时联网更新；ThreatFox 导出入口与认证限制见 [interfaces.md](../../interfaces.md)。
- 数据表：不使用 SQLite；告警/设置/抑制在状态 JSON 中。

## 7. 已知限制与注意事项

- 检测默认关闭；流来源为 TCP 表轮询而非 Kernel-Network ETW，连接级事件只有元数据、无精确字节增长曲线，短连接可能漏记或延迟。
- ThreatFox IOC 仅在用户提供 `threatfox/full.csv` 时加载，文件缺失按未加载处理且不写 `ioc_last_error`；界面通过 `ioc_expected_path`/`ioc_file_exists` 显示缺失原因与导入入口，导入先校验再替换，失败保留旧库；IDS 未启用或 IOC 规则未勾选时界面显示对应提示，不显示“文件存在但未解析出可用条目”；文件加载只记录路径不保留原文，阈值重过滤会重新读取文件，磁盘文件在两次配置间变化会影响下一次 `reload`，内存文本加载仅用于测试/合成快照；关闭 IDS 会清空 IOC 索引并释放内存，重新启用按需重新加载；索引内存仍随条目数增长；未实现 C# 的硬白名单与 Suricata dataset 集成（见 [tech-debt.md](../../tech-debt.md)）。
- 告警保留期与 1000 条上限同时生效；抑制匹配基于规则/进程/目标，忽略已过期项；清空只清告警不删除抑制。
- `alert.*` 权限在受保护模式所有者下免 UAC；未启用受保护模式的普通界面仍通过 UAC 助手。
- IDS 页取消页面外层滚动，告警与抑制列表在面板内滚动；行操作只通过右键菜单提供，不显示操作列。
- 告警“规则”列按规则代号映射中文，未知代号回落 `rule_name` 或代号原文；抑制规则表仍直接显示 `rule_id`。

- ThreatFox 运维状态与界面：`ThreatFoxIocStore` 累计坏行 `bad_lines()`，域名与 URL host 统一过滤硬白名单，加载/重载失败保留旧库/旧阈值/旧坏行；`IdsStatusDto` 增加 `ioc_bad_lines/ioc_last_attempt_unix_ms/ioc_dataset_*`，IDS 页展示坏行与 dataset 计数；threatfox/datasets.json 读取生成时间与 IP/域名计数。

- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-021](../../invariants.md) —— 检测默认关闭、只读取连接与协议元数据，缺组件/权限失败降级不崩溃。
- [INV-025](../../invariants.md) —— IOC 加载失败保留旧库、白名单过滤与坏行计数、dataset 仅完整时追加。
- [INV-008](../../invariants.md) —— IDS 写命令与告警元数据命令按令牌/所有者身份授权，失败关闭。
- [INV-016](../../invariants.md) —— 告警封禁只使用动态 WFP 会话与非持久过滤器。

## 9. 设计理由

- [检测模块默认关闭与轮询降级](../../decisions/检测模块默认关闭与轮询降级.md) —— 控制内存与句柄占用，缺失 ETW/Suricata 环境仍保持控制面可用。
- [缺失组件数据诊断与补全策略](../../decisions/缺失组件数据诊断与补全策略.md) —— 缺失外部数据通过状态字段与界面面板给出原因和下载导入入口。
- [ThreatFoxIOC流式加载且关闭后释放](decisions/ThreatFoxIOC流式加载且关闭后释放.md) —— 文件加载不保留 CSV 原文，紧凑存储条目并在关闭 IDS 时清空以压低内存。

## 10. 已知坑点

- [外部组件缺失只显示未加载或停止](../../pitfalls/外部组件缺失只显示未加载或停止.md) —— 缺失外部数据必须同时给出原因、路径与补全入口，不能只显示状态结果。
- [测试数据清理后IDS采集未恢复](pitfalls/测试数据清理后IDS采集未恢复.md) —— 清理流程会停止 IDS 维护线程，启用配置与清理后必须恢复启动，否则采集状态停留在未采集。
- 空 —— 本功能无其它专属坑点；WFP 非管理员降级见 [WFP非管理员时引擎打开成功但枚举被拒绝](../../pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md)。
