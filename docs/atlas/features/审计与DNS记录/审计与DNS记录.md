# 审计与DNS记录

- 最后校验：2026-12-21（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：桌面用户、管理员、后续 P7 IDS/P8 事件链的订阅方。
- 使用场景：服务后台记录本机新建连接、被本程序拦掉的连接与域名推测；记录 DNS 查询历史；按类型/关键词/分页查询审计与 DNS 记录，调整 DNS 采集开关与保留期并清空记录。
- 解决的问题：界面直连 SQLite 会破坏两进程边界；只轮询连接表看不到被拦截连接；域名缓存与 DNS ETW 是不同来源，混用会导致记录不准确；历史无限增长需要按天数或 5000 条上限裁剪。
- 成功标准：服务重启后审计与 DNS 记录保留；查询/筛选/分页/清空/采集开关/保留期通过 IPC 工作；记录页状态条显示总条数、连接数、拦截数与采集状态；DNS 页状态列把已出现与未出现的 Windows DNS/Win32 状态码显示为中文含义；损坏数据库被改名 `.corrupt-*` 后重建；非管理员下 WFP 订阅或 ETW 失败只降级不阻断控制面。

## 2. 入口与调用链

- 审计命令：`crates/contracts/src/commands.rs:DECLARED_COMMANDS` 声明 `query.audit` 为 Read，`write.audit.configure`、`write.audit.clear` 为 Write；请求与响应 DTO 见 `crates/contracts/src/records.rs`。
- 审计设置：`crates/svc/src/records/settings.rs:SettingsStore` 以 audit-settings.json schema 1 持久化审计启用、域名推测、审计保留期、DNS 保留期与 DNS 采集开关 `dnsEnabled`（旧文件缺失时默认 `true`）；`AuditConfigureRequest` 接受 `dnsEnabled` 增量更新；保留期必须落在 0–30，0 表示 5000 条行数上限，越界回退 7 天。
- 审计三源：`crates/svc/src/records/audit.rs:AuditService::start` 尝试 `crates/wfp/src/block_events.rs:subscribe_block_events` 订阅 `CLASSIFY_DROP` 网络事件写入 `kind="blocked"` 记录，失败只记录警告；`AuditInner::record_block_event` 通过 `is_noise_block_event` 丢弃“空进程路径 + 协议 58 + 端口 0”的 ICMPv6 系统噪声，其余空路径拦截仍保存空路径；后台线程每 3 秒用 `corelib::scan_tcp_connections_with_cache` 扫描连接表，按 `(pid, 小写路径, 远端地址, 端口, 协议)` 与上次差集写入 `kind="connect"` 记录，跳过远端端口 0 或回环/未指定地址；有新连接且 `domain_lookup=true` 时调用 `crates/corelib/src/dnscache.rs:read_dns_cache_snapshot` 经 COM 查询 WMI 类 `MSFT_DnsClientCache`，只取 TTL>0 的 A/AAAA 记录并用 `crates/svc/src/records/settings.rs:DomainIndex` 按地址与 TTL 推测域名，`domain_lookup=false` 时返回空快照不推测，读取全程不发包、不阻塞。
- 审计入口：`AuditService::collect_once_with` 与 `record_block_event` 是可单测入口；`query` 调 `HistoryDb::query_audit` 按类型/关键词/分页读取并调用 `HistoryDb::count_audit_kinds` 统计同筛选条件的连接数与拦截数，返回 `total`、`connect_count`、`blocked_count`、`collecting`、`last_error` 与当前设置；`clear` 清空审计表；`configure` 更新设置并立即按新保留期裁剪审计。
- DNS 采集：`crates/svc/src/records/dns.rs:DnsService::start` 为 `corelib::DnsEtwMonitor` 注册写入订阅并启动 ETW 会话；`DnsInner::record_event` 在 `settings.dns_enabled=false` 时丢弃写入，`query` 返回 `enabled` 且 `collecting=running && enabled`；看门狗线程每 30 秒检查 `is_running`，失败会重试并限流记录日志；`crates/corelib/src/dns_etw.rs:on_event` 在 ETW 回调线程按事件发生时的 PID 解析进程路径，读取 `QueryName` 与状态码，只保留有状态码的完成事件，再在锁外逐个通知订阅者并用 `catch_unwind` 隔离订阅者 panic。
- DNS 状态码：`crates/corelib/src/dns_etw.rs:format_dns_status` 记录时把常见 DNS_STATUS 与 Win32 错误码转为符号名，含 `0x57→INVALID_PARAMETER`、`0x25E5→RECORD_NOT_EXIST` 并把高位 HRESULT 归一到低 16 位；`crates/ui/src/app/format.rs:canonical_dns_status` 同时解析旧记录里的十六进制/十进制状态码与符号名，`dns_status_label` 输出中文或英文含义，`dns_status_tone` 决定状态色，未知数字码显示 `未知错误（0xXXXX）`，未知文本显示 `未知状态（原值）`，悬浮保留原始状态码。
- 历史仓储：`crates/history/src/lib.rs:HistoryDb::open` 打开 `<服务数据目录>/winappguard.db`，设置 `journal_mode=DELETE` 与 `busy_timeout`，创建 `meta`/`audit_events`/`dns_events` 等表；检测到非数据库/损坏错误时把原文件改名为 `.corrupt-<timestamp>` 后重建；服务打开失败退回内存库并记录警告。审计查询/迁移、DNS 查询、流量累计、事件链与 schema 迁移分别位于 `crates/history/src/history/{audit,dns,traffic,schema}.rs`；检测到旧 C# schema 时在 `schema.rs` 同事务内重命名旧表、建新表并迁移审计切换/DNS/流量累计/事件链，旧库只读时复制到内存库完成迁移。
- 界面入口：`crates/ui/src/app/pages/logs.rs:logs_page` 调 `crates/ui/src/app/queries.rs:WagApp::spawn_audit_query` 发送 `query.audit`，状态条显示总条数/连接数/拦截数/采集状态，搜索输入变化即清空分页重新查询，列显示与清空记录按钮位于面板标题右侧且清空经 `design::confirm_popup` 气泡确认；进程列为空时 `audit_process_placeholder` 把 `blocked` 显示为“系统/内核流量”（悬浮说明无进程路径常见于 ICMPv6/邻居发现等系统流量），`connect` 显示“（系统/受保护进程）”；`crates/ui/src/app/pages/dns.rs:dns_page` 调 `WagApp::spawn_dns_query` 发送 `query.dns`，“采集设置”含 DNS 采集开关与保留期，DNS 采集开关与状态条“采集”项带 tooltip，保留期不添加提示；修改后经 `write.audit.configure` 保存 `dnsEnabled`/`dnsRetentionDays`，清空 DNS 记录同样使用气泡确认；界面不直接打开 SQLite 文件。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/records.rs` | 审计/DNS/配置完整性线格式 DTO | `AuditEventDto`、`AuditSettingsDto`、`AuditConfigureRequest`、`AuditQueryResult`、`DnsQueryResult`、`DnsRecordDto`、`ClearResult` | camelCase；`dnsEnabled` 缺省 true；查询结果带 `connectCount`/`blockedCount` |
| `crates/history/src/lib.rs` | SQLite 历史仓储入口与连接/工具 | `HistoryDb::open`、`prune_table` | 各业务查询委托 `history/` 子模块；`rusqlite` bundled |
| `crates/history/src/history/audit.rs` | 审计仓储与旧 JSONL 迁移 | `HistoryDb::query_audit`、`count_audit_kinds`、`migrate_audit_jsonl` | 审计查询、迁移状态与 legacy 解析 |
| `crates/history/src/history/dns.rs` | DNS 历史仓储 | `HistoryDb::insert_dns`、`query_dns`、`clear_dns`、`prune_dns` | 写入/查询/裁剪 DNS 事件 |
| `crates/history/src/history/schema.rs` | schema 初始化与旧 C# 迁移 | `init_schema`、`migrate_legacy_csharp_schema`、`legacy_table_names` | 事务迁移、只读副本与损坏备份 |
| `crates/wfp/src/block_events.rs` | WFP 拦截事件订阅 | `subscribe_block_events`、`BlockEvent`、`parse_net_event` | 独立引擎会话；非管理员订阅失败返回错误 |
| `crates/corelib/src/dnscache.rs` | DNS 客户端缓存读取 | `read_dns_cache_snapshot` | 经 COM 查询 WMI `MSFT_DnsClientCache`，只返回 TTL>0 的 A/AAAA 记录，不发包不阻塞 |
| `crates/corelib/src/dns_etw.rs` | DNS Client ETW 实时会话与状态码 | `DnsEtwMonitor`、`DnsQueryEvent`、`on_event`、`format_dns_status` | 看门狗与多订阅者；状态码转符号名 |
| `crates/svc/src/records.rs` | 记录服务模块根 | `normalize_retention`、`normalize_address`、`new_dns_monitor` | 聚合导出子模块服务类型 |
| `crates/svc/src/records/settings.rs` | 审计/DNS 设置与域名索引 | `SettingsStore`、`DomainIndex` | 持久化 audit-settings.json；按 IP/TTL 维护域名候选 |
| `crates/svc/src/records/audit.rs` | 审计服务编排 | `AuditService`、`AuditInner::poll_scan`、`AuditInner::record_block_event`、`is_noise_block_event`、`ConnectionSample` | 连接轮询差集、WFP 拦截写入（过滤空路径 ICMPv6 端口 0 噪声）、域名推测与保留期裁剪 |
| `crates/svc/src/records/dns.rs` | DNS 采集服务编排 | `DnsService`、`DnsInner::record_event` | ETW 订阅、采集开关门控与看门狗 |
| `crates/svc/src/router/handlers_rules.rs` | 记录类 IPC 处理器 | `register_record_handlers` | `query.*` 读；`write.*` 需提权 |
| `crates/svc/src/builtin.rs` | 审计/DNS 模块 | `AuditModule`、`DnsModule` | order 30/40，不可重启 |
| `crates/ui/src/app/pages/logs.rs` | 记录页 | `logs_page` | 状态条统计、即时搜索、气泡清空确认、空路径拦截显示“系统/内核流量” |
| `crates/ui/src/app/pages/dns.rs` | DNS 页 | `dns_page` | 采集开关（带提示）与保留期设置、中文状态列、气泡清空确认 |
| `crates/ui/src/app/tooltips.rs` | DNS 页提示文案 | `tip_text` | DNS 采集与采集状态说明 |
| `crates/ui/src/app/format.rs` | 审计/DNS 显示纯函数 | `dns_status_label`、`dns_status_tone`、`canonical_dns_status`、`audit_domain_label`、`audit_process_placeholder` | 名称/十六进制/十进制/HRESULT 状态码归一为中文或英文含义；空路径审计进程列占位文案 |
| `crates/ui/src/app/queries.rs` | 审计/DNS 查询线程 | `spawn_audit_query`、`spawn_dns_query`、`audit_query_params`、`dns_query_params` | 查询后台线程回 UI |
| `crates/ui/src/design.rs` | 通用气泡确认 | `confirm_popup` | 清空记录与清空 DNS 记录确认弹窗 |

## 4. 数据流 / 关键流程

1. 服务启动后 `AuditModule` 与 `DnsModule` 启动：审计服务尝试订阅 WFP 拦截事件并轮询连接表；DNS 服务启动 ETW 会话并注册写库订阅；失败只记录 `last_error` 与日志。
2. 审计线程把新增连接、拦截事件与域名推测写入 SQLite；DNS ETW 完成事件在 `dns_enabled=true` 时直接写入 `dns_events`，关闭时丢弃；保留期变更或定期维护按天数或 5000 条上限裁剪。
3. 界面按当前页面刷新任务发送 `query.audit` / `query.dns` 读取服务端数据库；记录页状态条展示总数/连接数/拦截数/采集，搜索输入变化立即重新查询，清空与配置经 UAC 助手走提权写命令。
4. 服务停止时审计/DNS 线程退出，数据库内容保留在磁盘，下次启动按设置继续追加与裁剪。

## 5. 对外接口

- IPC 命令：`query.audit`、`write.audit.configure`、`write.audit.clear`、`query.dns`、`write.dns.clear`，请求/响应定义见 `crates/contracts/src/records.rs`；`write.audit.configure` 支持 `auditEnabled`、`auditDomainLookup`、`auditRetentionDays`、`dnsRetentionDays`、`dnsEnabled`。
- 查询响应：`AuditQueryResult` 返回 `events`、`total`、`connectCount`、`blockedCount`、`settings`、`collecting`、`lastError`；`DnsQueryResult` 返回 `records`、`total`、`collecting`、`enabled`、`retentionDays`、`lastError`。
- SQLite 文件：`<服务数据目录>/winappguard.db`，表 `audit_events`、`dns_events`、`meta`；仅服务进程读写，界面禁止直连。
- 配置与保留：审计/DNS 保留期支持 0、1、3、7、30 天，0 表示最多保留最近 5000 条；DNS 采集开关与设置保存在 audit-settings.json。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_SERVICE_DATA_DIR` 覆盖服务数据目录；无新增环境变量。
- 第三方：`rusqlite` 0.32（bundled SQLite）；Windows API 使用 WMI `MSFT_DnsClientCache`（COM，命名空间 `ROOT\StandardCimv2`）读取 DNS 客户端缓存与 ETW/TDH 会话，均在本机执行，DNS 缓存只读查询不发包。
- 数据表：`audit_events`（时间、类型、进程路径、远端地址、完整 JSON payload）、`dns_events`（时间、PID、进程路径/名称、查询域名、状态、事件 ID）；同库还有流量累计表 `traffic_programs`/`traffic_adapters`，语义见 [流量统计](../流量统计/流量统计.md)。

## 7. 已知限制与注意事项

- 审计连接事件来自 3 秒轮询差集，窗口内建立又关闭的极短连接可能漏记；被拦截事件来自 WFP 事件订阅，非管理员或订阅失败时该来源降级。WFP 事件无进程 `appId` 时（系统/内核流量等）路径为空：新记录中的空路径 ICMPv6 端口 0 噪声由 `is_noise_block_event` 丢弃，其余空路径拦截在记录页显示“系统/内核流量”，连接事件空路径显示“（系统/受保护进程）”；历史已写入的 ICMPv6 噪声仍保留，需清空记录后消失。
- 域名是 DNS 缓存推测，DoH/DoT、缓存过期或仅存于缓存之外时为空；域名推测经 WMI `MSFT_DnsClientCache` 只读系统缓存中仍有效的记录，不回源发包、不阻塞。域名只对新写入的连接记录生效，拦截事件不推测域名，历史已存在记录不回填。
- 域名推测总开关关闭时跳过快照读取；开启时仍只读缓存，缺少缓存项不会触发网络查询。
- DNS ETW 只记录经过 Windows DNS 客户端的完成事件，浏览器内置 DoH 不可见；非管理员环境 ETW 启动失败只显示 `collecting=false`；关闭 DNS 采集开关时 ETW 订阅仍在但 `DnsService::record_event` 丢弃写入。
- DNS 状态列覆盖常见 Windows DNS_STATUS 与 Win32 错误码，包括未出现过的 `0x00000057`、`0x000025E5` 等；未收录数字码显示 `未知错误（0xXXXX）`，未知文本保留原值提示。
- 旧 C# JSONL 审计迁移在 `crates/history/src/history/audit.rs:HistoryDb::migrate_audit_jsonl` 实现，`svc --migrate` 复用；迁移幂等并写 meta `audit_jsonl_migrated/audit_bad_rows/audit_migrated_unix_ms/audit_backup_pending`。
- P7–P9 变化：`DnsService::add_query_observer` 允许 IDS/事件链共享 DNS ETW 观察；`HistoryDb` schema v2 幂等新增事件链表，审计/DNS/流量表保持兼容；事件链只在服务端写库。
- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-008](../../invariants.md) —— 审计/DNS 写命令需提权客户端或受保护模式所有者。
- [INV-011](../../invariants.md) —— 历史数据库只允许服务写入，界面统一走 IPC；数据库损坏改名保留后重建。
- [INV-024](../../invariants.md) —— 旧审计 JSONL 迁移入 SQLite 必须幂等、事务提交并备份/保留源文件。

## 9. 设计理由

- [历史数据库统一服务端写入](../../decisions/历史数据库统一服务端写入.md) —— 服务单写入者 + 界面 IPC，避免多进程竞争与越层。
- [审计域名推测与DNS ETW分开](decisions/审计域名推测与DNS ETW分开.md) —— 审计用只读 DNS 缓存快照推测，DNS 页用 ETW 完成事件，两个数据源不混淆。
- [旧审计迁移入SQLite幂等备份](decisions/旧审计迁移入SQLite幂等备份.md) —— 一次性迁移并保留源文件备份，失败可重试。

## 10. 已知坑点

- [旧Csharp数据库与状态文件兼容](pitfalls/旧Csharp数据库与状态文件兼容.md) —— C# 旧库/旧状态/旧设置字段与 Rust 不兼容，需迁移或兼容解析。
- [WindowsDNS缓存API返回BOOL被当错误码](pitfalls/WindowsDNS缓存API返回BOOL被当错误码.md) —— `DnsGetCacheDataTable` BOOL 语义、`NO_WIRE_QUERY` 读不到服务缓存、`DnsQueryEx` 未命中阻塞三层语义问题；现经 WMI `MSFT_DnsClientCache` 读取有效缓存项。
- [WFP 非管理员时引擎打开成功但枚举被拒绝](../../pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md) —— WFP 事件订阅失败应视为可降级来源而不是控制面故障。
- [WFP拦截事件缺少appId产生空路径记录](pitfalls/WFP拦截事件缺少appId产生空路径记录.md) —— 空 `appId` 的 ICMPv6 端口 0 噪声不得入库，其余空路径拦截显示“系统/内核流量”。
