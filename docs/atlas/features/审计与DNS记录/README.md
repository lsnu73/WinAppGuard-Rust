# 审计与DNS记录

- 最后校验：2026-12-17（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：桌面用户、管理员、后续 P7 IDS/P8 事件链的订阅方。
- 使用场景：服务后台记录本机新建连接、被本程序拦掉的连接与域名推测；记录 DNS 查询历史；按类型/关键词/分页查询审计与 DNS 记录，调整保留期并清空记录。
- 解决的问题：界面直连 SQLite 会破坏两进程边界；只轮询连接表看不到被拦截连接；域名缓存与 DNS ETW 是不同来源，混用会导致记录不准确；历史无限增长需要按天数或 5000 条上限裁剪。
- 成功标准：服务重启后审计与 DNS 记录保留；查询/筛选/分页/清空/保留期通过 IPC 工作；损坏数据库被改名 `.corrupt-*` 后重建；非管理员下 WFP 订阅或 ETW 失败只降级不阻断控制面。

## 2. 入口与调用链

- 审计命令：`crates/contracts/src/commands.rs:DECLARED_COMMANDS` 声明 `query.audit` 为 Read，`write.audit.configure`、`write.audit.clear` 为 Write；请求与响应 DTO 见 `crates/contracts/src/records.rs`。
- 审计设置：`crates/svc/src/records.rs:SettingsStore` 以 audit-settings.json schema 1 持久化启用开关、域名推测开关、审计保留期与 DNS 保留期；保留期必须落在 0–30，0 表示 5000 条行数上限，越界回退 7 天。
- 审计三源：`crates/svc/src/records.rs:AuditService::start` 尝试 `crates/wfp/src/block_events.rs:subscribe_block_events` 订阅 `CLASSIFY_DROP` 网络事件写入 `kind="blocked"` 记录，失败只记录警告；后台线程每 3 秒用 `corelib::scan_tcp_connections_with_cache` 扫描连接表，按 `(pid, 小写路径, 远端地址, 端口, 协议)` 与上次差集写入 `kind="connect"` 记录，跳过远端端口 0 或回环/未指定地址；有新连接时刷新 `corelib::read_dns_cache_snapshot` 并用 `DomainIndex` 按地址和 TTL 推测域名。
- 审计入口：`AuditService::collect_once_with` 与 `record_block_event` 是可单测入口；`query` 调 `HistoryDb::query_audit` 按类型/关键词/分页读取并如实返回 `collecting`、`last_error` 与当前设置；`clear` 清空审计表；`configure` 更新设置并立即按新保留期裁剪审计。
- DNS 采集：`crates/svc/src/records.rs:DnsService::start` 为 `corelib::DnsEtwMonitor` 注册写入订阅并启动 ETW 会话；看门狗线程每 30 秒检查 `is_running`，失败会重试并限流记录日志；`crates/corelib/src/dns_etw.rs:on_event` 在 ETW 回调线程按事件发生时的 PID 解析进程路径，读取 `QueryName` 与状态码，只保留有状态码的完成事件，再在锁外逐个通知订阅者并用 `catch_unwind` 隔离订阅者 panic。
- 历史仓储：`crates/history/src/lib.rs:HistoryDb::open` 打开 `<服务数据目录>/winappguard.db`，设置 `journal_mode=DELETE` 与 `busy_timeout`，创建 `meta`/`audit_events`/`dns_events` 表；检测到非数据库/损坏错误时把原文件改名为 `.corrupt-<timestamp>` 后重建；服务打开失败退回内存库并记录警告。检测到旧 C# schema（`time_utc`/旧 `traffic_programs`/旧事件链列）时在同事务内重命名旧表、建新表并迁移审计切换/DNS/流量累计/事件链（写 meta `legacy_csharp_db_migrated`）；旧库只读时复制到内存库完成迁移，避免非管理员运行报 `WAG-HIST-001`。
- 界面入口：`crates/ui/src/app.rs:logs_page` 调 `spawn_audit_query` 发送 `query.audit`，`dns_page` 调 `spawn_dns_query` 发送 `query.dns`；设置与清空按钮通过 `PendingAction`/`elevation::send_command` 走提权写路径，界面不直接打开 SQLite 文件。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/records.rs` | 审计/DNS/配置完整性线格式 DTO | `AuditEventDto`、`AuditQueryResult`、`DnsRecordDto`、`ClearResult` | camelCase；请求默认值由 serde 提供 |
| `crates/history/src/lib.rs` | SQLite 历史仓储 | `HistoryDb::open`、`query_audit`、`query_dns`、`prune_audit`、`backup_corrupt` | `rusqlite` bundled；schema v1；损坏改名保留 |
| `crates/wfp/src/block_events.rs` | WFP 拦截事件订阅 | `subscribe_block_events`、`BlockEvent`、`parse_net_event` | 独立引擎会话；非管理员订阅失败返回错误 |
| `crates/corelib/src/dnscache.rs` | DNS 客户端缓存读取 | `read_dns_cache_snapshot` | 默认不发包；`allow_resolver_query` 控制回源 |
| `crates/corelib/src/dns_etw.rs` | DNS Client ETW 实时会话 | `DnsEtwMonitor`、`DnsQueryEvent`、`on_event` | 看门狗与多订阅者；ETW 失败不崩溃 |
| `crates/svc/src/records.rs` | 审计与 DNS 服务编排 | `SettingsStore`、`DomainIndex`、`AuditService`、`DnsService` | 依赖 `HistoryDb`、`corelib`、`wfp` |
| `crates/svc/src/router.rs` | 记录类 IPC 处理器 | `register_record_handlers` | `query.*` 读；`write.*` 需提权 |
| `crates/svc/src/builtin.rs` | 审计/DNS 模块 | `AuditModule`、`DnsModule` | order 30/40，不可重启 |
| `crates/ui/src/app.rs` | 记录页与 DNS 页 | `logs_page`、`dns_page`、`spawn_audit_query`、`spawn_dns_query` | 查询后台线程 + 写操作提权 |

## 4. 数据流 / 关键流程

1. 服务启动后 `AuditModule` 与 `DnsModule` 启动：审计服务尝试订阅 WFP 拦截事件并轮询连接表；DNS 服务启动 ETW 会话并注册写库订阅；失败只记录 `last_error` 与日志。
2. 审计线程把新增连接、拦截事件与域名推测写入 SQLite；DNS ETW 完成事件直接写入 `dns_events`；保留期变更或定期维护按天数或 5000 条上限裁剪。
3. 界面按当前页面刷新任务发送 `query.audit` / `query.dns` 读取服务端数据库，支持搜索、筛选、分页；写操作经 UAC 助手发送到服务。
4. 服务停止时审计/DNS 线程退出，数据库内容保留在磁盘，下次启动按设置继续追加与裁剪。

## 5. 对外接口

- IPC 命令：`query.audit`、`write.audit.configure`、`write.audit.clear`、`query.dns`、`write.dns.clear`，请求/响应定义见 `crates/contracts/src/records.rs`。
- SQLite 文件：`<服务数据目录>/winappguard.db`，表 `audit_events`、`dns_events`、`meta`；仅服务进程读写，界面禁止直连。
- 配置与保留：审计/DNS 保留期支持 0、1、3、7、30 天，0 表示最多保留最近 5000 条。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_SERVICE_DATA_DIR` 覆盖服务数据目录；无新增环境变量。
- 第三方：`rusqlite` 0.32（bundled SQLite）；Windows API 使用 `dnsapi` 缓存查询与 ETW/TDH 会话，均在本机执行，不发起外部网络请求。
- 数据表：`audit_events`（时间、类型、进程路径、远端地址、完整 JSON payload）、`dns_events`（时间、PID、进程路径/名称、查询域名、状态、事件 ID）；同库还有流量累计表 `traffic_programs`/`traffic_adapters`，语义见 [流量统计](../流量统计/README.md)。

## 7. 已知限制与注意事项

- 审计连接事件来自 3 秒轮询差集，窗口内建立又关闭的极短连接可能漏记；被拦截事件来自 WFP 事件订阅，非管理员或订阅失败时该来源降级。
- 域名是 DNS 缓存推测，DoH/DoT 与缓存过期时可能为空；域名推测总开关关闭时强制 `DNS_QUERY_NO_WIRE_QUERY`。
- DNS ETW 只记录经过 Windows DNS 客户端的完成事件，浏览器内置 DoH 不可见；非管理员环境 ETW 启动失败只显示 `collecting=false`。
- 本功能尚未实现旧 C# JSONL 审计记录迁移；SQLite schema v2 留给 P8 事件链阶段；P4–P6 新程序记录与反扫描/局域网事件保存于各自 JSON 状态文件，不写入 winappguard.db，也不改变日志/DNS 查询链路。

- P7–P9 变化：`DnsService::add_query_observer` 允许 IDS/事件链共享 DNS ETW 观察；`HistoryDb` 升 schema v2 并幂等新增 `incidents`/`incident_nodes`/`incident_edges`，审计/DNS/流量表保持兼容；事件链只在服务端写库。
- 旧审计迁移入 SQLite：`HistoryDb::migrate_audit_jsonl` 解析旧 C# 短字段 JSONL/Rust camelCase JSONL，事务导入并写 meta `audit_jsonl_migrated/audit_bad_rows/audit_migrated_unix_ms/audit_backup_pending`，坏行计数不中断；提交后移到 `audit/backup`，失败保留源文件置 backup_pending；`AuditService::new_with_audit_dirs` 构造/启动时幂等执行（不受审计开关影响），`svc --migrate` 复用；`audit_migration_state()` 可查询状态。

- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-008](../../invariants.md) —— 审计/DNS 写命令必须提权。
- [INV-011](../../invariants.md) —— 历史数据库只允许服务写入，界面统一走 IPC；数据库损坏改名保留后重建。
- [INV-024](../../invariants.md) —— 旧审计 JSONL 迁移入 SQLite 必须幂等、事务提交并备份/保留源文件。

## 9. 设计理由

- [历史数据库统一服务端写入](../../decisions/历史数据库统一服务端写入.md) —— 服务单写入者 + 界面 IPC，避免多进程竞争与越层。
- [审计域名推测与DNS ETW分开](decisions/审计域名推测与DNS ETW分开.md) —— 审计用 DNS 缓存推测，DNS 页用 ETW 完成事件，两个数据源不混淆。
- [旧审计迁移入SQLite幂等备份](decisions/旧审计迁移入SQLite幂等备份.md) —— 一次性迁移并保留源文件备份，失败可重试。

## 10. 已知坑点

- [旧Csharp数据库与状态文件兼容](pitfalls/旧Csharp数据库与状态文件兼容.md) —— C# 旧库/旧状态/旧设置字段与 Rust 不兼容，需迁移或兼容解析。

- [WFP 非管理员时引擎打开成功但枚举被拒绝](../../pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md) —— WFP 事件订阅失败应视为可降级来源而不是控制面故障。
- P4–P6 新安全模块沿用同一降级原则：WFP/Npcap 不可用只影响对应采集状态与日志，不阻断审计或控制面。
