# 旧Csharp数据库与状态文件兼容

- 状态：已记录

旧版 C# 与 Rust 共用 `%ProgramData%\WinAppGuard` 时，旧数据库/状态文件与 Rust 结构并不一致，直接按 Rust 结构解析会报错或误判为空：

- `winappguard.db`：C# schema 的 `audit_events`/`dns_events` 使用 `time_utc TEXT`，`traffic_programs` 使用 `pid/tcp_in/...`，`incidents`/`incident_nodes`/`incident_edges` 使用整数枚举与 `*_utc` 文本时间，而 Rust 使用 `*_unix_ms`/文本枚举/新列。`HistoryDb::open` 通过 `legacy_table_names` 检测旧列并在同事务内重命名旧表、建新表、复制转换后删除旧表；不要只靠 `PRAGMA user_version`（C# 与 Rust 都可能是 2）。
- 旧库只读（非管理员运行）时，`HistoryDb::open` 会把库复制到内存并通过 `init_schema` 迁移；这样查询可用且不会因为写权限报 `WAG-HIST-001`。管理员/服务运行时会原位迁移写回磁盘。
- 状态文件：C# `JsonStateFile` 外壳为 `{schema, savedAtUtc, data}`，字段名/结构不同（如 `antiscan` 的 `blockMinutes/allowlist/address/blockedUntilUtc`，`lan` 的 `trustedDevices/trustedDnsServers` 与 `*Utc` 时间，`config` 的 `baselineUtc` 字符串，`audit-settings.json` 的 PascalCase 字段）。各服务在 `state_file.load()` 前先识别并转换旧格式；`AuditSettingsDto` 增加 PascalCase 别名，`ConfigState` 支持 ISO 时间别名。
- C# 文件可能带 UTF-8 BOM：`JsonStateFile::load` 必须先剥离 BOM，否则会误判损坏并生成 `.corrupt-*`（尤其是界面 `settings.json`）。
- `schema/data` 外壳存在但 `data` 类型不匹配时，`JsonStateFile` 不得退化按裸 T 解析顶层对象，否则全字段带 default 的 T 会把旧状态读成空并在下次保存覆盖。
- 只读既有状态时：服务用 `last_persisted` 快照比较跳过无变化的保存（含启动重写与停止保存），避免非管理员运行时对 C# 拥有的只读文件反复报 `拒绝访问`；真正有修改时仍通过正常保存路径落盘并在失败时告警。
- 非管理员 `--console` 下 `FwpmNetEventSubscribe4`/WFP 子层/`StartTraceW` 的拒绝访问属于权限降级，不是状态文件兼容问题；需要以管理员/LocalSystem 运行服务以启用完整能力。
