# 旧Csharp数据库与状态文件兼容

- 影响范围：`crates/history/src/lib.rs:HistoryDb::open` 的旧库迁移，以及各服务与界面读取 `%ProgramData%\WinAppGuard` 下旧状态文件与 `settings.json` 的入口；直接按 Rust 结构解析旧文件会报错、误判为空或覆盖旧状态。
- 复现条件：机器上保留旧 C# 版 `winappguard.db` 或旧状态 JSON，使用同一数据目录运行 Rust 服务或界面；包括 `time_utc` 旧表、`{schema, savedAtUtc, data}` 外壳、PascalCase 字段与 UTF-8 BOM。

## 表象

- `HistoryDb::open` 对旧库报 SQL 错误或查询结果为空；`PRAGMA user_version` 两边都可能为 2，按版本号判断会误判为已迁移。
- 旧状态文件被误判损坏改名 `.corrupt-*` 并以默认值重建；旧 `{schema, savedAtUtc, data}` 外壳的 `data` 类型不匹配时被读成空；非管理员只读目录下反复报拒绝访问或 `WAG-HIST-001`；下次保存用默认值覆盖旧状态。

## 根因

旧 C# 与 Rust 共用数据目录但存储格式不同：`audit_events`/`dns_events` 使用 `time_utc TEXT`，`traffic_programs` 使用 `pid/tcp_in/...`，`incidents`/`incident_nodes`/`incident_edges` 使用整数枚举与 `*_utc` 时间，而 Rust 使用 `*_unix_ms`、文本枚举与新列；状态文件字段名与时间格式不同且可能带 UTF-8 BOM，`JsonStateFile` 按 Rust 外壳和严格 UTF-8 解析时会把旧格式判为损坏或退化读空。

## 已采用的修复

- `crates/history/src/lib.rs:HistoryDb::open` 通过 `legacy_table_names` 检测旧列，并在同一事务内重命名旧表、建新表、复制转换后删除旧表，写 meta 标记 `legacy_csharp_db_migrated`；旧库只读时复制到内存库并 `init_schema` 完成迁移。
- 状态文件由各服务在 `state_file.load()` 前先识别并转换旧格式：`crates/svc/src/antiscan/legacy.rs:load_legacy_csharp_state`、`crates/svc/src/antiscan/legacy.rs:load_legacy_csharp_state`；`crates/contracts/src/records.rs:AuditSettingsDto` 增加 PascalCase 别名，`crates/configguard/src/lib.rs:ConfigState` 支持 `baselineUtc` 等 ISO 时间别名。
- `crates/corelib/src/state_file.rs:JsonStateFile::load` 先剥离 UTF-8 BOM；`{schema, savedAtUtc, data}` 外壳存在但 `data` 类型不匹配时不退化按裸 T 解析；服务用 `last_persisted` 快照跳过无变化的保存，避免对只读旧文件反复写入。

## 复发防护

- `crates/history/src/legacy_migration_tests.rs:opens_and_migrates_legacy_csharp_database_preserving_rows` 与 `readonly_legacy_database_falls_back_to_migrated_memory_copy` 覆盖旧库迁移与只读回退。
- `crates/corelib/src/state_file.rs` 单测 `utf8_bom_is_accepted_for_legacy_settings`、`incompatible_envelope_is_not_misread_as_empty_legacy_state`、`legacy_bare_json_is_read_and_marked_for_rewrite` 守住 BOM 与外壳防误读。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../审计与DNS记录.md](../审计与DNS记录.md)
- 触发位置：`crates/history/src/lib.rs:HistoryDb::open`、`crates/history/src/history/schema.rs:legacy_table_names`、`crates/history/src/history/schema.rs:migrate_legacy_csharp_schema`、`crates/corelib/src/state_file.rs:JsonStateFile::load`
