# 状态与日志存储

- 最后校验：2026-12-17（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：服务进程、界面进程、测试与自检。
- 使用场景：解析服务/界面数据目录，原子读写带 schema 的 JSON 状态，追加与轮转 JSONL 事件日志，按天写服务日志并清理过期日志，保证同名进程单实例。
- 解决的问题：状态文件写到一半崩溃会留下半截文件；损坏文件若被默认值静默覆盖会丢数据；日志无保留策略会无限增长；多实例会竞争同一管道与数据目录。
- 成功标准：状态文件旧 schema 可读、未来 schema 拒绝且不改文件、损坏文件改名 `.corrupt-*` 保留；事件日志跳过坏行并按大小轮转；日志按天分文件且只删除匹配前缀的过期文件；单实例第二个获取返回 `AlreadyExists`，释放后可重新获取。

## 2. 入口与调用链

- 路径：`crates/corelib/src/paths.rs:AppPaths::from_env` 读取 `WAG_SERVICE_DATA_DIR`、`WAG_LOCAL_DATA_DIR`，未设置时基于 `ProgramData` / `LOCALAPPDATA` 拼接 `WinAppGuard`；`ensure_service_dirs` 创建根目录与 `logs`，`ensure_local_dirs` 创建界面目录。
- 状态读取：`crates/corelib/src/state_file.rs:JsonStateFile::load` 读取文件，空文件按损坏处理；先按 `{schema, data}` 外壳解析，`schema` 高于当前版本返回 `UnsupportedSchema` 且不改原文件，低于当前版本标记 `needs_rewrite`；外壳解析失败再按旧式裸 JSON 读取并标记 `legacy=true`；仍失败则调用 `backup_corrupt` 把原文件改名为 `<原文件>.corrupt-<时间戳>` 并返回 `Corrupt`。
- 状态写入：`JsonStateFile::save` 创建父目录，序列化外壳 JSON 到 `<文件>.tmp-<pid>`，`sync_all` 后 `rename` 覆盖目标；重命名失败删除临时文件并返回 I/O 错误。
- 事件日志：`crates/corelib/src/event_log.rs:JsonlEventLog::append` 创建父目录并追加一行 JSON；配置 `max_bytes` 时若现有文件长度加新行超限则先删除旧 `.1` 并把当前文件改名为 `.1`；`read_all` 按 `.1` 在前、当前文件在后读取并跳过空行与坏行；`tail(limit)` 截取末尾；`clear` 删除两份文件并容忍不存在。
- 文件日志：`crates/corelib/src/file_log.rs:FileLog::new` 创建目录并调用 `cleanup_old`，只删除文件名以 `<name>-` 开头、`.log` 结尾且修改时间早于 `retain_days` 天的文件；写入时拼本地时间、级别、错误码并把消息中的换行替换为空格，追加到 `<dir>/<name>-YYYYMMDD.log`；可选 `with_stderr` 同时回显 stderr。
- 单实例：`crates/corelib/src/single_instance.rs:SingleInstance::acquire` 创建 `Local\<name>` 命名互斥体，`GetLastError` 为 `ERROR_ALREADY_EXISTS` 时关闭句柄并返回 `AlreadyExists`；守卫 Drop 关闭互斥体句柄。
- 时钟：`crates/corelib/src/clock.rs:now_unix_ms`、`compact_timestamp`、`local_from_unix_ms`、`boot_time_unix_ms` 提供 Unix 毫秒、本地时间与开机时刻估算工具。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/corelib/src/paths.rs` | 目录布局与环境变量解析 | `AppPaths::from_env`、`with_roots`、`ensure_service_dirs` | 默认路径与测试隔离路径统一入口 |
| `crates/corelib/src/state_file.rs` | 带 schema 外壳的原子 JSON 状态文件 | `JsonStateFile::load`、`save`、`backup_corrupt` | 旧格式兼容、损坏保留、临时文件重命名 |
| `crates/corelib/src/event_log.rs` | JSONL 追加与轮转日志 | `JsonlEventLog::append`、`read_all`、`tail`、`clear` | 可选单备份轮转，读取容忍坏行 |
| `crates/corelib/src/file_log.rs` | 按天服务日志与保留期清理 | `FileLog::new`、`info`、`warn`、`error`、`cleanup_old` | 依赖 `chrono` 本地时间；无单文件上限 |
| `crates/corelib/src/single_instance.rs` | 命名互斥体单实例守卫 | `SingleInstance::acquire` | 依赖 Win32 `CreateMutexW`；名称限定 `Local\` |
| `crates/corelib/src/clock.rs` | 时间工具 | `now_unix_ms`、`compact_timestamp`、`local_from_unix_ms`、`boot_time_unix_ms` | 依赖 `chrono` 与 `GetTickCount64`；到期规则用开机时刻判断 |
| `crates/corelib/src/lib.rs` | 公共导出 | `pub use` | 对 svc/ui 暴露路径、日志与状态类型 |

## 4. 数据流 / 关键流程

1. 服务或界面启动时通过 `AppPaths` 决定数据根目录，并确保所需目录存在。
2. 状态文件加载走「外壳解析 → 裸 JSON 兼容 → 损坏备份」三级路径；保存走「临时文件 → sync → rename」。
3. 服务通过 `FileLog` 写运行日志，测试与自检使用临时目录中的同款日志实现。
4. 单实例守卫在进程启动早期获取，离开作用域或进程退出时自动释放。

## 5. 对外接口

- Rust 库：`crates/corelib/src/lib.rs` 导出 `AppPaths`、`JsonStateFile`、`LoadOutcome`、`StateError`、`JsonlEventLog`、`FileLog`、`SingleInstance`、时间/TCP 工具与 `query_process_path`（供连接页、DNS ETW 与流量端口归属共用）。
- 文件接口：状态文件 schema 外壳格式 `{ "schema": <u32>, "data": <T> }`；日志与备份命名规则由 `JsonStateFile` 与 `FileLog` 定义。
- 环境变量：`WAG_SERVICE_DATA_DIR`、`WAG_LOCAL_DATA_DIR` 见 [system-resources.md](../../system-resources.md)。

## 6. 配置与依赖

- 环境变量：`WAG_SERVICE_DATA_DIR`、`WAG_LOCAL_DATA_DIR`，以及回退读取 `ProgramData`、`LOCALAPPDATA`。
- 第三方：`serde`、`serde_json`、`thiserror`、`chrono`；Windows API 使用 `windows-sys` 的互斥体与文件功能。
- 数据表：无。

## 7. 已知限制与注意事项

- `JsonStateFile::load` 会剥离 UTF-8 BOM（旧 C# `settings.json` 常见）；`schema/data` 外壳存在但 `data` 类型不匹配时按损坏备份处理，不退化解析顶层对象，防止默认字段状态误读为空后覆盖旧数据。
- 旧 C# PascalCase `audit-settings.json` 通过 `AuditSettingsDto` serde alias 兼容读取。

- 状态文件由库提供，界面设置、服务端 rules-state.json、audit-settings.json 与 config/state.json 均使用 schema 1；规则语义见 [规则管理与严格模式](../规则管理与严格模式/README.md)，审计/DNS 与配置完整性状态分别见 [审计与DNS记录](../审计与DNS记录/README.md) 与 [本机配置完整性](../本机配置完整性/README.md)。
- `FileLog` 不限制单文件大小，只按天滚动并保留 14 天；大日志需要后续评估大小轮转。
- `JsonStateFile` 旧格式兼容只处理无外壳或更低 schema，不做字段级迁移；字段变更需提升调用方 schema 并在读取处补迁移。
- 服务日志目录、界面目录与 `WFP` 持久对象都由不同组件创建，卸载清理尚未统一，见 [system-resources.md](../../system-resources.md)。

- 状态文件并发写保护：`JsonStateFile` 增加进程内按规范化绝对路径（Windows 小写）互斥锁，`load`/`save` 持同一路径锁贯穿读取/备份/临时文件/`sync_all`/rename；临时文件改为 `.tmp-<pid>-<AtomicU64>`；程序画像保存同步使用唯一临时名；并发保存测试验证文件完整且无临时残留。
## 8. 业务规则

- [INV-007](../../invariants.md) —— 状态文件损坏必须保留备份且绝不静默覆盖；写入必须临时文件加原子重命名。
- [INV-026](../../invariants.md) —— 同路径状态读写按路径串行化并使用唯一临时文件，避免同 PID 并发冲突。

## 9. 设计理由

- [状态文件按路径加锁与唯一临时文件](../../decisions/状态文件按路径加锁与唯一临时文件.md) —— 路径锁+唯一临时文件消除同进程并发写冲突。

## 10. 已知坑点

- [crate 命名为 core 导致派生宏解析失败](../../pitfalls/crate命名为core导致派生宏解析失败.md) —— 基础库 crate 必须叫 `corelib`，不能叫 `core`。
- [状态文件并发写与临时文件同PID冲突](../../pitfalls/状态文件并发写与临时文件同PID冲突.md) —— 同名临时文件会损坏或丢失更新。
