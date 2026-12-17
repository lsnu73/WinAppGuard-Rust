# 旧审计迁移入SQLite幂等备份

- 状态：已采纳
- 关联约束：INV-024
- 关联坑点：空

## 背景

旧 C# 2.x 在用户目录写 audit-*.jsonl，6.4.8 要求一次性导入 `winappguard.db` 的 `audit_events` 表（短字段 `t,k,p,pid,a,pt,pr,fid,d,dg`），坏行计数不中断，成功后把旧文件备份并写 meta 标记防止重复导入。Rust 之前只把文件搬到服务 audit 目录，没有写入 SQLite。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：`HistoryDb::migrate_audit_jsonl` 单事务导入 JSONL 并写 meta（`audit_jsonl_migrated/audit_bad_rows/audit_migrated_unix_ms/audit_backup_pending`）；幂等跳过；失败整体回滚不写标记；提交后把旧文件移动到 `audit/backup`，失败保留源文件并置 backup_pending；服务构造 AuditService 时自动执行（不受审计开关影响），`svc --migrate` 也复用；迁移后按当前保留期裁剪 | 旧记录进入 SQLite 分页/筛选；不丢源文件，失败可重试；坏行有计数可排查；审计关闭时同样完成迁移 | 旧 JSONL 里的异常行会被跳过；备份目录需要额外磁盘空间；旧文件导入后原服务 audit 目录不再保留原文件（转入 backup） |

## 结论与理由

选择 A：迁移必须以数据库事务 + 源文件备份保证数据安全，失败时源文件原样保留且下次启动重试。解析兼容旧 C# 短字段和 Rust camelCase 字段；空行忽略、坏 UTF-8/缺关键字段计 bad_rows；低层错误不阻塞服务启动，仅日志记录。服务在 `ServiceShared` 构造 `AuditService` 时注入 audit/backup 目录并幂等迁移；`crates/svc/src/migration.rs` 先搬运 LocalAppData 审计再触发 SQLite 导入，重复运行不重复插入。

当需要迁移更多旧检测状态格式或历史数据库 schema 变更时，应重新评估迁移版本与 meta 键布局。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../features/审计与DNS记录/README.md](../features/审计与DNS记录/README.md)、[../features/受保护模式与交付/README.md](../features/受保护模式与交付/README.md)
- 核心文件：`crates/history/src/lib.rs:HistoryDb::migrate_audit_jsonl`、`crates/svc/src/records.rs:AuditService::new_with_audit_dirs`、`crates/svc/src/migration.rs:run_legacy_migration`
