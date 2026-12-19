# 隐性依赖与模块拓扑

## 模块

### 审计迁移链路  `crates/history/src/lib.rs`、`crates/svc/src/records.rs`

- 职责：旧审计 JSONL 一次性事务迁移入 SQLite 并备份源文件。
- 隐性牵连：`crates/history/src/history/audit.rs:migrate_audit_jsonl` 的 payload 必须保持 `crates/contracts/src/records.rs:AuditEventDto` 可反序列化；`crates/svc/src/records/audit.rs:AuditService::new_with_audit_dirs`、`crates/svc/src/module.rs:ServiceShared` 注入的 audit/backup 目录与 `crates/svc/src/migration.rs` 必须一致；`svc --migrate` 后旧文件在 audit/backup。
- 相关约束：[INV-024](../../invariants.md)
- 代码索引：见 [审计与DNS记录.md](审计与DNS记录.md)
- 决策依据：见 [decisions/旧审计迁移入SQLite幂等备份.md](decisions/旧审计迁移入SQLite幂等备份.md)
