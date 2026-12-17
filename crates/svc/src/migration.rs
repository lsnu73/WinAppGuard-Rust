//! P9 旧版数据迁移：审计 JSONL 与旧规则导出文件迁移到服务数据目录。

use corelib::{AppPaths, FileLog};
use history::HistoryDb;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

/// 迁移报告。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub migrated: usize,
    pub skipped: usize,
    pub failed: usize,
    pub details: Vec<String>,
    /// 旧版 JSONL 审计记录成功导入 SQLite 的条数。
    pub audit_imported: usize,
    /// 旧版 JSONL 审计记录中无法解析/关键字段缺失的坏行数。
    pub audit_bad_rows: usize,
}

impl MigrationReport {
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "migrated": self.migrated,
            "skipped": self.skipped,
            "failed": self.failed,
            "details": self.details,
            "auditImported": self.audit_imported,
            "auditBadRows": self.audit_bad_rows,
        })
        .to_string()
    }
}

fn sha256_file(path: &Path) -> Result<[u8; 32], String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hasher.finalize().into())
}

fn same_content(a: &Path, b: &Path) -> Result<bool, String> {
    Ok(sha256_file(a)? == sha256_file(b)?)
}

/// 执行旧版数据迁移（幂等）。
pub fn run_legacy_migration(paths: &AppPaths, log: &FileLog) -> MigrationReport {
    let mut report = MigrationReport::default();
    migrate_audit(paths, &mut report);
    migrate_audit_sqlite(paths, log, &mut report);
    migrate_rules(paths, log, &mut report);
    migrate_misc(paths, &mut report);
    log.info(
        "WAG-MIGRATE-001",
        format!(
            "旧数据迁移完成：migrated={} skipped={} failed={} auditImported={} auditBadRows={}",
            report.migrated,
            report.skipped,
            report.failed,
            report.audit_imported,
            report.audit_bad_rows
        ),
    );
    report
}

/// 把服务数据目录 `audit/audit-*.jsonl` 导入 SQLite，并把旧文件备份到 `audit/backup`。
/// 幂等：数据库 meta 标记已迁移时跳过重复导入；失败只记入报告与日志，不删除源文件。
fn migrate_audit_sqlite(paths: &AppPaths, log: &FileLog, report: &mut MigrationReport) {
    let audit_dir = paths.service_data_dir().join("audit");
    let backup_dir = audit_dir.join("backup");
    let db_path = paths.service_state_file("winappguard.db");
    let db = match HistoryDb::open(&db_path) {
        Ok(db) => db,
        Err(err) => {
            report.failed += 1;
            report.details.push(format!(
                "打开历史数据库失败，未导入旧审计记录（已保留源文件）{}: {err}",
                db_path.display()
            ));
            return;
        }
    };
    let now = corelib::clock::now_unix_ms();
    match db.migrate_audit_jsonl(&audit_dir, &backup_dir, now) {
        Ok(result) => {
            if result.skipped_already_done {
                report
                    .details
                    .push("旧审计记录已完成 SQLite 导入，跳过重复导入".to_string());
                return;
            }
            report.audit_imported = result.imported;
            report.audit_bad_rows = result.bad_rows;
            if result.files > 0
                || result.imported > 0
                || result.bad_rows > 0
                || result.backup_failures > 0
            {
                report.details.push(format!(
                    "旧审计 JSONL 导入 SQLite：files={} imported={} badRows={} backupFailures={}",
                    result.files, result.imported, result.bad_rows, result.backup_failures
                ));
            }
            if result.backup_failures > 0 {
                log.warn(
                    "WAG-MIGRATE-003",
                    format!(
                        "{} 个旧审计文件移动备份失败，源文件保留原处；数据库记录已安全导入",
                        result.backup_failures
                    ),
                );
            }
        }
        Err(err) => {
            report.failed += 1;
            report.details.push(format!(
                "导入旧审计 JSONL 到 SQLite 失败（已保留源文件）: {err}"
            ));
        }
    }
}

fn migrate_audit(paths: &AppPaths, report: &mut MigrationReport) {
    let source_dir = paths.local_data_dir().join("audit");
    let target_dir = paths.service_data_dir().join("audit");
    let entries = match fs::read_dir(&source_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            report.failed += 1;
            report.details.push(format!(
                "读取旧审计目录失败 {}: {err}",
                source_dir.display()
            ));
            return;
        }
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .file_name()
                    .map(|name| {
                        let name = name.to_string_lossy();
                        name.starts_with("audit-") && name.ends_with(".jsonl")
                    })
                    .unwrap_or(false)
        })
        .collect();
    files.sort();
    if files.is_empty() {
        return;
    }
    if let Err(err) = fs::create_dir_all(&target_dir) {
        report.failed += files.len();
        report.details.push(format!(
            "创建目标审计目录失败 {}: {err}",
            target_dir.display()
        ));
        return;
    }
    for source in files {
        let Some(file_name) = source.file_name() else {
            continue;
        };
        let target = target_dir.join(file_name);
        let migrating = target.with_extension("jsonl.migrating");
        match migrate_one_audit(&source, &target, &migrating, report) {
            Ok(()) => {}
            Err(err) => {
                report.failed += 1;
                report.details.push(format!(
                    "迁移旧审计文件失败 {}（已保留源文件）: {err}",
                    source.display()
                ));
            }
        }
    }
}

fn migrate_one_audit(
    source: &Path,
    target: &Path,
    migrating: &Path,
    report: &mut MigrationReport,
) -> Result<(), String> {
    if target.exists() {
        if same_content(source, target)? {
            fs::remove_file(source).map_err(|e| format!("删除源文件失败: {e}"))?;
            report.skipped += 1;
            report.details.push(format!(
                "目标已存在且内容一致，删除旧文件: {}",
                source.display()
            ));
            return Ok(());
        }
        return Err("目标文件已存在且内容不同，保留双方".to_string());
    }
    fs::copy(source, migrating).map_err(|e| format!("复制失败: {e}"))?;
    let source_hash = match sha256_file(source) {
        Ok(hash) => hash,
        Err(err) => {
            let _ = fs::remove_file(migrating);
            return Err(err);
        }
    };
    let migrating_hash = match sha256_file(migrating) {
        Ok(hash) => hash,
        Err(err) => {
            let _ = fs::remove_file(migrating);
            return Err(err);
        }
    };
    if source_hash != migrating_hash {
        let _ = fs::remove_file(migrating);
        return Err("sha256 校验不一致".to_string());
    }
    fs::rename(migrating, target).map_err(|e| {
        let _ = fs::remove_file(migrating);
        format!("重命名迁移文件失败: {e}")
    })?;
    fs::remove_file(source).map_err(|e| format!("删除源文件失败: {e}"))?;
    report.migrated += 1;
    report
        .details
        .push(format!("已迁移审计文件: {}", source.display()));
    Ok(())
}

fn migrate_rules(paths: &AppPaths, log: &FileLog, report: &mut MigrationReport) {
    let target = paths.service_data_file_rules_state();
    let legacy = paths.service_data_dir().join("rules.json");
    if target.exists() || !legacy.is_file() {
        return;
    }
    let text = match fs::read_to_string(&legacy) {
        Ok(text) => text,
        Err(err) => {
            report.failed += 1;
            report
                .details
                .push(format!("读取旧规则文件失败（保留原文件）: {err}"));
            return;
        }
    };
    let mut rules = Vec::new();
    let mut parse_error: Option<String> = None;
    let mut offset = 0usize;
    while let Some(position) = text[offset..].find('{') {
        let start = offset + position;
        // 尝试将当前位置的括号块解析为导出文档。
        let candidate = &text[start..];
        match rules::parse_export_document(candidate, rules::RuleAction::Allow) {
            Ok((parsed, _)) => {
                rules.extend(parsed);
                break;
            }
            Err(_) => {
                offset = start + 1;
            }
        }
    }
    if rules.is_empty() {
        // 尝试 Block 导出
        let mut offset = 0usize;
        while let Some(position) = text[offset..].find('{') {
            let start = offset + position;
            let candidate = &text[start..];
            match rules::parse_export_document(candidate, rules::RuleAction::Block) {
                Ok((parsed, _)) => {
                    rules.extend(parsed);
                    break;
                }
                Err(err) => {
                    parse_error = Some(err.to_string());
                    offset = start + 1;
                }
            }
        }
    }
    if rules.is_empty() {
        report.failed += 1;
        report.details.push(format!(
            "旧规则文件无法解析（已保留原文件）: {}",
            parse_error.unwrap_or_else(|| "没有可迁移规则".to_string())
        ));
        return;
    }
    let mut book = rules::RuleBook::new();
    for rule in rules {
        book.upsert(rule);
    }
    let book_json = match serde_json::to_value(&book) {
        Ok(value) => value,
        Err(err) => {
            report.failed += 1;
            report
                .details
                .push(format!("序列化规则状态失败（保留原文件）: {err}"));
            return;
        }
    };
    let envelope = serde_json::json!({ "schema": 1, "data": book_json });
    if let Err(err) = fs::create_dir_all(paths.service_data_dir()) {
        report.failed += 1;
        report
            .details
            .push(format!("创建服务数据目录失败（保留原文件）: {err}"));
        return;
    }
    if let Err(err) = fs::write(
        &target,
        serde_json::to_vec_pretty(&envelope).unwrap_or_default(),
    ) {
        report.failed += 1;
        report
            .details
            .push(format!("写入新规则状态失败（保留原文件）: {err}"));
        return;
    }
    // 保留旧文件作为备份（不删除数据）。
    let backup = paths.service_data_dir().join("rules.legacy-migrated.json");
    if fs::rename(&legacy, &backup).is_err() {
        log.warn(
            "WAG-MIGRATE-002",
            format!("旧规则文件备份重命名失败，保留原文件: {}", legacy.display()),
        );
    }
    report.migrated += 1;
    report.details.push(format!(
        "已迁移规则 {} 条到 {}",
        book.rules.len(),
        target.display()
    ));
    let _ = log;
}

fn migrate_misc(paths: &AppPaths, report: &mut MigrationReport) {
    let legacy_groups = paths.service_data_dir().join("rule-groups.json");
    if legacy_groups.is_file() {
        report.details.push(format!(
            "检测到旧分组文件（保留原样，不迁移）: {}",
            legacy_groups.display()
        ));
    }
    let local_settings = paths.ui_settings_file();
    if local_settings.is_file() {
        report.details.push(format!(
            "检测到旧界面设置文件（保留原样，不覆盖）: {}",
            local_settings.display()
        ));
    }
}

// 辅助：AppPaths 没有直接暴露 rules-state.json helper，这里用服务状态文件包装。
trait RulesStatePath {
    fn service_data_file_rules_state(&self) -> PathBuf;
}

impl RulesStatePath for AppPaths {
    fn service_data_file_rules_state(&self) -> PathBuf {
        self.service_state_file("rules-state.json")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::AuditQueryRequest;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_paths(tag: &str) -> (PathBuf, AppPaths, FileLog) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-migrate-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", base.join("logs"), 1);
        (base, paths, log)
    }

    fn legacy_audit_line(remote: &str) -> String {
        format!(
            "{{\"t\":\"2026-01-02T03:04:05.678Z\",\"k\":0,\"p\":\"C:\\\\Apps\\\\Old.exe\",\"pid\":7,\"a\":\"{remote}\",\"pt\":443,\"pr\":6,\"fid\":0,\"d\":\"example.com\",\"dg\":true}}"
        )
    }

    #[test]
    fn audit_migration_same_conflict_bad_and_idempotent() {
        let (base, paths, log) = temp_paths("audit");
        let local_audit = paths.local_data_dir().join("audit");
        fs::create_dir_all(&local_audit).unwrap();
        fs::write(local_audit.join("audit-001.jsonl"), b"{\"a\":1}\n").unwrap();
        fs::write(
            local_audit.join("audit-002.jsonl"),
            b"{\"conflict\":true}\n",
        )
        .unwrap();
        let target_dir = paths.service_data_dir().join("audit");
        let backup_dir = target_dir.join("backup");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(
            target_dir.join("audit-002.jsonl"),
            b"{\"different\":true}\n",
        )
        .unwrap();
        fs::write(local_audit.join("audit-003.jsonl"), b"").unwrap();
        // 目标存在且内容相同：应删源计 skipped
        fs::write(target_dir.join("audit-003.jsonl"), b"").unwrap();

        let report = run_legacy_migration(&paths, &log);
        assert_eq!(report.migrated, 1, "{:?}", report.details);
        assert_eq!(report.skipped, 1, "{:?}", report.details);
        assert_eq!(report.failed, 1, "{:?}", report.details);
        // SQLite 导入：三个旧文件都解析失败/为空（坏行 2），随后移到备份目录
        assert_eq!(report.audit_imported, 0, "{:?}", report.details);
        assert_eq!(report.audit_bad_rows, 2, "{:?}", report.details);
        assert!(!target_dir.join("audit-001.jsonl").exists());
        assert!(!target_dir.join("audit-002.jsonl").exists());
        assert!(!target_dir.join("audit-003.jsonl").exists());
        assert!(backup_dir.join("audit-001.jsonl").is_file());
        assert!(backup_dir.join("audit-002.jsonl").is_file());
        assert!(backup_dir.join("audit-003.jsonl").is_file());
        assert_eq!(
            fs::read(backup_dir.join("audit-002.jsonl")).unwrap(),
            b"{\"different\":true}\n"
        );
        assert!(!local_audit.join("audit-001.jsonl").exists());
        assert!(local_audit.join("audit-002.jsonl").is_file());
        assert!(!local_audit.join("audit-003.jsonl").exists());
        let db = HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap();
        let state = db.audit_migration_state().unwrap();
        assert!(state.migrated);
        assert_eq!(state.bad_rows, 2);
        assert!(!state.backup_pending);
        assert_eq!(db.query_audit(&AuditQueryRequest::default()).unwrap().1, 0);
        drop(db);

        // 再次运行：冲突文件现在可搬到已清空的目标目录，SQLite 已标记迁移而跳过重复导入
        let report2 = run_legacy_migration(&paths, &log);
        assert_eq!(report2.migrated, 1, "{:?}", report2.details);
        assert_eq!(report2.skipped, 0);
        assert_eq!(report2.failed, 0);
        assert_eq!(report2.audit_imported, 0);
        assert_eq!(report2.audit_bad_rows, 0);
        assert!(!local_audit.join("audit-002.jsonl").exists());
        assert!(target_dir.join("audit-002.jsonl").is_file());

        // 第三次运行无新增文件搬运
        let report3 = run_legacy_migration(&paths, &log);
        assert_eq!(report3.migrated, 0);
        assert_eq!(report3.skipped, 0);
        assert_eq!(report3.failed, 0);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn migrate_imports_service_audit_jsonl_into_sqlite_and_backs_up() {
        let (base, paths, log) = temp_paths("audit-sqlite");
        let audit_dir = paths.service_data_dir().join("audit");
        fs::create_dir_all(&audit_dir).unwrap();
        let content = format!("{}\n{{\"a\":1}}\n", legacy_audit_line("93.184.216.34"));
        fs::write(audit_dir.join("audit-100.jsonl"), content.as_bytes()).unwrap();

        // 没有 LocalAppData 旧文件，仅服务目录已有 JSONL 也应导入
        let report = run_legacy_migration(&paths, &log);
        assert_eq!(report.failed, 0, "{:?}", report.details);
        assert_eq!(report.audit_imported, 1, "{:?}", report.details);
        assert_eq!(report.audit_bad_rows, 1, "{:?}", report.details);
        assert!(!audit_dir.join("audit-100.jsonl").exists());
        assert!(audit_dir.join("backup").join("audit-100.jsonl").is_file());

        let db = HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap();
        let (events, total) = db.query_audit(&AuditQueryRequest::default()).unwrap();
        assert_eq!(total, 1);
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.time_unix_ms, 1_767_323_045_678);
        assert_eq!(event.kind, "connect");
        assert_eq!(event.process_path, r"C:\Apps\Old.exe");
        assert_eq!(event.process_id, 7);
        assert_eq!(event.remote_address, "93.184.216.34");
        assert_eq!(event.remote_port, 443);
        assert_eq!(event.protocol, 6);
        assert_eq!(event.domain.as_deref(), Some("example.com"));
        assert!(event.domain_is_guess);
        let state = db.audit_migration_state().unwrap();
        assert!(state.migrated);
        assert_eq!(state.bad_rows, 1);
        assert!(!state.backup_pending);
        drop(db);

        // 幂等：再次运行不重复导入
        let report2 = run_legacy_migration(&paths, &log);
        assert_eq!(report2.failed, 0);
        assert_eq!(report2.audit_imported, 0);
        let db = HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap();
        assert_eq!(db.query_audit(&AuditQueryRequest::default()).unwrap().1, 1);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn rules_migration_or_backup_preserved_and_missing_is_noop() {
        let (base, paths, log) = temp_paths("rules");
        // 没有旧文件：无操作
        let report = run_legacy_migration(&paths, &log);
        assert_eq!(report, MigrationReport::default());

        // 无法解析的旧 rules.json：保留原文件并 failed
        paths.ensure_service_dirs().unwrap();
        let legacy = paths.service_data_dir().join("rules.json");
        fs::write(&legacy, b"{not a valid export}").unwrap();
        let report = run_legacy_migration(&paths, &log);
        assert_eq!(report.failed, 1);
        assert!(legacy.is_file());
        assert!(!paths.service_state_file("rules-state.json").exists());

        // 合法导出文档：迁移为 rules-state.json 并保留备份
        let doc = serde_json::json!({
            "format": "WinAppGuard.Rules",
            "version": 1,
            "scope": "allow",
            "exportedUtc": "2026-01-01T00:00:00Z",
            "rules": []
        });
        fs::write(&legacy, serde_json::to_vec(&doc).unwrap()).unwrap();
        let report = run_legacy_migration(&paths, &log);
        // 空规则列表解析成功但无规则：按失败保留
        assert_eq!(report.failed, 1, "{:?}", report.details);
        assert!(legacy.is_file());
        let _ = fs::remove_dir_all(base);
    }
}
