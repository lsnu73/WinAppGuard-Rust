//! 记录层 SQLite 仓储：审计事件与 DNS 查询历史。
//!
//! 服务是唯一写入者；界面统一走 IPC。数据库损坏时把原文件改名为
//! `<file>.corrupt-<timestamp>` 后重建，不静默覆盖坏文件。

use contracts::{
    AuditEventDto, AuditQueryRequest, DnsQueryRequest, DnsRecordDto, IncidentDto, IncidentEdgeDto,
    IncidentNodeDto, TrafficAdapterDto, TrafficProgramDto,
};
use rusqlite::types::Value;
use rusqlite::{params_from_iter, Connection, OpenFlags, OptionalExtension};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const AUDIT_ROW_LIMIT: usize = 5000;
pub const DNS_ROW_LIMIT: usize = 5000;
pub const SCHEMA_VERSION: i64 = 2;

const META_AUDIT_MIGRATED: &str = "audit_jsonl_migrated";
const META_AUDIT_BAD_ROWS: &str = "audit_bad_rows";
const META_AUDIT_MIGRATED_UNIX_MS: &str = "audit_migrated_unix_ms";
const META_AUDIT_BACKUP_PENDING: &str = "audit_backup_pending";

/// 旧版 JSONL 审计记录一次性导入 SQLite 的结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditMigrationResult {
    pub imported: usize,
    pub bad_rows: usize,
    pub backup_failures: usize,
    pub skipped_already_done: bool,
    /// 扫描到的旧 JSONL 文件数。
    pub files: usize,
}

/// 审计迁移的 meta 状态（健康度/测试用）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditMigrationState {
    pub migrated: bool,
    pub bad_rows: usize,
    pub backup_pending: bool,
    pub migrated_unix_ms: Option<i64>,
}

#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("历史数据库 I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("历史数据库错误: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("历史数据序列化失败: {0}")]
    Json(#[from] serde_json::Error),
}

pub struct HistoryDb {
    conn: Mutex<Connection>,
    path: PathBuf,
}

mod history;
#[allow(unused_imports)]
pub(crate) use self::history::audit::*;
#[allow(unused_imports)]
pub(crate) use self::history::dns::*;
#[allow(unused_imports)]
pub(crate) use self::history::incidents::*;
#[allow(unused_imports)]
pub(crate) use self::history::schema::*;
#[allow(unused_imports)]
pub(crate) use self::history::traffic::*;

impl HistoryDb {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, HistoryError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = match connect_and_init(&path) {
            Ok(conn) => conn,
            Err(err) if is_corruption(&err) => {
                backup_corrupt(&path)?;
                connect_and_init(&path)?
            }
            Err(err) if path.is_file() && is_readonly_or_permission(&err) => {
                // 非管理员运行时数据库可能只读：复制到内存库完成旧 schema 迁移，
                // 保证查询可用且不向日志刷“拒绝访问”。
                match open_readonly_copy(&path) {
                    Ok(conn) => conn,
                    Err(_) => return Err(err),
                }
            }
            Err(err) => return Err(err),
        };
        Ok(Self {
            conn: Mutex::new(conn),
            path,
        })
    }

    pub fn open_in_memory() -> Result<Self, HistoryError> {
        let mut conn = Connection::open_in_memory()?;
        conn.busy_timeout(Duration::from_secs(2))?;
        init_schema(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: PathBuf::from(":memory:"),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn schema_version(&self) -> Result<Option<i64>, HistoryError> {
        let conn = self.lock();
        let value = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(value.and_then(|v| v.parse().ok()))
    }
}

pub(crate) fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn prune_table(
    conn: &Connection,
    table: &str,
    retention_days: i64,
    now_unix_ms: i64,
    row_limit: usize,
) -> Result<usize, HistoryError> {
    let mut deleted = 0usize;
    if retention_days > 0 {
        let cutoff = now_unix_ms.saturating_sub(retention_days.saturating_mul(86_400_000));
        deleted += conn.execute(
            &format!("DELETE FROM {table} WHERE time_unix_ms < ?1"),
            rusqlite::params![cutoff],
        )?;
    }
    if row_limit > 0 {
        deleted += conn.execute(
            &format!(
                "DELETE FROM {table} WHERE id NOT IN \
                 (SELECT id FROM {table} ORDER BY id DESC LIMIT ?1)"
            ),
            rusqlite::params![row_limit as i64],
        )?;
    }
    Ok(deleted)
}

pub(crate) fn non_negative_u64(value: i64) -> u64 {
    if value < 0 {
        0
    } else {
        value as u64
    }
}

pub(crate) fn to_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

pub(crate) fn parse_pids(raw: &str) -> Vec<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('[') {
        if let Ok(pids) = serde_json::from_str::<Vec<u32>>(trimmed) {
            return pids;
        }
    }
    trimmed
        .split([' ', ',', ';'])
        .filter_map(|part| part.trim().parse::<u32>().ok())
        .collect()
}

#[cfg(test)]
mod legacy_migration_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod schema_v2_tests;
