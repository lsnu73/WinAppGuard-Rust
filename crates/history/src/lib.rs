//! 记录层 SQLite 仓储：审计事件与 DNS 查询历史。
//!
//! 服务是唯一写入者；界面统一走 IPC。数据库损坏时把原文件改名为
//! `<file>.corrupt-<timestamp>` 后重建，不静默覆盖坏文件。

use contracts::{
    AuditEventDto, AuditQueryRequest, DnsQueryRequest, DnsRecordDto, TrafficAdapterDto,
    TrafficProgramDto,
};
use rusqlite::types::Value;
use rusqlite::{params_from_iter, Connection, OptionalExtension};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use thiserror::Error;

pub const AUDIT_ROW_LIMIT: usize = 5000;
pub const DNS_ROW_LIMIT: usize = 5000;
pub const SCHEMA_VERSION: i64 = 1;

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
            Err(err) => return Err(err),
        };
        Ok(Self {
            conn: Mutex::new(conn),
            path,
        })
    }

    /// 打开进程内内存库：磁盘库不可用时作为降级仓储。
    pub fn open_in_memory() -> Result<Self, HistoryError> {
        let conn = Connection::open_in_memory()?;
        conn.busy_timeout(Duration::from_secs(2))?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: PathBuf::from(":memory:"),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn insert_audit(&self, event: &AuditEventDto) -> Result<(), HistoryError> {
        let payload = serde_json::to_string(event)?;
        let conn = self.lock();
        conn.execute(
            "INSERT INTO audit_events(time_unix_ms, kind, process_path, remote_address, payload) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                event.time_unix_ms,
                event.kind,
                event.process_path,
                event.remote_address,
                payload
            ],
        )?;
        Ok(())
    }

    pub fn query_audit(
        &self,
        request: &AuditQueryRequest,
    ) -> Result<(Vec<AuditEventDto>, usize), HistoryError> {
        let page = request.page.unwrap_or(1).max(1) as usize;
        let size = request.size.unwrap_or(100).clamp(1, 500) as usize;
        let mut clauses: Vec<&str> = Vec::new();
        let mut values: Vec<Value> = Vec::new();
        if let Some(kind) = request.kind.as_deref().map(str::trim) {
            if !kind.is_empty() && !kind.eq_ignore_ascii_case("all") {
                clauses.push("kind = ?");
                values.push(Value::Text(kind.to_ascii_lowercase()));
            }
        }
        if let Some(search) = request.search.as_deref().map(str::trim) {
            if !search.is_empty() {
                let pattern = format!("%{}%", search.to_ascii_lowercase());
                clauses.push(
                    "(lower(process_path) LIKE ? OR lower(remote_address) LIKE ? \
                     OR lower(coalesce(json_extract(payload, '$.domain'), '')) LIKE ? \
                     OR CAST(json_extract(payload, '$.remotePort') AS TEXT) LIKE ? \
                     OR CAST(json_extract(payload, '$.filterId') AS TEXT) LIKE ?)",
                );
                for _ in 0..5 {
                    values.push(Value::Text(pattern.clone()));
                }
            }
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        let conn = self.lock();
        let total: usize = conn.query_row(
            &format!("SELECT COUNT(*) FROM audit_events{where_sql}"),
            params_from_iter(values.iter()),
            |row| row.get::<_, i64>(0),
        )? as usize;

        let mut page_values = values;
        let offset = (page - 1).saturating_mul(size);
        page_values.push(Value::Integer(size as i64));
        page_values.push(Value::Integer(offset as i64));
        let sql = format!(
            "SELECT payload FROM audit_events{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(page_values.iter()), |row| {
            row.get::<_, String>(0)
        })?;
        let mut events = Vec::new();
        for payload in rows {
            let payload = payload?;
            if let Ok(event) = serde_json::from_str::<AuditEventDto>(&payload) {
                events.push(event);
            }
        }
        Ok((events, total))
    }

    pub fn clear_audit(&self) -> Result<usize, HistoryError> {
        let conn = self.lock();
        let deleted = conn.execute("DELETE FROM audit_events", [])?;
        Ok(deleted)
    }

    pub fn prune_audit(
        &self,
        retention_days: i64,
        now_unix_ms: i64,
        row_limit: usize,
    ) -> Result<usize, HistoryError> {
        prune_table(
            &self.lock(),
            "audit_events",
            retention_days,
            now_unix_ms,
            row_limit,
        )
    }

    pub fn insert_dns(&self, record: &DnsRecordDto) -> Result<(), HistoryError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO dns_events(time_unix_ms, pid, process_path, process_name, query_name, status, event_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                record.time_unix_ms,
                record.pid as i64,
                record.process_path,
                record.process_name,
                record.query_name,
                record.status,
                record.event_id as i64,
            ],
        )?;
        Ok(())
    }

    pub fn insert_dns_batch(&self, records: &[DnsRecordDto]) -> Result<(), HistoryError> {
        if records.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        for record in records {
            tx.execute(
                "INSERT INTO dns_events(time_unix_ms, pid, process_path, process_name, query_name, status, event_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    record.time_unix_ms,
                    record.pid as i64,
                    record.process_path,
                    record.process_name,
                    record.query_name,
                    record.status,
                    record.event_id as i64,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn query_dns(
        &self,
        request: &DnsQueryRequest,
    ) -> Result<(Vec<DnsRecordDto>, usize), HistoryError> {
        let limit = request.limit.unwrap_or(200).clamp(1, 1000) as usize;
        let offset = request.offset.unwrap_or(0) as usize;
        let mut clauses: Vec<&str> = Vec::new();
        let mut values: Vec<Value> = Vec::new();
        if let Some(search) = request.search.as_deref().map(str::trim) {
            if !search.is_empty() {
                let pattern = format!("%{}%", search.to_ascii_lowercase());
                clauses.push(
                    "(lower(query_name) LIKE ? OR lower(process_path) LIKE ? \
                     OR lower(process_name) LIKE ? OR lower(status) LIKE ?)",
                );
                for _ in 0..4 {
                    values.push(Value::Text(pattern.clone()));
                }
            }
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        let conn = self.lock();
        let total: usize = conn.query_row(
            &format!("SELECT COUNT(*) FROM dns_events{where_sql}"),
            params_from_iter(values.iter()),
            |row| row.get::<_, i64>(0),
        )? as usize;

        let mut page_values = values;
        page_values.push(Value::Integer(limit as i64));
        page_values.push(Value::Integer(offset as i64));
        let sql = format!(
            "SELECT time_unix_ms, pid, process_path, process_name, query_name, status, event_id \
             FROM dns_events{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(page_values.iter()), |row| {
            Ok(DnsRecordDto {
                time_unix_ms: row.get(0)?,
                pid: row.get::<_, i64>(1)? as u32,
                process_path: row.get(2)?,
                process_name: row.get(3)?,
                query_name: row.get(4)?,
                status: row.get(5)?,
                event_id: row.get::<_, i64>(6)? as u32,
            })
        })?;
        let mut records = Vec::new();
        for record in rows {
            records.push(record?);
        }
        Ok((records, total))
    }

    pub fn clear_dns(&self) -> Result<usize, HistoryError> {
        let conn = self.lock();
        let deleted = conn.execute("DELETE FROM dns_events", [])?;
        Ok(deleted)
    }

    pub fn prune_dns(
        &self,
        retention_days: i64,
        now_unix_ms: i64,
        row_limit: usize,
    ) -> Result<usize, HistoryError> {
        prune_table(
            &self.lock(),
            "dns_events",
            retention_days,
            now_unix_ms,
            row_limit,
        )
    }

    pub fn load_traffic_programs(&self) -> Result<Vec<TrafficProgramDto>, HistoryError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT key, path, name, is_path_known, pids, bytes_in, bytes_out, \
             tcp_bytes_in, tcp_bytes_out, udp_bytes_in, udp_bytes_out, \
             packets_in, packets_out, last_seen_unix_ms \
             FROM traffic_programs ORDER BY key ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let pids_raw: String = row.get(4)?;
            Ok(TrafficProgramDto {
                key: row.get(0)?,
                path: row.get(1)?,
                name: row.get(2)?,
                is_path_known: row.get::<_, i64>(3)? != 0,
                pids: parse_pids(&pids_raw),
                bytes_in: non_negative_u64(row.get::<_, i64>(5)?),
                bytes_out: non_negative_u64(row.get::<_, i64>(6)?),
                tcp_bytes_in: non_negative_u64(row.get::<_, i64>(7)?),
                tcp_bytes_out: non_negative_u64(row.get::<_, i64>(8)?),
                udp_bytes_in: non_negative_u64(row.get::<_, i64>(9)?),
                udp_bytes_out: non_negative_u64(row.get::<_, i64>(10)?),
                packets_in: non_negative_u64(row.get::<_, i64>(11)?),
                packets_out: non_negative_u64(row.get::<_, i64>(12)?),
                last_seen_unix_ms: row.get(13)?,
            })
        })?;
        let mut programs = Vec::new();
        for row in rows {
            programs.push(row?);
        }
        Ok(programs)
    }

    pub fn save_traffic_programs(
        &self,
        programs: &[TrafficProgramDto],
    ) -> Result<(), HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM traffic_programs", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO traffic_programs(key, path, name, is_path_known, pids, \
                 bytes_in, bytes_out, tcp_bytes_in, tcp_bytes_out, udp_bytes_in, udp_bytes_out, \
                 packets_in, packets_out, last_seen_unix_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for program in programs {
                let pids_json = serde_json::to_string(&program.pids)?;
                stmt.execute(rusqlite::params![
                    program.key,
                    program.path,
                    program.name,
                    i64::from(program.is_path_known),
                    pids_json,
                    to_i64(program.bytes_in),
                    to_i64(program.bytes_out),
                    to_i64(program.tcp_bytes_in),
                    to_i64(program.tcp_bytes_out),
                    to_i64(program.udp_bytes_in),
                    to_i64(program.udp_bytes_out),
                    to_i64(program.packets_in),
                    to_i64(program.packets_out),
                    program.last_seen_unix_ms,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_traffic_adapters(&self) -> Result<Vec<TrafficAdapterDto>, HistoryError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT device, name, state, last_error, bytes_in, bytes_out, \
             tcp_bytes_in, tcp_bytes_out, udp_bytes_in, udp_bytes_out, \
             tcp_packets, udp_packets, received, dropped \
             FROM traffic_adapters ORDER BY device ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TrafficAdapterDto {
                device: row.get(0)?,
                name: row.get(1)?,
                state: row.get(2)?,
                last_error: row.get(3)?,
                bytes_in: non_negative_u64(row.get::<_, i64>(4)?),
                bytes_out: non_negative_u64(row.get::<_, i64>(5)?),
                tcp_bytes_in: non_negative_u64(row.get::<_, i64>(6)?),
                tcp_bytes_out: non_negative_u64(row.get::<_, i64>(7)?),
                udp_bytes_in: non_negative_u64(row.get::<_, i64>(8)?),
                udp_bytes_out: non_negative_u64(row.get::<_, i64>(9)?),
                tcp_packets: non_negative_u64(row.get::<_, i64>(10)?),
                udp_packets: non_negative_u64(row.get::<_, i64>(11)?),
                received: non_negative_u64(row.get::<_, i64>(12)?),
                dropped: non_negative_u64(row.get::<_, i64>(13)?),
            })
        })?;
        let mut adapters = Vec::new();
        for row in rows {
            adapters.push(row?);
        }
        Ok(adapters)
    }

    pub fn save_traffic_adapters(
        &self,
        adapters: &[TrafficAdapterDto],
    ) -> Result<(), HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM traffic_adapters", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO traffic_adapters(device, name, state, last_error, \
                 bytes_in, bytes_out, tcp_bytes_in, tcp_bytes_out, udp_bytes_in, udp_bytes_out, \
                 tcp_packets, udp_packets, received, dropped) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for adapter in adapters {
                stmt.execute(rusqlite::params![
                    adapter.device,
                    adapter.name,
                    adapter.state,
                    adapter.last_error,
                    to_i64(adapter.bytes_in),
                    to_i64(adapter.bytes_out),
                    to_i64(adapter.tcp_bytes_in),
                    to_i64(adapter.tcp_bytes_out),
                    to_i64(adapter.udp_bytes_in),
                    to_i64(adapter.udp_bytes_out),
                    to_i64(adapter.tcp_packets),
                    to_i64(adapter.udp_packets),
                    to_i64(adapter.received),
                    to_i64(adapter.dropped),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// 清空流量累计表，返回被删除的程序记录数。
    pub fn clear_traffic(&self) -> Result<usize, HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let programs = tx.execute("DELETE FROM traffic_programs", [])?;
        let _ = tx.execute("DELETE FROM traffic_adapters", [])?;
        tx.commit()?;
        Ok(programs)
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

fn prune_table(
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

fn non_negative_u64(value: i64) -> u64 {
    if value < 0 {
        0
    } else {
        value as u64
    }
}

fn to_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

fn parse_pids(raw: &str) -> Vec<u32> {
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

fn connect_and_init(path: &Path) -> Result<Connection, HistoryError> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(2))?;
    let _: String = conn.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
    init_schema(&conn)?;
    Ok(conn)
}

fn init_schema(conn: &Connection) -> Result<(), HistoryError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time_unix_ms INTEGER NOT NULL,
            kind TEXT NOT NULL,
            process_path TEXT NOT NULL DEFAULT '',
            remote_address TEXT NOT NULL DEFAULT '',
            payload TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_events(time_unix_ms);
        CREATE INDEX IF NOT EXISTS idx_audit_kind ON audit_events(kind);
        CREATE TABLE IF NOT EXISTS dns_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time_unix_ms INTEGER NOT NULL,
            pid INTEGER NOT NULL,
            process_path TEXT NOT NULL DEFAULT '',
            process_name TEXT NOT NULL DEFAULT '',
            query_name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT '',
            event_id INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_dns_time ON dns_events(time_unix_ms);
        CREATE INDEX IF NOT EXISTS idx_dns_query ON dns_events(query_name);
        CREATE TABLE IF NOT EXISTS traffic_programs (
            key TEXT PRIMARY KEY,
            path TEXT,
            name TEXT NOT NULL DEFAULT '',
            is_path_known INTEGER NOT NULL DEFAULT 0,
            pids TEXT NOT NULL DEFAULT '[]',
            bytes_in INTEGER NOT NULL DEFAULT 0,
            bytes_out INTEGER NOT NULL DEFAULT 0,
            tcp_bytes_in INTEGER NOT NULL DEFAULT 0,
            tcp_bytes_out INTEGER NOT NULL DEFAULT 0,
            udp_bytes_in INTEGER NOT NULL DEFAULT 0,
            udp_bytes_out INTEGER NOT NULL DEFAULT 0,
            packets_in INTEGER NOT NULL DEFAULT 0,
            packets_out INTEGER NOT NULL DEFAULT 0,
            last_seen_unix_ms INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS traffic_adapters (
            device TEXT PRIMARY KEY,
            name TEXT NOT NULL DEFAULT '',
            state TEXT NOT NULL DEFAULT 'stopped',
            last_error TEXT,
            bytes_in INTEGER NOT NULL DEFAULT 0,
            bytes_out INTEGER NOT NULL DEFAULT 0,
            tcp_bytes_in INTEGER NOT NULL DEFAULT 0,
            tcp_bytes_out INTEGER NOT NULL DEFAULT 0,
            udp_bytes_in INTEGER NOT NULL DEFAULT 0,
            udp_bytes_out INTEGER NOT NULL DEFAULT 0,
            tcp_packets INTEGER NOT NULL DEFAULT 0,
            udp_packets INTEGER NOT NULL DEFAULT 0,
            received INTEGER NOT NULL DEFAULT 0,
            dropped INTEGER NOT NULL DEFAULT 0
        );",
    )?;
    let existing: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    match existing.and_then(|v| v.parse::<i64>().ok()) {
        Some(version) if version > SCHEMA_VERSION => {
            return Err(HistoryError::Sqlite(rusqlite::Error::InvalidQuery));
        }
        Some(_) => {}
        None => {
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?1)",
                rusqlite::params![SCHEMA_VERSION.to_string()],
            )?;
        }
    }
    Ok(())
}

fn is_corruption(err: &HistoryError) -> bool {
    match err {
        HistoryError::Sqlite(e) => {
            let message = e.to_string().to_ascii_lowercase();
            message.contains("not a database")
                || message.contains("malformed")
                || message.contains("file is encrypted")
        }
        _ => false,
    }
}

fn backup_corrupt(path: &Path) -> Result<PathBuf, HistoryError> {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(
        ".corrupt-{}",
        chrono::Local::now().format("%Y%m%d-%H%M%S")
    ));
    let backup = PathBuf::from(name);
    if path.exists() {
        fs::rename(path, &backup)?;
    }
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wag-history-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn audit(
        ms: i64,
        kind: &str,
        process: &str,
        remote: &str,
        domain: Option<&str>,
    ) -> AuditEventDto {
        AuditEventDto {
            time_unix_ms: ms,
            kind: kind.to_string(),
            process_path: process.to_string(),
            process_id: 42,
            remote_address: remote.to_string(),
            remote_port: 443,
            protocol: 6,
            filter_id: if kind == "blocked" { 99 } else { 0 },
            domain: domain.map(str::to_string),
            domain_is_guess: domain.is_some(),
        }
    }

    fn dns(ms: i64, pid: u32, process: &str, query: &str, status: &str) -> DnsRecordDto {
        DnsRecordDto {
            time_unix_ms: ms,
            pid,
            process_path: format!(r"C:\Apps\{process}"),
            process_name: process.to_string(),
            query_name: query.to_string(),
            status: status.to_string(),
            event_id: 3006,
        }
    }

    #[test]
    fn opens_creates_schema_and_persists_audit_filters_pagination() {
        let dir = temp_dir("audit");
        let path = dir.join("winappguard.db");
        let db = HistoryDb::open(&path).unwrap();
        assert_eq!(db.schema_version().unwrap(), Some(SCHEMA_VERSION));

        db.insert_audit(&audit(
            1000,
            "connect",
            r"C:\Apps\Browser.exe",
            "93.184.216.34",
            Some("example.com"),
        ))
        .unwrap();
        db.insert_audit(&audit(
            2000,
            "blocked",
            r"C:\Apps\Malware.exe",
            "203.0.113.9",
            None,
        ))
        .unwrap();
        db.insert_audit(&audit(
            3000,
            "connect",
            r"C:\Apps\Tool.exe",
            "1.1.1.1",
            Some("one.one.one.one"),
        ))
        .unwrap();

        let all = db.query_audit(&AuditQueryRequest::default()).unwrap();
        assert_eq!(all.1, 3);
        assert_eq!(all.0[0].time_unix_ms, 3000, "默认按时间倒序");
        assert_eq!(all.0[2].time_unix_ms, 1000);

        let blocked = db
            .query_audit(&AuditQueryRequest {
                kind: Some("blocked".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(blocked.1, 1);
        assert_eq!(blocked.0[0].filter_id, 99);

        let search = db
            .query_audit(&AuditQueryRequest {
                search: Some("example".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(search.1, 1);
        assert_eq!(search.0[0].process_path, r"C:\Apps\Browser.exe");

        let page = db
            .query_audit(&AuditQueryRequest {
                page: Some(2),
                size: Some(2),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.1, 3);
        assert_eq!(page.0.len(), 1);
        assert_eq!(page.0[0].time_unix_ms, 1000);

        drop(db);
        let reopened = HistoryDb::open(&path).unwrap();
        assert_eq!(
            reopened
                .query_audit(&AuditQueryRequest::default())
                .unwrap()
                .1,
            3
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn audit_retention_days_and_row_limit() {
        let dir = temp_dir("audit-prune");
        let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
        let now = 100 * 86_400_000i64;
        db.insert_audit(&audit(
            now - 10 * 86_400_000,
            "connect",
            "old.exe",
            "1.1.1.1",
            None,
        ))
        .unwrap();
        db.insert_audit(&audit(now - 1000, "connect", "new.exe", "2.2.2.2", None))
            .unwrap();
        let deleted = db.prune_audit(7, now, AUDIT_ROW_LIMIT).unwrap();
        assert_eq!(deleted, 1);
        assert_eq!(db.query_audit(&AuditQueryRequest::default()).unwrap().1, 1);

        for i in 0..6 {
            db.insert_audit(&audit(now + i, "connect", "x.exe", "3.3.3.3", None))
                .unwrap();
        }
        let deleted = db.prune_audit(0, now, 3).unwrap();
        assert_eq!(deleted, 4);
        let remaining = db.query_audit(&AuditQueryRequest::default()).unwrap();
        assert_eq!(remaining.1, 3);
        assert_eq!(remaining.0[0].process_path, "x.exe");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn dns_roundtrip_search_prune_and_clear() {
        let dir = temp_dir("dns");
        let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
        let now = 100 * 86_400_000i64;
        db.insert_dns_batch(&[
            dns(now - 10 * 86_400_000, 1, "Old.exe", "old.example", "OK"),
            dns(now - 1000, 2, "Browser.exe", "example.com", "OK"),
            dns(now - 500, 2, "Browser.exe", "example.net", "NXDOMAIN"),
        ])
        .unwrap();
        let all = db.query_dns(&DnsQueryRequest::default()).unwrap();
        assert_eq!(all.1, 3);
        assert_eq!(all.0[0].query_name, "example.net");

        let search = db
            .query_dns(&DnsQueryRequest {
                search: Some("browser".to_string()),
                limit: Some(1),
                offset: Some(0),
            })
            .unwrap();
        assert_eq!(search.1, 2);
        assert_eq!(search.0.len(), 1);
        assert_eq!(search.0[0].query_name, "example.net");

        let deleted = db.prune_dns(7, now, DNS_ROW_LIMIT).unwrap();
        assert_eq!(deleted, 1);
        assert_eq!(db.query_dns(&DnsQueryRequest::default()).unwrap().1, 2);

        assert_eq!(db.clear_dns().unwrap(), 2);
        assert_eq!(db.query_dns(&DnsQueryRequest::default()).unwrap().1, 0);
        let _ = fs::remove_dir_all(dir);
    }

    fn program(key: &str, bytes_in: u64, bytes_out: u64) -> TrafficProgramDto {
        TrafficProgramDto {
            key: key.to_string(),
            path: Some(r"C:\\Apps\\Browser.exe".to_string()),
            name: "Browser.exe".to_string(),
            is_path_known: true,
            pids: vec![100, 200],
            bytes_in,
            bytes_out,
            tcp_bytes_in: bytes_in.saturating_sub(10),
            tcp_bytes_out: bytes_out.saturating_sub(20),
            udp_bytes_in: 10,
            udp_bytes_out: 20,
            packets_in: 5,
            packets_out: 7,
            last_seen_unix_ms: 1_700_000_000_000,
        }
    }

    fn adapter(device: &str, bytes_in: u64, dropped: u64) -> TrafficAdapterDto {
        TrafficAdapterDto {
            device: device.to_string(),
            name: "Ethernet".to_string(),
            state: "running".to_string(),
            last_error: None,
            bytes_in,
            bytes_out: 4096,
            tcp_bytes_in: bytes_in.saturating_sub(1),
            tcp_bytes_out: 3000,
            udp_bytes_in: 1,
            udp_bytes_out: 1096,
            tcp_packets: 10,
            udp_packets: 4,
            received: 14,
            dropped,
        }
    }

    #[test]
    fn traffic_programs_roundtrip_overwrite_and_clear() {
        let dir = temp_dir("traffic-programs");
        let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
        assert!(db.load_traffic_programs().unwrap().is_empty());
        assert_eq!(db.schema_version().unwrap(), Some(SCHEMA_VERSION));

        let first = vec![program("c:\\apps\\browser.exe", 100, 200)];
        db.save_traffic_programs(&first).unwrap();
        let loaded = db.load_traffic_programs().unwrap();
        assert_eq!(loaded, first);
        assert_eq!(loaded[0].pids, vec![100, 200]);

        let second = vec![
            program("c:\\apps\\browser.exe", 500, 600),
            TrafficProgramDto {
                key: "unattributed".to_string(),
                path: None,
                name: "未知程序".to_string(),
                is_path_known: false,
                pids: Vec::new(),
                bytes_in: 1,
                bytes_out: 2,
                tcp_bytes_in: 0,
                tcp_bytes_out: 0,
                udp_bytes_in: 1,
                udp_bytes_out: 2,
                packets_in: 1,
                packets_out: 1,
                last_seen_unix_ms: 42,
            },
        ];
        db.save_traffic_programs(&second).unwrap();
        let loaded = db.load_traffic_programs().unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].key, "c:\\apps\\browser.exe");
        assert_eq!(loaded[0].bytes_in, 500);
        assert_eq!(loaded[1].key, "unattributed");
        assert!(loaded[1].path.is_none());
        assert!(!loaded[1].is_path_known);

        assert_eq!(db.clear_traffic().unwrap(), 2);
        assert!(db.load_traffic_programs().unwrap().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn traffic_adapters_roundtrip_overwrite_and_clear() {
        let dir = temp_dir("traffic-adapters");
        let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
        assert!(db.load_traffic_adapters().unwrap().is_empty());

        let first = vec![adapter("\\Device\\NPF_{AAA}", 1024, 3)];
        db.save_traffic_adapters(&first).unwrap();
        assert_eq!(db.load_traffic_adapters().unwrap(), first);

        let mut failed = adapter("\\Device\\NPF_{BBB}", 2048, 0);
        failed.state = "failed".to_string();
        failed.last_error = Some("open failed".to_string());
        let second = vec![failed.clone(), adapter("\\Device\\NPF_{AAA}", 999, 1)];
        db.save_traffic_adapters(&second).unwrap();
        let loaded = db.load_traffic_adapters().unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].device, "\\Device\\NPF_{AAA}");
        assert_eq!(loaded[0].bytes_in, 999);
        assert_eq!(loaded[1], failed);

        assert_eq!(db.clear_traffic().unwrap(), 0);
        assert!(db.load_traffic_adapters().unwrap().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn traffic_tables_are_compatible_with_existing_schema_v1() {
        let dir = temp_dir("traffic-compat");
        let path = dir.join("db.sqlite");
        {
            let db = HistoryDb::open(&path).unwrap();
            db.insert_audit(&audit(1, "connect", "a.exe", "1.1.1.1", None))
                .unwrap();
            db.save_traffic_programs(&[program("a", 1, 2)]).unwrap();
            db.save_traffic_adapters(&[adapter("dev", 3, 0)]).unwrap();
        }
        let reopened = HistoryDb::open(&path).unwrap();
        assert_eq!(reopened.schema_version().unwrap(), Some(SCHEMA_VERSION));
        assert_eq!(
            reopened
                .query_audit(&AuditQueryRequest::default())
                .unwrap()
                .1,
            1
        );
        assert_eq!(reopened.load_traffic_programs().unwrap().len(), 1);
        assert_eq!(reopened.load_traffic_adapters().unwrap().len(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_database_is_renamed_and_recreated() {
        let dir = temp_dir("corrupt");
        let path = dir.join("winappguard.db");
        fs::write(&path, b"this is definitely not a sqlite database").unwrap();
        let db = HistoryDb::open(&path).unwrap();
        assert_eq!(db.schema_version().unwrap(), Some(SCHEMA_VERSION));
        let backups: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
            .collect();
        assert_eq!(backups.len(), 1, "坏库必须改名为 .corrupt-* 保留");
        assert_eq!(
            fs::read(backups[0].path()).unwrap(),
            b"this is definitely not a sqlite database"
        );
        // 新库可正常使用
        db.insert_audit(&audit(1, "connect", "a.exe", "1.1.1.1", None))
            .unwrap();
        assert_eq!(db.query_audit(&AuditQueryRequest::default()).unwrap().1, 1);
        let _ = fs::remove_dir_all(dir);
    }
}
