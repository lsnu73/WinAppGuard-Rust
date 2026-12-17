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

    /// 打开进程内内存库：磁盘库不可用时作为降级仓储。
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

    /// 把旧版 C# JSONL 审计记录一次性导入 SQLite（幂等）。
    ///
    /// 整个导入与 meta 标记在同一个事务里完成：中途失败会整体回滚且不写标记，
    /// 下次启动会重试，不会出现“导入一半、下次又从头导入”的重复记录。
    /// 事务提交后再把旧文件移到备份目录（不删除内容）；备份失败保留源文件，
    /// 不影响已导入的数据库记录与迁移标记。空行忽略不计入 `bad_rows`；无法解析、
    /// 关键字段缺失（如远端地址为空、时间解析失败）或非 JSON 对象的行计 `bad_rows`。
    pub fn migrate_audit_jsonl(
        &self,
        audit_dir: &Path,
        backup_dir: &Path,
        now_unix_ms: i64,
    ) -> Result<AuditMigrationResult, HistoryError> {
        let mut conn = self.lock();
        if meta_value(&conn, META_AUDIT_MIGRATED)?.as_deref() == Some("1") {
            return Ok(AuditMigrationResult {
                skipped_already_done: true,
                ..Default::default()
            });
        }

        let files = list_legacy_audit_files(audit_dir)?;
        let file_count = files.len();
        let mut imported = 0usize;
        let mut bad_rows = 0usize;

        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO audit_events(time_unix_ms, kind, process_path, remote_address, payload) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for file in &files {
                let mut reader = match fs::File::open(file) {
                    Ok(handle) => BufReader::new(handle),
                    Err(_) => {
                        // 单个旧文件打不开不影响其它文件；坏文件仍留在原处。
                        bad_rows += 1;
                        continue;
                    }
                };
                let mut buf: Vec<u8> = Vec::new();
                loop {
                    buf.clear();
                    match reader.read_until(b'\n', &mut buf) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(_) => {
                            bad_rows += 1;
                            break;
                        }
                    }
                    while matches!(buf.last(), Some(b'\n' | b'\r')) {
                        buf.pop();
                    }
                    let Ok(line) = std::str::from_utf8(&buf) else {
                        // 坏 UTF-8 行（例如断电产生的半行）计坏行并跳过。
                        bad_rows += 1;
                        continue;
                    };
                    if line.trim().is_empty() {
                        continue;
                    }
                    let Some(event) = parse_legacy_audit_line(line) else {
                        bad_rows += 1;
                        continue;
                    };
                    let payload = serde_json::to_string(&event)?;
                    stmt.execute(rusqlite::params![
                        event.time_unix_ms,
                        event.kind,
                        event.process_path,
                        event.remote_address,
                        payload,
                    ])?;
                    imported += 1;
                }
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES \
             ('audit_jsonl_migrated', '1'), \
             ('audit_bad_rows', ?1), \
             ('audit_migrated_unix_ms', ?2), \
             ('audit_backup_pending', '0')",
            rusqlite::params![bad_rows as i64, now_unix_ms],
        )?;
        tx.commit()?;

        let mut backup_failures = 0usize;
        if file_count > 0 {
            match fs::create_dir_all(backup_dir) {
                Ok(()) => {
                    for file in &files {
                        if move_legacy_audit_to_backup(file, backup_dir).is_err() {
                            // 移不走就留在原地：已经导入过，标记会阻止重复导入。
                            backup_failures += 1;
                        }
                    }
                }
                Err(_) => backup_failures = file_count,
            }
        }
        if backup_failures > 0 {
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('audit_backup_pending', '1')",
                [],
            )?;
        }

        Ok(AuditMigrationResult {
            imported,
            bad_rows,
            backup_failures,
            skipped_already_done: false,
            files: file_count,
        })
    }

    /// 读取旧版审计迁移状态；缺失的 meta 键按未迁移/0/无时间处理。
    pub fn audit_migration_state(&self) -> Result<AuditMigrationState, HistoryError> {
        let conn = self.lock();
        let migrated = meta_value(&conn, META_AUDIT_MIGRATED)?.as_deref() == Some("1");
        let bad_rows = meta_value(&conn, META_AUDIT_BAD_ROWS)?
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let backup_pending = meta_value(&conn, META_AUDIT_BACKUP_PENDING)?.as_deref() == Some("1");
        let migrated_unix_ms = meta_value(&conn, META_AUDIT_MIGRATED_UNIX_MS)?
            .and_then(|value| value.trim().parse::<i64>().ok());
        Ok(AuditMigrationState {
            migrated,
            bad_rows,
            backup_pending,
            migrated_unix_ms,
        })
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

    // ------------------------------------------------------------------
    // 事件链（schema v2）
    // ------------------------------------------------------------------

    /// 事务内 upsert 事件链及其节点/边；保留 incident id，节点 id 映射为自增行 id。
    pub fn upsert_incident(&self, incident: &IncidentDto) -> Result<(), HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO incidents(id, story, title, status, confidence, root_pid, root_start_unix_ms, \
             first_unix_ms, last_unix_ms, truncated, dismiss_reason, updated_unix_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
             ON CONFLICT(id) DO UPDATE SET story = excluded.story, title = excluded.title, \
             status = excluded.status, confidence = excluded.confidence, root_pid = excluded.root_pid, \
             root_start_unix_ms = excluded.root_start_unix_ms, first_unix_ms = excluded.first_unix_ms, \
             last_unix_ms = excluded.last_unix_ms, truncated = excluded.truncated, \
             dismiss_reason = excluded.dismiss_reason, updated_unix_ms = excluded.updated_unix_ms",
            rusqlite::params![
                incident.id,
                incident.story,
                incident.title,
                incident.status,
                incident.confidence,
                i64::from(incident.root_pid),
                incident.root_start_unix_ms,
                incident.first_unix_ms,
                incident.last_unix_ms,
                i64::from(incident.truncated),
                incident.dismiss_reason,
                now_unix_ms(),
            ],
        )?;
        tx.execute(
            "DELETE FROM incident_nodes WHERE incident_id = ?1",
            [incident.id],
        )?;
        tx.execute(
            "DELETE FROM incident_edges WHERE incident_id = ?1",
            [incident.id],
        )?;

        let mut node_ids: HashMap<i64, i64> = HashMap::new();
        {
            let mut stmt = tx.prepare(
                "INSERT INTO incident_nodes(incident_id, node_index, kind, observed_unix_ms, \
                 source_time_unix_ms, source, exe_path, pid, process_start_unix_ms, parent_pid, \
                 parent_start_unix_ms, attribution_exact, lolbin_rule, remote, remote_port, protocol, \
                 domain, signature_id, category, confidence, block_ref, verdict, uncertain) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
                 ?18, ?19, ?20, ?21, ?22, ?23)",
            )?;
            for (index, node) in incident.nodes.iter().enumerate() {
                stmt.execute(rusqlite::params![
                    incident.id,
                    index as i64,
                    node.kind,
                    node.observed_unix_ms,
                    node.source_time_unix_ms,
                    node.source,
                    node.exe_path,
                    i64::from(node.pid),
                    node.process_start_unix_ms,
                    i64::from(node.parent_pid),
                    node.parent_start_unix_ms,
                    i64::from(node.attribution_exact),
                    node.lolbin_rule,
                    node.remote,
                    i64::from(node.remote_port),
                    node.protocol,
                    node.domain,
                    node.signature_id,
                    node.category,
                    node.confidence,
                    node.block_ref,
                    node.verdict,
                    i64::from(node.uncertain),
                ])?;
                let row_id = tx.last_insert_rowid();
                node_ids.insert(node.id, row_id);
            }
        }

        {
            let mut stmt = tx.prepare(
                "INSERT INTO incident_edges(incident_id, from_node_id, to_node_id, relation, \
                 evidence_text, weight, uncertain, edge_time_unix_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for edge in &incident.edges {
                let from_node_id = node_ids
                    .get(&edge.from_node_id)
                    .copied()
                    .unwrap_or(edge.from_node_id);
                let to_node_id = node_ids
                    .get(&edge.to_node_id)
                    .copied()
                    .unwrap_or(edge.to_node_id);
                stmt.execute(rusqlite::params![
                    incident.id,
                    from_node_id,
                    to_node_id,
                    edge.relation,
                    edge.evidence_text,
                    edge.weight,
                    i64::from(edge.uncertain),
                    edge.edge_time_unix_ms,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// 读取单条事件链（含按 node_index/插入顺序排列的节点与边）。
    pub fn get_incident(&self, id: i64) -> Result<Option<IncidentDto>, HistoryError> {
        let conn = self.lock();
        let mut incident = conn
            .query_row(
                "SELECT id, story, title, status, confidence, root_pid, root_start_unix_ms, \
                 first_unix_ms, last_unix_ms, truncated, dismiss_reason \
                 FROM incidents WHERE id = ?1",
                [id],
                read_incident_row,
            )
            .optional()?;
        let Some(incident) = incident.as_mut() else {
            return Ok(None);
        };

        {
            let mut stmt = conn.prepare(
                "SELECT id, kind, observed_unix_ms, source_time_unix_ms, source, exe_path, pid, \
                 process_start_unix_ms, parent_pid, parent_start_unix_ms, attribution_exact, \
                 lolbin_rule, remote, remote_port, protocol, domain, signature_id, category, \
                 confidence, block_ref, verdict, uncertain \
                 FROM incident_nodes WHERE incident_id = ?1 ORDER BY node_index ASC, id ASC",
            )?;
            let rows = stmt.query_map([id], read_node_row)?;
            for row in rows {
                incident.nodes.push(row?);
            }
        }
        {
            let mut stmt = conn.prepare(
                "SELECT from_node_id, to_node_id, relation, evidence_text, weight, uncertain, \
                 edge_time_unix_ms FROM incident_edges WHERE incident_id = ?1 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([id], read_edge_row)?;
            for row in rows {
                incident.edges.push(row?);
            }
        }
        Ok(Some(incident.clone()))
    }

    /// 查询事件链摘要（nodes/edges 为空），按 last_unix_ms DESC、id DESC 排序。
    pub fn query_incidents(
        &self,
        status: Option<&str>,
        story: Option<&str>,
        min_confidence: Option<i32>,
        limit: usize,
    ) -> Result<Vec<IncidentDto>, HistoryError> {
        let limit = limit.clamp(1, 500) as i64;
        let mut clauses: Vec<&str> = Vec::new();
        let mut values: Vec<Value> = Vec::new();
        if let Some(status) = status
            .map(str::trim)
            .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("all"))
        {
            clauses.push("status = ?");
            values.push(Value::Text(status.to_string()));
        }
        if let Some(story) = story
            .map(str::trim)
            .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("all"))
        {
            clauses.push("story = ?");
            values.push(Value::Text(story.to_string()));
        }
        if let Some(min_confidence) = min_confidence {
            clauses.push("confidence >= ?");
            values.push(Value::Integer(i64::from(min_confidence)));
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        values.push(Value::Integer(limit));
        let sql = format!(
            "SELECT id, story, title, status, confidence, root_pid, root_start_unix_ms, \
             first_unix_ms, last_unix_ms, truncated, dismiss_reason FROM incidents{where_sql} \
             ORDER BY last_unix_ms DESC, id DESC LIMIT ?"
        );
        let conn = self.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(values.iter()), read_incident_row)?;
        let mut incidents = Vec::new();
        for row in rows {
            incidents.push(row?);
        }
        Ok(incidents)
    }

    /// 清空事件链表，返回删除的事件链条数。
    pub fn clear_incidents(&self) -> Result<usize, HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM incident_edges", [])?;
        tx.execute("DELETE FROM incident_nodes", [])?;
        let deleted = tx.execute("DELETE FROM incidents", [])?;
        tx.commit()?;
        Ok(deleted)
    }

    /// 删除超期（retention_days 天）及超出 max_rows 的最旧事件链，返回删除条数。
    pub fn prune_incidents(
        &self,
        retention_days: u32,
        max_rows: usize,
    ) -> Result<usize, HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let mut deleted = 0usize;

        if retention_days > 0 {
            let cutoff =
                now_unix_ms().saturating_sub(i64::from(retention_days).saturating_mul(86_400_000));
            tx.execute(
                "DELETE FROM incident_edges WHERE incident_id IN \
                 (SELECT id FROM incidents WHERE last_unix_ms < ?1)",
                [cutoff],
            )?;
            tx.execute(
                "DELETE FROM incident_nodes WHERE incident_id IN \
                 (SELECT id FROM incidents WHERE last_unix_ms < ?1)",
                [cutoff],
            )?;
            deleted += tx.execute("DELETE FROM incidents WHERE last_unix_ms < ?1", [cutoff])?;
        }

        if max_rows > 0 {
            let max_rows = max_rows as i64;
            tx.execute(
                "DELETE FROM incident_edges WHERE incident_id NOT IN \
                 (SELECT id FROM incidents ORDER BY last_unix_ms DESC, id DESC LIMIT ?1)",
                [max_rows],
            )?;
            tx.execute(
                "DELETE FROM incident_nodes WHERE incident_id NOT IN \
                 (SELECT id FROM incidents ORDER BY last_unix_ms DESC, id DESC LIMIT ?1)",
                [max_rows],
            )?;
            deleted += tx.execute(
                "DELETE FROM incidents WHERE id NOT IN \
                 (SELECT id FROM incidents ORDER BY last_unix_ms DESC, id DESC LIMIT ?1)",
                [max_rows],
            )?;
        }

        tx.commit()?;
        Ok(deleted)
    }

    pub fn incident_count(&self) -> Result<usize, HistoryError> {
        let conn = self.lock();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM incidents", [], |row| row.get(0))?;
        Ok(count.max(0) as usize)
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

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn read_incident_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<IncidentDto> {
    Ok(IncidentDto {
        id: row.get(0)?,
        story: row.get(1)?,
        title: row.get(2)?,
        status: row.get(3)?,
        confidence: row.get(4)?,
        root_pid: row.get::<_, i64>(5)? as u32,
        root_start_unix_ms: row.get(6)?,
        first_unix_ms: row.get(7)?,
        last_unix_ms: row.get(8)?,
        truncated: row.get::<_, i64>(9)? != 0,
        dismiss_reason: row.get(10)?,
        nodes: Vec::new(),
        edges: Vec::new(),
    })
}

fn read_node_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<IncidentNodeDto> {
    Ok(IncidentNodeDto {
        id: row.get(0)?,
        kind: row.get(1)?,
        observed_unix_ms: row.get(2)?,
        source_time_unix_ms: row.get(3)?,
        source: row.get(4)?,
        exe_path: row.get(5)?,
        pid: row.get::<_, i64>(6)? as u32,
        process_start_unix_ms: row.get(7)?,
        parent_pid: row.get::<_, i64>(8)? as u32,
        parent_start_unix_ms: row.get(9)?,
        attribution_exact: row.get::<_, i64>(10)? != 0,
        lolbin_rule: row.get(11)?,
        remote: row.get(12)?,
        remote_port: row.get::<_, i64>(13)? as u32,
        protocol: row.get(14)?,
        domain: row.get(15)?,
        signature_id: row.get(16)?,
        category: row.get(17)?,
        confidence: row.get(18)?,
        block_ref: row.get(19)?,
        verdict: row.get(20)?,
        uncertain: row.get::<_, i64>(21)? != 0,
    })
}

fn read_edge_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<IncidentEdgeDto> {
    Ok(IncidentEdgeDto {
        from_node_id: row.get(0)?,
        to_node_id: row.get(1)?,
        relation: row.get(2)?,
        evidence_text: row.get(3)?,
        weight: row.get(4)?,
        uncertain: row.get::<_, i64>(5)? != 0,
        edge_time_unix_ms: row.get(6)?,
    })
}

const SCHEMA_SQL: &str = "
        CREATE TABLE IF NOT EXISTS meta (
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
        );
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY,
            story TEXT NOT NULL,
            title TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active',
            confidence INTEGER NOT NULL DEFAULT 0,
            root_pid INTEGER NOT NULL DEFAULT 0,
            root_start_unix_ms INTEGER NOT NULL DEFAULT 0,
            first_unix_ms INTEGER NOT NULL DEFAULT 0,
            last_unix_ms INTEGER NOT NULL DEFAULT 0,
            truncated INTEGER NOT NULL DEFAULT 0,
            dismiss_reason TEXT,
            updated_unix_ms INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_incidents_last ON incidents(last_unix_ms DESC, id DESC);
        CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, last_unix_ms);
        CREATE INDEX IF NOT EXISTS idx_incidents_story ON incidents(story, last_unix_ms);
        CREATE TABLE IF NOT EXISTS incident_nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            node_index INTEGER NOT NULL,
            kind TEXT NOT NULL DEFAULT '',
            observed_unix_ms INTEGER NOT NULL DEFAULT 0,
            source_time_unix_ms INTEGER,
            source TEXT NOT NULL DEFAULT '',
            exe_path TEXT,
            pid INTEGER NOT NULL DEFAULT 0,
            process_start_unix_ms INTEGER NOT NULL DEFAULT 0,
            parent_pid INTEGER NOT NULL DEFAULT 0,
            parent_start_unix_ms INTEGER,
            attribution_exact INTEGER NOT NULL DEFAULT 0,
            lolbin_rule TEXT,
            remote TEXT,
            remote_port INTEGER NOT NULL DEFAULT 0,
            protocol TEXT,
            domain TEXT,
            signature_id TEXT,
            category TEXT,
            confidence INTEGER NOT NULL DEFAULT 0,
            block_ref TEXT,
            verdict TEXT NOT NULL DEFAULT 'none',
            uncertain INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_incident_nodes_incident
            ON incident_nodes(incident_id, node_index);
        CREATE TABLE IF NOT EXISTS incident_edges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            from_node_id INTEGER NOT NULL DEFAULT 0,
            to_node_id INTEGER NOT NULL DEFAULT 0,
            relation TEXT NOT NULL DEFAULT '',
            evidence_text TEXT NOT NULL DEFAULT '',
            weight INTEGER NOT NULL DEFAULT 0,
            uncertain INTEGER NOT NULL DEFAULT 0,
            edge_time_unix_ms INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_incident_edges_incident
            ON incident_edges(incident_id, id);
    ";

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

// ----------------------------------------------------------------------
// 旧版审计 JSONL 迁移辅助
// ----------------------------------------------------------------------

fn meta_value(conn: &Connection, key: &str) -> Result<Option<String>, HistoryError> {
    Ok(conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
            row.get::<_, String>(0)
        })
        .optional()?)
}

fn list_legacy_audit_files(audit_dir: &Path) -> Result<Vec<PathBuf>, HistoryError> {
    if !audit_dir.exists() {
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = fs::read_dir(audit_dir)?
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
    files.sort_by_key(|path| path.to_string_lossy().to_ascii_lowercase());
    Ok(files)
}

/// 解析一行旧版 C# `AuditEvent` JSON（短字段名），并兼容 Rust DTO 的 camelCase 字段。
/// 空行由调用方处理；返回 None 表示坏行。
fn parse_legacy_audit_line(line: &str) -> Option<AuditEventDto> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    parse_legacy_audit_object(object).ok()
}

fn parse_legacy_audit_object(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Result<AuditEventDto, ()> {
    let time_unix_ms = match object.get("timeUnixMs") {
        Some(value) if !value.is_null() => value.as_i64().ok_or(())?,
        _ => match object.get("t").ok_or(())? {
            serde_json::Value::String(text) => parse_iso8601_unix_ms(text).ok_or(())?,
            serde_json::Value::Number(number) => number.as_i64().ok_or(())?,
            _ => return Err(()),
        },
    };

    let kind = match object.get("k").or_else(|| object.get("kind")) {
        Some(value) => parse_audit_kind(value).ok_or(())?,
        None => {
            if object.contains_key("timeUnixMs") {
                return Err(());
            }
            // 旧版 C# 枚举默认值 0 = Connect。
            "connect".to_string()
        }
    };

    let remote_address = match object.get("a").or_else(|| object.get("remoteAddress")) {
        Some(serde_json::Value::String(text)) => text.trim().to_string(),
        _ => return Err(()),
    };
    if remote_address.is_empty() {
        return Err(());
    }

    let process_path = object
        .get("p")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            object
                .get("processPath")
                .and_then(serde_json::Value::as_str)
        })
        .unwrap_or_default()
        .to_string();

    let process_id = match field_u64(object, "pid", "processId")? {
        Some(value) => u32::try_from(value).map_err(|_| ())?,
        None => 0,
    };
    let remote_port = match field_u64(object, "pt", "remotePort")? {
        Some(value) => u16::try_from(value).map_err(|_| ())?,
        None => 0,
    };
    let protocol = match field_u64(object, "pr", "protocol")? {
        Some(value) => u8::try_from(value).map_err(|_| ())?,
        None => 0,
    };
    let filter_id = field_u64(object, "fid", "filterId")?.unwrap_or(0);

    let domain = match object.get("d").or_else(|| object.get("domain")) {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        _ => return Err(()),
    };
    let domain_is_guess = match object.get("dg").or_else(|| object.get("domainIsGuess")) {
        Some(serde_json::Value::Bool(value)) => *value,
        None | Some(serde_json::Value::Null) => domain.is_some(),
        _ => return Err(()),
    };

    Ok(AuditEventDto {
        time_unix_ms,
        kind,
        process_path,
        process_id,
        remote_address,
        remote_port,
        protocol,
        filter_id,
        domain,
        domain_is_guess,
    })
}

fn field_u64(
    object: &serde_json::Map<String, serde_json::Value>,
    legacy_key: &str,
    camel_key: &str,
) -> Result<Option<u64>, ()> {
    let value = match object.get(legacy_key) {
        Some(value) if !value.is_null() => Some(value),
        _ => object.get(camel_key).filter(|value| !value.is_null()),
    };
    match value {
        None => Ok(None),
        Some(serde_json::Value::Number(number)) => number.as_u64().map(Some).ok_or(()),
        Some(serde_json::Value::String(text)) => {
            text.trim().parse::<u64>().map(Some).map_err(|_| ())
        }
        Some(_) => Err(()),
    }
}

fn parse_audit_kind(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Number(number) => match number.as_u64()? {
            0 => Some("connect".to_string()),
            1 => Some("blocked".to_string()),
            _ => None,
        },
        serde_json::Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "connect" | "0" => Some("connect".to_string()),
            "blocked" | "1" => Some("blocked".to_string()),
            _ => None,
        },
        _ => None,
    }
}

/// 解析 ISO8601/RFC3339 时间到 Unix 毫秒；无时区字符串按 UTC 解释。
fn parse_iso8601_unix_ms(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Some(parsed.timestamp_millis());
    }
    for format in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"] {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(trimmed, format) {
            return Some(naive.and_utc().timestamp_millis());
        }
    }
    for format in ["%Y-%m-%d %H:%M:%S%.f%:z", "%Y-%m-%dT%H:%M:%S%.f%:z"] {
        if let Ok(parsed) = chrono::DateTime::parse_from_str(trimmed, format) {
            return Some(parsed.timestamp_millis());
        }
    }
    None
}

fn files_equal(left: &Path, right: &Path) -> std::io::Result<bool> {
    Ok(fs::read(left)? == fs::read(right)?)
}

fn copy_verify_remove(source: &Path, target: &Path) -> std::io::Result<()> {
    let bytes = fs::read(source)?;
    fs::write(target, &bytes)?;
    if fs::read(target)? != bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "备份文件校验不一致",
        ));
    }
    fs::remove_file(source)
}

fn move_legacy_audit_to_backup(source: &Path, backup_dir: &Path) -> std::io::Result<()> {
    let Some(file_name) = source.file_name() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "旧审计文件缺少文件名",
        ));
    };
    let mut target = backup_dir.join(file_name);
    if target.exists() {
        if files_equal(source, &target)? {
            // 已有同名同内容备份：直接删除源文件即可。
            fs::remove_file(source)?;
            return Ok(());
        }
        // 同名但内容不同：加序号另存，保留已有备份。
        let mut seq = 1u32;
        loop {
            let candidate =
                backup_dir.join(format!("{}.migrated-{seq}", file_name.to_string_lossy()));
            if !candidate.exists() {
                target = candidate;
                break;
            }
            seq += 1;
        }
    }
    match fs::rename(source, &target) {
        Ok(()) => Ok(()),
        Err(_) => {
            // 跨卷或重命名失败时退回复制+校验+删除源；失败则清理半成品并保留源文件。
            let outcome = copy_verify_remove(source, &target);
            if outcome.is_err() && target.exists() {
                let _ = fs::remove_file(&target);
            }
            outcome
        }
    }
}

fn connect_and_init(path: &Path) -> Result<Connection, HistoryError> {
    let mut conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(2))?;
    let _: String = conn.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
    init_schema(&mut conn)?;
    Ok(conn)
}

fn is_readonly_or_permission(err: &HistoryError) -> bool {
    if let HistoryError::Io(io) = err {
        if io.kind() == std::io::ErrorKind::PermissionDenied {
            return true;
        }
    }
    let message = err.to_string().to_ascii_lowercase();
    message.contains("readonly")
        || message.contains("read-only")
        || message.contains("permission denied")
        || message.contains("拒绝访问")
}

fn open_readonly_copy(path: &Path) -> Result<Connection, HistoryError> {
    let source = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut memory = Connection::open_in_memory()?;
    memory.busy_timeout(Duration::from_secs(2))?;
    {
        let backup = rusqlite::backup::Backup::new(&source, &mut memory)?;
        backup.run_to_completion(5, Duration::from_millis(5), None)?;
    }
    drop(source);
    init_schema(&mut memory)?;
    Ok(memory)
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, HistoryError> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table],
        |row| row.get(0),
    )?;
    Ok(exists > 0)
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, HistoryError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name.eq_ignore_ascii_case(column) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn legacy_table_names(conn: &Connection) -> Result<Vec<&'static str>, HistoryError> {
    let mut legacy = Vec::new();
    if table_exists(conn, "audit_events")?
        && !table_has_column(conn, "audit_events", "time_unix_ms")?
        && table_has_column(conn, "audit_events", "time_utc")?
    {
        legacy.push("audit_events");
    }
    if table_exists(conn, "dns_events")?
        && !table_has_column(conn, "dns_events", "time_unix_ms")?
        && table_has_column(conn, "dns_events", "time_utc")?
    {
        legacy.push("dns_events");
    }
    if table_exists(conn, "traffic_programs")?
        && !table_has_column(conn, "traffic_programs", "pids")?
        && table_has_column(conn, "traffic_programs", "pid")?
    {
        legacy.push("traffic_programs");
    }
    if table_exists(conn, "incidents")?
        && !table_has_column(conn, "incidents", "first_unix_ms")?
        && table_has_column(conn, "incidents", "first_utc")?
    {
        legacy.push("incidents");
    }
    if table_exists(conn, "incident_nodes")?
        && !table_has_column(conn, "incident_nodes", "observed_unix_ms")?
        && table_has_column(conn, "incident_nodes", "observed_utc")?
    {
        legacy.push("incident_nodes");
    }
    if table_exists(conn, "incident_edges")?
        && !table_has_column(conn, "incident_edges", "edge_time_unix_ms")?
        && table_has_column(conn, "incident_edges", "edge_time_utc")?
    {
        legacy.push("incident_edges");
    }
    Ok(legacy)
}

fn legacy_story(value: i64) -> String {
    match value {
        0 => "script_delivery".to_string(),
        1 => "lolbin_c2".to_string(),
        2 => "block_evasion".to_string(),
        other => other.to_string(),
    }
}

fn legacy_incident_status(value: i64) -> String {
    match value {
        0 => "active".to_string(),
        1 => "resolved".to_string(),
        2 => "dismissed".to_string(),
        other => other.to_string(),
    }
}

fn legacy_node_kind(value: i64) -> String {
    match value {
        0 => "process".to_string(),
        1 => "connection".to_string(),
        2 => "dns".to_string(),
        3 => "alert".to_string(),
        4 => "block".to_string(),
        5 => "verdict".to_string(),
        other => other.to_string(),
    }
}

fn legacy_verdict(value: i64) -> String {
    match value {
        1 => "allowed".to_string(),
        2 => "blocked".to_string(),
        3 => "false_positive".to_string(),
        _ => "none".to_string(),
    }
}

fn parse_optional_iso_ms(value: Option<String>) -> Option<i64> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .and_then(parse_iso8601_unix_ms)
}

fn non_negative_i64(value: i64) -> i64 {
    value.max(0)
}

fn legacy_table_name(table: &str) -> String {
    format!("__legacy_csharp_{table}")
}

/// 把旧 C# `winappguard.db` 迁移成 Rust schema v2（同事务重命名旧表、建新表、复制转换后删除旧表）。
fn migrate_legacy_csharp_schema(
    conn: &mut Connection,
    legacy_tables: &[&'static str],
) -> Result<(), HistoryError> {
    let tx = conn.transaction()?;
    for table in legacy_tables {
        let old_name = legacy_table_name(table);
        tx.execute_batch(&format!("DROP TABLE IF EXISTS {old_name};"))?;
        tx.execute_batch(&format!("ALTER TABLE {table} RENAME TO {old_name};"))?;
    }
    tx.execute_batch(SCHEMA_SQL)?;

    let mut bad_rows = 0usize;

    if legacy_tables.contains(&"audit_events") {
        let old = legacy_table_name("audit_events");
        let rows: Vec<(String, i64, String, String, String)> = {
            let mut stmt = tx.prepare(&format!(
                "SELECT coalesce(time_utc, ''), coalesce(kind, 0), \
                 coalesce(process_path, ''), coalesce(remote_address, ''), coalesce(payload, '') \
                 FROM {old} ORDER BY id ASC"
            ))?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?;
            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row?);
            }
            rows
        };
        let mut insert = tx.prepare(
            "INSERT INTO audit_events(time_unix_ms, kind, process_path, remote_address, payload) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for (time_utc, kind, process_path, remote_address, payload) in rows {
            let event = parse_legacy_audit_line(&payload).or_else(|| {
                if remote_address.trim().is_empty() {
                    return None;
                }
                Some(AuditEventDto {
                    time_unix_ms: parse_iso8601_unix_ms(&time_utc).unwrap_or(0),
                    kind: if kind == 1 {
                        "blocked".to_string()
                    } else {
                        "connect".to_string()
                    },
                    process_path: process_path.clone(),
                    process_id: 0,
                    remote_address: remote_address.clone(),
                    remote_port: 0,
                    protocol: 0,
                    filter_id: 0,
                    domain: None,
                    domain_is_guess: false,
                })
            });
            let Some(event) = event else {
                bad_rows += 1;
                continue;
            };
            let serialized = serde_json::to_string(&event)?;
            insert.execute(rusqlite::params![
                event.time_unix_ms,
                event.kind,
                event.process_path,
                event.remote_address,
                serialized,
            ])?;
        }
    }

    if legacy_tables.contains(&"dns_events") {
        let old = legacy_table_name("dns_events");
        let rows: Vec<(String, i64, String, String, String, String, i64)> = {
            let mut stmt = tx.prepare(&format!(
                "SELECT coalesce(time_utc, ''), coalesce(pid, 0), coalesce(process_path, ''), \
                 coalesce(process_name, ''), coalesce(query_name, ''), coalesce(status, ''), \
                 coalesce(event_id, 0) FROM {old} ORDER BY id ASC"
            ))?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })?;
            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row?);
            }
            rows
        };
        let mut insert = tx.prepare(
            "INSERT INTO dns_events(time_unix_ms, pid, process_path, process_name, query_name, \
             status, event_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for (time_utc, pid, process_path, process_name, query_name, status, event_id) in rows {
            let Some(time) = parse_iso8601_unix_ms(&time_utc) else {
                bad_rows += 1;
                continue;
            };
            insert.execute(rusqlite::params![
                time,
                non_negative_i64(pid),
                process_path,
                process_name,
                query_name,
                status,
                non_negative_i64(event_id),
            ])?;
        }
    }

    if legacy_tables.contains(&"traffic_programs") {
        let old = legacy_table_name("traffic_programs");
        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            String,
            String,
            Option<String>,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            Option<String>,
        )> = {
            let mut stmt = tx.prepare(&format!(
                "SELECT key, coalesce(name, ''), path, coalesce(is_path_known, 0), coalesce(pid, 0), \
                 coalesce(tcp_in, 0), coalesce(tcp_out, 0), coalesce(udp_in, 0), coalesce(udp_out, 0), \
                 coalesce(other_in, 0), coalesce(other_out, 0), coalesce(packets_in, 0), \
                 coalesce(packets_out, 0), last_seen_utc FROM {old} ORDER BY key ASC"
            ))?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, i64>(10)?,
                    row.get::<_, i64>(11)?,
                    row.get::<_, i64>(12)?,
                    row.get::<_, Option<String>>(13)?,
                ))
            })?;
            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row?);
            }
            rows
        };
        let mut insert = tx.prepare(
            "INSERT OR REPLACE INTO traffic_programs(key, path, name, is_path_known, pids, \
             bytes_in, bytes_out, tcp_bytes_in, tcp_bytes_out, udp_bytes_in, udp_bytes_out, \
             packets_in, packets_out, last_seen_unix_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?;
        for (
            key,
            name,
            path,
            is_path_known,
            pid,
            tcp_in,
            tcp_out,
            udp_in,
            udp_out,
            other_in,
            other_out,
            packets_in,
            packets_out,
            last_seen,
        ) in rows
        {
            let tcp_in = non_negative_i64(tcp_in);
            let tcp_out = non_negative_i64(tcp_out);
            let udp_in = non_negative_i64(udp_in);
            let udp_out = non_negative_i64(udp_out);
            let other_in = non_negative_i64(other_in);
            let other_out = non_negative_i64(other_out);
            let bytes_in = tcp_in.saturating_add(udp_in).saturating_add(other_in);
            let bytes_out = tcp_out.saturating_add(udp_out).saturating_add(other_out);
            let pids = if pid > 0 {
                serde_json::to_string(&vec![pid])?
            } else {
                "[]".to_string()
            };
            let last_seen_ms = parse_optional_iso_ms(last_seen).unwrap_or(0);
            insert.execute(rusqlite::params![
                key,
                path,
                name,
                i64::from(is_path_known != 0),
                pids,
                bytes_in,
                bytes_out,
                tcp_in,
                tcp_out,
                udp_in,
                udp_out,
                non_negative_i64(packets_in),
                non_negative_i64(packets_out),
                last_seen_ms,
            ])?;
        }
    }

    if legacy_tables.contains(&"incidents") {
        let old = legacy_table_name("incidents");
        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            i64,
            i64,
            i64,
            String,
            i64,
            i64,
            String,
            String,
            String,
            i64,
            Option<String>,
        )> = {
            let mut stmt = tx.prepare(&format!(
                "SELECT id, coalesce(story, 0), coalesce(status, 0), coalesce(title, ''), \
                 coalesce(confidence, 0), coalesce(root_pid, 0), coalesce(root_start_utc, ''), \
                 coalesce(first_utc, ''), coalesce(last_utc, ''), coalesce(truncated, 0), \
                 dismiss_reason FROM {old} ORDER BY id ASC"
            ))?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, Option<String>>(10)?,
                ))
            })?;
            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row?);
            }
            rows
        };
        let mut insert = tx.prepare(
            "INSERT INTO incidents(id, story, title, status, confidence, root_pid, \
             root_start_unix_ms, first_unix_ms, last_unix_ms, truncated, dismiss_reason, \
             updated_unix_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        for (
            id,
            story,
            status,
            title,
            confidence,
            root_pid,
            root_start,
            first,
            last,
            truncated,
            dismiss_reason,
        ) in rows
        {
            let root_start_ms = parse_iso8601_unix_ms(&root_start).unwrap_or(0);
            let first_ms = parse_iso8601_unix_ms(&first).unwrap_or(0);
            let last_ms = parse_iso8601_unix_ms(&last).unwrap_or(first_ms);
            insert.execute(rusqlite::params![
                id,
                legacy_story(story),
                title,
                legacy_incident_status(status),
                confidence,
                non_negative_i64(root_pid),
                root_start_ms,
                first_ms,
                last_ms,
                i64::from(truncated != 0),
                dismiss_reason,
                last_ms,
            ])?;
        }
    }

    let mut old_node_ids: HashMap<i64, i64> = HashMap::new();
    if legacy_tables.contains(&"incident_nodes") {
        let old = legacy_table_name("incident_nodes");
        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            i64,
            i64,
            i64,
            String,
            Option<String>,
            String,
            Option<String>,
            i64,
            Option<String>,
            i64,
            Option<String>,
            i64,
            Option<String>,
            Option<String>,
            i64,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            i64,
            Option<String>,
            i64,
            i64,
        )> = {
            let mut stmt = tx.prepare(&format!(
                "SELECT id, coalesce(incident_id, 0), coalesce(kind, 0), \
                 coalesce(observed_utc, ''), source_time_utc, coalesce(source, ''), exe_path, \
                 coalesce(pid, 0), process_start_utc, coalesce(parent_pid, 0), parent_start_utc, \
                 coalesce(attribution_exact, 0), lolbin_rule, remote, coalesce(remote_port, 0), \
                 protocol, domain, signature_id, category, coalesce(confidence, 0), block_ref, \
                 coalesce(verdict, 0), coalesce(uncertain, 0) \
                 FROM {old} ORDER BY incident_id ASC, id ASC"
            ))?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, Option<String>>(10)?,
                    row.get::<_, i64>(11)?,
                    row.get::<_, Option<String>>(12)?,
                    row.get::<_, Option<String>>(13)?,
                    row.get::<_, i64>(14)?,
                    row.get::<_, Option<String>>(15)?,
                    row.get::<_, Option<String>>(16)?,
                    row.get::<_, Option<String>>(17)?,
                    row.get::<_, Option<String>>(18)?,
                    row.get::<_, i64>(19)?,
                    row.get::<_, Option<String>>(20)?,
                    row.get::<_, i64>(21)?,
                    row.get::<_, i64>(22)?,
                ))
            })?;
            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row?);
            }
            rows
        };
        let mut insert = tx.prepare(
            "INSERT INTO incident_nodes(incident_id, node_index, kind, observed_unix_ms, \
             source_time_unix_ms, source, exe_path, pid, process_start_unix_ms, parent_pid, \
             parent_start_unix_ms, attribution_exact, lolbin_rule, remote, remote_port, protocol, \
             domain, signature_id, category, confidence, block_ref, verdict, uncertain) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
             ?18, ?19, ?20, ?21, ?22, ?23)",
        )?;
        let mut node_index: HashMap<i64, i64> = HashMap::new();
        for (
            old_id,
            incident_id,
            kind,
            observed_utc,
            source_time_utc,
            source,
            exe_path,
            pid,
            process_start_utc,
            parent_pid,
            parent_start_utc,
            attribution_exact,
            lolbin_rule,
            remote,
            remote_port,
            protocol,
            domain,
            signature_id,
            category,
            confidence,
            block_ref,
            verdict,
            uncertain,
        ) in rows
        {
            let index = node_index.entry(incident_id).or_insert(0);
            let current_index = *index;
            *index += 1;
            insert.execute(rusqlite::params![
                incident_id,
                current_index,
                legacy_node_kind(kind),
                parse_iso8601_unix_ms(&observed_utc).unwrap_or(0),
                parse_optional_iso_ms(source_time_utc),
                source,
                exe_path,
                non_negative_i64(pid),
                parse_optional_iso_ms(process_start_utc).unwrap_or(0),
                non_negative_i64(parent_pid),
                parse_optional_iso_ms(parent_start_utc),
                i64::from(attribution_exact != 0),
                lolbin_rule,
                remote,
                non_negative_i64(remote_port),
                protocol,
                domain,
                signature_id,
                category,
                confidence,
                block_ref,
                legacy_verdict(verdict),
                i64::from(uncertain != 0),
            ])?;
            let new_id = tx.last_insert_rowid();
            old_node_ids.insert(old_id, new_id);
        }
    }

    if legacy_tables.contains(&"incident_edges") {
        let old = legacy_table_name("incident_edges");
        #[allow(clippy::type_complexity)]
        let rows: Vec<(i64, i64, i64, String, String, i64, i64, String)> = {
            let mut stmt = tx.prepare(&format!(
                "SELECT coalesce(incident_id, 0), coalesce(from_node_id, 0), \
                 coalesce(to_node_id, 0), coalesce(relation, ''), coalesce(evidence_text, ''), \
                 coalesce(weight, 0), coalesce(uncertain, 0), coalesce(edge_time_utc, '') \
                 FROM {old} ORDER BY id ASC"
            ))?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })?;
            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row?);
            }
            rows
        };
        let mut insert = tx.prepare(
            "INSERT INTO incident_edges(incident_id, from_node_id, to_node_id, relation, \
             evidence_text, weight, uncertain, edge_time_unix_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for (
            incident_id,
            from_node_id,
            to_node_id,
            relation,
            evidence_text,
            weight,
            uncertain,
            edge_time,
        ) in rows
        {
            let from = old_node_ids.get(&from_node_id).copied().unwrap_or(0);
            let to = old_node_ids.get(&to_node_id).copied().unwrap_or(0);
            insert.execute(rusqlite::params![
                incident_id,
                from,
                to,
                relation,
                evidence_text,
                weight,
                i64::from(uncertain != 0),
                parse_iso8601_unix_ms(&edge_time).unwrap_or(0),
            ])?;
        }
    }

    for table in legacy_tables {
        let old = legacy_table_name(table);
        tx.execute_batch(&format!("DROP TABLE {old};"))?;
    }
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES \
         ('legacy_csharp_db_migrated', '1'), ('legacy_csharp_db_bad_rows', ?1)",
        rusqlite::params![bad_rows as i64],
    )?;
    tx.commit()?;
    Ok(())
}

fn init_schema(conn: &mut Connection) -> Result<(), HistoryError> {
    let user_version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if user_version > SCHEMA_VERSION {
        return Err(HistoryError::Sqlite(rusqlite::Error::InvalidQuery));
    }
    let legacy_tables = legacy_table_names(conn)?;
    if !legacy_tables.is_empty() {
        migrate_legacy_csharp_schema(conn, &legacy_tables)?;
    }
    conn.execute_batch(SCHEMA_SQL)?;
    let existing: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let existing_version = existing
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(0);
    if existing_version > SCHEMA_VERSION {
        return Err(HistoryError::Sqlite(rusqlite::Error::InvalidQuery));
    }
    // 幂等迁移：新库与旧 v1 库都补齐 v2 表并统一版本标记。
    conn.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?1)",
        rusqlite::params![SCHEMA_VERSION.to_string()],
    )?;
    if user_version != SCHEMA_VERSION {
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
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
mod legacy_migration_tests;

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
        let _ = fs::remove_dir_all(&dir);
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

    fn legacy_connect_line() -> &'static str {
        r#"{"t":"2026-01-02T03:04:05.678Z","k":0,"p":"C:\\Apps\\Browser.exe","pid":42,"a":"93.184.216.34","pt":443,"pr":6,"fid":0,"d":"example.com","dg":true}"#
    }

    #[test]
    fn parses_iso8601_timestamps_with_fraction_offset_and_no_zone() {
        // C# "O" 往返格式带 7 位小数秒
        assert_eq!(
            parse_iso8601_unix_ms("2026-01-02T03:04:05.1234567Z"),
            Some(1_767_323_045_123)
        );
        assert_eq!(
            parse_iso8601_unix_ms("2026-01-02T03:05:00+08:00"),
            Some(1_767_294_300_000)
        );
        assert_eq!(
            parse_iso8601_unix_ms("2026-01-02T03:04:05"),
            Some(1_767_323_045_000)
        );
        assert_eq!(parse_iso8601_unix_ms(""), None);
        assert_eq!(parse_iso8601_unix_ms("not-a-time"), None);
    }

    #[test]
    fn migrates_legacy_jsonl_rows_filters_bad_lines_backs_up_and_is_idempotent() {
        let dir = temp_dir("audit-migrate");
        let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
        let audit_dir = dir.join("audit");
        let backup_dir = audit_dir.join("backup");
        fs::create_dir_all(&audit_dir).unwrap();
        let file_one = format!(
            "{}\n\n\
             {{\"t\":\"2026-01-02T03:05:00+08:00\",\"k\":\"Blocked\",\"p\":\"C:\\\\Apps\\\\Bad.exe\",\"pid\":43,\"a\":\"203.0.113.9\",\"pt\":80,\"pr\":6,\"fid\":99}}\n\
             not json\n\
             {{\"t\":\"bad-time\",\"a\":\"1.2.3.4\"}}\n\
             {{\"t\":\"2026-01-02T03:04:05Z\",\"a\":\"\"}}\n\
             {{\"t\":\"2026-01-02T03:04:05Z\",\"k\":2,\"a\":\"1.2.3.4\"}}\n",
            legacy_connect_line()
        );
        fs::write(audit_dir.join("audit-001.jsonl"), file_one.as_bytes()).unwrap();
        let mut file_two = b"\xff\xfe\n".to_vec();
        file_two.extend_from_slice(
            br#"{"timeUnixMs":1767323045999,"kind":"blocked","processPath":"C:\\Apps\\New.exe","processId":9,"remoteAddress":"198.51.100.7","remotePort":8443,"protocol":17,"filterId":7,"domain":"evil.example","domainIsGuess":false}"#,
        );
        file_two.push(b'\n');
        fs::write(audit_dir.join("audit-002.jsonl"), &file_two).unwrap();
        // 非 audit-*.jsonl 文件不参与导入与备份
        fs::write(audit_dir.join("notes.jsonl"), b"garbage\n").unwrap();

        let now = 1_767_323_100_000i64;
        let result = db
            .migrate_audit_jsonl(&audit_dir, &backup_dir, now)
            .unwrap();
        assert_eq!(
            result,
            AuditMigrationResult {
                imported: 3,
                bad_rows: 5,
                backup_failures: 0,
                skipped_already_done: false,
                files: 2,
            }
        );

        let (events, total) = db.query_audit(&AuditQueryRequest::default()).unwrap();
        assert_eq!(total, 3);
        assert_eq!(events.len(), 3);

        let connect = events
            .iter()
            .find(|event| event.kind == "connect")
            .expect("connect 事件");
        assert_eq!(connect.time_unix_ms, 1_767_323_045_678);
        assert_eq!(connect.process_path, r"C:\Apps\Browser.exe");
        assert_eq!(connect.process_id, 42);
        assert_eq!(connect.remote_address, "93.184.216.34");
        assert_eq!(connect.remote_port, 443);
        assert_eq!(connect.protocol, 6);
        assert_eq!(connect.filter_id, 0);
        assert_eq!(connect.domain.as_deref(), Some("example.com"));
        assert!(connect.domain_is_guess);

        let legacy_blocked = events
            .iter()
            .find(|event| event.process_path == r"C:\Apps\Bad.exe")
            .expect("旧版 blocked 事件");
        assert_eq!(legacy_blocked.time_unix_ms, 1_767_294_300_000);
        assert_eq!(legacy_blocked.kind, "blocked");
        assert_eq!(legacy_blocked.process_id, 43);
        assert_eq!(legacy_blocked.remote_address, "203.0.113.9");
        assert_eq!(legacy_blocked.remote_port, 80);
        assert_eq!(legacy_blocked.protocol, 6);
        assert_eq!(legacy_blocked.filter_id, 99);
        assert_eq!(legacy_blocked.domain, None);
        assert!(!legacy_blocked.domain_is_guess);

        let camel_blocked = events
            .iter()
            .find(|event| event.process_path == r"C:\Apps\New.exe")
            .expect("camelCase blocked 事件");
        assert_eq!(camel_blocked.time_unix_ms, 1_767_323_045_999);
        assert_eq!(camel_blocked.kind, "blocked");
        assert_eq!(camel_blocked.process_id, 9);
        assert_eq!(camel_blocked.remote_address, "198.51.100.7");
        assert_eq!(camel_blocked.remote_port, 8443);
        assert_eq!(camel_blocked.protocol, 17);
        assert_eq!(camel_blocked.filter_id, 7);
        assert_eq!(camel_blocked.domain.as_deref(), Some("evil.example"));
        assert!(!camel_blocked.domain_is_guess);

        // 源文件已移动到备份目录；非匹配文件保留原处
        assert!(!audit_dir.join("audit-001.jsonl").exists());
        assert!(!audit_dir.join("audit-002.jsonl").exists());
        assert!(backup_dir.join("audit-001.jsonl").is_file());
        assert!(backup_dir.join("audit-002.jsonl").is_file());
        assert!(audit_dir.join("notes.jsonl").is_file());

        let state = db.audit_migration_state().unwrap();
        assert_eq!(
            state,
            AuditMigrationState {
                migrated: true,
                bad_rows: 5,
                backup_pending: false,
                migrated_unix_ms: Some(now),
            }
        );

        // 第二次调用直接跳过，不重复导入
        let second = db
            .migrate_audit_jsonl(&audit_dir, &backup_dir, now + 1_000)
            .unwrap();
        assert!(second.skipped_already_done);
        assert_eq!(second.imported, 0);
        assert_eq!(second.bad_rows, 0);
        assert_eq!(db.query_audit(&AuditQueryRequest::default()).unwrap().1, 3);
        assert_eq!(
            db.audit_migration_state().unwrap().migrated_unix_ms,
            Some(now)
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn migration_without_audit_dir_marks_migrated_and_state_defaults() {
        let dir = temp_dir("audit-migrate-empty");
        let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
        assert_eq!(
            db.audit_migration_state().unwrap(),
            AuditMigrationState::default()
        );

        let audit_dir = dir.join("missing-audit");
        let backup_dir = dir.join("missing-backup");
        let result = db
            .migrate_audit_jsonl(&audit_dir, &backup_dir, 1234)
            .unwrap();
        assert_eq!(
            result,
            AuditMigrationResult {
                imported: 0,
                bad_rows: 0,
                backup_failures: 0,
                skipped_already_done: false,
                files: 0,
            }
        );
        assert!(!backup_dir.exists(), "无旧文件时不应创建备份目录");
        let state = db.audit_migration_state().unwrap();
        assert!(state.migrated);
        assert_eq!(state.bad_rows, 0);
        assert!(!state.backup_pending);
        assert_eq!(state.migrated_unix_ms, Some(1234));

        let second = db
            .migrate_audit_jsonl(&audit_dir, &backup_dir, 5678)
            .unwrap();
        assert!(second.skipped_already_done);
        assert_eq!(
            db.audit_migration_state().unwrap().migrated_unix_ms,
            Some(1234)
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn backup_failure_keeps_source_and_marks_backup_pending() {
        let dir = temp_dir("audit-migrate-backup-fail");
        let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
        let audit_dir = dir.join("audit");
        fs::create_dir_all(&audit_dir).unwrap();
        let source = audit_dir.join("audit-001.jsonl");
        fs::write(&source, format!("{}\n", legacy_connect_line())).unwrap();
        // 备份路径是普通文件而非目录，create_dir_all 必然失败
        let backup_path = dir.join("backup-blocked");
        fs::write(&backup_path, b"not a directory").unwrap();

        let result = db
            .migrate_audit_jsonl(&audit_dir, &backup_path, 10_000)
            .unwrap();
        assert_eq!(result.imported, 1);
        assert_eq!(result.bad_rows, 0);
        assert_eq!(result.backup_failures, 1);
        assert_eq!(result.files, 1);
        assert!(!result.skipped_already_done);
        assert!(source.is_file(), "备份失败时必须保留源文件");
        assert_eq!(db.query_audit(&AuditQueryRequest::default()).unwrap().1, 1);

        let state = db.audit_migration_state().unwrap();
        assert!(state.migrated);
        assert!(state.backup_pending);
        assert_eq!(state.bad_rows, 0);

        // 再次调用不重复导入，遗留状态保持
        let second = db
            .migrate_audit_jsonl(&audit_dir, &backup_path, 20_000)
            .unwrap();
        assert!(second.skipped_already_done);
        assert_eq!(db.query_audit(&AuditQueryRequest::default()).unwrap().1, 1);
        assert!(db.audit_migration_state().unwrap().backup_pending);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn backup_handles_same_content_and_conflicting_names() {
        let dir = temp_dir("audit-migrate-backup-conflict");
        let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
        let audit_dir = dir.join("audit");
        let backup_dir = audit_dir.join("backup");
        fs::create_dir_all(&backup_dir).unwrap();
        let first = format!("{}\n", legacy_connect_line());
        let second = r#"{"t":"2026-01-02T03:05:00Z","k":1,"p":"C:\\Apps\\Other.exe","a":"203.0.113.10","pt":80,"pr":6,"fid":5}"#;
        fs::write(audit_dir.join("audit-001.jsonl"), first.as_bytes()).unwrap();
        fs::write(audit_dir.join("audit-002.jsonl"), second.as_bytes()).unwrap();
        // 同名同内容：应直接移除源文件；同名不同内容：应加序号另存
        fs::write(backup_dir.join("audit-001.jsonl"), first.as_bytes()).unwrap();
        fs::write(backup_dir.join("audit-002.jsonl"), b"existing backup\n").unwrap();

        let result = db.migrate_audit_jsonl(&audit_dir, &backup_dir, 42).unwrap();
        assert_eq!(result.imported, 2);
        assert_eq!(result.bad_rows, 0);
        assert_eq!(result.backup_failures, 0);
        assert_eq!(result.files, 2);
        assert!(!audit_dir.join("audit-001.jsonl").exists());
        assert!(!audit_dir.join("audit-002.jsonl").exists());
        assert_eq!(
            fs::read(backup_dir.join("audit-001.jsonl")).unwrap(),
            first.as_bytes()
        );
        assert_eq!(
            fs::read(backup_dir.join("audit-002.jsonl")).unwrap(),
            b"existing backup\n"
        );
        assert_eq!(
            fs::read(backup_dir.join("audit-002.jsonl.migrated-1")).unwrap(),
            second.as_bytes()
        );
        assert!(!db.audit_migration_state().unwrap().backup_pending);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn migration_rolls_back_transaction_on_sql_error_and_retries() {
        let dir = temp_dir("audit-migrate-rollback");
        let db_path = dir.join("db.sqlite");
        let db = HistoryDb::open(&db_path).unwrap();
        let audit_dir = dir.join("audit");
        let backup_dir = dir.join("backup");
        fs::create_dir_all(&audit_dir).unwrap();
        let source = audit_dir.join("audit-001.jsonl");
        fs::write(&source, format!("{}\n", legacy_connect_line())).unwrap();

        {
            let external = Connection::open(&db_path).unwrap();
            external
                .execute_batch(
                    "CREATE TRIGGER fail_audit_insert BEFORE INSERT ON audit_events \
                     BEGIN SELECT RAISE(ABORT, 'boom'); END;",
                )
                .unwrap();
        }
        let failed = db.migrate_audit_jsonl(&audit_dir, &backup_dir, 7);
        assert!(failed.is_err(), "插入失败应返回错误并回滚");
        assert_eq!(db.query_audit(&AuditQueryRequest::default()).unwrap().1, 0);
        assert!(!db.audit_migration_state().unwrap().migrated);
        assert!(source.is_file(), "事务回滚后不得移动源文件");
        assert!(!backup_dir.join("audit-001.jsonl").exists());

        {
            let external = Connection::open(&db_path).unwrap();
            external
                .execute_batch("DROP TRIGGER fail_audit_insert;")
                .unwrap();
        }
        let retried = db.migrate_audit_jsonl(&audit_dir, &backup_dir, 8).unwrap();
        assert_eq!(retried.imported, 1);
        assert_eq!(db.query_audit(&AuditQueryRequest::default()).unwrap().1, 1);
        let state = db.audit_migration_state().unwrap();
        assert!(state.migrated);
        assert_eq!(state.migrated_unix_ms, Some(8));
        assert!(backup_dir.join("audit-001.jsonl").is_file());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn migration_is_compatible_with_existing_schema_v1_database() {
        let dir = temp_dir("audit-migrate-v1");
        let db_path = dir.join("db.sqlite");
        {
            let raw = Connection::open(&db_path).unwrap();
            raw.execute_batch(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); \
                 CREATE TABLE audit_events ( \
                   id INTEGER PRIMARY KEY AUTOINCREMENT, \
                   time_unix_ms INTEGER NOT NULL, \
                   kind TEXT NOT NULL, \
                   process_path TEXT NOT NULL DEFAULT '', \
                   remote_address TEXT NOT NULL DEFAULT '', \
                   payload TEXT NOT NULL); \
                 PRAGMA user_version = 1;",
            )
            .unwrap();
            let existing = audit(1000, "connect", "old.exe", "1.1.1.1", None);
            raw.execute(
                "INSERT INTO audit_events(time_unix_ms, kind, process_path, remote_address, payload) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    existing.time_unix_ms,
                    existing.kind,
                    existing.process_path,
                    existing.remote_address,
                    serde_json::to_string(&existing).unwrap(),
                ],
            )
            .unwrap();
        }
        let db = HistoryDb::open(&db_path).unwrap();
        assert_eq!(db.schema_version().unwrap(), Some(SCHEMA_VERSION));
        let audit_dir = dir.join("audit");
        fs::create_dir_all(&audit_dir).unwrap();
        fs::write(
            audit_dir.join("audit-001.jsonl"),
            format!("{}\n", legacy_connect_line()),
        )
        .unwrap();
        let result = db
            .migrate_audit_jsonl(&audit_dir, &dir.join("backup"), 99)
            .unwrap();
        assert_eq!(result.imported, 1);
        let (events, total) = db.query_audit(&AuditQueryRequest::default()).unwrap();
        assert_eq!(total, 2);
        assert_eq!(events.len(), 2);
        assert!(db.audit_migration_state().unwrap().migrated);
        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod schema_v2_tests;
