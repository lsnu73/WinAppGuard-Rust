use super::*;

impl HistoryDb {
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

    pub(crate) fn audit_where(request: &AuditQueryRequest) -> (String, Vec<Value>) {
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
        (where_sql, values)
    }

    pub fn query_audit(
        &self,
        request: &AuditQueryRequest,
    ) -> Result<(Vec<AuditEventDto>, usize), HistoryError> {
        let page = request.page.unwrap_or(1).max(1) as usize;
        let size = request.size.unwrap_or(100).clamp(1, 500) as usize;
        let (where_sql, values) = Self::audit_where(request);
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

    pub fn count_audit_kinds(
        &self,
        request: &AuditQueryRequest,
    ) -> Result<(usize, usize), HistoryError> {
        let (where_sql, values) = Self::audit_where(request);
        let conn = self.lock();
        let sql = format!("SELECT kind, COUNT(*) FROM audit_events{where_sql} GROUP BY kind");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(values.iter()), |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut connect = 0usize;
        let mut blocked = 0usize;
        for row in rows {
            let (kind, count) = row?;
            let count = count.max(0) as usize;
            if kind.eq_ignore_ascii_case("connect") {
                connect = count;
            } else if kind.eq_ignore_ascii_case("blocked") {
                blocked = count;
            }
        }
        Ok((connect, blocked))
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
}

pub(crate) fn meta_value(conn: &Connection, key: &str) -> Result<Option<String>, HistoryError> {
    Ok(conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
            row.get::<_, String>(0)
        })
        .optional()?)
}

pub(crate) fn list_legacy_audit_files(audit_dir: &Path) -> Result<Vec<PathBuf>, HistoryError> {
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

pub(crate) fn parse_legacy_audit_line(line: &str) -> Option<AuditEventDto> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    parse_legacy_audit_object(object).ok()
}

pub(crate) fn parse_legacy_audit_object(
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

pub(crate) fn field_u64(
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

pub(crate) fn parse_audit_kind(value: &serde_json::Value) -> Option<String> {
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

pub(crate) fn files_equal(left: &Path, right: &Path) -> std::io::Result<bool> {
    Ok(fs::read(left)? == fs::read(right)?)
}

pub(crate) fn copy_verify_remove(source: &Path, target: &Path) -> std::io::Result<()> {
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

pub(crate) fn move_legacy_audit_to_backup(source: &Path, backup_dir: &Path) -> std::io::Result<()> {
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
