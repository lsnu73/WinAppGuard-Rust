use super::*;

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

pub(crate) fn parse_iso8601_unix_ms(value: &str) -> Option<i64> {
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

pub(crate) fn connect_and_init(path: &Path) -> Result<Connection, HistoryError> {
    let mut conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(2))?;
    let _: String = conn.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
    init_schema(&mut conn)?;
    Ok(conn)
}

pub(crate) fn is_readonly_or_permission(err: &HistoryError) -> bool {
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

pub(crate) fn open_readonly_copy(path: &Path) -> Result<Connection, HistoryError> {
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

pub(crate) fn table_exists(conn: &Connection, table: &str) -> Result<bool, HistoryError> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table],
        |row| row.get(0),
    )?;
    Ok(exists > 0)
}

pub(crate) fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, HistoryError> {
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

pub(crate) fn legacy_table_names(conn: &Connection) -> Result<Vec<&'static str>, HistoryError> {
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

pub(crate) fn legacy_story(value: i64) -> String {
    match value {
        0 => "script_delivery".to_string(),
        1 => "lolbin_c2".to_string(),
        2 => "block_evasion".to_string(),
        other => other.to_string(),
    }
}

pub(crate) fn legacy_incident_status(value: i64) -> String {
    match value {
        0 => "active".to_string(),
        1 => "resolved".to_string(),
        2 => "dismissed".to_string(),
        other => other.to_string(),
    }
}

pub(crate) fn legacy_node_kind(value: i64) -> String {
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

pub(crate) fn legacy_verdict(value: i64) -> String {
    match value {
        1 => "allowed".to_string(),
        2 => "blocked".to_string(),
        3 => "false_positive".to_string(),
        _ => "none".to_string(),
    }
}

pub(crate) fn parse_optional_iso_ms(value: Option<String>) -> Option<i64> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .and_then(parse_iso8601_unix_ms)
}

pub(crate) fn non_negative_i64(value: i64) -> i64 {
    value.max(0)
}

pub(crate) fn legacy_table_name(table: &str) -> String {
    format!("__legacy_csharp_{table}")
}

pub(crate) fn migrate_legacy_csharp_schema(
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

pub(crate) fn init_schema(conn: &mut Connection) -> Result<(), HistoryError> {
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

pub(crate) fn is_corruption(err: &HistoryError) -> bool {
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

pub(crate) fn backup_corrupt(path: &Path) -> Result<PathBuf, HistoryError> {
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
