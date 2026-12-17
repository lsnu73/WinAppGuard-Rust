use super::*;
use contracts::{AuditQueryRequest, DnsQueryRequest};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "wag-history-legacy-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn create_legacy_csharp_database(path: &PathBuf) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        r#"
        PRAGMA user_version = 2;
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE audit_events(
            id INTEGER PRIMARY KEY,
            time_utc TEXT NOT NULL,
            kind INTEGER NOT NULL,
            process_path TEXT NOT NULL DEFAULT '',
            remote_address TEXT NOT NULL DEFAULT '',
            payload TEXT NOT NULL);
        CREATE INDEX ix_audit_time ON audit_events(time_utc);
        CREATE TABLE dns_events(
            id INTEGER PRIMARY KEY,
            time_utc TEXT NOT NULL,
            pid INTEGER NOT NULL,
            process_path TEXT,
            process_name TEXT NOT NULL,
            query_name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT '',
            event_id INTEGER NOT NULL);
        CREATE INDEX ix_dns_time ON dns_events(time_utc);
        CREATE INDEX ix_dns_name ON dns_events(query_name);
        CREATE TABLE traffic_programs(
            key TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            path TEXT,
            is_path_known INTEGER NOT NULL,
            pid INTEGER NOT NULL,
            tcp_in INTEGER NOT NULL, tcp_out INTEGER NOT NULL,
            udp_in INTEGER NOT NULL, udp_out INTEGER NOT NULL,
            other_in INTEGER NOT NULL, other_out INTEGER NOT NULL,
            packets_in INTEGER NOT NULL, packets_out INTEGER NOT NULL,
            last_seen_utc TEXT);
        CREATE TABLE traffic_meta(
            id INTEGER PRIMARY KEY CHECK (id = 1),
            started_utc TEXT NOT NULL,
            saved_utc TEXT NOT NULL);
        CREATE TABLE incidents(
            id INTEGER PRIMARY KEY,
            version INTEGER NOT NULL,
            story INTEGER NOT NULL,
            title TEXT NOT NULL,
            status INTEGER NOT NULL,
            confidence INTEGER NOT NULL,
            root_pid INTEGER NOT NULL,
            root_start_utc TEXT NOT NULL,
            first_utc TEXT NOT NULL,
            last_utc TEXT NOT NULL,
            truncated INTEGER NOT NULL DEFAULT 0,
            dismiss_reason TEXT);
        CREATE INDEX ix_incidents_time ON incidents(last_utc);
        CREATE INDEX ix_incidents_status ON incidents(status, last_utc);
        CREATE TABLE incident_nodes(
            id INTEGER PRIMARY KEY,
            incident_id INTEGER NOT NULL,
            kind INTEGER NOT NULL,
            observed_utc TEXT NOT NULL,
            source_time_utc TEXT,
            source TEXT NOT NULL,
            exe_path TEXT,
            pid INTEGER NOT NULL DEFAULT 0,
            process_start_utc TEXT,
            parent_pid INTEGER NOT NULL DEFAULT 0,
            parent_start_utc TEXT,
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
            verdict INTEGER NOT NULL DEFAULT 0,
            uncertain INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX ix_incident_nodes_incident ON incident_nodes(incident_id);
        CREATE TABLE incident_edges(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            from_node_id INTEGER NOT NULL,
            to_node_id INTEGER NOT NULL,
            relation TEXT NOT NULL,
            evidence_text TEXT NOT NULL,
            weight INTEGER NOT NULL,
            uncertain INTEGER NOT NULL,
            edge_time_utc TEXT NOT NULL);
        CREATE INDEX ix_incident_edges_incident ON incident_edges(incident_id);
        "#,
    )
    .unwrap();
    conn.execute(
        "INSERT INTO audit_events(time_utc, kind, process_path, remote_address, payload) \
         VALUES (?1, 0, 'C:\\Apps\\Demo.exe', '1.1.1.1', ?2)",
        rusqlite::params![
            "2026-12-16T01:15:22.5309293Z",
            r#"{"t":"2026-12-16T01:15:22.5309293Z","k":0,"p":"C:\\Apps\\Demo.exe","pid":42,"a":"1.1.1.1","pt":443,"pr":6,"fid":0,"d":"example.com","dg":true}"#
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO audit_events(time_utc, kind, process_path, remote_address, payload) \
         VALUES (?1, 1, 'C:\\Apps\\Bad.exe', '2.2.2.2', ?2)",
        rusqlite::params![
            "2026-12-16T01:16:22.0000000Z",
            r#"{"t":"2026-12-16T01:16:22Z","k":1,"p":"C:\\Apps\\Bad.exe","pid":7,"a":"2.2.2.2","pt":80,"pr":6,"fid":9,"d":null,"dg":false}"#
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO dns_events(time_utc, pid, process_path, process_name, query_name, status, event_id) \
         VALUES ('2026-12-16T08:13:41.8067495Z', 42, 'C:\\Apps\\Demo.exe', 'Demo.exe', 'example.com', 'OK', 3006)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO traffic_programs(key, name, path, is_path_known, pid, tcp_in, tcp_out, \
         udp_in, udp_out, other_in, other_out, packets_in, packets_out, last_seen_utc) \
         VALUES ('k1', 'Demo.exe', 'C:\\Apps\\Demo.exe', 1, 42, 100, 200, 20, 30, 5, 7, 11, 12, \
         '2026-12-16T08:00:00Z')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO incidents(id, version, story, title, status, confidence, root_pid, \
         root_start_utc, first_utc, last_utc, truncated, dismiss_reason) \
         VALUES (1, 1, 0, 'Story title', 0, 80, 42, '2026-12-16T01:00:00Z', \
         '2026-12-16T01:00:01Z', '2026-12-16T01:00:05Z', 0, NULL)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO incident_nodes(id, incident_id, kind, observed_utc, source_time_utc, source, \
         exe_path, pid, process_start_utc, parent_pid, parent_start_utc, attribution_exact, \
         lolbin_rule, remote, remote_port, protocol, domain, signature_id, category, confidence, \
         block_ref, verdict, uncertain) VALUES (10, 1, 1, '2026-12-16T01:00:02Z', NULL, 'flow', \
         'C:\\Apps\\Demo.exe', 42, '2026-12-16T00:59:00Z', 1, NULL, 1, NULL, '1.1.1.1', 443, \
         'TCP', NULL, NULL, NULL, 90, NULL, 1, 0)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO incident_nodes(id, incident_id, kind, observed_utc, source, pid, verdict) \
         VALUES (11, 1, 5, '2026-12-16T01:00:04Z', 'verdict', 42, 0)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO incident_edges(incident_id, from_node_id, to_node_id, relation, \
         evidence_text, weight, uncertain, edge_time_utc) \
         VALUES (1, 10, 11, 'verdict', 'ok', 5, 0, '2026-12-16T01:00:04Z')",
        [],
    )
    .unwrap();
}

#[test]
fn opens_and_migrates_legacy_csharp_database_preserving_rows() {
    let dir = temp_dir("legacy-csharp");
    let path = dir.join("winappguard.db");
    create_legacy_csharp_database(&path);

    let db = HistoryDb::open(&path).unwrap();
    assert_eq!(db.schema_version().unwrap(), Some(2));
    {
        let conn = db.lock();
        let migrated: String = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'legacy_csharp_db_migrated'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(migrated, "1");
        let legacy_tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE '__legacy_csharp_%'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy_tables, 0);
    }

    let (audit, total) = db.query_audit(&AuditQueryRequest::default()).unwrap();
    assert_eq!(total, 2);
    let connect = audit.iter().find(|event| event.kind == "connect").unwrap();
    assert_eq!(connect.process_id, 42);
    assert_eq!(connect.remote_port, 443);
    assert_eq!(connect.domain.as_deref(), Some("example.com"));
    let blocked = audit.iter().find(|event| event.kind == "blocked").unwrap();
    assert_eq!(blocked.remote_address, "2.2.2.2");
    assert_eq!(blocked.filter_id, 9);

    let (dns, dns_total) = db.query_dns(&DnsQueryRequest::default()).unwrap();
    assert_eq!(dns_total, 1);
    assert_eq!(dns[0].query_name, "example.com");
    assert_eq!(dns[0].process_name, "Demo.exe");

    let programs = db.load_traffic_programs().unwrap();
    assert_eq!(programs.len(), 1);
    assert_eq!(programs[0].key, "k1");
    assert_eq!(programs[0].pids, vec![42]);
    assert_eq!(programs[0].bytes_in, 125);
    assert_eq!(programs[0].bytes_out, 237);
    assert_eq!(programs[0].tcp_bytes_in, 100);
    assert_eq!(programs[0].udp_bytes_out, 30);
    assert!(programs[0].last_seen_unix_ms > 0);

    let incident = db.get_incident(1).unwrap().expect("incident migrated");
    assert_eq!(incident.story, "script_delivery");
    assert_eq!(incident.status, "active");
    assert_eq!(incident.root_pid, 42);
    assert_eq!(incident.nodes.len(), 2);
    assert_eq!(incident.nodes[0].kind, "connection");
    assert_eq!(incident.nodes[0].pid, 42);
    assert_eq!(incident.nodes[0].verdict, "allowed");
    assert_eq!(incident.nodes[1].kind, "verdict");
    assert_eq!(incident.edges.len(), 1);
    assert_eq!(incident.edges[0].from_node_id, incident.nodes[0].id);
    assert_eq!(incident.edges[0].to_node_id, incident.nodes[1].id);

    drop(db);
    let reopened = HistoryDb::open(&path).unwrap();
    let (_, total_again) = reopened.query_audit(&AuditQueryRequest::default()).unwrap();
    assert_eq!(total_again, 2);
    assert_eq!(reopened.load_traffic_programs().unwrap().len(), 1);
    assert_eq!(reopened.incident_count().unwrap(), 1);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn readonly_legacy_database_falls_back_to_migrated_memory_copy() {
    let dir = temp_dir("legacy-readonly");
    let path = dir.join("winappguard.db");
    create_legacy_csharp_database(&path);
    let conn = open_readonly_copy(&path).unwrap();
    let audit_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM audit_events", [], |row| row.get(0))
        .unwrap();
    assert_eq!(audit_count, 2);
    let dns_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM dns_events", [], |row| row.get(0))
        .unwrap();
    assert_eq!(dns_count, 1);
    let traffic_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM traffic_programs", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(traffic_count, 1);
    let incident_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM incidents", [], |row| row.get(0))
        .unwrap();
    assert_eq!(incident_count, 1);
    let _ = fs::remove_dir_all(dir);
}
