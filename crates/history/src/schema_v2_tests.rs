use super::*;
use contracts::{
    AuditEventDto, AuditQueryRequest, DnsQueryRequest, IncidentDto, IncidentEdgeDto,
    IncidentNodeDto,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "wag-history-v2-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn node(id: i64, kind: &str, pid: u32) -> IncidentNodeDto {
    IncidentNodeDto {
        id,
        kind: kind.to_string(),
        observed_unix_ms: 1_700_000_000_000 + id,
        source_time_unix_ms: Some(1_700_000_000_000 + id - 5),
        source: "test".to_string(),
        exe_path: Some(r"C:\Apps\sample.exe".to_string()),
        pid,
        process_start_unix_ms: 1_699_000_000_000,
        parent_pid: 10,
        parent_start_unix_ms: Some(1_698_000_000_000),
        attribution_exact: true,
        lolbin_rule: Some("lolbin:powershell".to_string()),
        remote: Some("203.0.113.5".to_string()),
        remote_port: 443,
        protocol: Some("TCP".to_string()),
        domain: Some("evil.example".to_string()),
        signature_id: Some("IDS-1".to_string()),
        category: Some("malware".to_string()),
        confidence: 80,
        block_ref: Some("block-1".to_string()),
        verdict: "none".to_string(),
        uncertain: false,
    }
}

fn edge(from: i64, to: i64, relation: &str) -> IncidentEdgeDto {
    IncidentEdgeDto {
        from_node_id: from,
        to_node_id: to,
        relation: relation.to_string(),
        evidence_text: "evidence".to_string(),
        weight: 20,
        uncertain: true,
        edge_time_unix_ms: 1_700_000_000_500,
    }
}

fn incident(id: i64, story: &str, status: &str, confidence: i32, last_ms: i64) -> IncidentDto {
    let mut incident = IncidentDto {
        id,
        story: story.to_string(),
        title: format!("事件链 {id}"),
        status: status.to_string(),
        confidence,
        root_pid: 42,
        root_start_unix_ms: 1_699_000_000_000,
        first_unix_ms: last_ms - 1_000,
        last_unix_ms: last_ms,
        truncated: false,
        dismiss_reason: None,
        nodes: vec![node(11, "process", 42), node(12, "connection", 0)],
        edges: vec![edge(11, 12, "connected")],
    };
    incident.nodes[1].remote = Some("198.51.100.1".to_string());
    incident
}

fn assert_roundtrip(saved: &IncidentDto, loaded: &IncidentDto) {
    assert_eq!(loaded.id, saved.id);
    assert_eq!(loaded.story, saved.story);
    assert_eq!(loaded.title, saved.title);
    assert_eq!(loaded.status, saved.status);
    assert_eq!(loaded.confidence, saved.confidence);
    assert_eq!(loaded.root_pid, saved.root_pid);
    assert_eq!(loaded.root_start_unix_ms, saved.root_start_unix_ms);
    assert_eq!(loaded.first_unix_ms, saved.first_unix_ms);
    assert_eq!(loaded.last_unix_ms, saved.last_unix_ms);
    assert_eq!(loaded.truncated, saved.truncated);
    assert_eq!(loaded.dismiss_reason, saved.dismiss_reason);
    assert_eq!(loaded.nodes.len(), saved.nodes.len());
    let mut id_map = HashMap::new();
    for (old, new) in saved.nodes.iter().zip(loaded.nodes.iter()) {
        assert!(new.id > 0);
        let mut expected = old.clone();
        expected.id = new.id;
        assert_eq!(new, &expected);
        id_map.insert(old.id, new.id);
    }
    assert_eq!(loaded.edges.len(), saved.edges.len());
    for (old, new) in saved.edges.iter().zip(loaded.edges.iter()) {
        let mut expected = old.clone();
        expected.from_node_id = *id_map.get(&old.from_node_id).unwrap_or(&old.from_node_id);
        expected.to_node_id = *id_map.get(&old.to_node_id).unwrap_or(&old.to_node_id);
        assert_eq!(new, &expected);
    }
}

#[test]
fn schema_version_is_two_and_roundtrips_nodes_edges() {
    let dir = temp_dir("roundtrip");
    let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
    assert_eq!(SCHEMA_VERSION, 2);
    assert_eq!(db.schema_version().unwrap(), Some(2));
    assert_eq!(db.incident_count().unwrap(), 0);
    assert!(db.get_incident(99).unwrap().is_none());

    let saved = incident(7, "script_delivery", "active", 85, 1_700_000_010_000);
    db.upsert_incident(&saved).unwrap();
    assert_eq!(db.incident_count().unwrap(), 1);
    let loaded = db.get_incident(7).unwrap().unwrap();
    assert_roundtrip(&saved, &loaded);

    // 同 id 更新：节点/边整体替换，不产生重复行。
    let mut updated = saved.clone();
    updated.status = "resolved".to_string();
    updated.confidence = 95;
    updated.truncated = true;
    updated.dismiss_reason = Some("fixed".to_string());
    updated.nodes.push(node(13, "alert", 42));
    updated.edges.push(edge(12, 13, "alerted"));
    db.upsert_incident(&updated).unwrap();
    let loaded = db.get_incident(7).unwrap().unwrap();
    assert_roundtrip(&updated, &loaded);
    assert_eq!(db.incident_count().unwrap(), 1);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn query_incidents_filters_sorts_and_limits_without_details() {
    let dir = temp_dir("query");
    let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
    db.upsert_incident(&incident(1, "script_delivery", "active", 80, 1_000))
        .unwrap();
    db.upsert_incident(&incident(2, "lolbin_c2", "resolved", 60, 2_000))
        .unwrap();
    db.upsert_incident(&incident(3, "block_evasion", "active", 90, 3_000))
        .unwrap();
    db.upsert_incident(&incident(4, "script_delivery", "dismissed", 40, 4_000))
        .unwrap();

    let all = db.query_incidents(None, None, None, 10).unwrap();
    assert_eq!(
        all.iter().map(|item| item.id).collect::<Vec<_>>(),
        vec![4, 3, 2, 1]
    );
    assert!(all
        .iter()
        .all(|item| item.nodes.is_empty() && item.edges.is_empty()));

    let active = db.query_incidents(Some("active"), None, None, 10).unwrap();
    assert_eq!(
        active.iter().map(|item| item.id).collect::<Vec<_>>(),
        vec![3, 1]
    );
    let lolbin = db
        .query_incidents(None, Some("lolbin_c2"), None, 10)
        .unwrap();
    assert_eq!(lolbin.len(), 1);
    assert_eq!(lolbin[0].id, 2);
    let high = db.query_incidents(None, None, Some(70), 10).unwrap();
    assert_eq!(
        high.iter().map(|item| item.id).collect::<Vec<_>>(),
        vec![3, 1]
    );
    let combined = db
        .query_incidents(Some("active"), Some("script_delivery"), Some(80), 10)
        .unwrap();
    assert_eq!(
        combined.iter().map(|item| item.id).collect::<Vec<_>>(),
        vec![1]
    );
    let limited = db.query_incidents(None, None, None, 2).unwrap();
    assert_eq!(
        limited.iter().map(|item| item.id).collect::<Vec<_>>(),
        vec![4, 3]
    );
    let minimum_limit = db.query_incidents(None, None, None, 0).unwrap();
    assert_eq!(minimum_limit.len(), 1);
    assert_eq!(minimum_limit[0].id, 4);
    let all_filter = db
        .query_incidents(Some("all"), Some(""), None, 1000)
        .unwrap();
    assert_eq!(all_filter.len(), 4);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn verdict_node_and_edge_roundtrip() {
    let dir = temp_dir("verdict");
    let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
    let mut incident = incident(5, "lolbin_c2", "active", 80, 1_000);
    // 只保留根进程节点，便于验证 verdict 边引用。
    incident.nodes.truncate(1);
    incident.edges.clear();
    incident.status = "dismissed".to_string();
    incident.dismiss_reason = Some("benign".to_string());
    incident.last_unix_ms = 5_000;
    let mut verdict_node = node(21, "verdict", 42);
    verdict_node.verdict = "false_positive".to_string();
    verdict_node.source = "user".to_string();
    verdict_node.confidence = 100;
    verdict_node.exe_path = None;
    verdict_node.lolbin_rule = None;
    verdict_node.remote = None;
    verdict_node.remote_port = 0;
    verdict_node.protocol = None;
    verdict_node.domain = None;
    verdict_node.signature_id = None;
    verdict_node.category = None;
    verdict_node.block_ref = None;
    verdict_node.observed_unix_ms = 5_000;
    verdict_node.source_time_unix_ms = None;
    incident.nodes.push(verdict_node);
    incident.edges.push(IncidentEdgeDto {
        from_node_id: 11,
        to_node_id: 21,
        relation: "verdict".to_string(),
        evidence_text: "benign".to_string(),
        weight: 100,
        uncertain: false,
        edge_time_unix_ms: 5_000,
    });
    db.upsert_incident(&incident).unwrap();

    let loaded = db.get_incident(5).unwrap().unwrap();
    assert_roundtrip(&incident, &loaded);
    assert_eq!(loaded.status, "dismissed");
    assert_eq!(loaded.dismiss_reason.as_deref(), Some("benign"));
    let verdict_node = loaded.nodes.last().unwrap();
    assert_eq!(verdict_node.kind, "verdict");
    assert_eq!(verdict_node.verdict, "false_positive");
    assert_eq!(verdict_node.source, "user");
    assert_eq!(verdict_node.confidence, 100);
    let verdict_edge = loaded.edges.last().unwrap();
    assert_eq!(verdict_edge.relation, "verdict");
    assert_eq!(verdict_edge.to_node_id, verdict_node.id);
    assert_eq!(verdict_edge.from_node_id, loaded.nodes[0].id);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn clear_incidents_removes_rows_nodes_and_edges() {
    let dir = temp_dir("clear");
    let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
    db.upsert_incident(&incident(1, "script_delivery", "active", 80, 1_000))
        .unwrap();
    db.upsert_incident(&incident(2, "lolbin_c2", "active", 70, 2_000))
        .unwrap();
    assert_eq!(db.incident_count().unwrap(), 2);
    assert_eq!(db.clear_incidents().unwrap(), 2);
    assert_eq!(db.incident_count().unwrap(), 0);
    assert!(db.get_incident(1).unwrap().is_none());
    {
        let conn = db.lock();
        let nodes: i64 = conn
            .query_row("SELECT COUNT(*) FROM incident_nodes", [], |row| row.get(0))
            .unwrap();
        let edges: i64 = conn
            .query_row("SELECT COUNT(*) FROM incident_edges", [], |row| row.get(0))
            .unwrap();
        assert_eq!(nodes, 0);
        assert_eq!(edges, 0);
    }
    assert_eq!(db.clear_incidents().unwrap(), 0);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn prune_incidents_by_age_and_max_rows() {
    let dir = temp_dir("prune");
    let db = HistoryDb::open(dir.join("db.sqlite")).unwrap();
    let now = now_unix_ms();
    let day = 86_400_000i64;
    db.upsert_incident(&incident(
        1,
        "script_delivery",
        "resolved",
        80,
        now - 40 * day,
    ))
    .unwrap();
    db.upsert_incident(&incident(2, "lolbin_c2", "resolved", 80, now - 31 * day))
        .unwrap();
    db.upsert_incident(&incident(3, "block_evasion", "active", 70, now - 2 * day))
        .unwrap();
    db.upsert_incident(&incident(4, "lolbin_c2", "active", 75, now - day))
        .unwrap();
    db.upsert_incident(&incident(5, "script_delivery", "active", 90, now))
        .unwrap();

    let deleted = db.prune_incidents(30, 2).unwrap();
    assert_eq!(deleted, 3);
    assert_eq!(db.incident_count().unwrap(), 2);
    assert!(db.get_incident(1).unwrap().is_none());
    assert!(db.get_incident(2).unwrap().is_none());
    assert!(db.get_incident(3).unwrap().is_none());
    assert!(db.get_incident(4).unwrap().is_some());
    assert!(db.get_incident(5).unwrap().is_some());
    {
        let conn = db.lock();
        let orphan_nodes: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM incident_nodes WHERE incident_id NOT IN \
                 (SELECT id FROM incidents)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let orphan_edges: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM incident_edges WHERE incident_id NOT IN \
                 (SELECT id FROM incidents)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(orphan_nodes, 0);
        assert_eq!(orphan_edges, 0);
    }
    assert_eq!(db.prune_incidents(0, 0).unwrap(), 0);
    assert_eq!(db.incident_count().unwrap(), 2);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn opening_v1_database_migrates_idempotently_and_keeps_old_data() {
    let dir = temp_dir("v1-migrate");
    let path = dir.join("winappguard.db");
    let payload = serde_json::to_string(&AuditEventDto {
        time_unix_ms: 1234,
        kind: "connect".to_string(),
        process_path: r"C:\Apps\Browser.exe".to_string(),
        process_id: 42,
        remote_address: "1.1.1.1".to_string(),
        remote_port: 443,
        protocol: 6,
        filter_id: 0,
        domain: Some("example.com".to_string()),
        domain_is_guess: true,
    })
    .unwrap();
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO meta(key, value) VALUES ('schema_version', '1');
             CREATE TABLE audit_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 time_unix_ms INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 process_path TEXT NOT NULL DEFAULT '',
                 remote_address TEXT NOT NULL DEFAULT '',
                 payload TEXT NOT NULL
             );
             CREATE TABLE dns_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 time_unix_ms INTEGER NOT NULL,
                 pid INTEGER NOT NULL,
                 process_path TEXT NOT NULL DEFAULT '',
                 process_name TEXT NOT NULL DEFAULT '',
                 query_name TEXT NOT NULL,
                 status TEXT NOT NULL DEFAULT '',
                 event_id INTEGER NOT NULL DEFAULT 0
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO audit_events(time_unix_ms, kind, process_path, remote_address, payload) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![1234, "connect", r"C:\Apps\Browser.exe", "1.1.1.1", payload],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO dns_events(time_unix_ms, pid, process_path, process_name, query_name, status, event_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                1234,
                42,
                r"C:\Apps\Browser.exe",
                "Browser.exe",
                "example.com",
                "OK",
                3006
            ],
        )
        .unwrap();
        let user_version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(user_version, 0);
    }

    {
        let db = HistoryDb::open(&path).unwrap();
        assert_eq!(db.schema_version().unwrap(), Some(2));
        {
            let conn = db.lock();
            let user_version: i64 = conn
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .unwrap();
            assert_eq!(user_version, 2);
            let incidents_table: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'incidents'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(incidents_table, 1);
        }
        let audit = db.query_audit(&AuditQueryRequest::default()).unwrap();
        assert_eq!(audit.1, 1);
        assert_eq!(audit.0[0].process_path, r"C:\Apps\Browser.exe");
        let dns = db.query_dns(&DnsQueryRequest::default()).unwrap();
        assert_eq!(dns.1, 1);
        assert_eq!(dns.0[0].query_name, "example.com");
        assert_eq!(db.incident_count().unwrap(), 0);

        let saved = incident(3, "lolbin_c2", "active", 80, 2_000);
        db.upsert_incident(&saved).unwrap();
        assert_eq!(db.incident_count().unwrap(), 1);
    }

    // 重复打开幂等：版本不倒退，数据不丢。
    {
        let db = HistoryDb::open(&path).unwrap();
        assert_eq!(db.schema_version().unwrap(), Some(2));
        {
            let conn = db.lock();
            let user_version: i64 = conn
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .unwrap();
            assert_eq!(user_version, 2);
        }
        assert_eq!(db.query_audit(&AuditQueryRequest::default()).unwrap().1, 1);
        assert_eq!(db.query_dns(&DnsQueryRequest::default()).unwrap().1, 1);
        assert_eq!(db.incident_count().unwrap(), 1);
        assert!(db.get_incident(3).unwrap().is_some());
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn corrupt_database_backup_still_works_for_v2() {
    let dir = temp_dir("corrupt-v2");
    let path = dir.join("winappguard.db");
    fs::write(&path, b"this is definitely not a sqlite database").unwrap();
    let db = HistoryDb::open(&path).unwrap();
    assert_eq!(db.schema_version().unwrap(), Some(2));
    let backups: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"))
        .collect();
    assert_eq!(backups.len(), 1);
    db.upsert_incident(&incident(1, "script_delivery", "active", 80, 1_000))
        .unwrap();
    assert_eq!(db.incident_count().unwrap(), 1);
    let _ = fs::remove_dir_all(dir);
}
