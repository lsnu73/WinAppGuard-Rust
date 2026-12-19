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
