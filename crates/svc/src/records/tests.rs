use super::*;
    use corelib::DnsCacheRecord;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;

    fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-svc-records-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
        (paths, base)
    }

    fn setup_audit(tag: &str) -> (AuditService, Arc<SettingsStore>, Arc<HistoryDb>, PathBuf) {
        let (paths, base) = temp_paths(tag);
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let db = Arc::new(HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap());
        let settings = Arc::new(SettingsStore::new(&paths, log.clone()));
        let audit = AuditService::new(db.clone(), settings.clone(), log, Duration::from_secs(3));
        (audit, settings, db, base)
    }

    fn cleanup_audit(
        audit: AuditService,
        settings: Arc<SettingsStore>,
        db: Arc<HistoryDb>,
        base: PathBuf,
    ) {
        drop(audit);
        drop(settings);
        drop(db);
        let _ = fs::remove_dir_all(base);
    }

    fn setup_dns(tag: &str) -> (DnsService, Arc<SettingsStore>, Arc<HistoryDb>, PathBuf) {
        let (paths, base) = temp_paths(tag);
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let db = Arc::new(HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap());
        let settings = Arc::new(SettingsStore::new(&paths, log.clone()));
        let monitor = new_dns_monitor();
        let dns = DnsService::new(
            db.clone(),
            settings.clone(),
            log,
            monitor,
            Duration::from_secs(30),
        );
        (dns, settings, db, base)
    }

    fn cleanup_dns(
        dns: DnsService,
        settings: Arc<SettingsStore>,
        db: Arc<HistoryDb>,
        base: PathBuf,
    ) {
        drop(dns);
        drop(settings);
        drop(db);
        let _ = fs::remove_dir_all(base);
    }

    fn sample(pid: u32, path: &str, ip: &str, port: u16) -> ConnectionSample {
        ConnectionSample {
            process_path: path.to_string(),
            pid,
            remote_address: ip.to_string(),
            remote_port: port,
            protocol: 6,
        }
    }

    fn cache(name: &str, address: &str, ttl_seconds: u32) -> DnsCacheRecord {
        DnsCacheRecord {
            name: name.to_string(),
            address: address.to_string(),
            ttl_seconds,
        }
    }

    fn block_event(filter_id: u64) -> wfp::BlockEvent {
        wfp::BlockEvent {
            time_unix_ms: 1,
            process_path: r"C:\Apps\Bad.exe".to_string(),
            remote_address: "203.0.113.5".to_string(),
            remote_port: 80,
            protocol: 6,
            filter_id,
            layer_id: 0,
        }
    }

    #[test]
    fn domain_index_joins_multiple_names_and_respects_ttl() {
        let mut index = DomainIndex::new();
        index.update(
            &[
                cache("a.example", "203.0.113.10", 5),
                cache("b.example", "203.0.113.10", 5),
                cache("A.EXAMPLE", "203.0.113.10", 5),
                cache("short.example", "203.0.113.11", 1),
            ],
            1_000,
        );
        assert_eq!(
            index.resolve("203.0.113.10", 1_000).as_deref(),
            Some("a.example / b.example")
        );
        assert_eq!(
            index.resolve("203.0.113.11", 1_000).as_deref(),
            Some("short.example")
        );
        // TTL 到期后忽略
        assert_eq!(index.resolve("203.0.113.11", 2_000), None);
        assert_eq!(
            index.resolve("203.0.113.10", 5_999).as_deref(),
            Some("a.example / b.example")
        );
        assert_eq!(index.resolve("203.0.113.10", 6_000), None);
        // 刷新快照覆盖旧条目
        index.update(&[cache("new.example", "203.0.113.10", 60)], 7_000);
        assert_eq!(
            index.resolve("203.0.113.10", 7_000).as_deref(),
            Some("new.example")
        );
        assert_eq!(index.resolve("203.0.113.11", 7_000), None);
        assert_eq!(index.resolve("198.51.100.1", 7_000), None);
    }

    #[test]
    fn connection_diff_records_once_skips_loopback_and_guesses_domain() {
        let (audit, settings, db, base) = setup_audit("diff");
        let app = sample(100, r"C:\Apps\App.exe", "8.8.8.8", 443);
        let dns = vec![cache("dns.google", "8.8.8.8", 120)];

        assert_eq!(
            audit.collect_once_with(std::slice::from_ref(&app), &dns, 10_000),
            1
        );
        let result = audit.query(&AuditQueryRequest::default());
        assert_eq!(result.total, 1);
        assert!(!result.collecting);
        assert_eq!(result.page, 1);
        assert_eq!(result.size, 100);
        assert_eq!(result.settings, AuditSettingsDto::default());
        let event = &result.events[0];
        assert_eq!(event.time_unix_ms, 10_000);
        assert_eq!(event.kind, "connect");
        assert_eq!(event.process_path, r"C:\Apps\App.exe");
        assert_eq!(event.process_id, 100);
        assert_eq!(event.remote_address, "8.8.8.8");
        assert_eq!(event.remote_port, 443);
        assert_eq!(event.protocol, 6);
        assert_eq!(event.filter_id, 0);
        assert_eq!(event.domain.as_deref(), Some("dns.google"));
        assert!(event.domain_is_guess);

        // 相同快照不重复记录；路径大小写视为同一连接
        assert_eq!(
            audit.collect_once_with(std::slice::from_ref(&app), &dns, 11_000),
            0
        );
        let same_lower = sample(100, r"c:\apps\app.exe", "8.8.8.8", 443);
        assert_eq!(audit.collect_once_with(&[same_lower], &dns, 12_000), 0);
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 1);

        // 新连接产生新事件
        let tool = sample(200, r"C:\Apps\Tool.exe", "1.1.1.1", 8443);
        let dns2 = vec![
            cache("dns.google", "8.8.8.8", 120),
            cache("one.one.one.one", "1.1.1.1", 120),
        ];
        assert_eq!(
            audit.collect_once_with(&[app.clone(), tool.clone()], &dns2, 20_000),
            1
        );
        let result = audit.query(&AuditQueryRequest::default());
        assert_eq!(result.total, 2);
        assert!(result.events.iter().any(|e| e.remote_address == "1.1.1.1"
            && e.domain.as_deref() == Some("one.one.one.one")
            && e.domain_is_guess));

        // 回环、未指定与 0 端口全部跳过
        let loopback = sample(300, r"C:\Apps\Local.exe", "127.0.0.1", 80);
        let unspecified = sample(301, r"C:\Apps\Local.exe", "0.0.0.0", 443);
        let zero_port = sample(302, r"C:\Apps\Local.exe", "9.9.9.9", 0);
        assert_eq!(
            audit.collect_once_with(
                &[app, tool, loopback, unspecified, zero_port],
                &dns2,
                30_000
            ),
            0
        );
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 2);
        assert_eq!(audit.events_written(), 2);

        cleanup_audit(audit, settings, db, base);
    }

    #[test]
    fn block_events_are_stored_and_disabled_settings_stop_recording() {
        let (audit, settings, db, base) = setup_audit("block");
        let now = corelib::clock::now_unix_ms();
        audit.record_block_event(&block_event(777), now);
        let result = audit.query(&AuditQueryRequest {
            kind: Some("blocked".to_string()),
            ..Default::default()
        });
        assert_eq!(result.total, 1);
        let event = &result.events[0];
        assert_eq!(event.kind, "blocked");
        assert_eq!(event.time_unix_ms, now);
        assert_eq!(event.process_path, r"C:\Apps\Bad.exe");
        assert_eq!(event.process_id, 0);
        assert_eq!(event.remote_address, "203.0.113.5");
        assert_eq!(event.remote_port, 80);
        assert_eq!(event.protocol, 6);
        assert_eq!(event.filter_id, 777);
        assert_eq!(event.domain, None);
        assert!(!event.domain_is_guess);

        let updated = audit.configure(&AuditConfigureRequest {
            audit_enabled: Some(false),
            ..Default::default()
        });
        assert!(!updated.enabled);

        audit.record_block_event(&block_event(888), now + 1_000);
        let app = sample(100, r"C:\Apps\App.exe", "8.8.8.8", 443);
        assert_eq!(audit.collect_once_with(&[app], &[], now + 2_000), 0);
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 1);
        assert_eq!(audit.events_written(), 1);

        cleanup_audit(audit, settings, db, base);
    }

    #[test]
    fn empty_path_block_events_skip_icmpv6_noise_but_keep_system_udp() {
        let (audit, settings, db, base) = setup_audit("block-noise");
        let now = corelib::clock::now_unix_ms();

        let mut noise = block_event(900);
        noise.process_path = String::new();
        noise.remote_address = "2408:844d:908:c646::f4".to_string();
        noise.remote_port = 0;
        noise.protocol = 58;
        audit.record_block_event(&noise, now);

        let mut system_udp = block_event(901);
        system_udp.process_path = String::new();
        system_udp.remote_address = "2408:844d:908:c646::f4".to_string();
        system_udp.remote_port = 13568;
        system_udp.protocol = 17;
        audit.record_block_event(&system_udp, now + 1);

        let result = audit.query(&AuditQueryRequest {
            kind: Some("blocked".to_string()),
            ..Default::default()
        });
        assert_eq!(result.total, 1);
        let event = &result.events[0];
        assert_eq!(event.process_path, "");
        assert_eq!(event.protocol, 17);
        assert_eq!(event.remote_port, 13568);

        cleanup_audit(audit, settings, db, base);
    }

    #[test]
    fn legacy_audit_jsonl_migrates_on_construction_even_when_disabled_and_is_idempotent() {
        let (paths, base) = temp_paths("legacy-migrate");
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let db = Arc::new(HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap());
        let bootstrap = SettingsStore::new(&paths, log.clone());
        let updated = bootstrap.update(AuditConfigureRequest {
            audit_enabled: Some(false),
            ..Default::default()
        });
        assert!(!updated.enabled);
        drop(bootstrap);

        let audit_dir = paths.service_data_dir().join("audit");
        let backup_dir = audit_dir.join("backup");
        fs::create_dir_all(&audit_dir).unwrap();
        let now = corelib::clock::now_unix_ms();
        let event_time = now - 60_000;
        let iso = chrono::DateTime::from_timestamp_millis(event_time)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let content = format!(
            "{{\"t\":\"{iso}\",\"k\":0,\"p\":\"C:\\\\Apps\\\\Legacy.exe\",\"pid\":11,\"a\":\"8.8.8.8\",\"pt\":443,\"pr\":6,\"fid\":0,\"d\":\"dns.google\",\"dg\":true}}\n{{\"a\":1}}\n\n"
        );
        fs::write(audit_dir.join("audit-001.jsonl"), content.as_bytes()).unwrap();

        let settings = Arc::new(SettingsStore::new(&paths, log.clone()));
        let audit = AuditService::new_with_audit_dirs(
            db.clone(),
            settings.clone(),
            log,
            Duration::from_secs(3),
            audit_dir.clone(),
            backup_dir.clone(),
        );

        assert!(!settings.current().enabled, "迁移不应改变审计开关");
        let result = audit.query(&AuditQueryRequest::default());
        assert_eq!(result.total, 1, "审计关闭时也必须迁移旧记录");
        let event = &result.events[0];
        assert_eq!(event.time_unix_ms, event_time);
        assert_eq!(event.kind, "connect");
        assert_eq!(event.process_path, r"C:\Apps\Legacy.exe");
        assert_eq!(event.process_id, 11);
        assert_eq!(event.remote_address, "8.8.8.8");
        assert_eq!(event.remote_port, 443);
        assert_eq!(event.protocol, 6);
        assert_eq!(event.domain.as_deref(), Some("dns.google"));
        assert!(event.domain_is_guess);

        let state = db.audit_migration_state().unwrap();
        assert!(state.migrated);
        assert_eq!(state.bad_rows, 1);
        assert!(!state.backup_pending);
        assert!(state.migrated_unix_ms.is_some());
        assert!(!audit_dir.join("audit-001.jsonl").exists());
        assert!(backup_dir.join("audit-001.jsonl").is_file());

        // 重复调用幂等：不重复导入
        let again = audit.migrate_legacy_audit();
        assert!(again.skipped_already_done);
        assert_eq!(again.imported, 0);
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 1);
        cleanup_audit(audit, settings, db, base);
    }

    #[test]
    fn settings_normalize_persist_and_configure_prunes_and_clear_works() {
        let (paths, base) = temp_paths("settings");
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let db = Arc::new(HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap());
        let settings = Arc::new(SettingsStore::new(&paths, log.clone()));
        let audit = AuditService::new(
            db.clone(),
            settings.clone(),
            log.clone(),
            Duration::from_secs(3),
        );

        let updated = settings.update(AuditConfigureRequest {
            audit_domain_lookup: Some(false),
            audit_retention_days: Some(99),
            dns_retention_days: Some(-1),
            ..Default::default()
        });
        assert!(!updated.domain_lookup);
        assert_eq!(updated.retention_days, 7);
        assert_eq!(updated.dns_retention_days, 7);
        assert_eq!(
            settings
                .update(AuditConfigureRequest {
                    audit_retention_days: Some(0),
                    ..Default::default()
                })
                .retention_days,
            0
        );
        assert_eq!(
            settings
                .update(AuditConfigureRequest {
                    audit_retention_days: Some(30),
                    ..Default::default()
                })
                .retention_days,
            30
        );
        assert_eq!(
            settings
                .update(AuditConfigureRequest {
                    audit_retention_days: Some(31),
                    ..Default::default()
                })
                .retention_days,
            7
        );

        let reloaded = SettingsStore::new(&paths, log.clone());
        assert_eq!(reloaded.current(), settings.current());

        let now = corelib::clock::now_unix_ms();
        audit.record_block_event(&block_event(1), now - 10 * 86_400_000);
        audit.record_block_event(&block_event(2), now - 1_000);
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 2);

        let configured = audit.configure(&AuditConfigureRequest {
            audit_retention_days: Some(7),
            ..Default::default()
        });
        assert_eq!(configured.retention_days, 7);
        let result = audit.query(&AuditQueryRequest::default());
        assert_eq!(result.total, 1);
        assert_eq!(result.events[0].filter_id, 2);
        assert_eq!(result.settings.retention_days, 7);

        let cleared = audit.clear();
        assert_eq!(cleared.deleted, 1);
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 0);

        drop(audit);
        drop(reloaded);
        drop(settings);
        drop(db);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn dns_record_query_search_retention_and_clear() {
        let (dns, settings, db, base) = setup_dns("dns");
        let now = corelib::clock::now_unix_ms();
        let old = DnsRecordDto {
            time_unix_ms: now - 10 * 86_400_000,
            pid: 1,
            process_path: r"C:\Apps\Old.exe".to_string(),
            process_name: "Old.exe".to_string(),
            query_name: "old.example".to_string(),
            status: "OK".to_string(),
            event_id: 3008,
        };
        let browser = DnsRecordDto {
            time_unix_ms: now - 2_000,
            pid: 2,
            process_path: r"C:\Apps\Browser.exe".to_string(),
            process_name: "Browser.exe".to_string(),
            query_name: "example.com".to_string(),
            status: "OK".to_string(),
            event_id: 3008,
        };
        let other = DnsRecordDto {
            time_unix_ms: now - 1_000,
            pid: 3,
            process_path: r"C:\Apps\Tool.exe".to_string(),
            process_name: "Tool.exe".to_string(),
            query_name: "example.net".to_string(),
            status: "NXDOMAIN".to_string(),
            event_id: 3008,
        };
        dns.record_event(&old);
        dns.record_event(&browser);
        dns.record_event(&other);

        let all = dns.query(&DnsQueryRequest::default());
        assert_eq!(all.total, 3);
        assert_eq!(all.records.len(), 3);
        assert!(!all.collecting);
        assert_eq!(all.retention_days, 7);
        assert_eq!(all.last_error, None);
        assert_eq!(all.records[0].query_name, "example.net");

        let search = dns.query(&DnsQueryRequest {
            search: Some("browser".to_string()),
            limit: Some(1),
            offset: Some(0),
        });
        assert_eq!(search.total, 1);
        assert_eq!(search.records.len(), 1);
        assert_eq!(search.records[0].query_name, "example.com");

        let page = dns.query(&DnsQueryRequest {
            search: None,
            limit: Some(1),
            offset: Some(1),
        });
        assert_eq!(page.total, 3);
        assert_eq!(page.records.len(), 1);
        assert_eq!(page.records[0].query_name, "example.com");

        settings.update(AuditConfigureRequest {
            dns_retention_days: Some(7),
            ..Default::default()
        });
        let deleted = dns.apply_retention();
        assert_eq!(deleted, 1);
        let after_prune = dns.query(&DnsQueryRequest::default());
        assert_eq!(after_prune.total, 2);
        assert_eq!(after_prune.retention_days, 7);

        let cleared = dns.clear();
        assert_eq!(cleared.deleted, 2);
        let empty = dns.query(&DnsQueryRequest::default());
        assert_eq!(empty.total, 0);
        assert!(empty.records.is_empty());

        cleanup_dns(dns, settings, db, base);
    }
