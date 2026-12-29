use super::*;
    use std::sync::atomic::AtomicU32;

    fn eve_line(sig_id: i64, sig: &str, remote: &str) -> String {
        let timestamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
        format!(
            r#"{{"event_type":"alert","src_ip":"192.0.2.10","src_port":50000,"dest_ip":"{remote}","dest_port":443,"proto":"TCP","app_proto":"tls","timestamp":"{timestamp}","flow_id":99,"alert":{{"action":"allowed","gid":1,"signature_id":{sig_id},"rev":1,"signature":"{sig}","category":"Potential Malware","severity":1}}}}"#
        )
    }

    fn service_with_shared(
        tag: &str,
    ) -> (
        std::path::PathBuf,
        Arc<ServiceShared>,
        Arc<NetworkDetectionService>,
    ) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-netdet-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let block = Arc::new(NetworkBlockService::new(log.clone()));
        let network = Arc::new(NetworkDetectionService::new_with_exe(
            &paths,
            log.clone(),
            block.clone(),
            Some(base.join("missing-suricata.exe")),
        ));
        let shared = Arc::new(ServiceShared::test_with_parts(
            paths,
            log,
            block,
            network.clone(),
        ));
        network.bind_self(&network);
        network.bind_shared(&shared);
        (base, shared, network)
    }

    #[test]
    fn default_disabled_and_configure_persists_reloads() {
        let (base, _shared, service) = service_with_shared("config");
        let view = service.query();
        assert!(!view.settings.enabled);
        assert!(!view.status.enabled);
        assert_eq!(view.settings.rule_profile, "curated");
        assert_eq!(view.settings.enabled_rule_categories.len(), 7);

        let settings = NetworkDetectionSettingsDto {
            enabled: true,
            rule_profile: "weird".to_string(),
            notify: false,
            retention_days: 99,
            enabled_rule_categories: vec!["malware".into(), "bogus".into(), "MAIN".into()],
            capture_device_id: "  dev0  ".into(),
        };
        let view = service.configure(&settings);
        assert_eq!(view.settings.rule_profile, "standard");
        assert_eq!(view.settings.retention_days, 30);
        assert_eq!(
            view.settings.enabled_rule_categories,
            vec!["malware".to_string()]
        );
        assert_eq!(view.settings.capture_device_id, "dev0");
        assert!(view.settings.enabled);
        // 没有 Suricata：可选外部程序缺失时保持未启动且不记录界面错误。
        assert!(view.status.last_error.is_none(), "{:?}", view.status);
        assert!(!view.status.running);

        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let reloaded = NetworkDetectionService::new_with_exe(
            &paths,
            log.clone(),
            Arc::new(NetworkBlockService::new(log)),
            Some(base.join("missing-suricata.exe")),
        );
        let v = reloaded.query();
        assert!(v.settings.enabled);
        assert_eq!(v.settings.rule_profile, "standard");
        assert_eq!(v.settings.capture_device_id, "dev0");

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn missing_suricata_stays_stopped_without_status_error() {
        let (base, _shared, service) = service_with_shared("missing");
        let settings = NetworkDetectionSettingsDto {
            enabled: true,
            ..NetworkDetectionSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(!view.status.running);
        assert!(!view.status.collecting);
        assert!(view.status.last_error.is_none(), "{:?}", view.status);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn missing_rules_stays_stopped_without_status_error() {
        let (base, _shared, _placeholder) = service_with_shared("missing-rules");
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let fake_exe = base.join("suricata.exe");
        std::fs::write(&fake_exe, b"MZ").unwrap();
        let service = NetworkDetectionService::new_with_exe(
            &paths,
            log.clone(),
            Arc::new(NetworkBlockService::new(log)),
            Some(fake_exe),
        );
        let settings = NetworkDetectionSettingsDto {
            enabled: true,
            rule_profile: "full".to_string(),
            ..NetworkDetectionSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(!view.status.running);
        assert!(!view.status.rules_ready);
        assert!(view
            .status
            .missing_rule_files
            .contains(&"all.rules".to_string()));
        assert!(view.status.last_error.is_none(), "{:?}", view.status);
        assert!(is_missing_rules_error(
            "准备 Suricata 规则失败: missing rules file: missing full rules file: C:\\rules\\all.rules"
        ));
        assert!(is_missing_rules_error(
            "准备 Suricata 规则失败: no rule files: C:\\rules"
        ));
        assert!(!is_missing_rules_error("写入生效规则失败: disk full"));
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn ingest_eve_line_classifies_cooldown_ack_and_clear() {
        let (base, _shared, service) = service_with_shared("ingest");
        let now = clock::now_unix_ms();
        let line = eve_line(2001, "ET MALWARE CoinMiner CnC Beacon", "203.0.113.50");
        let alert = service
            .ingest_eve_line_for_test(&line, now)
            .unwrap()
            .expect("告警应摄入");
        assert_eq!(alert.id, "net-1");
        assert_eq!(alert.signature_id, 2001);
        assert_eq!(alert.rule_category, "coinminer");
        assert_eq!(alert.severity, "high");
        assert!(alert.confidence > 0);
        assert_eq!(alert.remote_address, "203.0.113.50");
        assert_eq!(alert.remote_port, 443);
        assert_eq!(alert.status, "new");
        assert_eq!(alert.block_state, "none");
        // 缺少匹配 TCP 表时回退未知进程
        assert_eq!(alert.process_name, UNKNOWN_PROCESS);

        // 冷却：相同 signature + remote + pid 60 秒内不再报
        assert!(service
            .ingest_eve_line_for_test(&line, now + 30_000)
            .unwrap()
            .is_none());
        // 超过冷却后再次告警
        let again = service
            .ingest_eve_line_for_test(&line, now + 61_000)
            .unwrap()
            .expect("冷却后可再次告警");
        assert_eq!(again.id, "net-2");

        // 非 alert 行忽略
        let ignored = service
            .ingest_eve_line_for_test(r#"{"event_type":"dns","dns":{}}"#, now)
            .unwrap();
        assert!(ignored.is_none());

        let view = service.query();
        assert_eq!(view.alerts.len(), 2);
        assert_eq!(view.status.alerts_new, 2);
        assert_eq!(view.status.alerts_total, 2);
        assert_eq!(view.status.events_seen, 0, "测试注入不经过 read_eve_new");

        let view = service.ack("net-1").unwrap();
        assert_eq!(
            view.alerts.iter().find(|a| a.id == "net-1").unwrap().status,
            "ack"
        );
        assert!(service.ack("nope").unwrap_err().contains("未找到"));
        let view = service.ack_all();
        assert_eq!(view.status.alerts_new, 0);

        let view = service.clear_alerts();
        assert!(view.alerts.is_empty());
        assert_eq!(view.status.alerts_total, 0);
        assert_eq!(view.status.events_seen, 0);
        let _ = std::fs::remove_dir_all(base);
    }

    fn tcp_conn(
        local: &str,
        remote: &str,
        pid: u32,
        name: &str,
    ) -> corelib::TcpConnection {
        corelib::TcpConnection {
            ipv6: local.starts_with('[') || local.contains("::") || remote.starts_with('['),
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            state: corelib::TcpState::Established,
            pid,
            process: corelib::ProcessIdentity {
                pid,
                path: format!("C:\\demo\\{name}"),
                process_name: name.to_string(),
            },
        }
    }

    #[test]
    fn process_resolution_requires_full_port_pair_and_address_match() {
        let line = eve_line(2001, "ET MALWARE CoinMiner CnC Beacon", "203.0.113.50");
        let record = parse_eve_line(&line).unwrap().expect("告警记录");
        // 只共享远端端口 443 的无关连接（如正在下载依赖的 cargo.exe）不得被归属。
        let shared_remote_port = vec![tcp_conn("192.0.2.10:50001", "140.82.112.4:443", 42, "cargo.exe")];
        assert!(match_process_for_alert(&record, &shared_remote_port).is_none());
        // 只共享本地端口 50000 的无关连接也不得被归属。
        let shared_local_port = vec![tcp_conn("192.0.2.10:50000", "140.82.112.4:8443", 42, "cargo.exe")];
        assert!(match_process_for_alert(&record, &shared_local_port).is_none());
        // 双端口匹配且双 IP 匹配时归属到对应进程，优先级高于仅单端 IP 匹配的候选。
        let connections = vec![
            tcp_conn("192.0.2.10:50001", "140.82.112.4:443", 42, "cargo.exe"),
            tcp_conn("198.51.100.7:50000", "203.0.113.50:443", 7, "other.exe"),
            tcp_conn("192.0.2.10:50000", "203.0.113.50:443", 321, "browser.exe"),
        ];
        let (pid, name, path) = match_process_for_alert(&record, &connections).expect("应归属进程");
        assert_eq!(pid, 321);
        assert_eq!(name, "browser.exe");
        assert_eq!(path.as_deref(), Some("C:\\demo\\browser.exe"));
    }

    #[test]
    fn process_resolution_supports_inbound_flow_and_ipv4_mapped_addresses() {
        // 入站流量：eve 的 src 是远端攻击者，dest 是本机监听端口。
        let inbound_line = r#"{"event_type":"alert","src_ip":"203.0.113.66","src_port":443,"dest_ip":"192.0.2.10","dest_port":50000,"proto":"TCP","timestamp":"2026-11-28T13:05:07Z","flow_id":100,"alert":{"action":"allowed","gid":1,"signature_id":2002,"rev":1,"signature":"ET EXPLOIT Inbound Test","category":"Attempted Administrator Privilege Gain","severity":1}}"#;
        let record = parse_eve_line(inbound_line).unwrap().expect("入站告警记录");
        let connections = vec![tcp_conn("192.0.2.10:50000", "203.0.113.66:443", 77, "server.exe")];
        let (pid, name, _) = match_process_for_alert(&record, &connections).expect("入站应归属进程");
        assert_eq!(pid, 77);
        assert_eq!(name, "server.exe");

        // IPv4-mapped IPv6 连接地址应与 IPv4 告警地址等价匹配。
        let line = eve_line(2003, "ET MALWARE Test", "203.0.113.50");
        let record = parse_eve_line(&line).unwrap().expect("告警记录");
        let mapped = vec![tcp_conn(
            "[::ffff:192.0.2.10]:50000",
            "[::ffff:203.0.113.50]:443",
            88,
            "mapped.exe",
        )];
        let (pid, name, _) = match_process_for_alert(&record, &mapped).expect("映射地址应匹配");
        assert_eq!(pid, 88);
        assert_eq!(name, "mapped.exe");
    }

    #[test]
    fn trusted_sources_are_filtered() {        let (base, shared, service) = service_with_shared("trusted");
        shared.lan.trust("203.0.113.77");
        let line = eve_line(3001, "ET MALWARE Suspicious", "203.0.113.77");
        assert!(service
            .ingest_eve_line_for_test(&line, 1_000_000)
            .unwrap()
            .is_none());
        assert!(service.query().alerts.is_empty());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn block_release_release_all_update_alert_block_state() {
        let (base, _shared, service) = service_with_shared("block");
        let now = clock::now_unix_ms();
        let line = eve_line(4001, "ET MALWARE Test", "203.0.113.88");
        let alert = service
            .ingest_eve_line_for_test(&line, now)
            .unwrap()
            .unwrap();
        let view = service
            .block_alert(&alert.id, None, None, 10)
            .expect("block alert");
        assert_eq!(view.blocks.len(), 1);
        let block = &view.blocks[0];
        assert_eq!(block.kind, "ip-port");
        assert_eq!(block.target, "203.0.113.88:443");
        assert_eq!(block.alert_id.as_deref(), Some(alert.id.as_str()));
        assert_eq!(view.status.active_blocks, 1);
        assert_eq!(
            view.alerts
                .iter()
                .find(|a| a.id == alert.id)
                .unwrap()
                .block_state,
            "blocked"
        );

        let block_id = block.id.clone();
        let view = service.release_block(&block_id);
        assert!(view.blocks.is_empty());
        assert_eq!(view.status.active_blocks, 0);
        assert_eq!(
            view.alerts
                .iter()
                .find(|a| a.id == alert.id)
                .unwrap()
                .block_state,
            "none"
        );

        let view = service.block_alert(&alert.id, None, None, 10).unwrap();
        assert_eq!(view.blocks.len(), 1);
        let view = service.release_all_blocks();
        assert!(view.blocks.is_empty());
        assert_eq!(
            view.alerts
                .iter()
                .find(|a| a.id == alert.id)
                .unwrap()
                .block_state,
            "none"
        );

        assert!(service.block_alert("missing", None, None, 5).is_err());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn retention_trims_old_alerts_and_module_restart_keeps_state() {
        let (base, shared, service) = service_with_shared("retention");
        let now = clock::now_unix_ms();
        let old = format!(
            r#"{{"event_type":"alert","timestamp":"{}","src_ip":"192.0.2.10","src_port":50000,"dest_ip":"203.0.113.1","dest_port":80,"proto":"TCP","alert":{{"signature_id":1,"signature":"old","category":"","severity":2}}}}"#,
            "2020-01-01T00:00:00Z"
        );
        service.ingest_eve_line_for_test(&old, now).unwrap();
        let fresh = eve_line(5001, "ET MALWARE Fresh", "203.0.113.2");
        let mut fresh_record = parse_eve_line(&fresh).unwrap().unwrap();
        fresh_record.time_unix_ms = now;
        service.ingest_eve_record_for_test(&fresh_record, now);
        let settings = NetworkDetectionSettingsDto {
            enabled: false,
            retention_days: 3,
            ..NetworkDetectionSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert_eq!(view.alerts.len(), 1);
        assert_eq!(view.alerts[0].signature, "ET MALWARE Fresh");

        let module = NetworkDetectionModule::new();
        assert_eq!(module.name(), "network");
        assert_eq!(module.order(), 110);
        let detail = module.start(&shared).expect("module start Ok");
        assert!(!detail.is_empty());
        module.stop();
        module.stop();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn rules_plan_appends_threatfox_dataset_rules_and_writes_active_rules() {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-netdet-tfds-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let rules_dir = paths
            .service_data_dir()
            .join("network-detection")
            .join("suricata")
            .join("rules")
            .join("standard");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(
            rules_dir.join("malware.rules"),
            "alert tcp any any -> any any (msg:\"m\"; sid:1;)\n",
        )
        .unwrap();
        let threatfox = paths.service_data_dir().join("threatfox");
        std::fs::create_dir_all(&threatfox).unwrap();
        let ips = threatfox.join("threatfox-ips.txt");
        let domains = threatfox.join("threatfox-domains.b64");
        std::fs::write(&ips, "203.0.113.10\n").unwrap();
        let settings = NetworkDetectionSettingsDto {
            enabled: true,
            rule_profile: "standard".to_string(),
            retention_days: 30,
            enabled_rule_categories: vec!["malware".to_string()],
            ..NetworkDetectionSettingsDto::default()
        };

        // 缺少域名数据集：只追加缺失注释，不增加规则数。
        let plan = build_service_rules_plan(&paths, &settings).unwrap();
        assert_eq!(plan.rule_count, 1);
        assert!(plan
            .content
            .contains("# ThreatFox datasets not installed; IOC matching still runs in-process."));
        assert!(!plan.content.contains("sid:9300001"));

        // 两个数据集都存在：追加 3 条规则，rule_count 自动 +3。
        std::fs::write(&domains, "ZXZpbA==\n").unwrap();
        let plan = build_service_rules_plan(&paths, &settings).unwrap();
        assert_eq!(plan.rule_count, 4);
        assert!(plan
            .content
            .contains("# ThreatFox IOC datasets (ipv4 + domains)"));
        let load_line = plan
            .content
            .lines()
            .find(|line| line.contains("sid:9300001"))
            .expect("应生成 IP dataset 规则");
        let normalized_ips = ips.display().to_string().replace('\\', "/");
        assert!(
            load_line.contains(&format!("load {normalized_ips};")),
            "{load_line}"
        );
        for sid in ["sid:9300001", "sid:9300002", "sid:9300003"] {
            assert!(plan.content.contains(sid), "缺少 {sid}: {}", plan.content);
        }
        assert!(!plan.content.contains("# ThreatFox datasets not installed"));

        let active = paths
            .service_data_dir()
            .join("network-detection")
            .join("suricata")
            .join("active.rules");
        write_active_rules(&active, &plan).unwrap();
        let written = std::fs::read_to_string(&active).unwrap();
        assert!(written.contains("sid:9300001"));
        assert!(written.contains("sid:9300002"));
        assert!(written.contains("sid:9300003"));
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn diagnostics_report_missing_suricata_rules_and_import_remedies() {
        let (base, _shared, service) = service_with_shared("diagnose");
        let settings = NetworkDetectionSettingsDto {
            enabled: true,
            ..NetworkDetectionSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(view.status.suricata_path.is_none());
        assert!(!view.status.suricata_candidates.is_empty());
        assert!(!view.status.rules_ready);
        assert!(view.status.missing_rule_files.contains(&"malware.rules".to_string()));
        assert!(view.status.rules_dir.ends_with("rules"));

        let source = base.join("emerging-malware.rules");
        std::fs::write(&source, "alert tcp any any -> any any (msg:\"m\"; sid:1;)\n").unwrap();
        let imported = service.import_rules(&source.to_string_lossy()).unwrap();
        assert!(imported.status.rules_ready, "{:?}", imported.status);
        assert!(!imported
            .status
            .missing_rule_files
            .contains(&"malware.rules".to_string()));
        assert!(imported.status.last_error.is_none());
        assert!(service.import_rules("").is_err());
        assert!(service.import_rules(&base.join("missing.tar.gz").to_string_lossy()).is_err());

        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let manual = NetworkDetectionService::new_with_exe(
            &paths,
            log.clone(),
            Arc::new(NetworkBlockService::new(log)),
            None,
        );
        let fake_exe_dir = base.join("suricata-custom");
        std::fs::create_dir_all(&fake_exe_dir).unwrap();
        let fake_exe = fake_exe_dir.join("suricata.exe");
        std::fs::write(&fake_exe, b"MZ").unwrap();
        let view = manual.set_suricata_exe(&fake_exe.to_string_lossy()).unwrap();
        assert_eq!(
            view.status.suricata_path.as_deref(),
            Some(fake_exe.to_string_lossy().as_ref())
        );
        assert!(manual.set_suricata_exe(&source.to_string_lossy()).is_err());

        let _ = std::fs::remove_dir_all(base);
    }
