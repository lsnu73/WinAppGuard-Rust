use super::*;
    use std::sync::atomic::AtomicU32;

    fn setup(
        tag: &str,
    ) -> (
        std::path::PathBuf,
        AppPaths,
        FileLog,
        Arc<NetworkBlockService>,
    ) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-ids-svc-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let block = Arc::new(NetworkBlockService::new(log.clone()));
        (base, paths, log, block)
    }

    #[test]
    fn default_disabled_and_configure_persists_and_reloads() {
        let (base, paths, log, block) = setup("config");
        let service = IdsService::new(&paths, log.clone(), block.clone());
        let view = service.query();
        assert!(!view.status.enabled);
        assert!(!view.settings.enabled);
        assert!(!view.status.collecting);

        let configured = IdsService::new(&paths, log.clone(), block);
        let view2 = configured.query();
        assert!(!view2.settings.enabled);

        let settings = IdsSettingsDto {
            enabled: true,
            sensitivity: "weird".to_string(),
            retention_days: 99,
            ioc_min_confidence: 500,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(view.settings.enabled);
        assert_eq!(view.settings.sensitivity, "standard");
        assert_eq!(view.settings.retention_days, 30);
        assert_eq!(view.settings.ioc_min_confidence, 100);
        assert!(view.status.enabled);

        let reloaded =
            IdsService::new(&paths, log.clone(), Arc::new(NetworkBlockService::new(log)));
        let v = reloaded.query();
        assert!(v.settings.enabled);
        assert_eq!(v.settings.sensitivity, "standard");

        let conservative = IdsSettingsDto {
            sensitivity: "conservative".to_string(),
            retention_days: 7,
            ioc_min_confidence: 50,
            ..IdsSettingsDto::default()
        };
        let v = service.configure(&conservative);
        assert_eq!(v.settings.sensitivity, "conservative");
        assert_eq!(v.settings.retention_days, 7);
        assert_eq!(v.settings.ioc_min_confidence, 50);

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn configure_restarts_collection_after_service_was_stopped() {
        let (base, paths, log, block) = setup("restart-after-stop");
        let service = Arc::new(IdsService::new(&paths, log, block));
        service.bind_self(&service);
        service.start().unwrap();
        service.stop();
        assert!(!service.query().status.collecting);

        let settings = IdsSettingsDto {
            enabled: true,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(view.status.enabled);
        assert!(view.status.collecting, "{:?}", view.status);
        service.stop();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn ack_ack_all_suppress_remove_expiry_and_clear() {
        let (base, paths, log, block) = setup("ack");
        let service = IdsService::new(&paths, log, block);
        let settings = IdsSettingsDto {
            enabled: false,
            ..IdsSettingsDto::default()
        };
        service.configure(&settings);

        // 直接注入告警以测试管理操作
        {
            let mut state = service.lock_state();
            for i in 1..=3 {
                state.alerts.push(IdsAlertDto {
                    id: format!("ids-{i}"),
                    time_unix_ms: 1000 + i,
                    rule_id: "beacon".to_string(),
                    rule_name: "beacon".to_string(),
                    target: "203.0.113.9".to_string(),
                    remote_address: Some("203.0.113.10".to_string()),
                    remote_port: 443,
                    status: "new".to_string(),
                    ..IdsAlertDto::default()
                });
            }
        }
        let view = service.ack(Some("ids-1")).unwrap();
        assert_eq!(
            view.alerts.iter().find(|a| a.id == "ids-1").unwrap().status,
            "ack"
        );
        assert!(service.ack(Some("nope")).unwrap_err().contains("未找到"));
        let view = service.ack(None).unwrap();
        assert_eq!(view.status.alerts_new, 0);
        assert!(view.alerts.iter().all(|a| a.status == "ack"));

        // 从告警构造抑制（限时）
        let req = IdsCommandRequest {
            ids_alert_id: Some("ids-2".to_string()),
            ids_suppress_hours: Some(2),
            ..IdsCommandRequest::default()
        };
        let view = service.suppress(&req).unwrap();
        assert_eq!(view.suppressions.len(), 1);
        let sup = &view.suppressions[0];
        assert!(sup.id.starts_with("sup-"));
        assert_eq!(sup.rule_id, "beacon");
        assert!(sup.until_unix_ms.is_some());
        assert_eq!(view.status.suppression_count, 1);

        // 手动添加永久抑制
        let req = IdsCommandRequest {
            ids_suppression: Some(IdsSuppressionDto {
                id: String::new(),
                rule_id: String::new(),
                process_path: Some("C:\\Apps\\X.exe".to_string()),
                process_name: None,
                target: Some("203.0.113.5".to_string()),
                until_unix_ms: None,
            }),
            ..IdsCommandRequest::default()
        };
        let view = service.suppress(&req).unwrap();
        assert_eq!(view.suppressions.len(), 2);
        assert!(view.suppressions.iter().any(|s| s.rule_id == "*"));
        let manual_id = view
            .suppressions
            .iter()
            .find(|s| s.process_path.is_some())
            .unwrap()
            .id
            .clone();

        // 按 idsRemoveSuppressionIds 删除
        let req = IdsCommandRequest {
            ids_remove_suppression_ids: Some(vec![manual_id]),
            ..IdsCommandRequest::default()
        };
        let view = service.suppress(&req).unwrap();
        assert_eq!(view.suppressions.len(), 1);

        // 空操作报错
        assert!(service
            .suppress(&IdsCommandRequest::default())
            .unwrap_err()
            .contains("缺少"));

        // 清空告警保留抑制
        let view = service.clear();
        assert!(view.alerts.is_empty());
        assert_eq!(view.suppressions.len(), 1);

        // 过期抑制在查询时过滤
        {
            let mut state = service.lock_state();
            state.suppressions.push(IdsSuppressionDto {
                id: "expired".to_string(),
                rule_id: "*".to_string(),
                until_unix_ms: Some(1),
                ..IdsSuppressionDto::default()
            });
        }
        let view = service.query();
        assert!(!view.suppressions.iter().any(|s| s.id == "expired"));

        // 移除全部
        let req = IdsCommandRequest {
            ids_remove_suppression: true,
            ..IdsCommandRequest::default()
        };
        let view = service.suppress(&req).unwrap();
        assert!(view.suppressions.is_empty());

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn injected_flow_and_dns_hits_produce_alerts_through_tick() {
        let (base, paths, log, block) = setup("hit");
        // 准备最小 IOC 文件命中 203.0.113.77
        let ioc_dir = paths.service_data_dir().join("threatfox");
        std::fs::create_dir_all(&ioc_dir).unwrap();
        std::fs::write(
            ioc_dir.join("full.csv"),
            "# ThreatFox\nfirst_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,malware,confidence_level\n2026-11-28 13:05:07 UTC,1,203.0.113.77,ip:port,botnet,cc,90\n",
        )
        .unwrap();
        let service = IdsService::new(&paths, log, block);
        let settings = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 75,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(view.status.ioc_loaded, "IOC 应加载: {:?}", view.status);
        assert!(view.status.ioc_count >= 1);

        service.observe_flow(FlowObservation {
            pid: 4321,
            process_name: "evil.exe".to_string(),
            process_path: Some(r"C:\Apps\evil.exe".to_string()),
            remote_ip: "203.0.113.77".to_string(),
            remote_port: 443,
            local_ip: "192.0.2.10".to_string(),
            local_port: 50000,
            protocol: "TCP".to_string(),
            outbound: true,
            bytes: 100,
            tcp_connect: true,
            timestamp_ms: clock::now_unix_ms(),
        });
        service.tick(clock::now_unix_ms());
        let view = service.query();
        assert!(
            view.alerts.iter().any(|a| a.rule_id == "ioc"),
            "{:?}",
            view.alerts
        );
        assert!(view.status.alerts_new >= 1);
        assert!(view.status.ioc_matches >= 1);
        let alert = view
            .alerts
            .iter()
            .find(|a| a.rule_id == "ioc")
            .unwrap()
            .clone();
        assert_eq!(alert.endpoint_kind, "ip");
        assert!(alert.remote_address.as_deref() == Some("203.0.113.77"));

        // 通过告警封禁（非管理员下 WFP 失败不影响记录）
        let blocked = service.block_alert(&alert.id, 10).unwrap();
        assert_eq!(
            blocked
                .alerts
                .iter()
                .find(|a| a.id == alert.id)
                .unwrap()
                .status,
            "blocked"
        );
        assert_eq!(blocked.status.alerts_new, 0);
        assert!(service
            .block_alert("nope", 5)
            .unwrap_err()
            .contains("未找到"));

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn ioc_missing_does_not_crash_and_retention_trims() {
        let (base, paths, log, block) = setup("missing");
        let service = IdsService::new(&paths, log, block);
        let settings = IdsSettingsDto {
            enabled: true,
            retention_days: 1,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(!view.status.ioc_loaded);
        assert!(view.status.ioc_last_error.is_none());
        assert!(view.status.ioc_last_attempt_unix_ms.is_some());

        // 注入过期告警与当前告警
        let now = clock::now_unix_ms();
        {
            let mut state = service.lock_state();
            state.alerts.push(IdsAlertDto {
                id: "old".to_string(),
                time_unix_ms: now - 3 * 86_400_000,
                ..IdsAlertDto::default()
            });
            state.alerts.push(IdsAlertDto {
                id: "fresh".to_string(),
                time_unix_ms: now,
                ..IdsAlertDto::default()
            });
        }
        service.tick(now);
        let view = service.query();
        assert_eq!(view.alerts.len(), 1);
        assert_eq!(view.alerts[0].id, "fresh");

        // 1050 条上限裁剪
        {
            let mut state = service.lock_state();
            for i in 0..1050 {
                state.alerts.push(IdsAlertDto {
                    id: format!("bulk-{i}"),
                    time_unix_ms: now,
                    ..IdsAlertDto::default()
                });
            }
        }
        service.tick(now);
        assert_eq!(service.query().alerts.len(), MAX_ALERTS);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn module_start_stop_and_reload_persists_alerts() {
        let (base, paths, log, _block) = setup("module");
        let shared = ServiceShared::new(paths.clone(), log.clone());
        let module = IdsModule::new();
        assert_eq!(module.name(), "ids");
        assert_eq!(module.order(), 100);
        let detail = module.start(&shared).expect("ids module start");
        assert!(!detail.is_empty());
        {
            let mut state = shared.ids.lock_state();
            state.alerts.push(IdsAlertDto {
                id: "ids-persist".to_string(),
                time_unix_ms: clock::now_unix_ms(),
                ..IdsAlertDto::default()
            });
        }
        shared.ids.persist();
        module.stop();
        module.stop();
        let reloaded = IdsService::new(
            &paths,
            log,
            Arc::new(NetworkBlockService::new(FileLog::new(
                "test",
                paths.service_logs_dir(),
                1,
            ))),
        );
        assert!(reloaded
            .query()
            .alerts
            .iter()
            .any(|a| a.id == "ids-persist"));
        let _ = std::fs::remove_dir_all(base);
    }

    const CSV_HEADER: &str =
        "first_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,malware,confidence_level";

    fn ioc_csv(lines: &[&str]) -> String {
        let mut all = vec![CSV_HEADER];
        all.extend_from_slice(lines);
        all.join("\n")
    }

    #[test]
    fn ioc_status_reports_ops_fields_and_keeps_old_library_on_failure() {
        let (base, paths, log, block) = setup("iocops");
        let tf = paths.service_data_dir().join("threatfox");
        std::fs::create_dir_all(&tf).unwrap();
        let csv_path = tf.join("full.csv");
        std::fs::write(
            &csv_path,
            ioc_csv(&[
                "# Last updated: 2026-11-28 13:05:07 UTC",
                "2026-11-28 13:05:07 UTC,1,203.0.113.77,ip:port,botnet,cc,90",
                "broken,row",
            ]),
        )
        .unwrap();
        std::fs::write(
            tf.join("datasets.json"),
            r#"{"source":"threatfox/full.csv","minConfidence":75,"ips":12,"domains":34,"generatedUtc":"2026-11-28T13:05:07Z"}"#,
        )
        .unwrap();

        let service = IdsService::new(&paths, log, block);
        let settings = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 75,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(view.status.ioc_loaded, "{:?}", view.status);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_bad_lines, 1);
        assert_eq!(view.status.ioc_source_unix_ms, Some(1_795_871_107_000));
        assert!(view.status.ioc_last_attempt_unix_ms.is_some());
        assert!(view.status.ioc_last_error.is_none());
        assert_eq!(
            view.status.ioc_dataset_generated_unix_ms,
            Some(1_795_871_107_000)
        );
        assert_eq!(view.status.ioc_dataset_ip_count, 12);
        assert_eq!(view.status.ioc_dataset_domain_count, 34);
        assert_eq!(view.status.ioc_dataset_min_confidence, 75);
        let first_attempt = view.status.ioc_last_attempt_unix_ms;

        // 改阈值走 reload（基于已加载文本重新过滤），无错误且保留坏行计数。
        let relaxed = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 50,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&relaxed);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_min_confidence, 50);
        assert_eq!(view.status.ioc_bad_lines, 1);
        assert!(view.status.ioc_last_error.is_none());
        assert!(view.status.ioc_last_attempt_unix_ms >= first_attempt);

        // 磁盘 CSV 变化后再次加载：新库生效，旧匹配消失，坏行数更新。
        std::fs::write(
            &csv_path,
            ioc_csv(&[
                "# Last updated: 2026-11-29 00:00:00 UTC",
                "2026-11-29 00:00:00 UTC,2,evil.example.com,domain,botnet,rat,80",
                "2026-11-29 00:00:00 UTC,3,not-an-ip,ip:port,botnet,rat,90",
                "too,few",
            ]),
        )
        .unwrap();
        let view = service.configure(&relaxed);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_bad_lines, 2);
        assert_eq!(
            view.status.ioc_source_unix_ms,
            Some(1_795_910_400_000),
            "source 应更新为新文件头"
        );
        assert!(view.status.ioc_last_error.is_none());
        {
            let store = service.ioc.lock().unwrap();
            assert!(store.match_ip("203.0.113.77").is_none());
            assert!(store.match_domain("evil.example.com").is_some());
        }

        // 文件损坏：加载失败保留旧库、旧坏行与旧 source，并记录错误。
        std::fs::write(&csv_path, "this,is,not,valid,threatfox\n").unwrap();
        let view = service.configure(&relaxed);
        assert!(view.status.ioc_loaded);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_bad_lines, 2);
        assert_eq!(view.status.ioc_source_unix_ms, Some(1_795_910_400_000));
        let err = view.status.ioc_last_error.expect("应记录加载错误");
        assert!(err.contains("ThreatFox"), "{err}");
        assert!(err.contains("保留旧库"), "{err}");
        assert!(view.status.ioc_last_attempt_unix_ms >= first_attempt);
        {
            let store = service.ioc.lock().unwrap();
            assert!(store.match_domain("evil.example.com").is_some());
        }

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn configure_reload_failure_keeps_old_library_and_threshold() {
        let (base, paths, log, block) = setup("reloadfail");
        let tf = paths.service_data_dir().join("threatfox");
        std::fs::create_dir_all(&tf).unwrap();
        std::fs::write(
            tf.join("full.csv"),
            ioc_csv(&["2026-11-28 13:05:07 UTC,1,203.0.113.88,ip:port,botnet,cc,80"]),
        )
        .unwrap();
        let service = IdsService::new(&paths, log, block);
        let settings = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 75,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_min_confidence, 75);

        // reload 过滤后 0 条 -> 失败，保留旧库与旧阈值并记录错误。
        let strict = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 100,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&strict);
        assert_eq!(view.settings.ioc_min_confidence, 100);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_min_confidence, 75);
        assert!(view.status.ioc_bad_lines == 0);
        let err = view.status.ioc_last_error.expect("应记录 reload 错误");
        assert!(err.contains("重新过滤"), "{err}");
        assert!(view.status.ioc_last_attempt_unix_ms.is_some());
        {
            let store = service.ioc.lock().unwrap();
            assert!(store.match_ip("203.0.113.88").is_some());
            assert_eq!(store.min_confidence(), 75);
        }

        // 放宽阈值后 reload 成功，清除错误。
        let loose = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 50,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&loose);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_min_confidence, 50);
        assert!(view.status.ioc_last_error.is_none());

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn dataset_manifest_missing_or_corrupt_defaults_and_supports_script_format() {
        let (base, paths, log, block) = setup("dataset");
        let service = IdsService::new(&paths, log, block);
        let view = service.query();
        assert_eq!(view.status.ioc_dataset_generated_unix_ms, None);
        assert_eq!(view.status.ioc_dataset_ip_count, 0);
        assert_eq!(view.status.ioc_dataset_domain_count, 0);
        assert_eq!(view.status.ioc_dataset_min_confidence, 0);
        assert_eq!(view.status.ioc_bad_lines, 0);
        assert_eq!(view.status.ioc_last_attempt_unix_ms, None);

        let tf = paths.service_data_dir().join("threatfox");
        std::fs::create_dir_all(&tf).unwrap();
        let manifest = tf.join("datasets.json");
        std::fs::write(&manifest, "{not json").unwrap();
        let view = service.query();
        assert_eq!(view.status.ioc_dataset_generated_unix_ms, None);
        assert_eq!(view.status.ioc_dataset_ip_count, 0);

        // generate-datasets.ps1 输出 "yyyy-MM-dd HH:mm:ss"（无时区，按 UTC）。
        std::fs::write(
            &manifest,
            r#"{"minConfidence":80,"ips":7,"domains":9,"generatedUtc":"2026-11-28 13:05:07"}"#,
        )
        .unwrap();
        let view = service.query();
        assert_eq!(
            view.status.ioc_dataset_generated_unix_ms,
            Some(1_795_871_107_000)
        );
        assert_eq!(view.status.ioc_dataset_ip_count, 7);
        assert_eq!(view.status.ioc_dataset_domain_count, 9);
        assert_eq!(view.status.ioc_dataset_min_confidence, 80);

        std::fs::write(&manifest, r#"{"generatedUtc":"not-a-time"}"#).unwrap();
        let view = service.query();
        assert_eq!(view.status.ioc_dataset_generated_unix_ms, None);
        assert_eq!(view.status.ioc_dataset_ip_count, 0);
        assert_eq!(view.status.ioc_dataset_min_confidence, 0);

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn missing_ioc_reports_path_and_import_validates_and_reloads() {
        let (base, paths, log, block) = setup("ioc-import");
        let service = IdsService::new(&paths, log, block);
        let settings = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 75,
            ..IdsSettingsDto::default()
        };
        service.configure(&settings);
        let view = service.query();
        assert!(!view.status.ioc_loaded);
        assert!(!view.status.ioc_file_exists);
        assert!(view.status.ioc_expected_path.ends_with("threatfox\\full.csv")
            || view.status.ioc_expected_path.ends_with("threatfox/full.csv"));

        let csv = "# ThreatFox\nfirst_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,malware,confidence_level\n2026-11-28 13:05:07 UTC,1,203.0.113.77,ip:port,botnet,cc,90\n";
        let source = base.join("downloaded.csv");
        std::fs::write(&source, csv).unwrap();
        let view = service.import_ioc(&source.to_string_lossy()).unwrap();
        assert!(view.status.ioc_loaded, "{:?}", view.status);
        assert!(view.status.ioc_file_exists);
        assert!(view.status.ioc_count >= 1);
        assert!(paths.service_data_dir().join("threatfox").join("full.csv").is_file());

        let bad = base.join("bad.csv");
        std::fs::write(&bad, "not,a,valid,threatfox,csv").unwrap();
        assert!(service.import_ioc(&bad.to_string_lossy()).is_err());
        // 校验失败不得覆盖已加载文件。
        let after = service.query();
        assert!(after.status.ioc_loaded);
        assert!(after.status.ioc_count >= 1);
        assert!(service.import_ioc("").is_err());
        assert!(service.import_ioc(&base.join("missing.csv").to_string_lossy()).is_err());

        let _ = std::fs::remove_dir_all(base);
    }
