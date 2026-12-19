    use super::*;
    use contracts::AntiScanConfigureRequest;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;

    const BASE_SEC: i64 = 1_700_000_000;
    const BASE_MS: i64 = BASE_SEC * 1000;

    fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-svc-antiscan-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
        (paths, base)
    }

    fn new_service(paths: &AppPaths) -> AntiScanService {
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        AntiScanService::new_with_intervals(
            paths,
            log,
            Duration::from_millis(20),
            Duration::from_millis(50),
        )
    }

    fn alert(source: &str, severity: &str) -> Alert {
        Alert {
            source_ip: source.to_string(),
            protocol: "tcp".to_string(),
            severity: severity.to_string(),
            unique_ports: 24,
            unique_local_ips: 1,
            probe_count: 24,
            summary: format!("{source} 端口扫描"),
        }
    }

    #[test]
    fn default_disabled_query_is_lightweight() {
        let (paths, base) = temp_paths("disabled");
        let service = new_service(&paths);
        let view = service.query();
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);
        assert_eq!(view.status.blocked_count, 0);
        assert_eq!(view.status.event_count, 0);
        assert!(view.status.last_error.is_none());
        assert_eq!(view.settings.sensitivity, "standard");
        assert_eq!(view.settings.block_ttl_minutes, 10);
        // 启动后保持未启用状态且不启动抓包线程
        let detail = service.start().expect("start ok");
        assert!(detail.contains("未启用"), "{detail}");
        let view = service.query();
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);
        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn analyzer_integration_produces_events() {
        let (paths, base) = temp_paths("analyzer");
        let service = new_service(&paths);
        let source: IpAddr = "203.0.113.9".parse().unwrap();
        let local: IpAddr = "192.168.1.10".parse().unwrap();
        for port in 1..=2000u16 {
            service.ingest_syn_for_test(source, local, port, BASE_MS + i64::from(port));
            if !service.query().events.is_empty() {
                break;
            }
        }
        let view = service.query();
        assert!(!view.events.is_empty(), "扫描应产生反扫描事件");
        assert_eq!(view.events[0].source_ip, "203.0.113.9");
        assert!(view.events[0].id.starts_with("as-"));
        assert!(view.events[0].unique_ports > 0);
        assert!(view.status.event_count >= 1);
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn auto_block_respects_conditions_allow_list_and_cap() {
        let (paths, base) = temp_paths("autoblock");
        let service = new_service(&paths);
        service.configure(&AntiScanConfigureRequest {
            enabled: Some(false),
            sensitivity: None,
            detect_udp: None,
            detect_icmp: None,
            auto_block: Some(true),
            block_ttl_minutes: Some(5),
            allow_list: Some(vec![" 198.51.100.7 ".to_string(), "".to_string()]),
        });

        // 中危不封禁只记事件
        service.observe_alert_for_test(alert("203.0.113.1", "medium"), BASE_MS);
        let view = service.query();
        assert_eq!(view.events.len(), 1);
        assert!(view.blocks.is_empty());

        // 高危封禁
        service.observe_alert_for_test(alert("203.0.113.2", "high"), BASE_MS + 1000);
        let view = service.query();
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.blocks[0].source_ip, "203.0.113.2");
        assert_eq!(view.blocks[0].expires_unix_ms, BASE_MS + 1000 + 5 * 60_000);
        assert_eq!(view.status.blocked_count, 1);

        // 重复高危同源不重复封禁（仍记录告警事件）
        service.observe_alert_for_test(alert("203.0.113.2", "high"), BASE_MS + 2000);
        let view = service.query();
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.events.len(), 3);

        // 白名单源通过 analyzer 入口不产生事件
        let allow_source: IpAddr = "198.51.100.7".parse().unwrap();
        let local: IpAddr = "192.168.1.10".parse().unwrap();
        for port in 1..=100u16 {
            service.ingest_syn_for_test(allow_source, local, port, BASE_MS + 3000);
        }
        assert_eq!(service.query().events.len(), 3);

        // 白名单源直接 alert 也不封禁（事件仍记录）
        service.observe_alert_for_test(alert("198.51.100.7", "high"), BASE_MS + 4000);
        let view = service.query();
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.events.len(), 4);

        // 上限 32：已有 1 个，再补 40 个源，总数不超过 32
        for i in 0..40u16 {
            let source = format!("203.0.113.{}", 10 + i);
            service.observe_alert_for_test(alert(&source, "high"), BASE_MS + 5000 + i64::from(i));
        }
        let view = service.query();
        assert_eq!(view.blocks.len(), 32);
        assert_eq!(view.status.blocked_count, 32);
        assert!(view.blocks.iter().all(|b| b.source_ip != "198.51.100.7"));

        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn expired_blocks_are_released_and_events_trimmed() {
        let (paths, base) = temp_paths("expire");
        let service = new_service(&paths);
        service.configure(&AntiScanConfigureRequest {
            enabled: Some(false),
            sensitivity: None,
            detect_udp: None,
            detect_icmp: None,
            auto_block: Some(true),
            block_ttl_minutes: Some(1),
            allow_list: None,
        });
        service.observe_alert_for_test(alert("203.0.113.20", "high"), BASE_MS);
        assert_eq!(service.query().blocks.len(), 1);
        let removed = service.release_expired_for_test(BASE_MS + 60_000);
        assert_eq!(removed, 1);
        let view = service.query();
        assert!(view.blocks.is_empty());
        assert_eq!(view.status.blocked_count, 0);

        // 事件上限 1000
        for i in 0..1100u16 {
            service.observe_alert_for_test(
                alert(&format!("203.0.114.{}", 1 + i % 200), "medium"),
                BASE_MS + 100_000 + i64::from(i),
            );
        }
        assert_eq!(service.query().events.len(), 1000);
        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn configure_persists_and_reloads_with_restored_blocks() {
        let (paths, base) = temp_paths("persist");
        let service = new_service(&paths);
        let view = service.configure(&AntiScanConfigureRequest {
            enabled: Some(false),
            sensitivity: Some("Conservative".to_string()),
            detect_udp: None,
            detect_icmp: None,
            auto_block: Some(true),
            block_ttl_minutes: Some(30),
            allow_list: Some(vec![
                " 192.0.2.1 ".to_string(),
                "192.0.2.1".to_string(),
                "".to_string(),
                "192.0.2.2".to_string(),
            ]),
        });
        assert_eq!(view.settings.sensitivity, "conservative");
        assert_eq!(view.settings.block_ttl_minutes, 30);
        assert_eq!(view.settings.allow_list, vec!["192.0.2.1", "192.0.2.2"]);

        let alert_now = corelib::clock::now_unix_ms();
        service.observe_alert_for_test(alert("203.0.113.30", "high"), alert_now);
        assert_eq!(service.query().blocks.len(), 1);
        assert_eq!(service.query().events.len(), 1);

        // 非法 sensitivity 回落 standard，ttl 0 回落默认 10
        let view = service.configure(&AntiScanConfigureRequest {
            enabled: None,
            sensitivity: Some("aggressive".to_string()),
            detect_udp: None,
            detect_icmp: None,
            auto_block: None,
            block_ttl_minutes: Some(0),
            allow_list: None,
        });
        assert_eq!(view.settings.sensitivity, "standard");
        assert_eq!(view.settings.block_ttl_minutes, 10);
        // 恢复 conservative/30 供重载断言
        service.configure(&AntiScanConfigureRequest {
            enabled: None,
            sensitivity: Some("conservative".to_string()),
            detect_udp: None,
            detect_icmp: None,
            auto_block: None,
            block_ttl_minutes: Some(30),
            allow_list: None,
        });
        service.persist_now();
        drop(service);

        let reloaded = new_service(&paths);
        let view = reloaded.query();
        assert_eq!(view.settings.sensitivity, "conservative");
        assert_eq!(view.settings.block_ttl_minutes, 30);
        assert!(view.settings.auto_block);
        assert_eq!(view.settings.allow_list, vec!["192.0.2.1", "192.0.2.2"]);
        assert_eq!(view.events.len(), 1);
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.blocks[0].source_ip, "203.0.113.30");

        let raw = fs::read_to_string(paths.service_data_dir().join(STATE_RELATIVE)).unwrap();
        assert!(raw.contains("\"schema\": 1"), "{raw}");
        assert!(raw.contains("\"conservative\""), "{raw}");

        // 启动恢复：未过期封禁保留（WFP 不可用时也保留记录）
        let _ = reloaded.start();
        let view = reloaded.query();
        assert_eq!(view.blocks.len(), 1);
        reloaded.stop();
        drop(reloaded);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn release_and_clear_update_state_and_persist() {
        let (paths, base) = temp_paths("release");
        let service = new_service(&paths);
        service.configure(&AntiScanConfigureRequest {
            enabled: Some(false),
            sensitivity: None,
            detect_udp: None,
            detect_icmp: None,
            auto_block: Some(true),
            block_ttl_minutes: Some(10),
            allow_list: None,
        });
        service.observe_alert_for_test(alert("203.0.113.41", "high"), BASE_MS);
        service.observe_alert_for_test(alert("203.0.113.42", "high"), BASE_MS + 10);

        let view = service.release(Some("203.0.113.41"));
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.blocks[0].source_ip, "203.0.113.42");
        assert_eq!(view.events.len(), 2);

        let view = service.release(Some("203.0.113.41"));
        assert_eq!(view.blocks.len(), 1);

        let view = service.release(None);
        assert!(view.blocks.is_empty());
        assert_eq!(view.events.len(), 2);

        let view = service.clear();
        assert!(view.blocks.is_empty());
        assert!(view.events.is_empty());
        assert_eq!(view.status.event_count, 0);

        drop(service);
        let reloaded = new_service(&paths);
        let view = reloaded.query();
        assert!(view.blocks.is_empty());
        assert!(view.events.is_empty());
        assert!(view.settings.auto_block);
        drop(reloaded);
        let _ = fs::remove_dir_all(base);
    }

    fn configure_defaults(
        service: &AntiScanService,
        enabled: Option<bool>,
        detect_udp: Option<bool>,
        detect_icmp: Option<bool>,
    ) -> AntiScanView {
        service.configure(&AntiScanConfigureRequest {
            enabled,
            sensitivity: None,
            detect_udp,
            detect_icmp,
            auto_block: None,
            block_ttl_minutes: None,
            allow_list: None,
        })
    }

    #[test]
    fn default_status_reports_new_detection_fields() {
        let (paths, base) = temp_paths("defaults45");
        let service = new_service(&paths);
        let view = service.query();
        assert!(view.settings.detect_udp);
        assert!(view.settings.detect_icmp);
        assert!(view.status.detect_udp);
        assert!(view.status.detect_icmp);
        assert!(!view.status.udp_paused);
        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn udp_scan_produces_protocol_event_and_respects_listener_filter_and_toggle() {
        let (paths, base) = temp_paths("udp");
        let service = new_service(&paths);
        configure_defaults(&service, Some(false), Some(true), Some(true));
        service.set_udp_listeners_for_test(Vec::<u16>::new());

        let source: IpAddr = "203.0.113.60".parse().unwrap();
        let local: IpAddr = "192.168.1.10".parse().unwrap();
        // 每秒 1 个端口：10 秒窗口内 10 个 < 12，60 秒内 15 个 => medium。
        for index in 0..15u32 {
            service.ingest_udp_for_test(
                source,
                local,
                30_000 + index as u16,
                BASE_MS + i64::from(index) * 1_000,
            );
        }
        let view = service.query();
        assert_eq!(view.events.len(), 1, "{:?}", view.events);
        let event = &view.events[0];
        assert_eq!(event.source_ip, "203.0.113.60");
        assert_eq!(event.protocol, "udp");
        assert_eq!(event.severity, "medium");
        assert_eq!(event.unique_ports, 15);
        assert_eq!(event.unique_local_ips, 1);
        assert_eq!(event.probe_count, 15);

        // 12 个不同目标端口在 10 秒内 => high。
        let fast_source: IpAddr = "203.0.113.61".parse().unwrap();
        for port in 0..12u16 {
            service.ingest_udp_for_test(fast_source, local, 40_000 + port, BASE_MS + 100_000);
        }
        let view = service.query();
        assert_eq!(view.events.len(), 2);
        let fast_event = view
            .events
            .iter()
            .find(|event| event.source_ip == "203.0.113.61")
            .expect("fast udp event");
        assert_eq!(fast_event.protocol, "udp");
        assert_eq!(fast_event.severity, "high");
        assert_eq!(fast_event.unique_ports, 12);
        assert_eq!(fast_event.probe_count, 12);

        // 有人监听的端口（53）不计入 UDP 扫描。
        service.set_udp_listeners_for_test([53]);
        let listener_source: IpAddr = "203.0.113.62".parse().unwrap();
        for index in 0..50u32 {
            service.ingest_udp_for_test(
                listener_source,
                local,
                53,
                BASE_MS + 200_000 + i64::from(index) * 500,
            );
        }
        assert_eq!(service.query().events.len(), 2);

        // 关闭 detect_udp 后 UDP 不再产生事件。
        service.set_udp_listeners_for_test(Vec::<u16>::new());
        let view = configure_defaults(&service, None, Some(false), None);
        assert!(!view.status.detect_udp);
        assert!(!view.settings.detect_udp);
        assert!(view.status.detect_icmp);
        let disabled_source: IpAddr = "203.0.113.63".parse().unwrap();
        for port in 0..60u16 {
            service.ingest_udp_for_test(disabled_source, local, 50_000 + port, BASE_MS + 300_000);
        }
        assert_eq!(service.query().events.len(), 2);

        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn icmp_detection_honors_setting_and_produces_event() {
        let (paths, base) = temp_paths("icmp");
        let service = new_service(&paths);
        configure_defaults(&service, Some(false), Some(true), Some(true));

        let source: IpAddr = "203.0.113.70".parse().unwrap();
        let local: IpAddr = "192.168.1.10".parse().unwrap();
        // 每秒 1 个 Echo Request：20 个 => medium。
        for index in 0..20u32 {
            service.ingest_icmp_for_test(source, local, BASE_MS + i64::from(index) * 1_000);
        }
        let view = service.query();
        assert_eq!(view.events.len(), 1, "{:?}", view.events);
        let event = &view.events[0];
        assert_eq!(event.protocol, "icmp");
        assert_eq!(event.severity, "medium");
        assert_eq!(event.probe_count, 20);
        assert_eq!(event.unique_ports, 0);
        assert_eq!(event.unique_local_ips, 1);

        // 关闭 detect_icmp 后不再产生 ICMP 事件。
        let view = configure_defaults(&service, None, None, Some(false));
        assert!(!view.status.detect_icmp);
        assert!(!view.settings.detect_icmp);
        let disabled_source: IpAddr = "203.0.113.71".parse().unwrap();
        for index in 0..60u32 {
            service.ingest_icmp_for_test(
                disabled_source,
                local,
                BASE_MS + 100_000 + i64::from(index) * 100,
            );
        }
        assert_eq!(service.query().events.len(), 1);

        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn udp_safety_valve_pauses_and_recovers() {
        let (paths, base) = temp_paths("udpvalve");
        let service = new_service(&paths);
        configure_defaults(&service, Some(false), Some(true), Some(true));
        service.set_udp_listeners_for_test(Vec::<u16>::new());

        // 基线。
        assert!(!service.note_udp_stats(BASE_MS, 0, 0));
        // 恰好 1% 丢包不触发暂停。
        assert!(!service.note_udp_stats(BASE_MS + 30_000, 10, 990));
        assert!(!service.query().status.udp_paused);

        // 丢包率 20 / (20 + 990) > 1% => 暂停 10 分钟。
        assert!(service.note_udp_stats(BASE_MS + 60_000, 30, 1_980));
        let view = service.query();
        assert!(view.status.udp_paused);
        let paused_until = BASE_MS + 60_000 + 10 * 60_000;

        // 暂停期间 UDP 探测被忽略。
        let source: IpAddr = "203.0.113.80".parse().unwrap();
        let local: IpAddr = "192.168.1.10".parse().unwrap();
        for port in 0..60u16 {
            service.ingest_udp_for_test(source, local, 60_000 + port, BASE_MS + 60_001);
        }
        assert!(service.query().events.is_empty());

        // 暂停期间 TCP 检测不受影响。
        let tcp_source: IpAddr = "203.0.113.81".parse().unwrap();
        for port in 0..20u16 {
            service.ingest_syn_for_test(tcp_source, local, 1_000 + port, BASE_MS + 61_000);
        }
        let view = service.query();
        assert_eq!(view.events.len(), 1);
        assert_eq!(view.events[0].protocol, "tcp");
        assert!(view.status.udp_paused);

        // 暂停期间再次统计（丢包未增加）不会提前解除。
        assert!(service.note_udp_stats(BASE_MS + 90_000, 30, 3_000));

        // 到期后恢复（drop delta 0），UDP 重新产生事件。
        assert!(!service.note_udp_stats(paused_until, 30, 4_000));
        let view = service.query();
        assert!(!view.status.udp_paused);
        let recovered_source: IpAddr = "203.0.113.82".parse().unwrap();
        for index in 0..15u32 {
            service.ingest_udp_for_test(
                recovered_source,
                local,
                50_000 + index as u16,
                paused_until + 1_000 + i64::from(index) * 1_000,
            );
        }
        let view = service.query();
        let udp_event = view
            .events
            .iter()
            .find(|event| event.source_ip == "203.0.113.82")
            .expect("udp event after recovery");
        assert_eq!(udp_event.protocol, "udp");
        assert_eq!(udp_event.severity, "medium");

        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn configure_persists_detect_flags_and_event_protocol_fields() {
        let (paths, base) = temp_paths("detectflags");
        let service = new_service(&paths);
        let view = configure_defaults(&service, Some(false), Some(false), Some(false));
        assert!(!view.settings.detect_udp);
        assert!(!view.settings.detect_icmp);
        assert!(!view.status.detect_udp);
        assert!(!view.status.detect_icmp);

        let alert_now = corelib::clock::now_unix_ms();
        service.observe_alert_for_test(
            Alert {
                source_ip: "203.0.113.90".to_string(),
                protocol: "udp".to_string(),
                severity: "medium".to_string(),
                unique_ports: 15,
                unique_local_ips: 1,
                probe_count: 17,
                summary: "UDP 扫描".to_string(),
            },
            alert_now,
        );
        service.persist_now();
        drop(service);

        let reloaded = new_service(&paths);
        let view = reloaded.query();
        assert!(!view.settings.detect_udp);
        assert!(!view.settings.detect_icmp);
        assert!(!view.status.detect_udp);
        assert!(!view.status.detect_icmp);
        assert_eq!(view.events.len(), 1);
        assert_eq!(view.events[0].protocol, "udp");
        assert_eq!(view.events[0].probe_count, 17);

        // 部分更新只改指定开关。
        let view = configure_defaults(&reloaded, None, Some(true), None);
        assert!(view.settings.detect_udp);
        assert!(view.status.detect_udp);
        assert!(!view.settings.detect_icmp);
        assert!(!view.status.detect_icmp);
        reloaded.stop();
        drop(reloaded);

        let reloaded2 = new_service(&paths);
        let view = reloaded2.query();
        assert!(view.settings.detect_udp);
        assert!(!view.settings.detect_icmp);
        drop(reloaded2);
        let _ = fs::remove_dir_all(base);
    }
