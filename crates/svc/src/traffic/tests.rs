use super::*;
    use corelib::JsonStateFile;
    use npcap::packet::ParsedPacket;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;

    const BASE_SEC: i64 = 1_700_000_000;
    const BASE_MS: i64 = BASE_SEC * 1000;

    fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-svc-traffic-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
        (paths, base)
    }

    fn open_history(paths: &AppPaths) -> Arc<HistoryDb> {
        Arc::new(HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap())
    }

    fn new_service(paths: &AppPaths, history: Arc<HistoryDb>) -> TrafficService {
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        TrafficService::new(paths, log, history)
    }

    fn tcp_packet(src_port: u16, dst_port: u16) -> ParsedPacket {
        ParsedPacket {
            protocol: TransportProtocol::Tcp,
            src_ip: "192.0.2.1".parse().unwrap(),
            dst_ip: "198.51.100.2".parse().unwrap(),
            src_port,
            dst_port,
        }
    }

    fn udp_packet(src_port: u16, dst_port: u16) -> ParsedPacket {
        ParsedPacket {
            protocol: TransportProtocol::Udp,
            src_ip: "192.0.2.1".parse().unwrap(),
            dst_ip: "198.51.100.2".parse().unwrap(),
            src_port,
            dst_port,
        }
    }

    fn cleanup(service: TrafficService, base: PathBuf) {
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn ingest_tcp_upload_download_udp_and_unknown_owner() {
        let (paths, base) = temp_paths("ingest");
        let history = open_history(&paths);
        let service = new_service(&paths, history);

        let browser = PortOwner::new(100, r"C:\Apps\Browser.exe");
        let dns = PortOwner::new(200, r"C:\Apps\Dns.exe");
        service.register_owner_for_test(TransportProtocol::Tcp, 51515, browser.clone());
        service.register_owner_for_test(TransportProtocol::Tcp, 443, browser.clone());
        service.register_owner_for_test(TransportProtocol::Udp, 5353, dns.clone());

        // TCP 上传：源端口命中本地归属
        service.ingest_for_test(
            "dev0",
            &tcp_packet(51515, 443),
            1000,
            Some(&browser),
            BASE_MS + 100,
        );
        // TCP 下载：目的端口命中本地归属（owner 由归属表解析）
        service.ingest_for_test("dev0", &tcp_packet(80, 51515), 2500, None, BASE_MS + 200);
        // UDP 上传/下载
        service.ingest_with_direction_for_test(
            "dev0",
            &udp_packet(5353, 53),
            300,
            traffic::TrafficDirection::Outbound,
            Some(&dns),
            BASE_MS + 250,
        );
        service.ingest_with_direction_for_test(
            "dev0",
            &udp_packet(53, 5353),
            700,
            traffic::TrafficDirection::Inbound,
            Some(&dns),
            BASE_MS + 260,
        );
        // 未知归属
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(40000, 50000),
            90,
            traffic::TrafficDirection::Unattributed,
            None,
            BASE_MS + 270,
        );

        let view = service.query_at(BASE_MS + 300);
        assert!(!view.status.collecting);
        assert!(!view.status.paused);
        assert_eq!(view.programs.len(), 3);
        let keys: Vec<&str> = view.programs.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![r"c:\apps\browser.exe", r"c:\apps\dns.exe", "unattributed"]
        );

        let browser_view = &view.programs[0];
        assert_eq!(browser_view.name, "Browser.exe");
        assert_eq!(browser_view.pids, vec![100]);
        assert!(browser_view.is_path_known);
        assert_eq!(browser_view.bytes_in, 2500);
        assert_eq!(browser_view.bytes_out, 1000);
        assert_eq!(browser_view.tcp_bytes_in, 2500);
        assert_eq!(browser_view.tcp_bytes_out, 1000);
        assert_eq!(browser_view.udp_bytes_in, 0);
        assert_eq!(browser_view.packets_in, 1);
        assert_eq!(browser_view.packets_out, 1);

        let dns_view = &view.programs[1];
        assert_eq!(dns_view.bytes_in, 700);
        assert_eq!(dns_view.bytes_out, 300);
        assert_eq!(dns_view.udp_bytes_in, 700);
        assert_eq!(dns_view.udp_bytes_out, 300);
        assert_eq!(dns_view.tcp_bytes_in, 0);
        assert_eq!(dns_view.tcp_bytes_out, 0);

        let unknown = &view.programs[2];
        assert_eq!(unknown.key, "unattributed");
        assert_eq!(unknown.name, "未知程序");
        assert!(unknown.path.is_none());
        assert!(!unknown.is_path_known);
        assert_eq!(unknown.bytes_in, 90);
        assert_eq!(unknown.packets_in, 1);

        assert_eq!(view.adapters.len(), 1);
        let adapter = &view.adapters[0];
        assert_eq!(adapter.device, "dev0");
        assert_eq!(adapter.state, "running");
        assert_eq!(adapter.bytes_in, 3290);
        assert_eq!(adapter.bytes_out, 1300);
        assert_eq!(adapter.tcp_bytes_in, 2590);
        assert_eq!(adapter.tcp_bytes_out, 1000);
        assert_eq!(adapter.udp_bytes_in, 700);
        assert_eq!(adapter.udp_bytes_out, 300);
        assert_eq!(adapter.tcp_packets, 3);
        assert_eq!(adapter.udp_packets, 2);
        assert_eq!(adapter.received, 5);

        assert_eq!(view.status.adapter_count, 1);
        assert_eq!(view.status.failed_adapter_count, 0);
        assert_eq!(view.status.rate_in_bps, 3290 / 3);
        assert_eq!(view.status.rate_out_bps, 1300 / 3);
        assert_eq!(view.status.pps, 5);
        assert_eq!(view.status.dropped, 0);
        assert_eq!(view.series.bytes_in.len(), traffic::SERIES_POINTS);
        assert_eq!(view.series.bytes_out.len(), traffic::SERIES_POINTS);
        assert_eq!(*view.series.bytes_in.last().unwrap(), 3290);
        assert_eq!(*view.series.bytes_out.last().unwrap(), 1300);
        assert_eq!(
            view.series.start_unix_ms,
            (BASE_SEC - (traffic::SERIES_POINTS as i64 - 1)) * 1000
        );

        cleanup(service, base);
    }

    #[test]
    fn persist_and_reload_across_service_instances() {
        let (paths, base) = temp_paths("persist");
        let history = open_history(&paths);
        let service = new_service(&paths, history.clone());
        let browser = PortOwner::new(100, r"C:\Apps\Browser.exe");
        let dns = PortOwner::new(200, r"C:\Apps\Dns.exe");
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(51515, 443),
            1500,
            traffic::TrafficDirection::Outbound,
            Some(&browser),
            BASE_MS + 100,
        );
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(80, 51515),
            3500,
            traffic::TrafficDirection::Inbound,
            Some(&browser),
            BASE_MS + 200,
        );
        service.ingest_with_direction_for_test(
            "dev0",
            &udp_packet(5353, 53),
            400,
            traffic::TrafficDirection::Outbound,
            Some(&dns),
            BASE_MS + 300,
        );
        let before = service.query_at(BASE_MS + 400);
        service.persist_now().unwrap();

        let persisted_programs: Vec<_> = history.load_traffic_programs().unwrap();
        let persisted_adapters: Vec<_> = history.load_traffic_adapters().unwrap();
        assert_eq!(persisted_programs.len(), 2);
        assert_eq!(persisted_adapters.len(), 1);
        drop(service);

        let reloaded = new_service(&paths, history);
        let view = reloaded.query_at(BASE_MS + 500);
        assert_eq!(view.programs.len(), before.programs.len());
        let browser_view = view
            .programs
            .iter()
            .find(|p| p.key == r"c:\apps\browser.exe")
            .unwrap();
        assert_eq!(browser_view.bytes_in, 3500);
        assert_eq!(browser_view.bytes_out, 1500);
        assert_eq!(browser_view.tcp_bytes_in, 3500);
        assert_eq!(browser_view.tcp_bytes_out, 1500);
        let dns_view = view
            .programs
            .iter()
            .find(|p| p.key == r"c:\apps\dns.exe")
            .unwrap();
        assert_eq!(dns_view.udp_bytes_out, 400);
        assert_eq!(dns_view.bytes_out, 400);
        assert_eq!(view.adapters.len(), 1);
        assert_eq!(view.adapters[0].bytes_in, 3500);
        assert_eq!(view.adapters[0].bytes_out, 1900);

        cleanup(reloaded, base);
    }

    #[test]
    fn clear_resets_db_aggregator_curve_and_started_time() {
        let (paths, base) = temp_paths("clear");
        let settings_path = paths.service_state_file(SETTINGS_FILE_NAME);
        let settings_file = JsonStateFile::new(&settings_path, SETTINGS_SCHEMA);
        let initial = TrafficSettingsState {
            paused: false,
            default_route_only: false,
            device_name: String::new(),
            started_unix_ms: 1234,
        };
        settings_file.save(&initial).unwrap();

        let history = open_history(&paths);
        let service = new_service(&paths, history.clone());
        assert_eq!(service.query_at(BASE_MS).status.started_unix_ms, 1234);

        let browser = PortOwner::new(100, r"C:\Apps\Browser.exe");
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(51515, 443),
            500,
            traffic::TrafficDirection::Outbound,
            Some(&browser),
            BASE_MS + 100,
        );
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(80, 51515),
            900,
            traffic::TrafficDirection::Inbound,
            Some(&browser),
            BASE_MS + 200,
        );
        service.persist_now().unwrap();
        assert_eq!(history.load_traffic_programs().unwrap().len(), 1);
        assert_eq!(history.load_traffic_adapters().unwrap().len(), 1);

        let cleared = service.clear();
        assert_eq!(cleared.deleted_programs, 1);
        assert!(cleared.view.programs.is_empty());
        assert!(cleared.view.adapters.is_empty());
        assert!(cleared.view.series.bytes_in.iter().all(|v| *v == 0));
        assert!(cleared.view.series.bytes_out.iter().all(|v| *v == 0));
        assert!(cleared.view.status.started_unix_ms > 1234);
        assert_eq!(
            cleared.view.status.started_unix_ms,
            cleared
                .view
                .status
                .started_unix_ms
                .max(corelib::clock::now_unix_ms() - 5000)
        );
        assert!(history.load_traffic_programs().unwrap().is_empty());
        assert!(history.load_traffic_adapters().unwrap().is_empty());
        assert_eq!(cleared.view.status.rate_in_bps, 0);
        assert_eq!(cleared.view.status.pps, 0);

        let saved_started = cleared.view.status.started_unix_ms;
        drop(service);
        let reloaded = new_service(&paths, history);
        let view = reloaded.query_at(BASE_MS + 10_000);
        assert!(view.programs.is_empty());
        assert_eq!(view.status.started_unix_ms, saved_started);

        cleanup(reloaded, base);
    }

    #[test]
    fn configure_persists_pause_and_device_settings() {
        let (paths, base) = temp_paths("configure");
        let history = open_history(&paths);
        let service = new_service(&paths, history.clone());

        let view = service.configure(TrafficConfigRequest {
            paused: Some(true),
            default_route_only: Some(true),
            device_name: Some("Ethernet".to_string()),
        });
        assert!(view.status.paused);
        assert!(view.status.default_route_only);
        assert_eq!(view.status.device_name.as_deref(), Some("Ethernet"));
        assert!(!view.status.collecting);

        let raw = fs::read_to_string(paths.service_state_file(SETTINGS_FILE_NAME)).unwrap();
        assert!(raw.contains("\"paused\": true"), "{raw}");
        assert!(raw.contains("\"defaultRouteOnly\": true"), "{raw}");
        assert!(raw.contains("\"deviceName\": \"Ethernet\""), "{raw}");

        // None 不改动，Some("") 清空
        let view = service.configure(TrafficConfigRequest {
            paused: None,
            default_route_only: None,
            device_name: Some("".to_string()),
        });
        assert!(view.status.paused);
        assert!(view.status.default_route_only);
        assert!(view.status.device_name.is_none());

        let view = service.configure(TrafficConfigRequest {
            paused: Some(false),
            default_route_only: None,
            device_name: Some("  Wi-Fi  ".to_string()),
        });
        assert!(!view.status.paused);
        assert_eq!(view.status.device_name.as_deref(), Some("Wi-Fi"));

        drop(service);
        let reloaded = new_service(&paths, history);
        let view = reloaded.query_at(BASE_MS);
        assert!(view.status.default_route_only);
        assert_eq!(view.status.device_name.as_deref(), Some("Wi-Fi"));
        assert!(!view.status.paused);

        // 暂停时 start 应直接返回成功且不进入采集
        let view = reloaded.configure(TrafficConfigRequest {
            paused: Some(true),
            default_route_only: None,
            device_name: None,
        });
        assert!(view.status.paused);
        let detail = reloaded.start().expect("paused start should be ok");
        assert!(detail.contains("暂停"), "{detail}");
        let view = reloaded.query_at(BASE_MS);
        assert!(!view.status.collecting);
        assert!(view.status.paused);
        assert!(view.status.last_error.is_none());

        cleanup(reloaded, base);
    }

    #[test]
    fn stop_is_idempotent_without_threads_and_persists() {
        let (paths, base) = temp_paths("stop");
        let history = open_history(&paths);
        let service = new_service(&paths, history.clone());
        let browser = PortOwner::new(100, r"C:\Apps\Browser.exe");
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(51515, 443),
            700,
            traffic::TrafficDirection::Outbound,
            Some(&browser),
            BASE_MS + 100,
        );
        service.stop();
        service.stop();
        let programs = history.load_traffic_programs().unwrap();
        assert_eq!(programs.len(), 1);
        assert_eq!(programs[0].bytes_out, 700);

        cleanup(service, base);
    }

    #[test]
    fn sample_factor_thresholds_match_legacy() {
        assert_eq!(sample_factor_for_pps(0), 1);
        assert_eq!(sample_factor_for_pps(199_999), 1);
        assert_eq!(sample_factor_for_pps(200_000), 1);
        assert_eq!(sample_factor_for_pps(200_001), 2);
        assert_eq!(sample_factor_for_pps(400_000), 2);
        assert_eq!(sample_factor_for_pps(400_001), 4);
        assert_eq!(sample_factor_for_pps(800_000), 4);
        assert_eq!(sample_factor_for_pps(800_001), 8);
        assert_eq!(sample_factor_for_pps(1_600_000), 8);
        assert_eq!(sample_factor_for_pps(1_600_001), 16);
        assert_eq!(sample_factor_for_pps(u64::MAX), 16);
    }

    #[test]
    fn wire_pps_from_delta_handles_one_second_and_slower_ticks() {
        assert_eq!(wire_pps_from_delta(0, Duration::from_secs(1)), 0);
        assert_eq!(
            wire_pps_from_delta(200_001, Duration::from_secs(1)),
            200_001
        );
        assert_eq!(
            wire_pps_from_delta(200_001, Duration::from_millis(1000)),
            200_001
        );
        assert_eq!(wire_pps_from_delta(4000, Duration::from_secs(2)), 2000);
        assert_eq!(wire_pps_from_delta(500, Duration::ZERO), 0);
    }

    #[test]
    fn high_pps_sampling_marks_status_scales_bytes_and_clear_resets() {
        let (paths, base) = temp_paths("sampling");
        let history = open_history(&paths);
        let service = new_service(&paths, history);

        let browser = PortOwner::new(100, r"C:\Apps\Browser.exe");
        service.register_owner_for_test(TransportProtocol::Tcp, 51515, browser.clone());

        // 初始为精确统计
        let view = service.query_at(BASE_MS);
        assert!(!view.status.sampled);
        assert_eq!(view.status.pps, 0);

        // 等于阈值不采样
        service.update_sampling_for_test(SAMPLE_THRESHOLD_PPS);
        let view = service.query_at(BASE_MS);
        assert!(!view.status.sampled);
        assert_eq!(view.status.pps, SAMPLE_THRESHOLD_PPS);

        // 超过阈值启用 1/4 采样（400001 -> factor 4）
        service.update_sampling_for_test(SAMPLE_THRESHOLD_PPS * 2 + 1);
        assert_eq!(service.inner.sample_factor.load(Ordering::SeqCst), 4);
        let view = service.query_at(BASE_MS + 100);
        assert!(view.status.sampled);
        assert_eq!(view.status.pps, 400_001);

        // 模拟抓包命中采样包：wire_len 500 放大 4 倍 = 2000，包计数仍为 1
        service.observe_wire_packet_for_test(
            "dev0",
            &tcp_packet(51515, 443),
            500,
            BASE_MS + 200,
            4,
        );
        let view = service.query_at(BASE_MS + 300);
        let program = &view.programs[0];
        assert_eq!(program.key, r"c:\apps\browser.exe");
        assert_eq!(program.bytes_out, 2000);
        assert_eq!(program.packets_out, 1);
        assert!(view.status.sampled);
        assert_eq!(view.status.pps, 400_001);
        assert_eq!(service.inner.wire_packets.load(Ordering::SeqCst), 1);

        // 速率回落：关闭采样，恢复精确展示
        service.update_sampling_for_test(SAMPLE_THRESHOLD_PPS);
        let view = service.query_at(BASE_MS + 400);
        assert!(!view.status.sampled);
        assert_eq!(service.inner.sample_factor.load(Ordering::SeqCst), 1);
        assert_eq!(view.status.pps, SAMPLE_THRESHOLD_PPS);

        // 重新进入采样后 clear 复位采样状态
        service.update_sampling_for_test(SAMPLE_THRESHOLD_PPS * 8 + 1);
        assert!(service.query_at(BASE_MS + 500).status.sampled);
        assert_eq!(service.inner.sample_factor.load(Ordering::SeqCst), 16);
        let cleared = service.clear();
        assert!(!cleared.view.status.sampled);
        assert_eq!(cleared.view.status.pps, 0);
        assert_eq!(service.inner.sample_factor.load(Ordering::SeqCst), 1);
        assert_eq!(service.inner.wire_packets.load(Ordering::SeqCst), 0);
        assert_eq!(service.inner.wire_pps.load(Ordering::SeqCst), 0);

        cleanup(service, base);
    }
