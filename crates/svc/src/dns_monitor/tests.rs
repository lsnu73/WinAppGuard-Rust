use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;

    const BASE_MS: i64 = 1_700_000_000_000;
    const MIN_MS: i64 = 60_000;

    fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-svc-dnsmon-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
        (paths, base)
    }

    fn new_service(paths: &AppPaths) -> DnsMonitorService {
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        DnsMonitorService::new_with_maintenance_interval(paths, log, Duration::from_millis(20))
    }

    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty() {
                continue;
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// 构造 DNS 响应负载：单个问题 + 单个 A 记录（答案名用压缩指针指向问题名）。
    fn dns_a_response(qname: &str, ttl: u32, ip: [u8; 4]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1 标准响应
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        out.extend_from_slice(&encode_name(qname));
        out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
        out.extend_from_slice(&[0xC0, 0x0C]); // 压缩指针 -> 问题名
        out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        out.extend_from_slice(&ip);
        out
    }

    fn ethernet_header(ethertype: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 14];
        frame[0..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame[6..12].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
        frame[12..14].copy_from_slice(&ethertype.to_be_bytes());
        frame
    }

    fn ipv4_frame(src: [u8; 4], dst: [u8; 4], protocol: u8, l4: &[u8]) -> Vec<u8> {
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
        ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF，非分片
        ip[8] = 64;
        ip[9] = protocol;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        let mut frame = ethernet_header(0x0800);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(l4);
        frame
    }

    fn udp_frame(
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut udp = Vec::new();
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(payload);
        ipv4_frame(src, dst, 17, &udp)
    }

    fn tcp_frame(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02; // SYN
        ipv4_frame(src, dst, 6, &tcp)
    }

    #[test]
    fn default_disabled_query_is_lightweight() {
        let (paths, base) = temp_paths("disabled");
        let service = new_service(&paths);
        let view = service.query();
        assert!(!view.settings.enabled);
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);
        assert_eq!(view.status.bypass_count, 0);
        assert!(view.status.bypass_last_remote.is_none());
        assert!(view.status.bypass_last_unix_ms.is_none());
        assert_eq!(view.status.ttl_domains, 0);
        assert_eq!(view.status.ttl_short_domains, 0);
        assert_eq!(view.status.ttl_suspicious_domains, 0);
        assert!(view.status.last_error.is_none());
        assert_eq!(service.status(), view.status);

        // 初始状态文件已写入 schema 1 且默认关闭
        let raw = fs::read_to_string(paths.service_data_dir().join(STATE_RELATIVE)).unwrap();
        assert!(raw.contains("\"schema\": 1"), "{raw}");
        assert!(raw.contains("\"enabled\": false"), "{raw}");

        // 未启用时 start 返回“未启用”且不启动线程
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
    fn configure_enable_disable_persists_and_reloads() {
        let (paths, base) = temp_paths("persist");
        let state_path = paths.service_data_dir().join(STATE_RELATIVE);
        let service = new_service(&paths);

        let view = service.configure(&DnsMonitorConfigureRequest {
            enabled: Some(true),
            ..Default::default()
        });
        assert!(view.settings.enabled);
        assert!(view.status.enabled);
        // 服务未激活（未调用 start）时不应开始采集
        assert!(!view.status.collecting);
        let raw = fs::read_to_string(&state_path).unwrap();
        assert!(raw.contains("\"schema\": 1"), "{raw}");
        assert!(raw.contains("\"enabled\": true"), "{raw}");

        // None 不改变现有设置
        let view = service.configure(&DnsMonitorConfigureRequest {
            enabled: None,
            ..Default::default()
        });
        assert!(view.settings.enabled);
        drop(service);

        let reloaded = new_service(&paths);
        let view = reloaded.query();
        assert!(view.settings.enabled);
        assert!(view.status.enabled);
        assert!(!view.status.collecting);

        let view = reloaded.configure(&DnsMonitorConfigureRequest {
            enabled: Some(false),
            ..Default::default()
        });
        assert!(!view.settings.enabled);
        assert!(!view.status.enabled);
        drop(reloaded);

        let reloaded_again = new_service(&paths);
        assert!(!reloaded_again.query().settings.enabled);
        let raw = fs::read_to_string(&state_path).unwrap();
        assert!(raw.contains("\"enabled\": false"), "{raw}");
        drop(reloaded_again);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn synthetic_dns_response_frame_updates_ttl_counts() {
        let (paths, base) = temp_paths("ttl");
        let service = new_service(&paths);

        // 入站 DNS 响应：源端口 53，TTL=30（短 TTL），单应答
        let response = dns_a_response("cdn.example", 30, [203, 0, 113, 5]);
        let frame = udp_frame([10, 0, 0, 53], [192, 0, 2, 10], 53, 53000, &response);
        service.ingest_frame_for_test(&frame, BASE_MS);
        let status = service.query().status;
        assert_eq!(status.ttl_domains, 1);
        assert_eq!(status.ttl_short_domains, 1);
        assert_eq!(status.ttl_suspicious_domains, 0);
        // 入站响应不应计入 DNS 绕过
        assert_eq!(status.bypass_count, 0);

        // 长 TTL 域名：仅计入域名数
        let long = dns_a_response("static.example", 300, [192, 0, 2, 8]);
        let frame = udp_frame([10, 0, 0, 53], [192, 0, 2, 10], 53, 53000, &long);
        service.ingest_frame_for_test(&frame, BASE_MS);
        let status = service.query().status;
        assert_eq!(status.ttl_domains, 2);
        assert_eq!(status.ttl_short_domains, 1);
        assert_eq!(status.ttl_suspicious_domains, 0);

        // 同域名短 TTL 且应答 IP 变化：变为可疑
        let response2 = dns_a_response("cdn.example", 30, [203, 0, 113, 6]);
        let frame = udp_frame([10, 0, 0, 53], [192, 0, 2, 10], 53, 53000, &response2);
        service.ingest_frame_for_test(&frame, BASE_MS + 1_000);
        let status = service.query().status;
        assert_eq!(status.ttl_domains, 2);
        assert_eq!(status.ttl_short_domains, 1);
        assert_eq!(status.ttl_suspicious_domains, 1);

        // 窗口清理：超过 30 分钟后全部过期
        let removed = service.prune_ttl_for_test(BASE_MS + 1_000 + 30 * MIN_MS + 1);
        assert_eq!(removed, 2);
        let status = service.query().status;
        assert_eq!(status.ttl_domains, 0);
        assert_eq!(status.ttl_short_domains, 0);
        assert_eq!(status.ttl_suspicious_domains, 0);

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn bypass_detection_with_injected_system_dns() {
        let (paths, base) = temp_paths("bypass");
        let service = new_service(&paths);
        service.set_system_dns_for_test(&["10.0.0.53", "2001:0DB8::0053"]);

        // 出站到系统 DNS：不计数
        let system_query = udp_frame([192, 0, 2, 10], [10, 0, 0, 53], 53000, 53, &[]);
        service.ingest_frame_for_test(&system_query, BASE_MS);
        assert_eq!(service.query().status.bypass_count, 0);

        // 出站 UDP 53 到非系统 DNS：计数 + 摘要
        let bypass_query = udp_frame([192, 0, 2, 10], [203, 0, 113, 99], 53001, 53, &[]);
        service.ingest_frame_for_test(&bypass_query, BASE_MS + 10);
        let status = service.query().status;
        assert_eq!(status.bypass_count, 1);
        assert_eq!(
            status.bypass_last_remote.as_deref(),
            Some("203.0.113.99:53/UDP")
        );
        assert_eq!(status.bypass_last_unix_ms, Some(BASE_MS + 10));

        // 出站 TCP 853（DoT）到非系统 DNS：计数
        let dot = tcp_frame([192, 0, 2, 10], [203, 0, 113, 99], 53002, 853);
        service.ingest_frame_for_test(&dot, BASE_MS + 20);
        let status = service.query().status;
        assert_eq!(status.bypass_count, 2);
        assert_eq!(
            status.bypass_last_remote.as_deref(),
            Some("203.0.113.99:853/TCP")
        );
        assert_eq!(status.bypass_last_unix_ms, Some(BASE_MS + 20));

        // 入站响应（源端口 53）不计数
        let inbound = udp_frame([203, 0, 113, 99], [192, 0, 2, 10], 53, 53001, &[]);
        service.ingest_frame_for_test(&inbound, BASE_MS + 30);
        assert_eq!(service.query().status.bypass_count, 2);

        // 直接注入流：IPv6 系统 DNS 规范化后命中；非系统命中
        assert!(!service.observe_bypass_for_test("2001:db8::53", 53, "UDP", true, BASE_MS + 40));
        assert!(service.observe_bypass_for_test("2001:db8::54", 853, "TCP", true, BASE_MS + 50));
        let status = service.query().status;
        assert_eq!(status.bypass_count, 3);
        assert_eq!(
            status.bypass_last_remote.as_deref(),
            Some("2001:db8::54:853/TCP")
        );

        // 非出站/非 53/853/非法输入均忽略
        assert!(!service.observe_bypass_for_test("203.0.113.99", 53, "UDP", false, BASE_MS + 60));
        assert!(!service.observe_bypass_for_test("203.0.113.99", 80, "TCP", true, BASE_MS + 61));
        assert!(!service.observe_bypass_for_test("203.0.113.99", 443, "TCP", true, BASE_MS + 62));
        assert!(!service.observe_bypass_for_test("not-an-ip", 53, "UDP", true, BASE_MS + 63));
        assert!(!service.observe_bypass_for_test("203.0.113.99", 53, "ICMP", true, BASE_MS + 64));
        assert_eq!(service.query().status.bypass_count, 3);

        // 清空白名单后系统 DNS 地址也会按绕过计
        service.clear_system_dns_for_test();
        assert!(service.observe_bypass_for_test("10.0.0.53", 53, "UDP", true, BASE_MS + 70));
        assert_eq!(service.query().status.bypass_count, 4);

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn malformed_frames_are_ignored_without_panics() {
        let (paths, base) = temp_paths("malformed");
        let service = new_service(&paths);
        service.clear_system_dns_for_test();

        // 随机/截断/非法帧
        service.ingest_frame_for_test(&[], BASE_MS);
        service.ingest_frame_for_test(&[0xFF; 64], BASE_MS);
        service.ingest_frame_for_test(&[0x00; 64], BASE_MS);
        let good = udp_frame(
            [10, 0, 0, 53],
            [192, 0, 2, 10],
            53,
            53000,
            &dns_a_response("ok.example", 30, [203, 0, 113, 5]),
        );
        for cut in 0..good.len() {
            service.ingest_frame_for_test(&good[..cut], BASE_MS);
        }

        // 合法 UDP/53 但 DNS 负载畸形（问题名压缩指针自环）
        let mut looping = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
        ];
        looping.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        looping.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4,
        ]);
        let bad_dns = udp_frame([10, 0, 0, 53], [192, 0, 2, 10], 53, 53000, &looping);
        service.ingest_frame_for_test(&bad_dns, BASE_MS);

        // 只含 CNAME（无 A/AAAA）的响应不产生 TTL 记录
        let mut cname_only = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        cname_only.extend_from_slice(&encode_name("alias.example"));
        cname_only.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        cname_only.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 3, b'x', b'y', b'z',
        ]);
        let cname_frame = udp_frame([10, 0, 0, 53], [192, 0, 2, 10], 53, 53000, &cname_only);
        service.ingest_frame_for_test(&cname_frame, BASE_MS);

        let status = service.query().status;
        assert_eq!(status.bypass_count, 0);
        assert!(status.bypass_last_remote.is_none());
        assert!(status.bypass_last_unix_ms.is_none());
        assert_eq!(status.ttl_domains, 0);
        assert_eq!(status.ttl_short_domains, 0);
        assert_eq!(status.ttl_suspicious_domains, 0);

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn explicit_local_ips_control_direction() {
        let (paths, base) = temp_paths("direction");
        let service = new_service(&paths);
        service.clear_system_dns_for_test();

        // 帧源地址是本机 -> 出站 -> 命中绕过
        let outbound = udp_frame([192, 0, 2, 10], [203, 0, 113, 7], 53000, 53, &[]);
        service.ingest_frame_with_local_ips_for_test(
            &outbound,
            BASE_MS,
            &["192.0.2.10".parse().unwrap()],
        );
        assert_eq!(service.query().status.bypass_count, 1);

        // 同一帧仅把远端视为本机 -> 入站 -> 不计数（但端口启发式会判出站，因此必须靠本机地址集合）
        let inbound = udp_frame([203, 0, 113, 7], [192, 0, 2, 10], 53, 53000, &[]);
        service.ingest_frame_with_local_ips_for_test(
            &inbound,
            BASE_MS + 1,
            &["192.0.2.10".parse().unwrap()],
        );
        assert_eq!(service.query().status.bypass_count, 1);

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn module_exposes_name_order_and_lazy_service() {
        let (paths, base) = temp_paths("module-shared");
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let shared = ServiceShared::new(paths.clone(), log);
        let module = DnsMonitorModule::new();
        assert_eq!(module.name(), "dns-monitor");
        assert_eq!(module.order(), 45);
        assert!(module.service().is_none());

        // 默认关闭：start 懒创建服务并返回“未启用”，不启动线程
        let detail = module.start(&shared).expect("module start ok");
        assert!(detail.contains("未启用"), "{detail}");
        let service = module.service().expect("service lazily initialized");
        let view = service.query();
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);

        // 未启动过抓包时 stop 安全
        module.stop();
        assert!(module.service().is_none());
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn module_with_service_shares_instance() {
        let (paths, base) = temp_paths("module-injected");
        let service = Arc::new(new_service(&paths));
        let module = DnsMonitorModule::with_service(service.clone());
        assert!(module.service().is_some());
        assert_eq!(module.name(), "dns-monitor");
        assert_eq!(module.order(), 45);
        let view = service.query();
        assert_eq!(service.status(), view.status);
        module.stop();
        // 模块 stop 会停止服务但持有的外部 Arc 仍有效
        assert!(!service.query().status.collecting);
        drop(service);
        let _ = fs::remove_dir_all(base);
    }
