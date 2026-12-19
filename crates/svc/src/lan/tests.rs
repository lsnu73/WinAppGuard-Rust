    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;

    const BASE_SEC: i64 = 1_700_000_000;
    const BASE_MS: i64 = BASE_SEC * 1000;

    fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-svc-lan-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
        (paths, base)
    }

    fn new_service(paths: &AppPaths) -> LanService {
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        LanService::new_with_intervals(
            paths,
            log,
            Duration::from_millis(20),
            Duration::from_millis(50),
        )
    }

    fn wait_scan_done(service: &LanService, timeout: Duration) -> LanView {
        let deadline = Instant::now() + timeout;
        loop {
            let view = service.query();
            if !view.scanning || Instant::now() >= deadline {
                return view;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn mac_bytes(mac: &str) -> [u8; 6] {
        let parts: Vec<u8> = mac
            .split([':', '-'])
            .map(|part| u8::from_str_radix(part, 16).unwrap())
            .collect();
        [parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]]
    }

    fn ethernet_header(dst: [u8; 6], src: [u8; 6], ether_type: u16) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&ether_type.to_be_bytes());
        frame
    }

    fn arp_reply_frame(sender_mac: &str, sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
        let src = mac_bytes(sender_mac);
        let mut frame = ethernet_header([0xff; 6], src, 0x0806);
        // ARP: htype=1, ptype=0x0800, hlen=6, plen=4, oper=2 (reply)
        frame.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&sender_ip);
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        frame.extend_from_slice(&target_ip);
        frame
    }

    #[allow(clippy::too_many_arguments)]
    fn dhcp_offer_frame(
        server_mac: &str,
        server_ip: [u8; 4],
        client_mac: &str,
        xid: [u8; 4],
        server_id: [u8; 4],
        gateway: [u8; 4],
    ) -> Vec<u8> {
        let src = mac_bytes(server_mac);
        let client = mac_bytes(client_mac);
        let mut dhcp = vec![2, 1, 6, 0]; // op reply, htype ethernet, hlen, hops
        dhcp.extend_from_slice(&xid);
        dhcp.extend_from_slice(&[0, 0, 0x80, 0]); // secs + broadcast flag
        dhcp.extend_from_slice(&[0; 4]); // ciaddr
        dhcp.extend_from_slice(&[198, 51, 100, 100]); // yiaddr
        dhcp.extend_from_slice(&server_id); // siaddr
        dhcp.extend_from_slice(&[0; 4]); // giaddr
        dhcp.extend_from_slice(&client); // chaddr[0..6]
        dhcp.extend_from_slice(&[0; 10]); // chaddr[6..16]
        dhcp.extend_from_slice(&[0; 64]); // sname
        dhcp.extend_from_slice(&[0; 128]); // file
        dhcp.extend_from_slice(&[99, 130, 83, 99]); // magic cookie
        dhcp.extend_from_slice(&[53, 1, 2]); // DHCPOFFER
        dhcp.push(54);
        dhcp.push(4);
        dhcp.extend_from_slice(&server_id);
        dhcp.push(3);
        dhcp.push(4);
        dhcp.extend_from_slice(&gateway);
        dhcp.extend_from_slice(&[1, 4, 255, 255, 255, 0]); // subnet mask
        dhcp.push(255);

        let mut frame = ethernet_header([0xff; 6], src, 0x0800);
        let udp_len = 8 + dhcp.len();
        let ip_total = 20 + udp_len;
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&(ip_total as u16).to_be_bytes());
        frame.extend_from_slice(&[0; 4]);
        frame.push(64);
        frame.push(17);
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&server_ip);
        frame.extend_from_slice(&[255, 255, 255, 255]);
        // UDP 67 -> 68
        frame.extend_from_slice(&67u16.to_be_bytes());
        frame.extend_from_slice(&68u16.to_be_bytes());
        frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&dhcp);
        frame
    }

    #[allow(clippy::too_many_arguments)]
    fn dns_response_frame(
        src_mac: &str,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        qname: &str,
        answer_ip: [u8; 4],
    ) -> Vec<u8> {
        let src = mac_bytes(src_mac);
        let mut dns = Vec::new();
        dns.extend_from_slice(&[0x12, 0x34]); // id
        dns.extend_from_slice(&[0x81, 0x80]); // response, no error
        dns.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]); // qd=1 an=1
        for label in qname.split('.') {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&[0, 1, 0, 1]); // A / IN
        dns.extend_from_slice(&[0xc0, 0x0c]); // pointer to qname
        dns.extend_from_slice(&[0, 1, 0, 1]); // A / IN
        dns.extend_from_slice(&[0, 0, 0, 60]); // TTL
        dns.extend_from_slice(&[0, 4]); // RDLENGTH
        dns.extend_from_slice(&answer_ip);

        let mut frame = ethernet_header([0x02, 0x00, 0x00, 0x00, 0x00, 0x02], src, 0x0800);
        let udp_len = 8 + dns.len();
        let ip_total = 20 + udp_len;
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&(ip_total as u16).to_be_bytes());
        frame.extend_from_slice(&[0; 4]);
        frame.push(64);
        frame.push(17);
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&dns);
        frame
    }

    fn ipv6_icmp_ra_frame(src_mac: &str, src_ipv6: [u8; 16]) -> Vec<u8> {
        let src = mac_bytes(src_mac);
        let mut icmp = Vec::new();
        icmp.push(134); // Router Advertisement
        icmp.push(0); // code
        icmp.extend_from_slice(&[0, 0]); // checksum
        icmp.push(64); // cur hop limit
        icmp.push(0); // flags
        icmp.extend_from_slice(&1800u16.to_be_bytes()); // router lifetime
        icmp.extend_from_slice(&[0; 4]); // reachable time
        icmp.extend_from_slice(&[0; 4]); // retrans timer
                                         // source link-layer address option (type 1, len 1)
        icmp.extend_from_slice(&[1, 1]);
        icmp.extend_from_slice(&src);
        // prefix information option (type 3, len 4)
        icmp.extend_from_slice(&[3, 4, 64, 0]);
        icmp.extend_from_slice(&[0; 4]);
        icmp.extend_from_slice(&[0; 4]);
        icmp.extend_from_slice(&[0; 4]);
        icmp.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        let mut frame = ethernet_header([0x33; 6], src, 0x86dd);
        frame.push(0x60);
        frame.extend_from_slice(&[0, 0, 0]);
        frame.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
        frame.push(58); // ICMPv6
        frame.push(255);
        frame.extend_from_slice(&src_ipv6);
        // ff02::1
        frame.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&icmp);
        frame
    }

    #[test]
    fn disabled_by_default_and_query_is_lightweight() {
        let (paths, base) = temp_paths("disabled");
        let service = new_service(&paths);
        let view = service.query();
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);
        assert_eq!(view.status.device_count, 0);
        assert_eq!(view.status.event_count, 0);
        assert_eq!(view.status.trusted_count, 0);
        assert_eq!(view.status.blocked_count, 0);
        assert!(!view.scanning);
        let detail = service.start().expect("start ok");
        assert!(detail.contains("未启用"), "{detail}");
        assert!(!service.query().status.collecting);
        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    fn ipv6_doc(last: u8) -> [u8; 16] {
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[2] = 0x0d;
        addr[3] = 0xb8;
        addr[15] = last;
        addr
    }

    #[test]
    fn frames_produce_arp_ipv6_dns_and_name_events() {
        let (paths, base) = temp_paths("frames");
        let service = new_service(&paths);
        service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(false),
            retention_days: Some(7),
        });

        // ARP：同一来源 IP 的 MAC 变化 → arp 高危事件
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:11", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS,
        );
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:12", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS + 1000,
        );

        // IPv6 RA：新路由器 → ipv6 高危事件
        service.ingest_frame_for_test(
            &ipv6_icmp_ra_frame("02:00:00:00:00:33", ipv6_doc(0x22)),
            BASE_MS + 2000,
        );
        service.ingest_frame_for_test(
            &ipv6_icmp_ra_frame("02:00:00:00:00:44", ipv6_doc(0x33)),
            BASE_MS + 3000,
        );

        // DNS：第二个未信任 DNS 服务器应答 → dns 高危事件
        service.ingest_frame_for_test(
            &dns_response_frame(
                "02:00:00:00:00:61",
                [198, 51, 100, 1],
                [198, 51, 100, 9],
                53,
                12345,
                "example.com",
                [93, 184, 216, 34],
            ),
            BASE_MS + 4000,
        );
        service.ingest_frame_for_test(
            &dns_response_frame(
                "02:00:00:00:00:62",
                [198, 51, 100, 2],
                [198, 51, 100, 9],
                53,
                12345,
                "example.com",
                [93, 184, 216, 34],
            ),
            BASE_MS + 5000,
        );

        // 名称解析：LLMNR 同名不同 IP → name 高危事件
        service.ingest_frame_for_test(
            &dns_response_frame(
                "02:00:00:00:00:71",
                [198, 51, 100, 9],
                [198, 51, 100, 255],
                5355,
                5355,
                "printer.local",
                [198, 51, 100, 50],
            ),
            BASE_MS + 6000,
        );
        service.ingest_frame_for_test(
            &dns_response_frame(
                "02:00:00:00:00:72",
                [198, 51, 100, 9],
                [198, 51, 100, 255],
                5355,
                5355,
                "printer.local",
                [198, 51, 100, 51],
            ),
            BASE_MS + 7000,
        );

        let view = service.query();
        let categories: Vec<&str> = view.events.iter().map(|e| e.category.as_str()).collect();
        for expected in ["arp", "ipv6", "dns", "name"] {
            assert!(
                categories.contains(&expected),
                "缺少 {expected} 事件: {categories:?}"
            );
        }
        assert!(view.events.iter().any(|e| e.category == "arp"
            && e.source_ip == "203.0.113.5"
            && e.source_mac == "02:00:00:00:00:12"));
        assert!(view
            .events
            .iter()
            .any(|e| e.category == "ipv6" && e.source_ip == "2001:db8::33"));
        assert!(view
            .events
            .iter()
            .any(|e| e.category == "dns" && e.source_ip == "198.51.100.2"));
        assert!(view
            .events
            .iter()
            .any(|e| e.category == "name" && e.source_ip == "198.51.100.9"));
        assert!(!view.devices.is_empty(), "应记录局域网设备");
        assert_eq!(view.status.event_count, view.events.len());

        let dns_view = service.security_view("dns");
        assert!(dns_view.events.iter().all(|e| e.category == "dns"));
        assert!(!dns_view.events.is_empty());
        assert!(dns_view.trusted.iter().any(|t| t == "198.51.100.1"));
        let cleared = service.clear_category("dns");
        assert!(cleared.deleted >= 1);
        assert!(service.security_view("dns").events.is_empty());

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn dhcp_offer_detection_auto_block_and_trust_suppression() {
        let (paths, base) = temp_paths("dhcp");
        let service = new_service(&paths);
        service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(true),
            retention_days: None,
        });
        // 第一台 DHCP 服务器建立基线
        service.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:aa",
                [198, 51, 100, 1],
                "02:00:00:00:00:22",
                [1, 2, 3, 4],
                [198, 51, 100, 1],
                [198, 51, 100, 1],
            ),
            BASE_MS,
        );
        assert!(service.query().events.is_empty(), "基线 DHCP 不应告警");

        // 第二台非预期 DHCP 服务器 → 事件 + 自动封禁
        service.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:bb",
                [198, 51, 100, 66],
                "02:00:00:00:00:22",
                [1, 2, 3, 4],
                [198, 51, 100, 66],
                [198, 51, 100, 66],
            ),
            BASE_MS + 1000,
        );
        let view = service.query();
        assert!(view.events.iter().any(|e| e.category == "dhcp"
            && e.severity == "high"
            && e.source_ip == "198.51.100.66"));
        assert_eq!(view.status.blocked_count, 1);
        let blocks = service.security_view("dhcp").blocks;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].source_ip, "198.51.100.66");
        assert_eq!(blocks[0].category, "dhcp");
        assert_eq!(blocks[0].expires_unix_ms, BASE_MS + 1000 + 10 * 60_000);
        assert!(view.events.iter().any(|e| e.id.starts_with("lan-")));

        // clear 清空事件但保留封禁
        let view = service.clear();
        assert!(view.events.is_empty());
        assert_eq!(service.security_view("dhcp").blocks.len(), 1);
        drop(service);

        // 信任列表抑制：信任非预期服务器后不告警也不自动封禁
        let service2 = new_service(&paths);
        let _ = service2.clear();
        let _ = service2.release_block("198.51.100.66");
        service2.trust("198.51.100.88");
        service2.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:aa",
                [198, 51, 100, 1],
                "02:00:00:00:00:22",
                [5, 6, 7, 8],
                [198, 51, 100, 1],
                [198, 51, 100, 1],
            ),
            BASE_MS + 10_000,
        );
        service2.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:cc",
                [198, 51, 100, 88],
                "02:00:00:00:00:22",
                [5, 6, 7, 8],
                [198, 51, 100, 88],
                [198, 51, 100, 88],
            ),
            BASE_MS + 11_000,
        );
        let view = service2.query();
        assert!(
            view.events.iter().all(|e| e.category != "dhcp"),
            "受信任 DHCP 服务器不应告警: {:?}",
            view.events
        );
        assert!(service2.security_view("dhcp").blocks.is_empty());

        // 取消信任后同样帧触发告警与自动封禁
        let _ = service2.untrust("198.51.100.88");
        service2.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:cc",
                [198, 51, 100, 88],
                "02:00:00:00:00:22",
                [5, 6, 7, 8],
                [198, 51, 100, 88],
                [198, 51, 100, 88],
            ),
            BASE_MS + 12_000,
        );
        let view = service2.query();
        assert!(view
            .events
            .iter()
            .any(|e| e.category == "dhcp" && e.source_ip == "198.51.100.88"));
        assert!(service2
            .security_view("dhcp")
            .blocks
            .iter()
            .any(|b| b.source_ip == "198.51.100.88"));

        drop(service2);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn trust_untrust_block_release_and_security_views() {
        let (paths, base) = temp_paths("security");
        let service = new_service(&paths);

        let view = service.trust(" 192.168.1.20 ");
        assert_eq!(view.trusted, vec!["192.168.1.20"]);
        let view = service.trust("192.168.1.20");
        assert_eq!(view.trusted.len(), 1);
        let view = service.trust("");
        assert_eq!(view.trusted.len(), 1);
        let view = service.untrust("192.168.1.20");
        assert!(view.trusted.is_empty());

        // block validation
        assert!(service
            .block(&LanBlockRequest {
                source_ip: "".to_string(),
                category: String::new(),
                minutes: None,
            })
            .is_err());
        assert!(service
            .block(&LanBlockRequest {
                source_ip: "not-an-ip".to_string(),
                category: String::new(),
                minutes: None,
            })
            .is_err());

        let _view = service
            .block(&LanBlockRequest {
                source_ip: "192.168.1.50".to_string(),
                category: String::new(),
                minutes: Some(0),
            })
            .unwrap();
        let blocks = service.security_view("dhcp").blocks;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].category, "dhcp");
        assert_eq!(blocks[0].source_ip, "192.168.1.50");
        assert_eq!(
            blocks[0].expires_unix_ms - blocks[0].created_unix_ms,
            60_000
        );

        let view = service.release_block("192.168.1.50");
        assert_eq!(view.status.blocked_count, 0);
        assert!(service.security_view("dhcp").blocks.is_empty());

        // ipv6 security block/trust/reset
        let sec = service
            .block_ipv6(&LanBlockRequest {
                source_ip: "2001:db8::5".to_string(),
                category: String::new(),
                minutes: Some(30),
            })
            .unwrap();
        assert_eq!(sec.blocks.len(), 1);
        assert_eq!(sec.blocks[0].category, "ipv6");
        let sec = service.trust_ipv6(" 2001:db8::9 ");
        assert!(sec.trusted.contains(&"2001:db8::9".to_string()));
        let sec = service.reset_ipv6_baseline();
        assert_eq!(sec.status.event_count, 0);

        let cleared = service.clear_category("ipv6");
        assert_eq!(cleared.deleted, 0);
        let sec = service.security_view("ipv6");
        assert!(sec.blocks.is_empty());

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn configure_persists_and_reloads() {
        let (paths, base) = temp_paths("persist");
        let service = new_service(&paths);
        let _ = service.trust("   192.168.1.30  ");
        let view = service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(true),
            retention_days: Some(120),
        });
        assert_eq!(view.settings.retention_days, 7);
        let view = service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(true),
            retention_days: Some(30),
        });
        assert_eq!(view.settings.retention_days, 30);

        service.add_device_for_test("192.168.1.40", "02:00:00:00:00:40", "host", BASE_MS);
        service
            .block(&LanBlockRequest {
                source_ip: "192.168.1.41".to_string(),
                category: "dhcp".to_string(),
                minutes: Some(10),
            })
            .unwrap();
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:11", [203, 0, 113, 5], [198, 51, 100, 1]),
            BASE_MS,
        );
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:12", [203, 0, 113, 5], [198, 51, 100, 1]),
            BASE_MS + 1000,
        );
        service.persist_now();
        drop(service);

        let reloaded = new_service(&paths);
        let view = reloaded.query();
        assert!(view.settings.auto_block_dhcp);
        assert_eq!(view.settings.retention_days, 30);
        assert_eq!(view.trusted, vec!["192.168.1.30"]);
        assert!(view
            .devices
            .iter()
            .any(|d| d.mac == "02:00:00:00:00:40" && d.ip == "192.168.1.40"));
        assert!(!view.events.is_empty(), "事件应随状态持久化");
        assert!(view.events.iter().any(|e| e.category == "arp"));
        assert_eq!(view.status.blocked_count, 1);
        assert_eq!(
            reloaded.security_view("dhcp").blocks[0].source_ip,
            "192.168.1.41"
        );

        let raw = fs::read_to_string(paths.service_data_dir().join(STATE_RELATIVE)).unwrap();
        assert!(raw.contains("\"schema\": 1"), "{raw}");

        let _ = reloaded.start();
        assert_eq!(reloaded.security_view("dhcp").blocks.len(), 1);
        reloaded.stop();
        drop(reloaded);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn retention_trim_and_event_cap_are_applied() {
        let (paths, base) = temp_paths("trim");
        let service = new_service(&paths);
        service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(false),
            retention_days: Some(1),
        });

        // 第一天产生 ARP 事件
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:11", [203, 0, 113, 5], [198, 51, 100, 1]),
            BASE_MS,
        );
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:12", [203, 0, 113, 5], [198, 51, 100, 1]),
            BASE_MS + 1000,
        );
        assert_eq!(service.query().events.len(), 1);

        // 两天后的事件触发 1 天保留期裁剪
        let day = 24 * 60 * 60 * 1000i64;
        let later = BASE_MS + 2 * day;
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:01:11", [203, 0, 1, 5], [198, 51, 100, 1]),
            later,
        );
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:01:12", [203, 0, 1, 5], [198, 51, 100, 1]),
            later + 1000,
        );
        let view = service.query();
        assert_eq!(view.events.len(), 1);
        assert_eq!(view.events[0].source_ip, "203.0.1.5");

        // 事件上限 1000
        let base_later = later + 10_000;
        for i in 0..1005u32 {
            let ip = [203, 0, (i >> 8) as u8, (i & 0xff) as u8];
            service.ingest_frame_for_test(
                &arp_reply_frame("02:00:00:00:02:11", ip, [198, 51, 100, 1]),
                base_later + i64::from(i) * 2,
            );
            service.ingest_frame_for_test(
                &arp_reply_frame("02:00:00:00:02:12", ip, [198, 51, 100, 1]),
                base_later + i64::from(i) * 2 + 1,
            );
        }
        let view = service.query();
        assert_eq!(view.events.len(), 1000);
        assert_eq!(view.status.event_count, 1000);

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn runtime_prune_clears_observation_state_but_keeps_devices_and_events() {
        let (paths, base) = temp_paths("prune");
        let service = new_service(&paths);
        service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(false),
            retention_days: Some(7),
        });
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:11", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS,
        );
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:12", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS + 1000,
        );
        let before = service.query();
        assert_eq!(before.events.len(), 1);
        assert!(before.devices.iter().any(|d| d.ip == "203.0.113.5"));

        let later = BASE_MS + 31 * 60_000;
        let removed = service.prune_runtime_for_test(later);
        assert!(removed >= 2, "应清理 ARP 绑定与冷却等运行状态: {removed}");
        assert_eq!(service.prune_runtime_for_test(later), 0);

        let after = service.query();
        assert_eq!(after.events.len(), 1);
        assert!(after.devices.iter().any(|d| d.ip == "203.0.113.5"));

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn expiry_trimming_and_scan_are_safe() {
        let (paths, base) = temp_paths("expiry");
        let service = new_service(&paths);
        service
            .block(&LanBlockRequest {
                source_ip: "192.168.1.60".to_string(),
                category: "dhcp".to_string(),
                minutes: Some(1),
            })
            .unwrap();
        let _view = service.query();
        let expires = service.security_view("dhcp").blocks[0].expires_unix_ms;
        assert_eq!(service.release_expired_for_test(expires + 1), 1);
        assert!(service.security_view("dhcp").blocks.is_empty());

        // 扫描不依赖真实网络且不 panic（测试构建默认空提供者，轮询等待后台线程结束）
        let _ = service.scan();
        let view = wait_scan_done(&service, Duration::from_secs(2));
        assert!(!view.scanning);
        let view = service.scan_stop();
        assert!(!view.scanning);

        // 事件裁剪：注入大量事件（通过 add_device 不产生事件，直接验证 retention + max）
        service.add_device_for_test("192.168.1.70", "02:00:00:00:00:70", "p", BASE_MS);
        assert!(service
            .query()
            .devices
            .iter()
            .any(|d| d.ip == "192.168.1.70"));

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn scan_runs_in_background_merges_results_and_is_single_flight() {
        let (paths, base) = temp_paths("scan-bg");
        let service = new_service(&paths);
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(AtomicBool::new(false));
        let calls_clone = calls.clone();
        let release_clone = release.clone();
        let scan_device = ScanDevice {
            mac: "00:50:56:00:00:81".to_string(),
            ip: "192.168.1.81".to_string(),
            hostname: "printer".to_string(),
            vendor: "VMware".to_string(),
            adapter: "Ethernet".to_string(),
        };
        service.set_scan_provider_for_test(move |stop| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            while !release_clone.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
            LanScanOutcome {
                devices: vec![scan_device.clone()],
                gateways: vec![GatewayInfo {
                    ip: "192.168.1.1".to_string(),
                    mac: "02:00:00:00:00:01".to_string(),
                    adapter: "Ethernet".to_string(),
                }],
                dhcp_servers: vec![DhcpServerInfo {
                    server_ip: "192.168.1.2".to_string(),
                    mac: "02:00:00:00:00:02".to_string(),
                    gateway: "192.168.1.1".to_string(),
                    dns: "192.168.1.1, 8.8.8.8".to_string(),
                    lease_seconds: 86400,
                }],
            }
        });

        let first = service.scan();
        assert!(first.scanning, "扫描应在后台运行");
        let started_deadline = Instant::now() + Duration::from_secs(2);
        while calls.load(Ordering::SeqCst) == 0 && Instant::now() < started_deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let second = service.scan();
        assert!(second.scanning, "扫描进行中再次触发应保持 scanning=true");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "同一时间只允许一个扫描");

        release.store(true, Ordering::SeqCst);
        let view = wait_scan_done(&service, Duration::from_secs(2));
        assert!(!view.scanning);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let device = view
            .devices
            .iter()
            .find(|d| d.mac == "00:50:56:00:00:81")
            .expect("扫描到的设备应合并进设备表");
        assert_eq!(device.ip, "192.168.1.81");
        assert_eq!(device.hostname, "printer");
        assert_eq!(device.vendor, "VMware");
        assert!(!device.trusted);
        assert_eq!(view.status.device_count, 1);

        assert_eq!(view.gateways.len(), 1);
        assert_eq!(view.gateways[0].ip, "192.168.1.1");
        assert_eq!(view.gateways[0].mac, "02:00:00:00:00:01");
        assert_eq!(view.gateways[0].adapter, "Ethernet");
        assert!(!view.gateways[0].trusted);
        assert_eq!(view.dhcp_servers.len(), 1);
        assert_eq!(view.dhcp_servers[0].server_ip, "192.168.1.2");
        assert_eq!(view.dhcp_servers[0].mac, "02:00:00:00:00:02");
        assert_eq!(view.dhcp_servers[0].gateway, "192.168.1.1");
        assert_eq!(view.dhcp_servers[0].dns, "192.168.1.1, 8.8.8.8");
        assert_eq!(view.dhcp_servers[0].lease_seconds, 86400);
        assert!(!view.dhcp_servers[0].trusted);

        // 扫描结果持久化：重新加载后设备仍在，环境快照不落盘。
        drop(service);
        let reloaded = new_service(&paths);
        let view = reloaded.query();
        assert!(view
            .devices
            .iter()
            .any(|d| d.mac == "00:50:56:00:00:81" && d.ip == "192.168.1.81"));
        assert!(view.gateways.is_empty());
        drop(reloaded);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn scan_stop_cancels_background_scan_without_merging() {
        let (paths, base) = temp_paths("scan-stop");
        let service = new_service(&paths);
        let started = Arc::new(AtomicBool::new(false));
        let observed_stop = Arc::new(AtomicBool::new(false));
        let started_clone = started.clone();
        let observed_clone = observed_stop.clone();
        service.set_scan_provider_for_test(move |stop| {
            started_clone.store(true, Ordering::SeqCst);
            while !stop.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
            observed_clone.store(true, Ordering::SeqCst);
            LanScanOutcome {
                devices: vec![ScanDevice {
                    mac: "00:50:56:00:00:90".to_string(),
                    ip: "192.168.1.90".to_string(),
                    hostname: "canceled".to_string(),
                    vendor: "VMware".to_string(),
                    adapter: "Ethernet".to_string(),
                }],
                gateways: vec![GatewayInfo {
                    ip: "192.168.1.1".to_string(),
                    mac: "02:00:00:00:00:01".to_string(),
                    adapter: "Ethernet".to_string(),
                }],
                dhcp_servers: Vec::new(),
            }
        });

        let view = service.scan();
        assert!(view.scanning);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !started.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(started.load(Ordering::SeqCst));

        let stopped = service.scan_stop();
        assert!(!stopped.scanning);
        assert!(observed_stop.load(Ordering::SeqCst));
        let view = service.query();
        assert!(
            view.devices.iter().all(|d| d.ip != "192.168.1.90"),
            "被取消的扫描不应合并设备: {:?}",
            view.devices
        );
        assert!(view.gateways.is_empty(), "被取消的扫描不应替换环境快照");
        assert!(!service.is_trusted("192.168.1.90"));
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn service_stop_signals_and_joins_running_scan() {
        let (paths, base) = temp_paths("scan-svc-stop");
        let service = new_service(&paths);
        let started = Arc::new(AtomicBool::new(false));
        let observed_stop = Arc::new(AtomicBool::new(false));
        let started_clone = started.clone();
        let observed_clone = observed_stop.clone();
        service.set_scan_provider_for_test(move |stop| {
            started_clone.store(true, Ordering::SeqCst);
            while !stop.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
            observed_clone.store(true, Ordering::SeqCst);
            LanScanOutcome::default()
        });
        assert!(service.scan().scanning);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !started.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        service.stop();
        assert!(
            observed_stop.load(Ordering::SeqCst),
            "服务停止应通知扫描线程退出"
        );
        assert!(!service.query().scanning);
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn environment_snapshot_and_devices_report_trusted_flags() {
        let (paths, base) = temp_paths("env-trust");
        let service = new_service(&paths);
        service.add_device_for_test("192.168.1.10", "02:00:00:00:00:10", "a", BASE_MS);
        service.add_device_for_test("192.168.1.11", "02:00:00:00:00:11", "b", BASE_MS);
        service.set_environment_for_test(
            vec![
                GatewayInfo {
                    ip: "192.168.1.1".to_string(),
                    mac: "AA:BB:CC:DD:EE:01".to_string(),
                    adapter: "Ethernet".to_string(),
                },
                GatewayInfo {
                    ip: "192.168.2.1".to_string(),
                    mac: "AA:BB:CC:DD:EE:02".to_string(),
                    adapter: "Wi-Fi".to_string(),
                },
            ],
            vec![
                DhcpServerInfo {
                    server_ip: "192.168.1.2".to_string(),
                    mac: "aa-bb-cc-dd-ee-03".to_string(),
                    gateway: "192.168.1.1".to_string(),
                    dns: "192.168.1.1".to_string(),
                    lease_seconds: 3600,
                },
                DhcpServerInfo {
                    server_ip: "192.168.2.2".to_string(),
                    mac: "AA:BB:CC:DD:EE:04".to_string(),
                    gateway: "192.168.2.1".to_string(),
                    dns: "8.8.8.8".to_string(),
                    lease_seconds: 7200,
                },
            ],
        );

        // 信任 IP、MAC（大小写/分隔符不敏感）
        service.trust("192.168.1.1");
        service.trust("aa-bb-cc-dd-ee-03");
        service.trust("02-00-00-00-00-10");
        service.trust("192.168.1.11");

        let view = service.query();
        let gw1 = view
            .gateways
            .iter()
            .find(|g| g.ip == "192.168.1.1")
            .unwrap();
        assert!(gw1.trusted, "按 IP 信任的网关应标记 trusted");
        let gw2 = view
            .gateways
            .iter()
            .find(|g| g.ip == "192.168.2.1")
            .unwrap();
        assert!(!gw2.trusted);

        let dhcp1 = view
            .dhcp_servers
            .iter()
            .find(|d| d.server_ip == "192.168.1.2")
            .unwrap();
        assert!(dhcp1.trusted, "按 MAC 信任的 DHCP 服务器应标记 trusted");
        let dhcp2 = view
            .dhcp_servers
            .iter()
            .find(|d| d.server_ip == "192.168.2.2")
            .unwrap();
        assert!(!dhcp2.trusted);

        let dev10 = view
            .devices
            .iter()
            .find(|d| d.mac == "02:00:00:00:00:10")
            .unwrap();
        assert!(dev10.trusted, "按 MAC 信任的设备应标记 trusted");
        let dev11 = view
            .devices
            .iter()
            .find(|d| d.mac == "02:00:00:00:00:11")
            .unwrap();
        assert!(dev11.trusted, "按 IP 信任的设备应标记 trusted");

        // 取消信任后标记立即更新
        let view = service.untrust("aa:bb:cc:dd:ee:03");
        assert!(
            !view
                .dhcp_servers
                .iter()
                .find(|d| d.server_ip == "192.168.1.2")
                .unwrap()
                .trusted
        );
        let view = service.untrust("192.168.1.11");
        assert!(
            !view
                .devices
                .iter()
                .find(|d| d.mac == "02:00:00:00:00:11")
                .unwrap()
                .trusted
        );

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn trusted_mac_suppresses_arp_and_dhcp_alerts_and_auto_blocks() {
        let (paths, base) = temp_paths("mac-trust");
        let service = new_service(&paths);
        service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(true),
            retention_days: None,
        });

        // ARP：基线 MAC .11，随后同一 IP 变更到已信任 MAC .12 → 抑制告警
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:11", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS,
        );
        service.trust("02-00-00-00-00-12");
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:12", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS + 1000,
        );
        let view = service.query();
        assert!(
            view.events.iter().all(|e| e.category != "arp"),
            "受信任 MAC 的 ARP 变化不应告警: {:?}",
            view.events
        );

        // DHCP：基线服务器 .aa，随后非预期服务器 .cc 的 MAC 已信任 → 不告警也不自动封禁
        service.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:aa",
                [198, 51, 100, 1],
                "02:00:00:00:00:22",
                [1, 2, 3, 4],
                [198, 51, 100, 1],
                [198, 51, 100, 1],
            ),
            BASE_MS + 2000,
        );
        service.trust("02:00:00:00:00:cc");
        service.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:cc",
                [198, 51, 100, 88],
                "02:00:00:00:00:22",
                [1, 2, 3, 4],
                [198, 51, 100, 88],
                [198, 51, 100, 88],
            ),
            BASE_MS + 3000,
        );
        let view = service.query();
        assert!(
            view.events.iter().all(|e| e.category != "dhcp"),
            "受信任 MAC 的 DHCP 异常不应告警: {:?}",
            view.events
        );
        assert!(service.security_view("dhcp").blocks.is_empty());

        // 取消信任 MAC 后恢复告警与自动封禁
        let _ = service.untrust("02-00-00-00-00-CC");
        service.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:cc",
                [198, 51, 100, 88],
                "02:00:00:00:00:22",
                [1, 2, 3, 4],
                [198, 51, 100, 88],
                [198, 51, 100, 88],
            ),
            BASE_MS + 4000,
        );
        let view = service.query();
        assert!(view.events.iter().any(|e| e.category == "dhcp"
            && e.source_ip == "198.51.100.88"
            && e.source_mac.eq_ignore_ascii_case("02:00:00:00:00:CC")));
        let blocks = service.security_view("dhcp").blocks;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].source_ip, "198.51.100.88");

        drop(service);
        let _ = fs::remove_dir_all(base);
    }
