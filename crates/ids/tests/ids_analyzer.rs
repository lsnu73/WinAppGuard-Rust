use contracts::{IdsSettingsDto, IdsSuppressionDto};
use ids::{DnsObservation, FlowObservation, IdsAnalyzer, IdsFinding, ThreatFoxIocStore};

#[allow(clippy::too_many_arguments)]
fn flow(
    pid: u32,
    name: &str,
    path: Option<&str>,
    remote: &str,
    remote_port: u16,
    outbound: bool,
    tcp_connect: bool,
    bytes: u64,
    ts: i64,
) -> FlowObservation {
    FlowObservation {
        pid,
        process_name: name.to_string(),
        process_path: path.map(str::to_string),
        remote_ip: remote.to_string(),
        remote_port,
        local_ip: "10.0.0.2".to_string(),
        local_port: 50000,
        protocol: "TCP".to_string(),
        outbound,
        bytes,
        tcp_connect,
        timestamp_ms: ts,
    }
}

fn dns(pid: u32, name: &str, query: &str, status: &str, ts: i64) -> DnsObservation {
    DnsObservation {
        pid,
        process_name: name.to_string(),
        process_path: None,
        query_name: query.to_string(),
        query_type: "A".to_string(),
        status: status.to_string(),
        resolved_ip: None,
        timestamp_ms: ts,
    }
}

fn feed_beacon(analyzer: &mut IdsAnalyzer, start: i64, connections: usize, interval_ms: i64) {
    for i in 0..connections {
        let ts = start + i as i64 * interval_ms;
        analyzer.observe_flow(&flow(
            100,
            "app.exe",
            None,
            "203.0.113.10",
            8443,
            true,
            true,
            0,
            ts,
        ));
        analyzer.observe_flow(&flow(
            100,
            "app.exe",
            None,
            "203.0.113.10",
            8443,
            true,
            false,
            100,
            ts,
        ));
        analyzer.observe_flow(&flow(
            100,
            "app.exe",
            None,
            "203.0.113.10",
            8443,
            false,
            false,
            100,
            ts,
        ));
    }
}

fn has_rule(findings: &[IdsFinding], rule: &str) -> bool {
    findings.iter().any(|f| f.rule_id == rule)
}

#[test]
fn beaconing_hits_threshold_and_sets_fields() {
    let start = 1_700_000_000_000;
    let mut below = IdsAnalyzer::new();
    feed_beacon(&mut below, start, 5, 5_000);
    assert!(below.evaluate(start + 60_000, &[], None).is_empty());

    let mut a = IdsAnalyzer::new();
    feed_beacon(&mut a, start, 6, 5_000);
    let findings = a.evaluate(start + 60_000, &[], None);
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.rule_id, "beaconing");
    assert_eq!(f.severity, "medium");
    assert_eq!(f.target, "203.0.113.10:8443");
    assert_eq!(f.endpoint_kind, "ip-port");
    assert_eq!(f.remote_address.as_deref(), Some("203.0.113.10"));
    assert_eq!(f.remote_port, 8443);
    assert_eq!(f.protocol.as_deref(), Some("TCP"));
    assert!(f.evidence.contains("connections=6"));
    assert!(f.evidence.contains("jitter=0.00"));
    assert!(f.evidence.contains("avg=200B"));

    // 同一键 30 分钟冷却。
    assert!(a.evaluate(start + 65_000, &[], None).is_empty());
    // 清空告警冷却后可再次命中（flow 仍在）。
    a.reset_alerts();
    assert_eq!(a.evaluate(start + 65_000, &[], None).len(), 1);
}

#[test]
fn beaconing_rejects_jitter_bytes_excluded_ports_and_system_processes() {
    let start = 1_700_000_000_000;

    // 抖动过大：间隔 4,10,4,10,4 -> cv≈0.46。
    let mut jitter = IdsAnalyzer::new();
    let times = [0i64, 4_000, 14_000, 18_000, 28_000, 32_000];
    for ts in times {
        jitter.observe_flow(&flow(
            100,
            "app.exe",
            None,
            "203.0.113.10",
            8443,
            true,
            true,
            0,
            start + ts,
        ));
    }
    assert!(jitter.evaluate(start + 60_000, &[], None).is_empty());

    // 平均每次字节 >256KB。
    let mut big = IdsAnalyzer::new();
    for i in 0..6 {
        let ts = start + i * 5_000;
        big.observe_flow(&flow(
            100,
            "app.exe",
            None,
            "203.0.113.10",
            8443,
            true,
            true,
            300 * 1024,
            ts,
        ));
    }
    assert!(big.evaluate(start + 60_000, &[], None).is_empty());

    // 端口排除。
    for port in [53u16, 5353, 5355, 1900, 3702, 137, 138] {
        let mut a = IdsAnalyzer::new();
        for i in 0..6 {
            a.observe_flow(&flow(
                100,
                "app.exe",
                None,
                "203.0.113.10",
                port,
                true,
                true,
                0,
                start + i * 5_000,
            ));
        }
        assert!(
            a.evaluate(start + 60_000, &[], None).is_empty(),
            "port {port}"
        );
    }

    // 组播/广播/链路本地/回环。
    for remote in ["239.1.1.1", "255.255.255.255", "169.254.1.2", "127.0.0.1"] {
        let mut a = IdsAnalyzer::new();
        for i in 0..6 {
            a.observe_flow(&flow(
                100,
                "app.exe",
                None,
                remote,
                8443,
                true,
                true,
                0,
                start + i * 5_000,
            ));
        }
        assert!(a.evaluate(start + 60_000, &[], None).is_empty(), "{remote}");
    }

    // 系统进程排除。
    for (name, path) in [
        ("svchost.exe", None),
        ("WinAppGuardSvc.exe", None),
        ("System", None),
        ("System Idle Process", None),
        ("services.exe", None),
        ("lsass.exe", None),
        ("dns.exe", None),
        ("anything.exe", Some(r"C:\Windows\System32\svchost.exe")),
    ] {
        let mut a = IdsAnalyzer::new();
        for i in 0..6 {
            a.observe_flow(&flow(
                100,
                name,
                path,
                "203.0.113.10",
                8443,
                true,
                true,
                0,
                start + i * 5_000,
            ));
        }
        assert!(a.evaluate(start + 60_000, &[], None).is_empty(), "{name}");
    }

    // 入站连接不算 beaconing。
    let mut inbound = IdsAnalyzer::new();
    for i in 0..6 {
        inbound.observe_flow(&flow(
            100,
            "app.exe",
            None,
            "203.0.113.10",
            8443,
            false,
            true,
            0,
            start + i * 5_000,
        ));
    }
    assert!(inbound.evaluate(start + 60_000, &[], None).is_empty());
}

#[test]
fn conservative_doubles_thresholds_and_tightens_jitter_and_bytes() {
    let start = 1_700_000_000_000;
    let conservative = IdsSettingsDto {
        sensitivity: "conservative".to_string(),
        ..IdsSettingsDto::default()
    };

    let mut six = IdsAnalyzer::new();
    six.configure(&conservative);
    feed_beacon(&mut six, start, 6, 5_000);
    assert!(six.evaluate(start + 60_000, &[], None).is_empty());

    let mut twelve = IdsAnalyzer::new();
    twelve.configure(&conservative);
    feed_beacon(&mut twelve, start, 12, 5_000);
    assert_eq!(twelve.evaluate(start + 120_000, &[], None).len(), 1);

    // 标准接受 cv≈0.24，保守拒绝。
    let mut jitter = IdsAnalyzer::new();
    jitter.configure(&conservative);
    for ts in [0i64, 5_000, 13_000, 18_000, 26_000, 31_000] {
        jitter.observe_flow(&flow(
            100,
            "app.exe",
            None,
            "203.0.113.10",
            8443,
            true,
            true,
            0,
            start + ts,
        ));
    }
    assert!(jitter.evaluate(start + 60_000, &[], None).is_empty());

    let mut std_jitter = IdsAnalyzer::new();
    for ts in [0i64, 5_000, 13_000, 18_000, 26_000, 31_000] {
        std_jitter.observe_flow(&flow(
            100,
            "app.exe",
            None,
            "203.0.113.10",
            8443,
            true,
            true,
            0,
            start + ts,
        ));
    }
    assert_eq!(std_jitter.evaluate(start + 60_000, &[], None).len(), 1);

    // 200KB/次：标准接受，保守拒绝（>128KB）。
    let mut bytes_std = IdsAnalyzer::new();
    let mut bytes_con = IdsAnalyzer::new();
    bytes_con.configure(&conservative);
    for i in 0..6 {
        let ts = start + i * 5_000;
        let f = flow(
            100,
            "app.exe",
            None,
            "203.0.113.10",
            8443,
            true,
            true,
            200 * 1024,
            ts,
        );
        bytes_std.observe_flow(&f);
        bytes_con.observe_flow(&f);
    }
    assert_eq!(bytes_std.evaluate(start + 60_000, &[], None).len(), 1);
    assert!(bytes_con.evaluate(start + 60_000, &[], None).is_empty());
}

#[test]
fn scanning_vertical_horizontal_thresholds_and_inbound_or_noisy_excluded() {
    let start = 1_700_000_000_000;
    let mut below = IdsAnalyzer::new();
    for i in 0..14u16 {
        below.observe_flow(&flow(
            100,
            "scan.exe",
            None,
            "198.51.100.5",
            1000 + i,
            true,
            true,
            0,
            start + i as i64 * 100,
        ));
    }
    assert!(below.evaluate(start + 30_000, &[], None).is_empty());

    let mut vertical = IdsAnalyzer::new();
    for i in 0..15u16 {
        vertical.observe_flow(&flow(
            100,
            "scan.exe",
            None,
            "198.51.100.5",
            1000 + i,
            true,
            true,
            0,
            start + i as i64 * 100,
        ));
    }
    let findings = vertical.evaluate(start + 30_000, &[], None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "scan");
    assert_eq!(findings[0].severity, "medium");
    assert_eq!(findings[0].target, "host:198.51.100.5");
    assert_eq!(findings[0].remote_address.as_deref(), Some("198.51.100.5"));
    assert_eq!(findings[0].endpoint_kind, "ip");
    assert!(findings[0].evidence.contains("ports=15"));

    let mut high = IdsAnalyzer::new();
    for i in 0..30u16 {
        high.observe_flow(&flow(
            100,
            "scan.exe",
            None,
            "198.51.100.5",
            1000 + i,
            true,
            true,
            0,
            start + i as i64 * 100,
        ));
    }
    let hf = high.evaluate(start + 30_000, &[], None);
    assert_eq!(hf[0].severity, "high");
    assert!(hf[0].evidence.contains("ports=30"));

    let mut horizontal = IdsAnalyzer::new();
    for i in 0..15u16 {
        horizontal.observe_flow(&flow(
            100,
            "scan.exe",
            None,
            &format!("198.51.100.{}", i + 1),
            3389,
            true,
            true,
            0,
            start + i as i64 * 100,
        ));
    }
    let hf = horizontal.evaluate(start + 30_000, &[], None);
    assert_eq!(hf.len(), 1);
    assert_eq!(hf[0].target, "port:3389");
    assert_eq!(hf[0].endpoint_kind, "none");
    assert!(hf[0].evidence.contains("hosts=15"));

    // 80/443 不做水平扫描。
    for port in [80u16, 443] {
        let mut web = IdsAnalyzer::new();
        for i in 0..30u16 {
            web.observe_flow(&flow(
                100,
                "chrome.exe",
                None,
                &format!("198.51.100.{}", i + 1),
                port,
                true,
                true,
                0,
                start + i as i64 * 100,
            ));
        }
        assert!(
            web.evaluate(start + 30_000, &[], None).is_empty(),
            "port {port}"
        );
    }

    // 入站连接不算扫描。
    let mut inbound = IdsAnalyzer::new();
    for i in 0..30u16 {
        inbound.observe_flow(&flow(
            100,
            "server.exe",
            None,
            "198.51.100.5",
            1000 + i,
            false,
            true,
            0,
            start + i as i64 * 100,
        ));
    }
    assert!(inbound.evaluate(start + 30_000, &[], None).is_empty());

    // 组播/链路本地不算扫描。
    let mut multicast = IdsAnalyzer::new();
    for i in 0..30u16 {
        multicast.observe_flow(&flow(
            100,
            "scan.exe",
            None,
            "239.1.1.1",
            1000 + i,
            true,
            true,
            0,
            start + i as i64 * 100,
        ));
    }
    assert!(multicast.evaluate(start + 30_000, &[], None).is_empty());

    // 60s 窗口边界。
    let mut window = IdsAnalyzer::new();
    for i in 0..15u16 {
        window.observe_flow(&flow(
            100,
            "scan.exe",
            None,
            "198.51.100.5",
            1000 + i,
            true,
            true,
            0,
            start,
        ));
    }
    assert_eq!(window.evaluate(start + 60_000, &[], None).len(), 1);
    let mut expired = IdsAnalyzer::new();
    for i in 0..15u16 {
        expired.observe_flow(&flow(
            100,
            "scan.exe",
            None,
            "198.51.100.5",
            1000 + i,
            true,
            true,
            0,
            start,
        ));
    }
    assert!(expired.evaluate(start + 60_001, &[], None).is_empty());

    // 保守阈值：15 不命中，30 命中中危。
    let conservative = IdsSettingsDto {
        sensitivity: "conservative".to_string(),
        ..IdsSettingsDto::default()
    };
    let mut c15 = IdsAnalyzer::new();
    c15.configure(&conservative);
    for i in 0..15u16 {
        c15.observe_flow(&flow(
            100,
            "scan.exe",
            None,
            "198.51.100.5",
            1000 + i,
            true,
            true,
            0,
            start + i as i64 * 100,
        ));
    }
    assert!(c15.evaluate(start + 30_000, &[], None).is_empty());
}

#[test]
fn lateral_requires_private_admin_ports_and_skips_system_processes() {
    let start = 1_700_000_000_000;
    let mut a = IdsAnalyzer::new();
    for i in 0..3 {
        a.observe_flow(&flow(
            100,
            "admin.exe",
            None,
            &format!("10.0.0.{}", i + 1),
            445,
            true,
            true,
            0,
            start + i as i64 * 60_000,
        ));
    }
    let findings = a.evaluate(start + 5 * 60_000, &[], None);
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.rule_id, "lateral");
    assert_eq!(f.severity, "high");
    assert_eq!(f.target, "private-admin-ports");
    assert_eq!(f.endpoint_kind, "none");
    assert!(f.evidence.contains("privateHosts=3"));
    assert!(f.evidence.contains("ports=445,3389,5985,135,139"));

    // 2 台不够。
    let mut two = IdsAnalyzer::new();
    for i in 0..2 {
        two.observe_flow(&flow(
            100,
            "admin.exe",
            None,
            &format!("10.0.0.{}", i + 1),
            445,
            true,
            true,
            0,
            start + i as i64 * 60_000,
        ));
    }
    assert!(two.evaluate(start + 5 * 60_000, &[], None).is_empty());

    // 公网地址不算横向。
    let mut public = IdsAnalyzer::new();
    for i in 0..4 {
        public.observe_flow(&flow(
            100,
            "admin.exe",
            None,
            &format!("198.51.100.{}", i + 1),
            445,
            true,
            true,
            0,
            start + i as i64 * 60_000,
        ));
    }
    assert!(public.evaluate(start + 5 * 60_000, &[], None).is_empty());

    // 非管理端口不算横向。
    let mut port = IdsAnalyzer::new();
    for i in 0..4 {
        port.observe_flow(&flow(
            100,
            "admin.exe",
            None,
            &format!("192.168.1.{}", i + 1),
            443,
            true,
            true,
            0,
            start + i as i64 * 60_000,
        ));
    }
    assert!(port.evaluate(start + 5 * 60_000, &[], None).is_empty());

    // 172.16/12 内网判断。
    let mut range = IdsAnalyzer::new();
    for remote in ["172.16.0.1", "172.31.255.254", "192.168.0.9"] {
        range.observe_flow(&flow(
            100,
            "admin.exe",
            None,
            remote,
            3389,
            true,
            true,
            0,
            start,
        ));
    }
    assert_eq!(range.evaluate(start + 60_000, &[], None).len(), 1);
    let mut outside = IdsAnalyzer::new();
    for remote in ["172.15.0.1", "172.32.0.1", "192.169.0.1", "127.0.0.1"] {
        outside.observe_flow(&flow(
            100,
            "admin.exe",
            None,
            remote,
            445,
            true,
            true,
            0,
            start,
        ));
    }
    assert!(outside.evaluate(start + 60_000, &[], None).is_empty());

    // 系统进程排除。
    let mut system = IdsAnalyzer::new();
    for i in 0..4 {
        system.observe_flow(&flow(
            100,
            "svchost.exe",
            None,
            &format!("10.0.0.{}", i + 1),
            445,
            true,
            true,
            0,
            start,
        ));
    }
    assert!(system.evaluate(start + 60_000, &[], None).is_empty());

    // 保守阈值 6。
    let conservative = IdsSettingsDto {
        sensitivity: "conservative".to_string(),
        ..IdsSettingsDto::default()
    };
    let mut c = IdsAnalyzer::new();
    c.configure(&conservative);
    for i in 0..3 {
        c.observe_flow(&flow(
            100,
            "admin.exe",
            None,
            &format!("10.0.0.{}", i + 1),
            445,
            true,
            true,
            0,
            start,
        ));
    }
    assert!(c.evaluate(start + 60_000, &[], None).is_empty());
    for i in 3..6 {
        c.observe_flow(&flow(
            100,
            "admin.exe",
            None,
            &format!("10.0.0.{}", i + 1),
            445,
            true,
            true,
            0,
            start,
        ));
    }
    assert_eq!(c.evaluate(start + 60_000, &[], None).len(), 1);
}

#[test]
fn dns_rules_unique_long_failure_ratio_and_two_level_suffixes() {
    let start = 1_700_000_000_000;
    let mut below = IdsAnalyzer::new();
    for i in 0..19 {
        below.observe_dns(&dns(
            100,
            "app.exe",
            &format!("host{i}.evil.example"),
            "0",
            start + i * 10_000,
        ));
    }
    assert!(below.evaluate(start + 5 * 60_000, &[], None).is_empty());

    let mut unique = IdsAnalyzer::new();
    for i in 0..20 {
        let status = if i % 2 == 0 { "0" } else { "SUCCESS" };
        unique.observe_dns(&dns(
            100,
            "app.exe",
            &format!("host{i}.evil.example"),
            status,
            start + i * 10_000,
        ));
    }
    let findings = unique.evaluate(start + 5 * 60_000, &[], None);
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.rule_id, "dns");
    assert_eq!(f.severity, "medium");
    assert_eq!(f.target, "evil.example");
    assert_eq!(f.endpoint_kind, "domain");
    assert_eq!(f.remote_address, None);
    assert!(f.evidence.contains("unique=20"));
    assert!(f.evidence.contains("nxdomain=0/20"));

    // 10 个长度 >=40 的子域即命中。
    let mut long = IdsAnalyzer::new();
    for i in 0..10 {
        let label = format!("{}{}", "a".repeat(30), i);
        assert!(format!("{label}.long.example").len() >= 40);
        long.observe_dns(&dns(
            100,
            "app.exe",
            &format!("{label}.long.example"),
            "NOTFOUND",
            start + i * 10_000,
        ));
    }
    let lf = long.evaluate(start + 5 * 60_000, &[], None);
    assert_eq!(lf.len(), 1);
    assert!(lf[0].evidence.contains("long=10"));

    // 失败率 >=70% 且查询数 >=20。
    let mut ratio_hit = IdsAnalyzer::new();
    for i in 0..20 {
        let status = if i < 14 { "NXDOMAIN" } else { "NO_RECORDS" };
        ratio_hit.observe_dns(&dns(
            100,
            "app.exe",
            &format!("n{i}.fail.example"),
            status,
            start + i * 10_000,
        ));
    }
    assert_eq!(ratio_hit.evaluate(start + 5 * 60_000, &[], None).len(), 1);

    // 去重后查询数不足 20：即使失败率很高也不命中失败率条件（唯一子域也不足 20）。
    let mut ratio_miss = IdsAnalyzer::new();
    for i in 0..19 {
        let status = if i < 14 { "NXDOMAIN" } else { "0" };
        ratio_miss.observe_dns(&dns(
            100,
            "app.exe",
            &format!("n{i}.fail.example"),
            status,
            start + i * 10_000,
        ));
    }
    assert!(ratio_miss
        .evaluate(start + 5 * 60_000, &[], None)
        .is_empty());

    // 同域名重复事件取最后一条，不重复计数。
    let mut duplicates = IdsAnalyzer::new();
    for i in 0..10 {
        let name = format!("dup{i}.evil.example");
        duplicates.observe_dns(&dns(100, "app.exe", &name, "NXDOMAIN", start + i * 10_000));
        duplicates.observe_dns(&dns(
            100,
            "app.exe",
            &name,
            "NXDOMAIN",
            start + i * 10_000 + 1,
        ));
    }
    assert!(duplicates
        .evaluate(start + 5 * 60_000, &[], None)
        .is_empty());

    // com.cn 双后缀按注册域分组。
    let mut suffix = IdsAnalyzer::new();
    for i in 0..10 {
        suffix.observe_dns(&dns(
            100,
            "app.exe",
            &format!("a{i}.alpha.com.cn"),
            "0",
            start + i * 10_000,
        ));
        suffix.observe_dns(&dns(
            100,
            "app.exe",
            &format!("b{i}.beta.com.cn"),
            "0",
            start + i * 10_000 + 1,
        ));
    }
    assert!(suffix.evaluate(start + 5 * 60_000, &[], None).is_empty());
    for i in 10..20 {
        suffix.observe_dns(&dns(
            100,
            "app.exe",
            &format!("a{i}.alpha.com.cn"),
            "0",
            start + i * 10_000,
        ));
    }
    let sf = suffix.evaluate(start + 5 * 60_000, &[], None);
    assert_eq!(sf.len(), 1);
    assert_eq!(sf[0].target, "alpha.com.cn");

    // co.uk / com.au 双后缀。
    for (name, target) in [
        ("alpha.co.uk", "alpha.co.uk"),
        ("alpha.com.au", "alpha.com.au"),
        ("alpha.co.jp", "alpha.co.jp"),
    ] {
        let mut a = IdsAnalyzer::new();
        for i in 0..20 {
            a.observe_dns(&dns(
                100,
                "app.exe",
                &format!("s{i}.{name}"),
                "0",
                start + i * 10_000,
            ));
        }
        let findings = a.evaluate(start + 5 * 60_000, &[], None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].target, target);
    }

    // 系统进程排除。
    let mut system = IdsAnalyzer::new();
    for i in 0..20 {
        system.observe_dns(&dns(
            100,
            "svchost.exe",
            &format!("host{i}.evil.example"),
            "0",
            start + i * 10_000,
        ));
    }
    assert!(system.evaluate(start + 5 * 60_000, &[], None).is_empty());
}

#[test]
fn suppression_matches_rule_process_target_and_expiry() {
    let start = 1_700_000_000_000;
    let base = || {
        let mut a = IdsAnalyzer::new();
        feed_beacon(&mut a, start, 6, 5_000);
        a
    };
    let target = "203.0.113.10:8443";
    let now = start + 60_000;

    let mut a = base();
    let s = IdsSuppressionDto {
        rule_id: "beaconing".to_string(),
        target: Some(target.to_string()),
        ..IdsSuppressionDto::default()
    };
    assert!(a.evaluate(now, &[s], None).is_empty());

    let mut a = base();
    let s = IdsSuppressionDto {
        rule_id: "scan".to_string(),
        target: Some(target.to_string()),
        ..IdsSuppressionDto::default()
    };
    assert_eq!(a.evaluate(now, &[s], None).len(), 1);

    let mut a = base();
    let s = IdsSuppressionDto {
        rule_id: "*".to_string(),
        process_name: Some("APP.EXE".to_string()),
        ..IdsSuppressionDto::default()
    };
    assert!(a.evaluate(now, &[s], None).is_empty());

    let mut a = base();
    let s = IdsSuppressionDto {
        rule_id: "*".to_string(),
        process_name: Some("other.exe".to_string()),
        ..IdsSuppressionDto::default()
    };
    assert_eq!(a.evaluate(now, &[s], None).len(), 1);

    let mut a = base();
    let s = IdsSuppressionDto {
        rule_id: "*".to_string(),
        process_path: Some(r"C:\Tools\APP.EXE".to_string()),
        ..IdsSuppressionDto::default()
    };
    assert_eq!(a.evaluate(now, &[s], None).len(), 1); // path None 不匹配

    let mut with_path = IdsAnalyzer::new();
    for i in 0..6 {
        let ts = start + i * 5_000;
        with_path.observe_flow(&flow(
            100,
            "app.exe",
            Some(r"C:\Tools\app.exe"),
            "203.0.113.10",
            8443,
            true,
            true,
            0,
            ts,
        ));
    }
    let s = IdsSuppressionDto {
        rule_id: "beaconing".to_string(),
        process_path: Some(r"c:\tools\APP.EXE".to_string()),
        ..IdsSuppressionDto::default()
    };
    assert!(with_path.evaluate(now, &[s], None).is_empty());

    // 过期抑制不生效；未来抑制生效。
    let mut a = base();
    let expired = IdsSuppressionDto {
        rule_id: "*".to_string(),
        until_unix_ms: Some(now),
        ..IdsSuppressionDto::default()
    };
    assert_eq!(a.evaluate(now, &[expired], None).len(), 1);
    let mut a = base();
    let active = IdsSuppressionDto {
        rule_id: "*".to_string(),
        until_unix_ms: Some(now + 1),
        ..IdsSuppressionDto::default()
    };
    assert!(a.evaluate(now, &[active], None).is_empty());

    // 抑制不写冷却：移除抑制后可告警。
    let mut a = base();
    let s = IdsSuppressionDto {
        rule_id: "*".to_string(),
        ..IdsSuppressionDto::default()
    };
    assert!(a.evaluate(now, &[s], None).is_empty());
    assert_eq!(a.evaluate(now, &[], None).len(), 1);
}

#[test]
fn dns_suffix_target_suppression_via_ioc_domain() {
    let start = 1_700_000_000_000;
    let mut store = ThreatFoxIocStore::new();
    store
        .load_csv_str(
            "first_seen,threat_type,ioc_type,ioc,confidence_level\n2026-01-01,botnet_cc,domain,sub.evil.example,95\n",
            75,
        )
        .unwrap();
    let mut a = IdsAnalyzer::new();
    a.observe_dns(&dns(100, "app.exe", "sub.evil.example", "0", start));
    let suppression = IdsSuppressionDto {
        rule_id: "ioc".to_string(),
        target: Some("evil.example".to_string()),
        ..IdsSuppressionDto::default()
    };
    assert!(a
        .evaluate(start + 1_000, &[suppression], Some(&store))
        .is_empty());
    // 去掉抑制后命中。
    assert_eq!(a.evaluate(start + 1_000, &[], Some(&store)).len(), 1);
}

#[test]
fn ioc_matches_flows_dns_resolved_and_alert_endpoints() {
    let start = 1_700_000_000_000;
    let csv = [
        "first_seen,threat_type,ioc_type,ioc,confidence_level",
        "2026-01-01,botnet_cc,ip:port,203.0.113.50:443,100",
        "2026-01-01,malware_download,domain,evil.example,90",
        "2026-01-01,payload,ip:port,198.51.100.90:80,75",
    ]
    .join("\n");
    let mut store = ThreatFoxIocStore::new();
    store.load_csv_str(&csv, 75).unwrap();

    // Flow 命中（仅出站）。
    let mut a = IdsAnalyzer::new();
    a.observe_flow(&flow(
        100,
        "app.exe",
        None,
        "203.0.113.50",
        443,
        true,
        true,
        0,
        start,
    ));
    let findings = a.evaluate(start + 1_000, &[], Some(&store));
    let ioc: Vec<&IdsFinding> = findings.iter().filter(|f| f.rule_id == "ioc").collect();
    assert_eq!(ioc.len(), 1);
    let f = ioc[0];
    assert_eq!(f.severity, "high");
    assert_eq!(f.target, "203.0.113.50");
    assert_eq!(f.endpoint_kind, "ip");
    assert_eq!(f.remote_address.as_deref(), Some("203.0.113.50"));
    assert_eq!(f.remote_port, 443);
    assert_eq!(f.protocol.as_deref(), Some("TCP"));
    assert!(f.rule_name.contains("botnet_cc"));
    assert!(f.evidence.contains("confidence=100"));

    // 入站不命中 IOC。
    let mut inbound = IdsAnalyzer::new();
    inbound.observe_flow(&flow(
        100,
        "app.exe",
        None,
        "203.0.113.50",
        443,
        false,
        true,
        0,
        start,
    ));
    assert!(inbound
        .evaluate(start + 1_000, &[], Some(&store))
        .is_empty());

    // DNS 域名子域匹配。
    let mut b = IdsAnalyzer::new();
    b.observe_dns(&dns(200, "dnsapp.exe", "sub.evil.example", "0", start));
    let findings = b.evaluate(start + 1_000, &[], Some(&store));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "ioc");
    assert_eq!(findings[0].severity, "high");
    assert_eq!(findings[0].target, "evil.example");
    assert_eq!(findings[0].endpoint_kind, "domain");
    assert_eq!(findings[0].remote_address, None);
    assert_eq!(findings[0].remote_port, 0);
    assert!(findings[0].rule_name.contains("malware_download"));
    assert!(findings[0].evidence.contains("query=sub.evil.example"));

    // DNS resolved_ip 匹配（confidence 75 -> medium）。
    let mut obs = dns(300, "resolver.exe", "harmless.example", "0", start);
    obs.resolved_ip = Some("198.51.100.90".to_string());
    let mut c = IdsAnalyzer::new();
    c.observe_dns(&obs);
    let findings = c.evaluate(start + 1_000, &[], Some(&store));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "ioc");
    assert_eq!(findings[0].severity, "medium");
    assert_eq!(findings[0].target, "198.51.100.90");
    assert_eq!(findings[0].endpoint_kind, "ip");

    // 行为告警的 remote 也会进入 IOC 检查。
    let mut d = IdsAnalyzer::new();
    for i in 0..15u16 {
        d.observe_flow(&flow(
            100,
            "scan.exe",
            None,
            "203.0.113.50",
            1000 + i,
            true,
            true,
            0,
            start + i as i64 * 100,
        ));
    }
    let findings = d.evaluate(start + 1_000, &[], Some(&store));
    assert!(has_rule(&findings, "scan"));
    assert!(has_rule(&findings, "ioc"));

    // ioc_rule 关闭时不产生 IOC 告警。
    let mut e = IdsAnalyzer::new();
    e.configure(&IdsSettingsDto {
        ioc_rule: false,
        scan_rule: false,
        ..IdsSettingsDto::default()
    });
    e.observe_flow(&flow(
        100,
        "app.exe",
        None,
        "203.0.113.50",
        443,
        true,
        true,
        0,
        start,
    ));
    assert!(e.evaluate(start + 1_000, &[], Some(&store)).is_empty());

    // 冷却：重复评估不重复告警；reset_alerts 后可重现。
    let mut a = IdsAnalyzer::new();
    a.observe_flow(&flow(
        100,
        "app.exe",
        None,
        "203.0.113.50",
        443,
        true,
        true,
        0,
        start,
    ));
    assert_eq!(a.evaluate(start + 1_000, &[], Some(&store)).len(), 1);
    assert!(a.evaluate(start + 2_000, &[], Some(&store)).is_empty());
    a.reset_alerts();
    assert_eq!(a.evaluate(start + 3_000, &[], Some(&store)).len(), 1);
}
