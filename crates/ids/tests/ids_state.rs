use contracts::IdsSettingsDto;
use ids::{FlowObservation, IdsAnalyzer};

fn flow(
    pid: u32,
    remote: &str,
    port: u16,
    protocol: &str,
    outbound: bool,
    bytes: u64,
    ts: i64,
) -> FlowObservation {
    FlowObservation {
        pid,
        process_name: "app.exe".to_string(),
        process_path: None,
        remote_ip: remote.to_string(),
        remote_port: port,
        local_ip: "10.0.0.2".to_string(),
        local_port: 50000,
        protocol: protocol.to_string(),
        outbound,
        bytes,
        tcp_connect: false,
        timestamp_ms: ts,
    }
}

#[test]
fn flow_keys_counters_and_invalid_events() {
    let start = 1_700_000_000_000;
    let mut a = IdsAnalyzer::new();
    a.observe_flow(&flow(10, "203.0.113.1", 443, "tcp", true, 100, start));
    a.observe_flow(&flow(10, "203.0.113.1", 443, "TCP", false, 50, start + 1));
    assert_eq!(a.flow_count(), 1);
    assert_eq!(a.events_seen(), 2);
    assert_eq!(a.events_lost(), 0);

    // 协议不同 -> 不同 flow。
    a.observe_flow(&flow(10, "203.0.113.1", 443, "UDP", true, 10, start + 2));
    assert_eq!(a.flow_count(), 2);

    // 无效事件计入 lost。
    a.observe_flow(&flow(0, "203.0.113.1", 443, "TCP", true, 0, start));
    a.observe_flow(&flow(10, "203.0.113.1", 0, "TCP", true, 0, start));
    a.observe_flow(&flow(10, "", 443, "TCP", true, 0, start));
    assert_eq!(a.events_lost(), 3);
    assert_eq!(a.events_seen(), 3);
    assert_eq!(a.flow_count(), 2);
}

#[test]
fn flow_retention_prune_and_flow_cap_eviction() {
    let start = 1_700_000_000_000;
    let mut a = IdsAnalyzer::new();
    a.observe_flow(&flow(10, "203.0.113.1", 443, "TCP", true, 1, start));
    assert_eq!(a.evaluate(start + 29 * 60_000, &[], None).len(), 0);
    assert_eq!(a.flow_count(), 1);
    assert_eq!(a.evaluate(start + 31 * 60_000, &[], None).len(), 0);
    assert_eq!(a.flow_count(), 0);

    let mut capped = IdsAnalyzer::new();
    for i in 0..20_000u32 {
        let remote = format!("10.20.{}.{}", i / 256, i % 256);
        capped.observe_flow(&flow(10, &remote, 443, "TCP", true, 1, start));
    }
    assert_eq!(capped.flow_count(), 20_000);
    capped.observe_flow(&flow(10, "10.20.99.99", 443, "TCP", true, 1, start));
    assert_eq!(capped.flow_count(), 18_001);
    assert_eq!(capped.events_lost(), 2_000);
}

#[test]
fn reset_clears_state_but_keeps_configuration() {
    let start = 1_700_000_000_000;
    let mut a = IdsAnalyzer::new();
    a.configure(&IdsSettingsDto {
        scan_rule: false,
        ..IdsSettingsDto::default()
    });
    for i in 0..15u16 {
        a.observe_flow(&FlowObservation {
            pid: 10,
            process_name: "scan.exe".to_string(),
            process_path: None,
            remote_ip: "198.51.100.5".to_string(),
            remote_port: 1000 + i,
            local_ip: String::new(),
            local_port: 0,
            protocol: "TCP".to_string(),
            outbound: true,
            bytes: 0,
            tcp_connect: true,
            timestamp_ms: start + i as i64 * 10,
        });
    }
    assert!(a.evaluate(start + 30_000, &[], None).is_empty());
    assert!(a.flow_count() > 0);

    a.reset();
    assert_eq!(a.flow_count(), 0);
    assert_eq!(a.events_seen(), 0);
    assert_eq!(a.events_lost(), 0);

    // 配置仍是 scan_rule = false。
    for i in 0..15u16 {
        a.observe_flow(&FlowObservation {
            pid: 10,
            process_name: "scan.exe".to_string(),
            process_path: None,
            remote_ip: "198.51.100.5".to_string(),
            remote_port: 1000 + i,
            local_ip: String::new(),
            local_port: 0,
            protocol: "TCP".to_string(),
            outbound: true,
            bytes: 0,
            tcp_connect: true,
            timestamp_ms: start + 100_000 + i as i64 * 10,
        });
    }
    assert!(a.evaluate(start + 130_000, &[], None).is_empty());
    assert!(a.events_seen() > 0);
}

#[test]
fn rule_switches_disable_individual_rules() {
    let start = 1_700_000_000_000;
    let mut a = IdsAnalyzer::new();
    a.configure(&IdsSettingsDto {
        beaconing_rule: false,
        scan_rule: false,
        lateral_rule: false,
        dns_rule: false,
        ioc_rule: false,
        ..IdsSettingsDto::default()
    });
    for i in 0..6 {
        let ts = start + i * 5_000;
        a.observe_flow(&FlowObservation {
            pid: 10,
            process_name: "app.exe".to_string(),
            process_path: None,
            remote_ip: "203.0.113.10".to_string(),
            remote_port: 8443,
            local_ip: String::new(),
            local_port: 0,
            protocol: "TCP".to_string(),
            outbound: true,
            bytes: 0,
            tcp_connect: true,
            timestamp_ms: ts,
        });
    }
    for i in 0..20 {
        a.observe_dns(&ids::DnsObservation {
            pid: 10,
            process_name: "app.exe".to_string(),
            process_path: None,
            query_name: format!("host{i}.evil.example"),
            query_type: "A".to_string(),
            status: "0".to_string(),
            resolved_ip: None,
            timestamp_ms: start + i,
        });
    }
    assert!(a.evaluate(start + 60_000, &[], None).is_empty());
}
