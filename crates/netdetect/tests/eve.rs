use netdetect::{
    normalize_enabled_categories, parse_eve_line, read_eve_new, rule_category_for, EveAlertRecord,
};

fn alert_line(extra: &str) -> String {
    format!(
        r#"{{"timestamp":"2024-01-02T03:04:05.678Z","flow_id":123,"event_type":"alert","src_ip":"10.0.0.2","src_port":55555,"dest_ip":"1.2.3.4","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{{"signature_id":2010935,"signature":"ET MALWARE Test","category":"A Network Trojan was detected","severity":1}}{extra}}}"#
    )
}

#[test]
fn parses_alert_line_and_fields() {
    let record = parse_eve_line(&alert_line("")).unwrap().unwrap();
    assert_eq!(record.signature_id, 2010935);
    assert_eq!(record.signature, "ET MALWARE Test");
    assert_eq!(record.severity, "high");
    assert_eq!(record.category, "A Network Trojan was detected");
    assert_eq!(record.rule_category, "malware");
    assert_eq!(record.confidence, 80);
    assert_eq!(record.protocol, "TCP");
    assert_eq!(record.app_proto, "tls");
    assert_eq!(record.local_address, "10.0.0.2");
    assert_eq!(record.local_port, 55555);
    assert_eq!(record.remote_address, "1.2.3.4");
    assert_eq!(record.remote_port, 443);
    assert_eq!(record.flow_id, 123);
    assert_eq!(record.time_unix_ms, 1_704_164_645_678);
    assert_eq!(record.evidence, "");
}

#[test]
fn non_alert_bad_json_and_missing_alert_handling() {
    assert!(
        parse_eve_line(r#"{"event_type":"dns","dns":{"type":"query"}}"#)
            .unwrap()
            .is_none()
    );
    assert!(parse_eve_line(r#"{"event_type":"stats"}"#)
        .unwrap()
        .is_none());
    assert!(parse_eve_line(r#"{"timestamp":"2024-01-01T00:00:00Z"}"#)
        .unwrap()
        .is_none());
    assert!(parse_eve_line(r#"{"event_type":"alert"}"#)
        .unwrap()
        .is_none());
    assert!(parse_eve_line(r#"{"event_type":"alert","alert":"x"}"#)
        .unwrap()
        .is_none());
    assert!(parse_eve_line("not json").is_err());
    assert!(parse_eve_line("").is_err());
}

#[test]
fn severity_timestamp_and_confidence_mapping() {
    for (severity, expected, confidence) in [
        (1, "high", 80),
        (2, "medium", 60),
        (3, "low", 40),
        (9, "low", 40),
    ] {
        let line = alert_line("").replace(r#""severity":1"#, &format!(r#""severity":{severity}"#));
        let record = parse_eve_line(&line).unwrap().unwrap();
        assert_eq!(record.severity, expected);
        assert_eq!(record.confidence, confidence);
    }

    // 低严重度 + DNS 分类 = 35；时间带偏移。
    let line = r#"{"timestamp":"2024-01-02T11:04:05+08:00","event_type":"alert","alert":{"signature_id":1,"signature":"ET DNS query","category":"Potentially Bad Traffic","severity":3},"app_proto":"dns"}"#;
    let record = parse_eve_line(line).unwrap().unwrap();
    assert_eq!(record.severity, "low");
    assert_eq!(record.rule_category, "dns");
    assert_eq!(record.confidence, 35);
    assert_eq!(record.time_unix_ms, 1_704_164_645_000);

    // 缺时间戳 / 非法时间戳 -> 0；缺规则名用兜底。
    let line = r#"{"event_type":"alert","alert":{"severity":2}}"#;
    let record = parse_eve_line(line).unwrap().unwrap();
    assert_eq!(record.time_unix_ms, 0);
    assert_eq!(record.signature, "未命名规则");
    assert_eq!(record.severity, "medium");
    assert_eq!(record.rule_category, "other");
    assert_eq!(record.confidence, 50);
}

#[test]
fn builds_evidence_from_http_dns_tls_and_payload() {
    let record = parse_eve_line(&alert_line(
        r#","http":{"hostname":"example.com","url":"/path","http_method":"GET","http_user_agent":"TestAgent/1.0"},"dns":{"query":["a.example.com","b.example.com"]},"tls":{"sni":"sni.example.com"},"payload_printable":"hello""#,
    ))
    .unwrap()
    .unwrap();
    assert!(record.evidence.contains("GET example.com/path"));
    assert!(record.evidence.contains("UA: TestAgent/1.0"));
    assert!(record
        .evidence
        .contains("DNS: a.example.com, b.example.com"));
    assert!(record.evidence.contains("TLS SNI: sni.example.com"));
    assert!(record.evidence.contains("payload: hello"));

    // Suricata 8 queries[].rrname 与 HTTP Host 兜底。
    let record = parse_eve_line(&alert_line(
        r#","http":{"hostname":"only.example.com"},"dns":{"queries":[{"rrname":"q.example.com"},{"rrname":"Q.EXAMPLE.COM"}]}"#,
    ))
    .unwrap()
    .unwrap();
    assert!(record.evidence.contains("HTTP Host: only.example.com"));
    assert!(record.evidence.contains("DNS: q.example.com"));
    assert_eq!(record.evidence.matches("q.example.com").count(), 1);

    // 超长 payload 截断。
    let long_payload = "x".repeat(400);
    let record = parse_eve_line(&alert_line(&format!(
        r#","payload_printable":"{long_payload}""#
    )))
    .unwrap()
    .unwrap();
    assert!(record.evidence.chars().count() <= 513);
}

#[test]
fn classifies_rule_categories_from_clues() {
    assert_eq!(
        rule_category_for("ET PHISHING credential page", 1, None, None),
        "phishing"
    );
    assert_eq!(
        rule_category_for("ET JA3 Hash - Possible Malware", 2850001, None, Some("tls")),
        "ja3"
    );
    assert_eq!(
        rule_category_for("ET COINMINER XMRig stratum", 1, None, None),
        "coinminer"
    );
    assert_eq!(
        rule_category_for("ET MALWARE Cobalt Strike", 1, None, None),
        "malware"
    );
    assert_eq!(
        rule_category_for(
            "ET TROJAN C2 DNS",
            1,
            Some("A Network Trojan was detected"),
            Some("dns")
        ),
        "malware"
    );
    assert_eq!(
        rule_category_for("ET EXPLOIT CVE-2024-0001", 1, None, None),
        "exploit"
    );
    assert_eq!(
        rule_category_for(
            "Some rule",
            1,
            Some("Attempted Administrator Privilege Gain"),
            None
        ),
        "exploit"
    );
    assert_eq!(
        rule_category_for("Some rule", 1, Some("Web Application Attack"), None),
        "exploit"
    );
    assert_eq!(
        rule_category_for("ET WEB_CLIENT suspicious user-agent", 1, None, None),
        "web_client"
    );
    assert_eq!(
        rule_category_for(
            "ET DNS Query for .top TLD",
            1,
            Some("Potentially Bad Traffic"),
            Some("dns")
        ),
        "dns"
    );
    assert_eq!(
        rule_category_for("ET POLICY info", 1, Some("Misc activity"), None),
        "other"
    );
    assert_eq!(rule_category_for("", 0, None, None), "other");
    assert_eq!(
        rule_category_for("ThreatFox C2", 9300001, None, None),
        "malware"
    );
}

#[test]
fn normalizes_enabled_categories_in_standard_order() {
    let input: Vec<String> = [
        "dns",
        "MALWARE",
        " malware ",
        "unknown",
        "web_client",
        "phishing",
        "exploit",
        "ja3",
        "coinminer",
        "other",
        "DNS",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(
        normalize_enabled_categories(&input),
        vec![
            "malware",
            "exploit",
            "dns",
            "ja3",
            "coinminer",
            "phishing",
            "web_client",
            "other"
        ]
    );
    assert!(normalize_enabled_categories(&[]).is_empty());
    assert!(normalize_enabled_categories(&["nope".to_string()]).is_empty());
}

#[test]
fn record_serde_roundtrip_camel_case() {
    let record = parse_eve_line(&alert_line("")).unwrap().unwrap();
    let json = serde_json::to_string(&record).unwrap();
    assert!(json.contains("\"signatureId\":2010935"));
    assert!(json.contains("\"ruleCategory\":\"malware\""));
    assert!(json.contains("\"timeUnixMs\":1704164645678"));
    let back: EveAlertRecord = serde_json::from_str(&json).unwrap();
    assert_eq!(back, record);
}

fn temp_file(name: &str, content: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("wag-netdetect-eve-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(name);
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, content).unwrap();
    path
}

#[test]
fn read_eve_new_incremental_partial_and_bad_lines() {
    let line1 = alert_line("");
    let content = format!("{line1}\n{{\"event_type\":\"stats\"}}\nnot-json\n\n{{\"partial\":");
    let path = temp_file("incremental.json", &content);
    let read = read_eve_new(&path, 0).unwrap();
    assert_eq!(read.alerts.len(), 1);
    assert_eq!(read.events_seen, 3);
    assert_eq!(read.events_lost, 1);
    let full_len = std::fs::metadata(&path).unwrap().len();
    assert!(read.next_offset < full_len); // 末尾未换行的坏片段未消费

    // 再读同一 offset 不重复。
    let again = read_eve_new(&path, read.next_offset).unwrap();
    assert!(again.alerts.is_empty());
    assert_eq!(again.events_seen, 0);
    assert_eq!(again.next_offset, read.next_offset);

    // 补齐尾部片段后从旧 offset 读到完整一行（坏 JSON 计 lost）。
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    use std::io::Write;
    file.write_all(b"1}\n").unwrap();
    drop(file);
    let tail = read_eve_new(&path, read.next_offset).unwrap();
    assert!(tail.alerts.is_empty());
    assert_eq!(tail.events_seen, 1);
    assert_eq!(tail.events_lost, 0); // 合法 JSON 但非 alert
    assert_eq!(tail.next_offset, std::fs::metadata(&path).unwrap().len());

    // 追加新告警行，只返回新增。
    let line2 = alert_line("").replace("2010935", "2010936");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    file.write_all(format!("{line2}\n").as_bytes()).unwrap();
    drop(file);
    let next = read_eve_new(&path, tail.next_offset).unwrap();
    assert_eq!(next.alerts.len(), 1);
    assert_eq!(next.alerts[0].signature_id, 2010936);
    assert_eq!(next.events_seen, 1);
    assert_eq!(next.events_lost, 0);
    assert_eq!(next.next_offset, std::fs::metadata(&path).unwrap().len());

    let _ = std::fs::remove_file(&path);
}

#[test]
fn read_eve_new_recovers_from_truncation_and_handles_missing_file() {
    let missing = std::env::temp_dir().join(format!(
        "wag-netdetect-missing-{}-{}.json",
        std::process::id(),
        line_marker()
    ));
    let _ = std::fs::remove_file(&missing);
    let result = read_eve_new(&missing, 123).unwrap();
    assert!(result.alerts.is_empty());
    assert_eq!(result.next_offset, 0);
    assert_eq!(result.events_seen, 0);
    assert_eq!(result.events_lost, 0);

    let path = temp_file("rotate.json", &format!("{}\n", alert_line("")));
    let first = read_eve_new(&path, 0).unwrap();
    assert_eq!(first.alerts.len(), 1);
    let old_offset = first.next_offset;

    // 截断/轮转为更短文件：旧 offset > 新长度时从头恢复。
    let shorter = "{\"event_type\":\"alert\",\"alert\":{\"signature_id\":2010937,\"signature\":\"x\",\"severity\":3}}\n";
    assert!((shorter.len() as u64) < old_offset);
    std::fs::write(&path, shorter).unwrap();
    let recovered = read_eve_new(&path, old_offset).unwrap();
    assert_eq!(recovered.alerts.len(), 1);
    assert_eq!(recovered.alerts[0].signature_id, 2010937);
    assert_eq!(
        recovered.next_offset,
        std::fs::metadata(&path).unwrap().len()
    );
    assert_eq!(recovered.events_seen, 1);

    // CRLF 行尾。
    let crlf = temp_file("crlf.json", &format!("{}\r\n", alert_line("")));
    let result = read_eve_new(&crlf, 0).unwrap();
    assert_eq!(result.alerts.len(), 1);
    assert_eq!(result.events_lost, 0);
    let _ = std::fs::remove_file(&crlf);
    let _ = std::fs::remove_file(&path);
}

fn line_marker() -> u32 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}
