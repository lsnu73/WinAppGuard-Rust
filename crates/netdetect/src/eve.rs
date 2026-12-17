//! Suricata eve.json 告警解析与增量读取。

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::NetDetectError;

const MAX_LINE_BYTES: usize = 1024 * 1024;

/// 一条解析后的 Suricata 告警（只保存元数据与截断后的证据摘要）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EveAlertRecord {
    pub signature_id: i64,
    pub signature: String,
    pub severity: String,
    pub category: String,
    pub rule_category: String,
    pub confidence: i32,
    pub protocol: String,
    pub app_proto: String,
    pub local_address: String,
    pub local_port: u32,
    pub remote_address: String,
    pub remote_port: u32,
    pub flow_id: i64,
    pub evidence: String,
    pub time_unix_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EveReadResult {
    pub alerts: Vec<EveAlertRecord>,
    pub next_offset: u64,
    pub events_seen: u64,
    pub events_lost: u64,
}

/// 解析一行 eve.json；非 alert 事件返回 `Ok(None)`，坏 JSON 返回错误。
pub fn parse_eve_line(line: &str) -> Result<Option<EveAlertRecord>, NetDetectError> {
    let root: Value = serde_json::from_str(line)?;

    let event_type = root.get("event_type").and_then(Value::as_str);
    if !event_type.is_some_and(|t| t.eq_ignore_ascii_case("alert")) {
        return Ok(None);
    }
    let Some(alert) = root.get("alert").filter(|value| value.is_object()) else {
        return Ok(None);
    };

    let signature = alert
        .get("signature")
        .and_then(Value::as_str)
        .unwrap_or("未命名规则")
        .to_string();
    let signature_id = get_i64(alert, "signature_id");
    let category = get_str(alert, "category").unwrap_or("").to_string();
    let severity = severity_from_value(alert.get("severity"));
    let timestamp = get_str(&root, "timestamp");
    let time_unix_ms = timestamp.and_then(parse_rfc3339_ms).unwrap_or(0);
    let local_address = get_str(&root, "src_ip").unwrap_or("").to_string();
    let local_port = get_u32(&root, "src_port");
    let remote_address = get_str(&root, "dest_ip").unwrap_or("").to_string();
    let remote_port = get_u32(&root, "dest_port");
    let protocol = get_str(&root, "proto").unwrap_or("").to_string();
    let app_proto = get_str(&root, "app_proto").unwrap_or("").to_string();
    let flow_id = get_i64(&root, "flow_id");
    let evidence = build_evidence(&root);
    let rule_category = rule_category_for(
        &signature,
        signature_id,
        Some(category.as_str()),
        Some(app_proto.as_str()),
    );
    let confidence = score_confidence(&severity, &rule_category);

    Ok(Some(EveAlertRecord {
        signature_id,
        signature,
        severity,
        category,
        rule_category,
        confidence,
        protocol,
        app_proto,
        local_address,
        local_port,
        remote_address,
        remote_port,
        flow_id,
        evidence,
        time_unix_ms,
    }))
}

/// 只读取文件中新增的完整行（以 `\n` 结尾），不重复读取；截断/轮转时从头恢复。
pub fn read_eve_new(path: &Path, offset: u64) -> Result<EveReadResult, NetDetectError> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(EveReadResult::default());
        }
        Err(err) => return Err(err.into()),
    };
    let length = metadata.len();
    let start = if offset > length { 0 } else { offset };
    if start == length {
        return Ok(EveReadResult {
            next_offset: start,
            ..EveReadResult::default()
        });
    }

    let mut file = std::fs::File::open(path)?;
    file.seek(SeekFrom::Start(start))?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;

    let Some(last_newline) = data.iter().rposition(|byte| *byte == b'\n') else {
        return Ok(EveReadResult {
            next_offset: start,
            ..EveReadResult::default()
        });
    };
    let complete = &data[..=last_newline];
    let next_offset = start + last_newline as u64 + 1;

    let mut result = EveReadResult {
        next_offset,
        ..EveReadResult::default()
    };
    let mut line_start = 0usize;
    for (index, byte) in complete.iter().enumerate() {
        if *byte != b'\n' {
            continue;
        }
        let mut line_bytes = &complete[line_start..index];
        line_start = index + 1;
        if line_bytes.last() == Some(&b'\r') {
            line_bytes = &line_bytes[..line_bytes.len() - 1];
        }
        if line_bytes.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        if line_bytes.len() > MAX_LINE_BYTES {
            result.events_lost += 1;
            continue;
        }
        result.events_seen += 1;
        let line = String::from_utf8_lossy(line_bytes);
        match parse_eve_line(&line) {
            Ok(Some(alert)) => result.alerts.push(alert),
            Ok(None) => {}
            Err(_) => result.events_lost += 1,
        }
    }

    Ok(result)
}

/// 基于规则名 / Suricata 分类 / 应用层协议推断规则分类。
pub fn rule_category_for(
    signature: &str,
    signature_id: i64,
    category: Option<&str>,
    app_proto: Option<&str>,
) -> String {
    let sig = signature.to_ascii_lowercase();
    let cat = category.unwrap_or("").to_ascii_lowercase();
    let app = app_proto.unwrap_or("").trim().to_ascii_lowercase();
    let sig_cat = format!("{sig} {cat}");

    if contains_any(&sig_cat, &["phishing", "phish"]) {
        return "phishing".to_string();
    }
    if sig.contains("ja3") || cat.contains("ja3") || app == "ja3" {
        return "ja3".to_string();
    }
    if contains_any(
        &sig_cat,
        &[
            "coinminer",
            "coin miner",
            "cryptomining",
            "crypto mining",
            "cryptojacking",
            "xmrig",
            "cryptonight",
            "stratum",
            "mining pool",
            "miner",
        ],
    ) || app == "stratum"
    {
        return "coinminer".to_string();
    }
    if contains_any(
        &cat,
        &[
            "trojan",
            "malware",
            "botnet",
            "command and control",
            "c2",
            "backdoor",
            "ransomware",
            "spyware",
            "worm",
            "rootkit",
        ],
    ) || contains_any(
        &sig,
        &[
            "malware",
            "trojan",
            "botnet",
            "cobalt strike",
            "c2 ",
            "c2-",
            "_c2",
            "backdoor",
            "ransomware",
            "stealer",
            "asyncrat",
            "remcos",
            "emotet",
            "qakbot",
            "mirai",
            "keylogger",
            "rat ",
        ],
    ) || sig.contains("threatfox")
        || (9_300_000..=9_300_999).contains(&signature_id)
    {
        return "malware".to_string();
    }
    if contains_any(
        &cat,
        &[
            "privilege gain",
            "web application attack",
            "exploit",
            "shellcode",
            "buffer overflow",
            "attempted administrator",
            "attempted user",
        ],
    ) || contains_any(
        &sig,
        &[
            "exploit",
            "cve-",
            "sql injection",
            " xss",
            "remote code execution",
            "buffer overflow",
            "privilege escalation",
            "shellcode",
            "use-after-free",
            "heap spray",
            "command injection",
            "path traversal",
            "directory traversal",
        ],
    ) {
        return "exploit".to_string();
    }
    if contains_any(&cat, &["web client", "user agent", "browser"])
        || contains_any(
            &sig,
            &[
                "web_client",
                "web client",
                "user agent",
                "user-agent",
                "suspicious browser",
                "fake browser",
            ],
        )
    {
        return "web_client".to_string();
    }
    if app == "dns"
        || contains_any(&cat, &["dns"])
        || contains_any(&sig, &["dns", "nxdomain", "domain query", "query for ."])
    {
        return "dns".to_string();
    }

    "other".to_string()
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn score_confidence(severity: &str, rule_category: &str) -> i32 {
    let base = match severity {
        "high" => 70,
        "medium" => 50,
        _ => 30,
    };
    let bonus = match rule_category {
        "malware" | "exploit" => 10,
        "dns" | "phishing" => 5,
        _ => 0,
    };
    (base + bonus).clamp(0, 100)
}

fn severity_from_value(value: Option<&Value>) -> String {
    match value {
        Some(Value::Number(number)) => match number.as_i64() {
            Some(1) => "high",
            Some(2) => "medium",
            Some(3) => "low",
            _ => "low",
        }
        .to_string(),
        Some(Value::String(text)) => {
            let lower = text.trim().to_ascii_lowercase();
            match lower.as_str() {
                "high" => "high",
                "medium" => "medium",
                "low" => "low",
                "critical" => "high",
                _ => "low",
            }
            .to_string()
        }
        _ => "low".to_string(),
    }
}

fn get_str<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Value::as_str)
}

fn get_i64(value: &Value, name: &str) -> i64 {
    match value.get(name) {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_u64().map(|v| v.min(i64::MAX as u64) as i64))
            .unwrap_or(0),
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn get_u32(value: &Value, name: &str) -> u32 {
    match value.get(name) {
        Some(Value::Number(number)) => number
            .as_u64()
            .map(|v| v.min(u32::MAX as u64) as u32)
            .or_else(|| number.as_i64().filter(|v| *v >= 0).map(|v| v as u32))
            .unwrap_or(0),
        Some(Value::String(text)) => text.trim().parse::<u32>().unwrap_or(0),
        _ => 0,
    }
}

fn build_evidence(root: &Value) -> String {
    let mut parts: Vec<String> = Vec::new();

    if let Some(http) = root.get("http").filter(|value| value.is_object()) {
        let host = get_str(http, "hostname").unwrap_or("");
        let url = get_str(http, "url").unwrap_or("");
        let method = get_str(http, "http_method").unwrap_or("");
        let agent = get_str(http, "http_user_agent");

        if !method.is_empty() || !url.is_empty() {
            let combined = format!("{method} {host}{url}");
            parts.push(combined.trim().to_string());
        } else if !host.is_empty() {
            parts.push(format!("HTTP Host: {host}"));
        }
        if let Some(agent) = agent.filter(|value| !value.is_empty()) {
            parts.push(format!("UA: {}", truncate(agent, 120)));
        }
    }

    if let Some(dns) = root.get("dns").filter(|value| value.is_object()) {
        let mut names: Vec<String> = Vec::new();
        if let Some(query) = dns.get("query") {
            match query {
                Value::Array(items) => {
                    for item in items
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                        .take(3)
                    {
                        names.push(item.to_string());
                    }
                }
                Value::String(text) if !text.trim().is_empty() => {
                    names.push(text.clone());
                }
                _ => {}
            }
        }
        if let Some(Value::Array(queries)) = dns.get("queries") {
            let mut taken = 0usize;
            for item in queries {
                if let Some(rrname) = item
                    .get("rrname")
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                {
                    names.push(rrname.to_string());
                    taken += 1;
                    if taken >= 3 {
                        break;
                    }
                }
            }
        }
        let mut seen = HashSet::new();
        let mut unique = Vec::new();
        for name in names {
            if seen.insert(name.to_ascii_lowercase()) {
                unique.push(name);
            }
        }
        if !unique.is_empty() {
            parts.push(format!("DNS: {}", unique.join(", ")));
        }
    }

    if let Some(tls) = root.get("tls").filter(|value| value.is_object()) {
        if let Some(sni) = get_str(tls, "sni").filter(|value| !value.is_empty()) {
            parts.push(format!("TLS SNI: {sni}"));
        }
    }

    if let Some(payload) = get_str(root, "payload_printable").filter(|value| !value.is_empty()) {
        parts.push(format!("payload: {}", truncate(payload, 200)));
    }

    truncate(&parts.join("; "), 512)
}

fn truncate(text: &str, max: usize) -> String {
    let normalized: String = text
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    if normalized.chars().count() <= max {
        normalized
    } else {
        let mut truncated: String = normalized.chars().take(max).collect();
        truncated.push('…');
        truncated
    }
}

/// 解析 RFC3339/ISO8601 时间为 UTC 毫秒时间戳（支持 `Z`、`±HH:MM`、`±HHMM`）。
fn parse_rfc3339_ms(input: &str) -> Option<i64> {
    let s = input.trim();
    if s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b't' | b' ') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let year = parse_digits(&s[0..4])?;
    let month = parse_digits(&s[5..7])?;
    let day = parse_digits(&s[8..10])?;
    let hour = parse_digits(&s[11..13])?;
    let minute = parse_digits(&s[14..16])?;
    let second = parse_digits(&s[17..19])?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut after = &s[19..];
    let mut millis = 0i64;
    if let Some(frac) = after.strip_prefix('.') {
        let count = frac.bytes().take_while(|b| b.is_ascii_digit()).count();
        if count == 0 {
            return None;
        }
        for i in 0..3 {
            let digit = frac
                .as_bytes()
                .get(i)
                .map(|b| (b - b'0') as i64)
                .unwrap_or(0);
            millis = millis * 10 + digit;
        }
        after = &frac[count..];
    }
    let rest = after.trim();
    let offset_minutes = if rest.is_empty() || rest.eq_ignore_ascii_case("Z") {
        0i64
    } else {
        let stripped = rest.strip_prefix('+').or_else(|| rest.strip_prefix('-'))?;
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let (hh, mm) = if let Some((h, m)) = stripped.split_once(':') {
            (parse_digits(h)?, parse_digits(m)?)
        } else if stripped.len() == 4 {
            (
                parse_digits(&stripped[0..2])?,
                parse_digits(&stripped[2..4])?,
            )
        } else {
            return None;
        };
        if hh > 23 || mm > 59 {
            return None;
        }
        sign * (hh * 60 + mm)
    };

    let days = days_from_civil(year, month, day);
    Some(
        days * 86_400_000 + hour * 3_600_000 + minute * 60_000 + second * 1_000 + millis
            - offset_minutes * 60_000,
    )
}

fn parse_digits(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<i64>().ok()
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
