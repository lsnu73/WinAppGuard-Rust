use super::*;

pub(crate) fn format_status_human(
    lang: Lang,
    status: &StatusPayload,
    protected: Option<&ProtectedBootInfo>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{}: {} ({})  {}: {}\n",
        pick(lang, "服务", "Service"),
        status.service_name,
        status.service_version,
        pick(lang, "运行时间", "Uptime"),
        format_uptime_ms(status.uptime_ms)
    ));
    out.push_str(&format!(
        "{}: {} ({})  PID: {}\n",
        pick(lang, "协议版本", "Protocol"),
        status.protocol_version,
        if status.protocol_version == PROTOCOL_VERSION {
            "OK"
        } else {
            "MISMATCH"
        },
        status.pid
    ));
    let running = status
        .modules
        .iter()
        .filter(|m| m.state == contracts::ModuleState::Running)
        .count();
    let failed: Vec<&str> = status
        .modules
        .iter()
        .filter(|m| m.state == contracts::ModuleState::Failed)
        .map(|m| m.name.as_str())
        .collect();
    out.push_str(&format!(
        "{}: {}/{} {}  {}\n",
        pick(lang, "模块", "Modules"),
        running,
        status.modules.len(),
        pick(lang, "运行", "running"),
        if failed.is_empty() {
            pick(lang, "无失败", "no failures")
        } else {
            format!("{}: {}", pick(lang, "失败", "failed"), failed.join(", "))
        }
    ));
    out.push_str(&format!(
        "{}: {}  {}: {}  IP: {}  {}: {}  {}: {}\n",
        pick(lang, "阻止规则", "Block rules"),
        status.block_rule_count,
        pick(lang, "允许规则", "Allow rules"),
        status.allow_rule_count,
        status.ip_rule_count,
        pick(lang, "严格模式", "Strict mode"),
        if status.strict_mode_active {
            "on"
        } else {
            "off"
        },
        pick(lang, "锁网", "Lockdown"),
        if status.strict_mode_lockdown_active {
            "on"
        } else {
            "off"
        }
    ));
    out.push_str(&format!(
        "{}: {}  {}: {}  {}: {}  AuthRejections: {}\n",
        pick(lang, "受保护模式", "Protected mode"),
        if status.protected_mode { "on" } else { "off" },
        "OwnerSid",
        status.owner_sid.as_deref().unwrap_or("-"),
        "KeyFingerprint",
        status.key_fingerprint.as_deref().unwrap_or("-"),
        status.auth_rejections
    ));
    out.push_str(&format!(
        "IDS: enabled={} collecting={} alertsNew={}  Network: enabled={} collecting={} alertsNew={}  Incidents: active={}\n",
        status.ids_enabled,
        status.ids_collecting,
        status.ids_alerts_new,
        status.network_detection_enabled,
        status.network_detection_collecting,
        status.network_alerts_new,
        status.incidents_active
    ));
    if let Some(info) = protected {
        out.push_str(&format!(
            "{}: configured={} signer={} {}\n",
            pick(lang, "本地受保护模式", "Local protected mode"),
            info.configured,
            if info.signer_ready {
                "ready"
            } else {
                "unavailable"
            },
            info.error.as_deref().unwrap_or("")
        ));
    }
    out
}

pub(crate) fn format_uptime_ms(ms: u64) -> String {
    let total = ms / 1000;
    format!(
        "{:02}:{:02}:{:02}",
        total / 3600,
        (total % 3600) / 60,
        total % 60
    )
}

pub(crate) fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(index) {
                *width = (*width).max(cell.chars().count());
            }
        }
    }
    let mut lines = Vec::new();
    let format_row = |cells: &[String]| -> String {
        let mut line = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index > 0 {
                line.push_str(" | ");
            }
            line.push_str(cell);
            if index + 1 < cells.len() {
                let width = widths.get(index).copied().unwrap_or(0);
                let pad = width.saturating_sub(cell.chars().count());
                line.push_str(&" ".repeat(pad));
            }
        }
        line
    };
    lines.push(format_row(
        &headers.iter().map(|h| (*h).to_string()).collect::<Vec<_>>(),
    ));
    lines.push(
        widths
            .iter()
            .map(|w| "-".repeat(*w))
            .collect::<Vec<_>>()
            .join("-+-"),
    );
    for row in rows {
        lines.push(format_row(row));
    }
    lines.join("\n")
}

/// RFC4180 CSV 字段转义：含逗号、引号、换行时加双引号，内部引号双写。

pub fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

pub fn csv_row(fields: &[String]) -> String {
    fields
        .iter()
        .map(|field| csv_escape(field))
        .collect::<Vec<_>>()
        .join(",")
}

pub(crate) fn json_cell(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(other) => other.to_string(),
    }
}

/// 将 JSON 对象数组按指定列顺序转为 RFC4180 CSV（CRLF 行尾，含表头）。

pub fn csv_from_json_objects(data: &Value, headers: &[&str]) -> Result<String, String> {
    let rows = data
        .as_array()
        .ok_or_else(|| "CSV output requires an array result".to_string())?;
    let mut out = String::new();
    out.push_str(&csv_row(
        &headers.iter().map(|h| (*h).to_string()).collect::<Vec<_>>(),
    ));
    out.push_str("\r\n");
    for row in rows {
        let fields: Vec<String> = headers
            .iter()
            .map(|header| json_cell(row.get(*header)))
            .collect();
        out.push_str(&csv_row(&fields));
        out.push_str("\r\n");
    }
    Ok(out)
}

const RULE_CSV_HEADERS: &[&str] = &[
    "name", "kind", "value", "action", "expiry", "scope", "group", "remoteIp", "enabled",
];
const NETWORK_ALERT_CSV_HEADERS: &[&str] = &[
    "id",
    "timeUnixMs",
    "severity",
    "ruleCategory",
    "category",
    "confidence",
    "signature",
    "protocol",
    "appProto",
    "localAddress",
    "localPort",
    "remoteAddress",
    "remotePort",
    "pid",
    "processName",
    "processPath",
    "evidence",
    "status",
    "blockState",
];
const IDS_ALERT_CSV_HEADERS: &[&str] = &[
    "id",
    "timeUnixMs",
    "severity",
    "ruleId",
    "ruleName",
    "pid",
    "processName",
    "processPath",
    "target",
    "evidence",
    "status",
    "remoteAddress",
    "remotePort",
    "protocol",
];
const AUDIT_CSV_HEADERS: &[&str] = &[
    "timeUnixMs",
    "kind",
    "processPath",
    "processId",
    "remoteAddress",
    "remotePort",
    "protocol",
    "domain",
    "domainIsGuess",
];
const CONNECTION_CSV_HEADERS: &[&str] = &[
    "local",
    "remote",
    "state",
    "pid",
    "processName",
    "processPath",
];
const DNS_CSV_HEADERS: &[&str] = &[
    "timeUnixMs",
    "pid",
    "processPath",
    "processName",
    "queryName",
    "status",
];

pub(crate) fn headers_for_csv_kind(kind: CsvKind) -> &'static [&'static str] {
    match kind {
        CsvKind::Audit => AUDIT_CSV_HEADERS,
        CsvKind::Dns => DNS_CSV_HEADERS,
        CsvKind::Connections => CONNECTION_CSV_HEADERS,
        CsvKind::NetworkAlerts => NETWORK_ALERT_CSV_HEADERS,
        CsvKind::IdsAlerts => IDS_ALERT_CSV_HEADERS,
    }
}

pub(crate) fn csv_headers_for_command(command: &CliCommand) -> Option<&'static [&'static str]> {
    match command {
        CliCommand::ListRules { .. } | CliCommand::ListBlocked => Some(RULE_CSV_HEADERS),
        CliCommand::NetworkAlerts { .. } => Some(NETWORK_ALERT_CSV_HEADERS),
        CliCommand::IdsAlerts { .. } => Some(IDS_ALERT_CSV_HEADERS),
        CliCommand::AuditTail { .. } => Some(AUDIT_CSV_HEADERS),
        CliCommand::Connections { .. } => Some(CONNECTION_CSV_HEADERS),
        CliCommand::Dns { .. } => Some(DNS_CSV_HEADERS),
        _ => None,
    }
}

pub(crate) fn rules_human(lang: Lang, rules: &[RuleDto]) -> String {
    let headers = [
        pick(lang, "规则名", "Name"),
        pick(lang, "类型", "Kind"),
        pick(lang, "目标", "Value"),
        pick(lang, "动作", "Action"),
        pick(lang, "到期", "Expiry"),
        pick(lang, "分组", "Group"),
        pick(lang, "远端IP", "Remote IP"),
        pick(lang, "启用", "Enabled"),
    ];
    let headers_ref: Vec<&str> = headers.iter().map(String::as_str).collect();
    let rows: Vec<Vec<String>> = rules
        .iter()
        .map(|rule| {
            vec![
                rule.name.clone(),
                rule.kind.clone(),
                rule.value.clone(),
                rule.action.clone(),
                if rule.expiry.trim().is_empty() {
                    "permanent".to_string()
                } else {
                    rule.expiry.clone()
                },
                rule.group.clone(),
                rule.remote_ip.clone().unwrap_or_default(),
                rule.enabled.to_string(),
            ]
        })
        .collect();
    render_table(&headers_ref, &rows)
}

pub(crate) fn format_rules(lang: Lang, rules: &[RuleDto]) -> String {
    format!(
        "{}: {}\n{}",
        pick(lang, "规则数", "Rules"),
        rules.len(),
        rules_human(lang, rules)
    )
}

pub(crate) fn parse_path_list(target: &str, lang: Lang) -> Result<Vec<String>, CliFailure> {
    if let Some(path) = target.strip_prefix('@') {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            CliFailure::new(
                2,
                "io_error",
                format!(
                    "{} {}: {err}",
                    pick(lang, "读取列表失败", "Failed to read list"),
                    path
                ),
            )
        })?;
        let items: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_string)
            .collect();
        if items.is_empty() {
            return Err(CliFailure::new(
                1,
                "empty_list",
                pick(lang, "列表文件为空", "List file is empty"),
            ));
        }
        Ok(items)
    } else {
        Ok(vec![target.to_string()])
    }
}

pub(crate) fn normalize_rule_key(value: &str) -> String {
    let trimmed = value.trim();
    trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

pub(crate) fn expiry_token(minutes: Option<u32>, until_reboot: bool) -> String {
    if until_reboot {
        return "next-boot".to_string();
    }
    let Some(minutes) = minutes else {
        return String::new();
    };
    let at = chrono::Utc::now() + chrono::Duration::minutes(i64::from(minutes));
    format!("自动解除={}", at.format("%Y-%m-%dT%H:%M:%SZ"))
}

pub(crate) fn alert_unread(status: &str) -> bool {
    let status = status.trim();
    status.is_empty() || status.eq_ignore_ascii_case("new")
}

pub(crate) fn network_status_human(lang: Lang, view: &NetworkDetectionView) -> String {
    let status = &view.status;
    let mut out = format!(
        "{}\n",
        render_table(
            &["field", "value"],
            &[
                vec!["enabled".to_string(), status.enabled.to_string()],
                vec!["running".to_string(), status.running.to_string()],
                vec!["preparing".to_string(), status.preparing.to_string()],
                vec!["collecting".to_string(), status.collecting.to_string()],
                vec![
                    "suricataVersion".to_string(),
                    status.suricata_version.clone().unwrap_or_default(),
                ],
                vec![
                    "rulesVersion".to_string(),
                    status.rules_version.clone().unwrap_or_default(),
                ],
                vec!["ruleCount".to_string(), status.rule_count.to_string()],
                vec!["ruleProfile".to_string(), status.rule_profile.clone()],
                vec!["eventsSeen".to_string(), status.events_seen.to_string()],
                vec!["eventsLost".to_string(), status.events_lost.to_string()],
                vec!["alertsNew".to_string(), status.alerts_new.to_string()],
                vec!["alertsTotal".to_string(), status.alerts_total.to_string()],
                vec!["activeBlocks".to_string(), status.active_blocks.to_string()],
                vec![
                    "captureDevice".to_string(),
                    status.capture_device_name.clone().unwrap_or_default(),
                ],
                vec![
                    "captureFallback".to_string(),
                    status.capture_device_fallback.to_string(),
                ],
                vec![
                    "evePath".to_string(),
                    status.eve_path.clone().unwrap_or_default(),
                ],
                vec![
                    "lastError".to_string(),
                    status.last_error.clone().unwrap_or_default(),
                ],
            ],
        )
    );
    out.push_str(&format!(
        "settings: enabled={} profile={} notify={} retentionDays={} categories={} device={}\n",
        view.settings.enabled,
        view.settings.rule_profile,
        view.settings.notify,
        view.settings.retention_days,
        view.settings.enabled_rule_categories.join(","),
        view.settings.capture_device_id
    ));
    out.push_str(&format!(
        "{}: {}  {}: {}\n",
        pick(lang, "告警", "Alerts"),
        view.alerts.len(),
        pick(lang, "封禁", "Blocks"),
        view.blocks.len()
    ));
    out
}

pub(crate) fn network_alerts_human(lang: Lang, alerts: &[contracts::NetworkAlertDto]) -> String {
    let headers = [
        pick(lang, "时间", "Time"),
        pick(lang, "级别", "Severity"),
        pick(lang, "分类", "Category"),
        pick(lang, "置信度", "Confidence"),
        pick(lang, "规则", "Signature"),
        pick(lang, "协议", "Protocol"),
        pick(lang, "本机", "Local"),
        pick(lang, "远端", "Remote"),
        pick(lang, "进程", "Process"),
        pick(lang, "证据", "Evidence"),
        pick(lang, "状态", "Status"),
        pick(lang, "拦截", "Block"),
    ];
    let headers_ref: Vec<&str> = headers.iter().map(String::as_str).collect();
    let rows: Vec<Vec<String>> = alerts
        .iter()
        .map(|alert| {
            vec![
                format_time(alert.time_unix_ms),
                alert.severity.clone(),
                if alert.rule_category.trim().is_empty() {
                    alert.category.clone()
                } else {
                    alert.rule_category.clone()
                },
                alert.confidence.to_string(),
                alert.signature.clone(),
                alert.protocol.clone(),
                format_endpoint(&alert.local_address, alert.local_port),
                format_endpoint(&alert.remote_address, alert.remote_port),
                if alert.process_name.trim().is_empty() {
                    alert.pid.to_string()
                } else {
                    format!("{} ({})", alert.process_name, alert.pid)
                },
                alert.evidence.clone(),
                alert.status.clone(),
                alert.block_state.clone(),
            ]
        })
        .collect();
    render_table(&headers_ref, &rows)
}

pub(crate) fn ids_alerts_human(lang: Lang, alerts: &[contracts::IdsAlertDto]) -> String {
    let headers = [
        pick(lang, "时间", "Time"),
        pick(lang, "级别", "Severity"),
        pick(lang, "规则", "Rule"),
        pick(lang, "进程", "Process"),
        "PID".to_string(),
        pick(lang, "目标", "Target"),
        pick(lang, "证据", "Evidence"),
        pick(lang, "状态", "Status"),
        pick(lang, "远端", "Remote"),
    ];
    let headers_ref: Vec<&str> = headers.iter().map(String::as_str).collect();
    let rows: Vec<Vec<String>> = alerts
        .iter()
        .map(|alert| {
            let rule = if alert.rule_name.trim().is_empty() {
                alert.rule_id.clone()
            } else {
                alert.rule_name.clone()
            };
            let remote = match (&alert.remote_address, alert.remote_port) {
                (Some(address), port) if !address.trim().is_empty() => {
                    format_endpoint(address, port)
                }
                _ => String::new(),
            };
            vec![
                format_time(alert.time_unix_ms),
                alert.severity.clone(),
                rule,
                alert.process_name.clone(),
                alert.pid.to_string(),
                alert.target.clone(),
                alert.evidence.clone(),
                alert.status.clone(),
                remote,
            ]
        })
        .collect();
    render_table(&headers_ref, &rows)
}

pub(crate) fn format_time(unix_ms: i64) -> String {
    match chrono::Local.timestamp_millis_opt(unix_ms).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        None => "-".to_string(),
    }
}

pub(crate) fn format_endpoint(address: &str, port: u32) -> String {
    if address.trim().is_empty() {
        "-".to_string()
    } else if port == 0 {
        address.to_string()
    } else if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

use chrono::TimeZone;
