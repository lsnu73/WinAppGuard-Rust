use super::*;

#[derive(Debug, Clone)]
pub(crate) struct CliFailure {
    pub(crate) exit: i32,
    pub(crate) code: String,
    pub(crate) message: String,
}

impl CliFailure {
    pub(crate) fn new(exit: i32, code: &str, message: impl Into<String>) -> Self {
        Self {
            exit,
            code: code.to_string(),
            message: message.into(),
        }
    }
}

pub(crate) fn pick(lang: Lang, zh: &'static str, en: &'static str) -> String {
    lang.pick(zh, en).to_string()
}

pub(crate) fn contains_permission_hint(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "not_elevated",
        "forbidden",
        "unauthorized",
        "permission",
        "denied",
        "elevated",
        "admin",
        "uac",
        "提权",
        "管理员",
        "访问被拒绝",
        "权限",
        "签名",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub(crate) fn contains_not_found_hint(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "not_found",
        "not found",
        "no such",
        "does not exist",
        "未找到",
        "找不到",
        "不存在",
        "没有活动",
        "没有找到",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub(crate) fn failure_from_service(code: Option<&str>, message: String) -> CliFailure {
    let code_lower = code.unwrap_or("").to_ascii_lowercase();
    let exit = if matches!(
        code_lower.as_str(),
        "not_elevated" | "forbidden" | "unauthorized"
    ) || contains_permission_hint(&message)
    {
        3
    } else if code_lower == "not_found" || contains_not_found_hint(&message) {
        4
    } else {
        2
    };
    let code = if !code_lower.is_empty() {
        code_lower
    } else if exit == 3 {
        "permission_denied".to_string()
    } else if exit == 4 {
        "not_found".to_string()
    } else {
        "service_error".to_string()
    };
    CliFailure::new(exit, &code, message)
}

pub(crate) fn failure_from_message(message: String) -> CliFailure {
    if contains_permission_hint(&message) {
        CliFailure::new(3, "permission_denied", message)
    } else if contains_not_found_hint(&message) {
        CliFailure::new(4, "not_found", message)
    } else {
        CliFailure::new(2, "execution_failed", message)
    }
}

pub(crate) fn failure_from_client(err: contracts::ClientError) -> CliFailure {
    match err {
        contracts::ClientError::Service { code, message } => {
            failure_from_service(Some(&code), message)
        }
        contracts::ClientError::Signing(message) => CliFailure::new(3, "signing_failed", message),
        other => CliFailure::new(2, "service_unavailable", other.to_string()),
    }
}

pub(crate) fn query_value(command: &str, params: Value, timeout_ms: u64) -> Result<Value, CliFailure> {
    let request = contracts::ServiceRequest::new(command, params);
    let response = PipeClient::new()
        .request(&request, std::time::Duration::from_millis(timeout_ms))
        .map_err(failure_from_client)?;
    if !response.ok {
        return Err(failure_from_service(
            response.error_code.as_deref(),
            response
                .message
                .unwrap_or_else(|| "service error".to_string()),
        ));
    }
    Ok(response.data)
}

pub(crate) fn query_typed<T: serde::de::DeserializeOwned>(
    command: &str,
    params: Value,
    timeout_ms: u64,
) -> Result<T, CliFailure> {
    let data = query_value(command, params, timeout_ms)?;
    serde_json::from_value(data).map_err(|err| {
        CliFailure::new(
            2,
            "invalid_payload",
            format!("invalid response payload: {err}"),
        )
    })
}

pub(crate) fn fetch_status(timeout_ms: u64) -> Result<StatusPayload, CliFailure> {
    PipeClient::new()
        .status(std::time::Duration::from_millis(timeout_ms))
        .map_err(failure_from_client)
}

pub(crate) fn json_value<T: Serialize>(value: &T) -> Result<Value, CliFailure> {
    serde_json::to_value(value)
        .map_err(|err| CliFailure::new(2, "serialize_error", err.to_string()))
}

pub(crate) struct WriteStep {
    pub(crate) command: &'static str,
    pub(crate) params: Value,
    pub(crate) label: String,
}

pub(crate) fn run_write_steps(
    opts: &CliOptions,
    lang: Lang,
    steps: Vec<WriteStep>,
) -> Result<(Value, String), CliFailure> {
    if steps.is_empty() {
        return Ok((
            json!({"completed": 0}),
            pick(lang, "没有需要执行的操作", "Nothing to do"),
        ));
    }
    if opts.dry_run {
        let actions: Vec<Value> = steps
            .iter()
            .map(|step| {
                json!({
                    "command": step.command,
                    "params": step.params,
                    "label": step.label,
                })
            })
            .collect();
        let mut human = format!(
            "{}\n",
            lang.pick(
                "预览（dry-run，不会执行）:",
                "Preview (dry-run, not executed):"
            )
        );
        for step in &steps {
            human.push_str(&format!(
                "  {} {}\n",
                step.command,
                serde_json::to_string(&step.params).unwrap_or_default()
            ));
        }
        return Ok((json!({"dryRun": true, "actions": actions}), human));
    }
    let mut results = Vec::new();
    let mut human_lines = Vec::new();
    for step in steps {
        let response =
            elevation::send_command(step.command, step.params).map_err(failure_from_message)?;
        if !response.ok {
            return Err(failure_from_service(
                response.error_code.as_deref(),
                response
                    .message
                    .unwrap_or_else(|| "service error".to_string()),
            ));
        }
        human_lines.push(format!("{}: OK", step.label));
        results.push(json!({
            "command": step.command,
            "label": step.label,
            "ok": true,
            "data": response.data,
        }));
    }
    let data = if results.len() == 1 {
        results.remove(0)
    } else {
        json!({"completed": results.len(), "results": results})
    };
    Ok((data, human_lines.join("\n")))
}

pub(crate) fn write_text_file(path: &Path, content: &str) -> Result<(), CliFailure> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|err| {
                CliFailure::new(2, "io_error", format!("{}: {err}", parent.display()))
            })?;
        }
    }
    std::fs::write(path, content)
        .map_err(|err| CliFailure::new(2, "io_error", format!("{}: {err}", path.display())))
}

pub(crate) fn fetch_rules_view() -> Result<RulesView, CliFailure> {
    query_typed::<RulesView>(cmd::RULES_LIST, Value::Null, 3000)
}

pub(crate) fn fetch_audit(limit: usize) -> Result<AuditQueryResult, CliFailure> {
    let size = u32::try_from(limit).unwrap_or(u32::MAX).max(1);
    query_typed::<AuditQueryResult>(cmd::QUERY_AUDIT, json!({"page": 1, "size": size}), 3000)
}

pub(crate) fn fetch_dns(limit: usize) -> Result<DnsQueryResult, CliFailure> {
    let limit = u32::try_from(limit).unwrap_or(u32::MAX).max(1);
    query_typed::<DnsQueryResult>(cmd::QUERY_DNS, json!({"limit": limit, "offset": 0}), 3000)
}

pub(crate) fn fetch_network_view() -> Result<NetworkDetectionView, CliFailure> {
    query_typed::<NetworkDetectionView>(cmd::QUERY_NETWORK_DETECTION, Value::Null, 3000)
}

pub(crate) fn fetch_ids_view() -> Result<IdsView, CliFailure> {
    query_typed::<IdsView>(cmd::QUERY_IDS_ALERTS, Value::Null, 3000)
}

pub(crate) fn scan_connections_value(limit: Option<usize>) -> Result<(Value, String), CliFailure> {
    let mut cache = ProcessPathCache::new();
    let mut connections = corelib::scan_tcp_connections_with_cache(&mut cache)
        .map_err(|err| CliFailure::new(2, "scan_failed", err.to_string()))?;
    if let Some(limit) = limit {
        connections.truncate(limit);
    }
    let items: Vec<Value> = connections
        .iter()
        .map(|conn| {
            json!({
                "local": conn.local.to_string(),
                "remote": conn.remote.to_string(),
                "state": conn.state.as_str(),
                "pid": conn.pid,
                "processName": conn.process.process_name,
                "processPath": conn.process.path,
            })
        })
        .collect();
    let headers = ["Local", "Remote", "State", "PID", "Process", "Path"];
    let rows: Vec<Vec<String>> = connections
        .iter()
        .map(|conn| {
            vec![
                conn.local.to_string(),
                conn.remote.to_string(),
                conn.state.as_str().to_string(),
                conn.pid.to_string(),
                conn.process.process_name.clone(),
                conn.process.path.clone(),
            ]
        })
        .collect();
    let table = render_table(&headers, &rows);
    Ok((
        Value::Array(items),
        format!("Connections: {}\n{table}", connections.len()),
    ))
}

pub(crate) fn fetch_json_for_csv(kind: CsvKind) -> Result<Value, CliFailure> {
    match kind {
        CsvKind::Audit => json_value(&fetch_audit(5000)?.events),
        CsvKind::Dns => json_value(&fetch_dns(5000)?.records),
        CsvKind::Connections => scan_connections_value(None).map(|(value, _)| value),
        CsvKind::NetworkAlerts => json_value(&fetch_network_view()?.alerts),
        CsvKind::IdsAlerts => json_value(&fetch_ids_view()?.alerts),
    }
}
