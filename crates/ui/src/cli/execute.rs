use super::*;

pub(crate) fn execute(
    command: &CliCommand,
    opts: &CliOptions,
    lang: Lang,
    paths: &AppPaths,
    protected: &ProtectedBootInfo,
) -> Result<(Value, String), CliFailure> {
    match command {
        CliCommand::Status => {
            let status = fetch_status(2000)?;
            let human = format_status_human(lang, &status, Some(protected));
            Ok((json_value(&status)?, human))
        }
        CliCommand::ServiceStatus => {
            let status = fetch_status(2000)?;
            let human = format_status_human(lang, &status, None);
            Ok((json_value(&status)?, human))
        }
        CliCommand::ListRules { action } => {
            let view = fetch_rules_view()?;
            let rules: Vec<RuleDto> = view
                .rules
                .into_iter()
                .filter(|rule| action.as_deref().is_none_or(|a| rule.action == a))
                .collect();
            let human = format_rules(lang, &rules);
            Ok((json_value(&rules)?, human))
        }
        CliCommand::ListBlocked => {
            let view = fetch_rules_view()?;
            let rules: Vec<RuleDto> = view
                .rules
                .into_iter()
                .filter(|rule| rule.action == "block")
                .collect();
            let human = format_rules(lang, &rules);
            Ok((json_value(&rules)?, human))
        }
        CliCommand::Block {
            target,
            minutes,
            until_reboot,
        } => {
            let targets = parse_path_list(target, lang)?;
            let expiry = expiry_token(*minutes, *until_reboot);
            let steps: Vec<WriteStep> = targets
                .iter()
                .map(|path| WriteStep {
                    command: cmd::RULES_ADD_PROGRAM,
                    params: json!({
                        "value": path,
                        "action": "block",
                        "expiry": expiry,
                    }),
                    label: format!("{} {path}", pick(lang, "添加阻止规则", "Block program")),
                })
                .collect();
            run_write_steps(opts, lang, steps)
        }
        CliCommand::Unblock {
            target,
            name,
            require_match,
        } => {
            let targets = parse_path_list(target, lang)?;
            let view = fetch_rules_view()?;
            let mut matched_names: Vec<String> = Vec::new();
            let mut unmatched: Vec<String> = Vec::new();
            for item in &targets {
                let matches: Vec<&RuleDto> = view
                    .rules
                    .iter()
                    .filter(|rule| {
                        if *name {
                            rule.name.eq_ignore_ascii_case(item)
                        } else {
                            rule.action == "block"
                                && normalize_rule_key(&rule.value) == normalize_rule_key(item)
                        }
                    })
                    .collect();
                if matches.is_empty() {
                    unmatched.push(item.clone());
                }
                for rule in matches {
                    if !matched_names.contains(&rule.name) {
                        matched_names.push(rule.name.clone());
                    }
                }
            }
            if *require_match && !unmatched.is_empty() {
                return Err(CliFailure::new(
                    4,
                    "not_found",
                    format!(
                        "{}: {}",
                        pick(lang, "未找到匹配规则", "No matching rules"),
                        unmatched.join(", ")
                    ),
                ));
            }
            if matched_names.is_empty() {
                return Ok((
                    json!({"deleted": 0, "matched": 0}),
                    pick(lang, "未找到匹配规则", "No matching rules"),
                ));
            }
            let steps: Vec<WriteStep> = matched_names
                .iter()
                .map(|rule_name| WriteStep {
                    command: cmd::RULES_DELETE,
                    params: json!({"ruleName": rule_name}),
                    label: format!("{} {rule_name}", pick(lang, "删除规则", "Delete rule")),
                })
                .collect();
            run_write_steps(opts, lang, steps)
        }
        CliCommand::UnblockAll => {
            let steps = vec![WriteStep {
                command: cmd::RULES_CLEAR_BLOCKLIST,
                params: Value::Null,
                label: pick(lang, "清空黑名单", "Clear blocklist"),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::ExportRules { file, action } => {
            let params = match action {
                Some(action) => json!({"action": action}),
                None => Value::Null,
            };
            let exported =
                query_typed::<contracts::RuleExportResult>(cmd::RULES_EXPORT, params, 3000)?;
            let exists = std::path::Path::new(file).exists();
            if opts.dry_run {
                let data = json!({
                    "dryRun": true,
                    "command": cmd::RULES_EXPORT,
                    "file": file,
                    "action": action,
                    "wouldOverwrite": exists,
                    "bytes": exported.json.len(),
                });
                let human = format!(
                    "{}: {file} ({} {})",
                    pick(lang, "预览导出规则", "Export preview"),
                    exported.json.len(),
                    pick(lang, "字节", "bytes")
                );
                return Ok((data, human));
            }
            if exists && !opts.yes {
                return Err(CliFailure::new(
                    1,
                    "confirmation_required",
                    format!(
                        "{}: {file} (--yes)",
                        pick(
                            lang,
                            "导出文件已存在，需要 --yes 覆盖",
                            "Export file exists; --yes required to overwrite"
                        )
                    ),
                ));
            }
            write_text_file(std::path::Path::new(file), &exported.json)?;
            let human = format!("{} {file}", pick(lang, "已导出规则到", "Exported rules to"));
            Ok((json!({"file": file, "bytes": exported.json.len()}), human))
        }
        CliCommand::ImportRules { file, action } => {
            let raw = std::fs::read_to_string(file)
                .map_err(|err| CliFailure::new(2, "io_error", format!("{}: {err}", file)))?;
            if opts.dry_run {
                let data = json!({
                    "dryRun": true,
                    "command": cmd::RULES_IMPORT,
                    "action": action,
                    "file": file,
                    "bytes": raw.len(),
                });
                return Ok((
                    data,
                    format!(
                        "{}: {} {file} ({} {})",
                        pick(lang, "预览导入规则", "Import preview"),
                        action,
                        raw.len(),
                        pick(lang, "字节", "bytes")
                    ),
                ));
            }
            let steps = vec![WriteStep {
                command: cmd::RULES_IMPORT,
                params: json!({"action": action, "json": raw}),
                label: format!("{} {file}", pick(lang, "导入规则", "Import rules")),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkStatus => {
            let view = fetch_network_view()?;
            let human = network_status_human(lang, &view);
            Ok((json_value(&view)?, human))
        }
        CliCommand::NetworkAlerts { limit, unread } => {
            let view = fetch_network_view()?;
            let mut alerts: Vec<contracts::NetworkAlertDto> = view
                .alerts
                .into_iter()
                .filter(|alert| !*unread || alert_unread(&alert.status))
                .collect();
            if let Some(limit) = limit {
                alerts.truncate(*limit);
            }
            let human = format!(
                "{}: {}\n{}",
                pick(lang, "网络告警数", "Network alerts"),
                alerts.len(),
                network_alerts_human(lang, &alerts)
            );
            Ok((json_value(&alerts)?, human))
        }
        CliCommand::NetworkAck { alert_id } => {
            let view = fetch_network_view()?;
            if !view.alerts.iter().any(|alert| alert.id == *alert_id) {
                return Err(CliFailure::new(
                    4,
                    "not_found",
                    format!(
                        "{}: {alert_id}",
                        pick(lang, "未找到告警", "Alert not found")
                    ),
                ));
            }
            let steps = vec![WriteStep {
                command: cmd::ALERT_NETWORK_ACK,
                params: json!({"networkAlertId": alert_id}),
                label: format!("{} {alert_id}", pick(lang, "标记已读", "Ack alert")),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkClear => {
            let steps = vec![WriteStep {
                command: cmd::ALERT_NETWORK_CLEAR,
                params: Value::Null,
                label: pick(lang, "清空网络告警", "Clear network alerts"),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkBlock {
            alert_id,
            scope,
            minutes,
        } => {
            let view = fetch_network_view()?;
            if !view.alerts.iter().any(|alert| alert.id == *alert_id) {
                return Err(CliFailure::new(
                    4,
                    "not_found",
                    format!(
                        "{}: {alert_id}",
                        pick(lang, "未找到告警", "Alert not found")
                    ),
                ));
            }
            let request = NetworkRequest {
                network_alert_id: Some(alert_id.clone()),
                network_block_kind: Some(scope.clone()),
                network_block_target: None,
                network_block_minutes: *minutes,
                ..Default::default()
            };
            let steps = vec![WriteStep {
                command: cmd::BLOCK_NETWORK_ALERT,
                params: json_value(&request)?,
                label: format!(
                    "{} {alert_id} ({scope}, {minutes}m)",
                    pick(lang, "封禁网络告警", "Block network alert")
                ),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkUnblock { block_id } => {
            let view = fetch_network_view()?;
            if !view.blocks.iter().any(|block| block.id == *block_id) {
                return Err(CliFailure::new(
                    4,
                    "not_found",
                    format!(
                        "{}: {block_id}",
                        pick(lang, "未找到封禁", "Block not found")
                    ),
                ));
            }
            let steps = vec![WriteStep {
                command: cmd::RELEASE_NETWORK_BLOCK,
                params: json!({"networkBlockId": block_id}),
                label: format!("{} {block_id}", pick(lang, "解除网络封禁", "Release block")),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkUnblockAll => {
            let steps = vec![WriteStep {
                command: cmd::RELEASE_ALL_NETWORK_BLOCKS,
                params: json!({"networkBlockReleaseAll": true}),
                label: pick(lang, "解除全部网络封禁", "Release all network blocks"),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkSetAdapter { adapter } => {
            let view = fetch_network_view()?;
            let mut settings = view.settings;
            settings.capture_device_id = if adapter == "auto" {
                String::new()
            } else {
                adapter.clone()
            };
            let request = NetworkRequest {
                network_detection_settings: Some(settings),
                ..Default::default()
            };
            let steps = vec![WriteStep {
                command: cmd::CONFIGURE_NETWORK_DETECTION,
                params: json_value(&request)?,
                label: format!("{} {adapter}", pick(lang, "设置监听网卡", "Set adapter")),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkSetCategories { categories } => {
            let view = fetch_network_view()?;
            let mut settings = view.settings;
            settings.enabled_rule_categories = categories.clone();
            let request = NetworkRequest {
                network_detection_settings: Some(settings),
                ..Default::default()
            };
            let steps = vec![WriteStep {
                command: cmd::CONFIGURE_NETWORK_DETECTION,
                params: json_value(&request)?,
                label: format!(
                    "{} {}",
                    pick(lang, "设置规则分类", "Set rule categories"),
                    categories.join(",")
                ),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::AuditTail { limit } => {
            let limit = limit.unwrap_or(50);
            let result = fetch_audit(limit)?;
            let mut events = result.events;
            events.truncate(limit);
            let headers = [
                pick(lang, "时间", "Time"),
                pick(lang, "类型", "Kind"),
                pick(lang, "进程", "Process"),
                pick(lang, "远端", "Remote"),
                pick(lang, "域名", "Domain"),
            ];
            let headers_ref: Vec<&str> = headers.iter().map(String::as_str).collect();
            let rows: Vec<Vec<String>> = events
                .iter()
                .map(|event| {
                    vec![
                        format_time(event.time_unix_ms),
                        event.kind.clone(),
                        event.process_path.clone(),
                        format_endpoint(&event.remote_address, u32::from(event.remote_port)),
                        event.domain.clone().unwrap_or_default(),
                    ]
                })
                .collect();
            let human = format!(
                "{}: {}\n{}",
                pick(lang, "审计记录数", "Audit events"),
                events.len(),
                render_table(&headers_ref, &rows)
            );
            Ok((json_value(&events)?, human))
        }
        CliCommand::Connections { limit } => scan_connections_value(*limit),
        CliCommand::Dns { limit } => {
            let limit = limit.unwrap_or(50);
            let result = fetch_dns(limit)?;
            let mut records = result.records;
            records.truncate(limit);
            let headers = [
                pick(lang, "时间", "Time"),
                "PID".to_string(),
                pick(lang, "进程", "Process"),
                pick(lang, "查询域名", "Query name"),
                pick(lang, "状态", "Status"),
            ];
            let headers_ref: Vec<&str> = headers.iter().map(String::as_str).collect();
            let rows: Vec<Vec<String>> = records
                .iter()
                .map(|record| {
                    vec![
                        format_time(record.time_unix_ms),
                        record.pid.to_string(),
                        if record.process_name.trim().is_empty() {
                            record.process_path.clone()
                        } else {
                            record.process_name.clone()
                        },
                        record.query_name.clone(),
                        record.status.clone(),
                    ]
                })
                .collect();
            let human = format!(
                "{}: {}\n{}",
                pick(lang, "DNS 记录数", "DNS records"),
                records.len(),
                render_table(&headers_ref, &rows)
            );
            Ok((json_value(&records)?, human))
        }
        CliCommand::IdsAlerts { limit } => {
            let view = fetch_ids_view()?;
            let mut alerts = view.alerts;
            if let Some(limit) = limit {
                alerts.truncate(*limit);
            }
            let human = format!(
                "{}: {}\n{}",
                pick(lang, "IDS 告警数", "IDS alerts"),
                alerts.len(),
                ids_alerts_human(lang, &alerts)
            );
            Ok((json_value(&alerts)?, human))
        }
        CliCommand::Doctor => {
            let checks = build_doctor_checks(protected);
            let data = doctor_report_value(&checks);
            let human = format_doctor_checks(lang, &checks);
            Ok((data, human))
        }
        CliCommand::DiagnosticBundle { dir } => {
            run_diagnostic_bundle(paths, protected, dir.as_deref(), lang)
        }
        CliCommand::ExportCsv { kind, file } => {
            let data = fetch_json_for_csv(*kind)?;
            let csv = csv_from_json_objects(&data, headers_for_csv_kind(*kind))
                .map_err(|err| CliFailure::new(2, "csv_error", err))?;
            if opts.dry_run {
                return Ok((
                    json!({"dryRun": true, "file": file, "rows": data.as_array().map(Vec::len).unwrap_or(0)}),
                    format!(
                        "{}: {file} ({} {})",
                        pick(lang, "预览导出 CSV", "CSV export preview"),
                        data.as_array().map(Vec::len).unwrap_or(0),
                        pick(lang, "行", "rows")
                    ),
                ));
            }
            write_text_file(std::path::Path::new(file), &csv)?;
            let rows = data.as_array().map(Vec::len).unwrap_or(0);
            Ok((
                json!({"file": file, "rows": rows}),
                format!(
                    "{} {file} ({rows} {})",
                    pick(lang, "已导出 CSV 到", "Exported CSV to"),
                    pick(lang, "行", "rows")
                ),
            ))
        }
        CliCommand::LogPath => {
            let dir = paths.service_logs_dir().display().to_string();
            Ok((json!({"logDir": dir}), dir))
        }
    }
}
