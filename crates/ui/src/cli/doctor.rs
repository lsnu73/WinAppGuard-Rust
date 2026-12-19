use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Skipped,
}

impl CheckStatus {
    pub fn label(self, lang: Lang) -> &'static str {
        match (lang, self) {
            (_, CheckStatus::Ok) => "OK",
            (_, CheckStatus::Warn) => "WARN",
            (_, CheckStatus::Fail) => "FAIL",
            (Lang::Zh, CheckStatus::Skipped) => "未检查",
            (Lang::En, CheckStatus::Skipped) => "SKIP",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

pub(crate) fn doctor_check(name: &str, status: CheckStatus, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        status,
        detail: detail.into(),
    }
}

pub(crate) fn push_query_check<T>(
    checks: &mut Vec<DoctorCheck>,
    name: &str,
    result: Result<T, CliFailure>,
    service_online: bool,
    describe: impl FnOnce(&T) -> (CheckStatus, String),
) {
    match result {
        Ok(value) => {
            let (status, detail) = describe(&value);
            checks.push(doctor_check(name, status, detail));
        }
        Err(err) => checks.push(doctor_check(
            name,
            if service_online {
                CheckStatus::Fail
            } else {
                CheckStatus::Skipped
            },
            err.message,
        )),
    }
}

pub fn format_doctor_checks(lang: Lang, checks: &[DoctorCheck]) -> String {
    checks
        .iter()
        .map(|check| {
            format!(
                "[{}] {}: {}",
                check.status.label(lang),
                check.name,
                check.detail
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn build_doctor_checks(protected: &ProtectedBootInfo) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let status = fetch_status(1500);
    let service_online = status.is_ok();
    match &status {
        Ok(payload) => {
            checks.push(doctor_check(
                "service",
                CheckStatus::Ok,
                format!(
                    "{} {} uptime={}",
                    payload.service_name,
                    payload.service_version,
                    format_uptime_ms(payload.uptime_ms)
                ),
            ));
            if payload.protocol_version == PROTOCOL_VERSION {
                checks.push(doctor_check(
                    "protocolVersion",
                    CheckStatus::Ok,
                    payload.protocol_version.to_string(),
                ));
            } else {
                checks.push(doctor_check(
                    "protocolVersion",
                    CheckStatus::Fail,
                    format!(
                        "got {}, expected {}",
                        payload.protocol_version, PROTOCOL_VERSION
                    ),
                ));
            }
            let failed: Vec<String> = payload
                .modules
                .iter()
                .filter(|m| m.state == contracts::ModuleState::Failed)
                .map(|m| format!("{}: {}", m.name, m.detail))
                .collect();
            let not_running: Vec<String> = payload
                .modules
                .iter()
                .filter(|m| m.state != contracts::ModuleState::Running)
                .map(|m| format!("{}={}", m.name, m.state.as_str()))
                .collect();
            if !failed.is_empty() {
                checks.push(doctor_check(
                    "modules",
                    CheckStatus::Fail,
                    format!("failed: {}", failed.join("; ")),
                ));
            } else if !not_running.is_empty() {
                checks.push(doctor_check(
                    "modules",
                    CheckStatus::Warn,
                    not_running.join(", "),
                ));
            } else {
                checks.push(doctor_check(
                    "modules",
                    CheckStatus::Ok,
                    format!(
                        "{}/{} running",
                        payload.modules.len(),
                        payload.modules.len()
                    ),
                ));
            }
            if payload.protected_mode {
                checks.push(doctor_check(
                    "protectedMode",
                    CheckStatus::Ok,
                    format!(
                        "enabled owner={} fingerprint={} authRejections={}",
                        payload.owner_sid.as_deref().unwrap_or("-"),
                        payload.key_fingerprint.as_deref().unwrap_or("-"),
                        payload.auth_rejections
                    ),
                ));
            } else {
                let local = if protected.configured {
                    format!(
                        "local config present; signer={}",
                        if protected.signer_ready {
                            "ready"
                        } else {
                            "unavailable"
                        }
                    )
                } else {
                    "not configured".to_string()
                };
                checks.push(doctor_check(
                    "protectedMode",
                    CheckStatus::Warn,
                    format!("disabled ({local})"),
                ));
            }
        }
        Err(err) => {
            checks.push(doctor_check(
                "service",
                CheckStatus::Fail,
                err.message.clone(),
            ));
            let offline = format!(
                "service unavailable (local protected configured={})",
                protected.configured
            );
            for name in [
                "protocolVersion",
                "modules",
                "protectedMode",
                "npcap",
                "rules",
                "ids",
                "networkDetection",
                "incidents",
            ] {
                checks.push(doctor_check(name, CheckStatus::Skipped, offline.clone()));
            }
            return checks;
        }
    }

    push_query_check(
        &mut checks,
        "npcap",
        query_typed::<contracts::AntiScanView>(cmd::QUERY_ANTISCAN, Value::Null, 1500),
        service_online,
        |view| {
            if view.status.npcap_available {
                (
                    CheckStatus::Ok,
                    pick(Lang::Zh, "Npcap 可用", "Npcap available"),
                )
            } else {
                (
                    CheckStatus::Warn,
                    pick(Lang::Zh, "Npcap 不可用", "Npcap unavailable"),
                )
            }
        },
    );
    push_query_check(
        &mut checks,
        "rules",
        fetch_rules_view(),
        service_online,
        |view| {
            (
                CheckStatus::Ok,
                format!("{} rules (revision {})", view.rules.len(), view.revision),
            )
        },
    );
    push_query_check(
        &mut checks,
        "ids",
        fetch_ids_view(),
        service_online,
        |view| {
            (
                CheckStatus::Ok,
                format!(
                    "enabled={} collecting={} alertsNew={} alertsTotal={}",
                    view.status.enabled,
                    view.status.collecting,
                    view.status.alerts_new,
                    view.status.alerts_total
                ),
            )
        },
    );
    push_query_check(
        &mut checks,
        "networkDetection",
        fetch_network_view(),
        service_online,
        |view| {
            (
                CheckStatus::Ok,
                format!(
                    "enabled={} running={} collecting={} ruleCount={} blocks={}",
                    view.status.enabled,
                    view.status.running,
                    view.status.collecting,
                    view.status.rule_count,
                    view.status.active_blocks
                ),
            )
        },
    );
    push_query_check(
        &mut checks,
        "incidents",
        query_typed::<IncidentsView>(cmd::QUERY_INCIDENTS, Value::Null, 1500),
        service_online,
        |view| {
            (
                CheckStatus::Ok,
                format!(
                    "started={} active={} incidents={}",
                    view.status.started,
                    view.status.active_incidents,
                    view.incidents.len()
                ),
            )
        },
    );
    checks
}

pub(crate) fn doctor_report_value(checks: &[DoctorCheck]) -> Value {
    let has_fail = checks.iter().any(|check| check.status == CheckStatus::Fail);
    json!({"checks": checks, "ok": !has_fail})
}

pub(crate) fn run_diagnostic_bundle(
    paths: &AppPaths,
    protected: &ProtectedBootInfo,
    dir: Option<&str>,
    lang: Lang,
) -> Result<(Value, String), CliFailure> {
    let bundle_dir = match dir {
        Some(dir) => std::path::PathBuf::from(dir),
        None => paths
            .local_data_dir()
            .join("diagnostics")
            .join(format!("bundle-{}", corelib::clock::compact_timestamp())),
    };
    std::fs::create_dir_all(&bundle_dir).map_err(|err| {
        CliFailure::new(2, "io_error", format!("{}: {err}", bundle_dir.display()))
    })?;
    let now = corelib::clock::now_unix_ms();

    let status_value = match fetch_status(1500) {
        Ok(status) => serde_json::to_value(&status).unwrap_or(Value::Null),
        Err(err) => json!({"ok": false, "error": {"code": err.code, "message": err.message}}),
    };
    write_text_file(
        &bundle_dir.join("status.json"),
        &serde_json::to_string_pretty(&status_value).unwrap_or_default(),
    )?;

    let checks = build_doctor_checks(protected);
    let doctor_json = json!({"generatedAt": now, "checks": checks, "ok": !checks.iter().any(|c| c.status == CheckStatus::Fail)});
    write_text_file(
        &bundle_dir.join("doctor.json"),
        &serde_json::to_string_pretty(&doctor_json).unwrap_or_default(),
    )?;

    let environment = json!({
        "generatedAt": now,
        "uiVersion": env!("CARGO_PKG_VERSION"),
        "protocolVersion": PROTOCOL_VERSION,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "lang": lang.code(),
        "paths": {
            "serviceDataDir": paths.service_data_dir().display().to_string(),
            "localDataDir": paths.local_data_dir().display().to_string(),
            "serviceLogsDir": paths.service_logs_dir().display().to_string(),
            "uiSettingsFile": paths.ui_settings_file().display().to_string(),
        },
        "protectedMode": {
            "configured": protected.configured,
            "ownerSid": protected.owner_sid,
            "keyFingerprint": protected.key_fingerprint,
            "signerReady": protected.signer_ready,
        },
        "note": "protected-mode private key and config are intentionally excluded from the bundle",
    });
    write_text_file(
        &bundle_dir.join("environment.json"),
        &serde_json::to_string_pretty(&environment).unwrap_or_default(),
    )?;

    let mut logs_copied: Vec<String> = Vec::new();
    let mut logs_skipped: Vec<String> = Vec::new();
    let logs_dir = paths.service_logs_dir();
    match std::fs::read_dir(&logs_dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                    continue;
                };
                if !(name.starts_with("service-") && name.ends_with(".log")) || !path.is_file() {
                    continue;
                }
                let dest_dir = bundle_dir.join("logs");
                if let Err(err) = std::fs::create_dir_all(&dest_dir) {
                    logs_skipped.push(format!("{name}: {err}"));
                    continue;
                }
                match std::fs::copy(&path, dest_dir.join(name)) {
                    Ok(_) => logs_copied.push(format!("logs/{name}")),
                    Err(err) => logs_skipped.push(format!("{name}: {err}")),
                }
            }
            if logs_copied.is_empty() && logs_skipped.is_empty() {
                logs_skipped.push("no service-*.log found".to_string());
            }
        }
        Err(err) => logs_skipped.push(format!("{}: {err}", logs_dir.display())),
    }

    let path_text = bundle_dir.display().to_string();
    let mut human = format!(
        "{}: {path_text}\n",
        pick(lang, "诊断包已生成", "Diagnostic bundle created")
    );
    human.push_str(&format!(
        "{}: {}\n",
        pick(lang, "已复制日志", "Logs copied"),
        if logs_copied.is_empty() {
            "-".to_string()
        } else {
            logs_copied.join(", ")
        }
    ));
    if !logs_skipped.is_empty() {
        human.push_str(&format!(
            "{}: {}\n",
            pick(lang, "跳过日志", "Logs skipped"),
            logs_skipped.join(", ")
        ));
    }
    let data = json!({
        "path": path_text,
        "files": ["status.json", "doctor.json", "environment.json"],
        "logsCopied": logs_copied,
        "logsSkipped": logs_skipped,
    });
    Ok((data, human))
}
