use crate::runtime::ServiceRuntime;
use contracts::commands::{AUTH_CHALLENGE, PING};
use contracts::{
    ErrorCode, PipeClient, ServiceRequest, PROTOCOL_VERSION, SERVICE_NAME, SERVICE_VERSION,
};
use corelib::clock::compact_timestamp;
use corelib::{AppPaths, FileLog};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

fn record(failures: &mut Vec<String>, passed: bool, name: &str, detail: String) {
    if passed {
        println!("[PASS] {name}: {detail}");
    } else {
        println!("[FAIL] {name}: {detail}");
        failures.push(format!("{name}: {detail}"));
    }
}

pub fn run_selftest() -> i32 {
    let base: PathBuf = std::env::temp_dir().join(format!(
        "wag-selftest-{}-{}",
        std::process::id(),
        compact_timestamp()
    ));
    let mut failures = Vec::new();
    run_checks(&base, &mut failures);
    let _ = std::fs::remove_dir_all(&base);

    if failures.is_empty() {
        println!("SELFTEST PASSED");
        0
    } else {
        println!("SELFTEST FAILED ({} 项)", failures.len());
        for item in &failures {
            println!("  - {item}");
        }
        1
    }
}

fn run_checks(base: &Path, failures: &mut Vec<String>) {
    let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
    let log = FileLog::new("selftest", base.join("logs"), 1);
    let pipe_name = format!(r"\\.\pipe\WinAppGuard.Selftest.{}", std::process::id());

    let runtime = match ServiceRuntime::start_with_pipe(paths, log, &pipe_name) {
        Ok(runtime) => runtime,
        Err(err) => {
            record(
                failures,
                false,
                "runtime.start",
                format!("运行时启动失败: {err}"),
            );
            return;
        }
    };

    let client = PipeClient::with_pipe_name(pipe_name.clone());
    println!("控制面管道: {pipe_name}");

    check_status(&client, failures);
    check_ping(&client, failures);
    check_unknown_command(&client, failures);
    check_version_mismatch(&client, failures);
    check_auth_challenge(&client, failures);

    runtime.stop();
    record(failures, true, "runtime.stop", "运行时已停止".to_string());
}

fn check_status(client: &PipeClient, failures: &mut Vec<String>) {
    let status = match client.status(CLIENT_TIMEOUT) {
        Ok(status) => status,
        Err(err) => {
            record(failures, false, "status", format!("请求失败: {err}"));
            return;
        }
    };

    record(
        failures,
        status.service_name == SERVICE_NAME,
        "status.serviceName",
        status.service_name.clone(),
    );
    record(
        failures,
        status.service_version == SERVICE_VERSION,
        "status.serviceVersion",
        status.service_version.clone(),
    );
    record(
        failures,
        status.protocol_version == PROTOCOL_VERSION,
        "status.protocolVersion",
        status.protocol_version.to_string(),
    );
    record(
        failures,
        status.pid == std::process::id(),
        "status.pid",
        format!("{} (期望 {})", status.pid, std::process::id()),
    );

    let storage_state = status
        .modules
        .iter()
        .find(|m| m.name == "storage")
        .map(|m| m.state.as_str().to_string())
        .unwrap_or_else(|| "<缺失>".to_string());
    record(
        failures,
        storage_state == "running",
        "status.module.storage",
        storage_state,
    );

    let control_state = status
        .modules
        .iter()
        .find(|m| m.name == "control-plane")
        .map(|m| m.state.as_str().to_string())
        .unwrap_or_else(|| "<缺失>".to_string());
    record(
        failures,
        control_state == "running",
        "status.module.control-plane",
        control_state,
    );

    let rules_state = status
        .modules
        .iter()
        .find(|m| m.name == "rules")
        .map(|m| m.state.as_str().to_string())
        .unwrap_or_else(|| "<缺失>".to_string());
    record(
        failures,
        rules_state == "running",
        "status.module.rules",
        rules_state,
    );

    for (module_name, check_name) in [
        ("process", "status.module.process"),
        ("audit", "status.module.audit"),
        ("dns", "status.module.dns"),
        ("config-integrity", "status.module.config-integrity"),
        ("new-program-guard", "status.module.new-program-guard"),
        ("network-block", "status.module.network-block"),
        ("incidents", "status.module.incidents"),
    ] {
        let state = status
            .modules
            .iter()
            .find(|m| m.name == module_name)
            .map(|m| m.state.as_str().to_string())
            .unwrap_or_else(|| "<缺失>".to_string());
        record(failures, state == "running", check_name, state);
    }

    for (module_name, check_name) in [
        ("dns-monitor", "status.module.dns-monitor"),
        ("traffic", "status.module.traffic"),
        ("antiscan", "status.module.antiscan"),
        ("lan", "status.module.lan"),
        ("first-request-guard", "status.module.first-request-guard"),
        ("ids", "status.module.ids"),
        ("network", "status.module.network"),
    ] {
        let state = status
            .modules
            .iter()
            .find(|m| m.name == module_name)
            .map(|m| m.state.as_str().to_string())
            .unwrap_or_else(|| "<缺失>".to_string());
        record(
            failures,
            matches!(
                state.as_str(),
                "running" | "disabled" | "idle" | "degraded"
            ),
            check_name,
            state,
        );
    }

    match status.modules.iter().find(|m| m.name == "wfp") {
        Some(wfp) => {
            let state = wfp.state.as_str();
            record(
                failures,
                state == "running" || state == "failed",
                "status.module.wfp",
                format!("{state} - {}", wfp.detail),
            );
            if state == "failed" {
                println!(
                    "[INFO] WFP 模块未就绪（非管理员身份下属预期降级）: {}",
                    wfp.detail
                );
            }
        }
        None => record(
            failures,
            false,
            "status.module.wfp",
            "模块列表中缺少 wfp".to_string(),
        ),
    }
}

fn check_ping(client: &PipeClient, failures: &mut Vec<String>) {
    let request = ServiceRequest::new(PING, Value::Null);
    match client.request(&request, CLIENT_TIMEOUT) {
        Ok(response) => {
            record(
                failures,
                response.ok && response.data.get("pong").and_then(Value::as_bool) == Some(true),
                "ping",
                format!("ok={} data={}", response.ok, response.data),
            );
        }
        Err(err) => record(failures, false, "ping", format!("请求失败: {err}")),
    }
}

fn check_unknown_command(client: &PipeClient, failures: &mut Vec<String>) {
    let request = ServiceRequest::new("no.such.command", Value::Null);
    match client.request(&request, CLIENT_TIMEOUT) {
        Ok(response) => {
            let expected = Some(ErrorCode::UnknownCommand.as_str().to_string());
            record(
                failures,
                !response.ok && response.error_code == expected,
                "unknown_command",
                format!("ok={} error_code={:?}", response.ok, response.error_code),
            );
        }
        Err(err) => record(
            failures,
            false,
            "unknown_command",
            format!("请求失败: {err}"),
        ),
    }
}

fn check_version_mismatch(client: &PipeClient, failures: &mut Vec<String>) {
    let mut request = ServiceRequest::new(PING, Value::Null);
    request.protocol_version = PROTOCOL_VERSION + 1;
    match client.request(&request, CLIENT_TIMEOUT) {
        Ok(response) => {
            let expected = Some(ErrorCode::VersionMismatch.as_str().to_string());
            record(
                failures,
                !response.ok && response.error_code == expected,
                "version_mismatch",
                format!("ok={} error_code={:?}", response.ok, response.error_code),
            );
        }
        Err(err) => record(
            failures,
            false,
            "version_mismatch",
            format!("请求失败: {err}"),
        ),
    }
}

fn check_auth_challenge(client: &PipeClient, failures: &mut Vec<String>) {
    let request = ServiceRequest::new(AUTH_CHALLENGE, Value::Null);
    match client.request(&request, CLIENT_TIMEOUT) {
        Ok(response) => {
            let expected = Some(ErrorCode::Unauthorized.as_str().to_string());
            record(
                failures,
                !response.ok && response.error_code == expected,
                "auth.challenge",
                format!("ok={} error_code={:?}", response.ok, response.error_code),
            );
        }
        Err(err) => record(
            failures,
            false,
            "auth.challenge",
            format!("请求失败: {err}"),
        ),
    }
}
