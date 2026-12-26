//! 服务运行时集成测试：临时目录 + 独立管道，验证模块宿主与控制面协同。

use contracts::commands::{
    AUTH_CHALLENGE, PING, QUERY_ANTISCAN, QUERY_AUDIT, QUERY_CONFIG_INTEGRITY, QUERY_DNS,
    QUERY_FIRST_REQUEST_PROMPTS, QUERY_IDS_ALERTS, QUERY_INCIDENTS, QUERY_LAN,
    QUERY_NETWORK_DETECTION, QUERY_PROCESS_PATHS, QUERY_TRAFFIC, RULES_LIST,
};
use contracts::{
    AntiScanView, AuditQueryResult, ConfigIntegrityView, DnsQueryResult, ErrorCode,
    FirstRequestPromptView, IdsView, IncidentsView, LanView, ModuleState, NetworkDetectionView,
    PipeClient, ServiceRequest, StatusPayload, TrafficView, PROTOCOL_VERSION, SERVICE_NAME,
    SERVICE_VERSION,
};
use corelib::{AppPaths, FileLog};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use svc::ServiceRuntime;

struct TempBase(PathBuf);

impl TempBase {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "wag-runtime-test-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        Self(path)
    }
}

impl Drop for TempBase {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn unique_pipe(tag: &str) -> String {
    static SEQ: AtomicU32 = AtomicU32::new(1);
    format!(
        r"\\.\pipe\WinAppGuard.RuntimeTest.{tag}.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

fn wait_for_status(client: &PipeClient, timeout: Duration) -> StatusPayload {
    let deadline = Instant::now() + timeout;
    loop {
        match client.status(Duration::from_millis(300)) {
            Ok(status) => return status,
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => panic!("status 请求在超时前未成功: {err}"),
        }
    }
}

fn module_state(status: &StatusPayload, name: &str) -> Option<ModuleState> {
    status
        .modules
        .iter()
        .find(|m| m.name == name)
        .map(|m| m.state)
}

fn start_runtime(base: &Path, tag: &str) -> (ServiceRuntime, String, AppPaths) {
    let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
    let log = FileLog::new("runtime-test", paths.service_logs_dir(), 1);
    let pipe_name = unique_pipe(tag);
    let runtime = ServiceRuntime::start_with_pipe(paths.clone(), log, &pipe_name)
        .expect("service runtime should start");
    (runtime, pipe_name, paths)
}

#[test]
fn runtime_serves_status_ping_and_rejects_invalid_requests() {
    let base = TempBase::new("requests");
    let (runtime, pipe_name, paths) = start_runtime(&base.0, "requests");
    let client = PipeClient::with_pipe_name(&pipe_name);

    let status = wait_for_status(&client, Duration::from_secs(5));
    assert_eq!(status.service_name, SERVICE_NAME);
    assert_eq!(status.service_version, SERVICE_VERSION);
    assert_eq!(status.protocol_version, PROTOCOL_VERSION);
    assert_eq!(status.pid, std::process::id());
    assert!(status.uptime_ms < 60_000);

    assert_eq!(status.modules.len(), 18);
    assert_eq!(module_state(&status, "storage"), Some(ModuleState::Running));
    assert_eq!(
        module_state(&status, "control-plane"),
        Some(ModuleState::Running)
    );
    assert_eq!(module_state(&status, "process"), Some(ModuleState::Running));
    assert_eq!(module_state(&status, "rules"), Some(ModuleState::Running));
    assert_eq!(module_state(&status, "audit"), Some(ModuleState::Running));
    assert_eq!(module_state(&status, "dns"), Some(ModuleState::Running));
    assert_eq!(
        module_state(&status, "dns-monitor"),
        Some(ModuleState::Disabled)
    );
    assert_eq!(
        module_state(&status, "config-integrity"),
        Some(ModuleState::Running)
    );
    assert!(
        matches!(
            module_state(&status, "traffic"),
            Some(ModuleState::Running | ModuleState::Idle | ModuleState::Degraded)
        ),
        "traffic 状态应随 Npcap 可用性变化，不应为失败状态"
    );
    assert_eq!(
        module_state(&status, "new-program-guard"),
        Some(ModuleState::Running)
    );
    assert_eq!(
        module_state(&status, "antiscan"),
        Some(ModuleState::Disabled)
    );
    assert_eq!(
        module_state(&status, "lan"),
        Some(ModuleState::Disabled)
    );
    assert_eq!(
        module_state(&status, "network-block"),
        Some(ModuleState::Running)
    );
    assert!(
        matches!(
            module_state(&status, "first-request-guard"),
            Some(ModuleState::Running | ModuleState::Idle | ModuleState::Degraded)
        ),
        "first-request-guard 状态应随 WFP 权限变化，不应为失败状态"
    );
    assert_eq!(module_state(&status, "ids"), Some(ModuleState::Disabled));
    assert_eq!(
        module_state(&status, "network"),
        Some(ModuleState::Disabled)
    );
    assert_eq!(
        module_state(&status, "incidents"),
        Some(ModuleState::Running)
    );
    let wfp_state = module_state(&status, "wfp").expect("wfp module should be listed");
    assert!(
        matches!(wfp_state, ModuleState::Running | ModuleState::Failed),
        "wfp 状态应为 running 或降级 failed，实际 {wfp_state:?}"
    );
    if wfp_state == ModuleState::Failed {
        let detail = &status
            .modules
            .iter()
            .find(|m| m.name == "wfp")
            .unwrap()
            .detail;
        assert!(!detail.is_empty());
    }

    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.len(), 18);
    assert!(snapshot.iter().any(|m| m.name == "storage"));
    assert!(snapshot.iter().any(|m| m.name == "wfp"));
    assert!(snapshot.iter().any(|m| m.name == "process"));
    assert!(snapshot.iter().any(|m| m.name == "rules"));
    assert!(snapshot.iter().any(|m| m.name == "audit"));
    assert!(snapshot.iter().any(|m| m.name == "dns"));
    assert!(snapshot.iter().any(|m| m.name == "dns-monitor"));
    assert!(snapshot.iter().any(|m| m.name == "config-integrity"));
    assert!(snapshot.iter().any(|m| m.name == "traffic"));
    assert!(snapshot.iter().any(|m| m.name == "new-program-guard"));
    assert!(snapshot.iter().any(|m| m.name == "antiscan"));
    assert!(snapshot.iter().any(|m| m.name == "lan"));
    assert!(snapshot.iter().any(|m| m.name == "network-block"));
    assert!(snapshot.iter().any(|m| m.name == "first-request-guard"));
    assert!(snapshot.iter().any(|m| m.name == "ids"));
    assert!(snapshot.iter().any(|m| m.name == "network"));
    assert!(snapshot.iter().any(|m| m.name == "incidents"));
    assert!(snapshot.iter().any(|m| m.name == "control-plane"));

    let resp = client
        .request(
            &ServiceRequest::new(PING, Value::Null),
            Duration::from_secs(2),
        )
        .expect("ping");
    assert!(resp.ok);
    assert_eq!(resp.data["pong"], true);

    let resp = client
        .request(
            &ServiceRequest::new("no.such.command", Value::Null),
            Duration::from_secs(2),
        )
        .expect("unknown command response");
    assert!(!resp.ok);
    assert_eq!(
        resp.error_code.as_deref(),
        Some(ErrorCode::UnknownCommand.as_str())
    );

    let mut bad_version = ServiceRequest::new(PING, Value::Null);
    bad_version.protocol_version = PROTOCOL_VERSION + 1;
    let resp = client
        .request(&bad_version, Duration::from_secs(2))
        .expect("version mismatch response");
    assert!(!resp.ok);
    assert_eq!(
        resp.error_code.as_deref(),
        Some(ErrorCode::VersionMismatch.as_str())
    );

    let resp = client
        .request(
            &ServiceRequest::new(AUTH_CHALLENGE, Value::Null),
            Duration::from_secs(2),
        )
        .expect("auth challenge response");
    assert!(!resp.ok);
    assert_eq!(
        resp.error_code.as_deref(),
        Some(ErrorCode::Unauthorized.as_str())
    );

    // 只读规则列表对交互用户放行
    let resp = client
        .request(
            &ServiceRequest::new(RULES_LIST, Value::Null),
            Duration::from_secs(2),
        )
        .expect("rules list response");
    assert!(resp.ok, "{resp:?}");

    // 只读审计 / DNS / 配置完整性查询对未提权交互用户放行
    let resp = client
        .request(
            &ServiceRequest::new(QUERY_AUDIT, Value::Null),
            Duration::from_secs(2),
        )
        .expect("audit query response");
    assert!(resp.ok, "{resp:?}");
    let audit: AuditQueryResult = serde_json::from_value(resp.data).expect("audit result");
    assert!(audit.collecting);

    let resp = client
        .request(
            &ServiceRequest::new(QUERY_DNS, Value::Null),
            Duration::from_secs(2),
        )
        .expect("dns query response");
    assert!(resp.ok, "{resp:?}");
    let dns: DnsQueryResult = serde_json::from_value(resp.data).expect("dns result");
    assert!(dns.collecting);

    let resp = client
        .request(
            &ServiceRequest::new(QUERY_CONFIG_INTEGRITY, Value::Null),
            Duration::from_secs(2),
        )
        .expect("config integrity query response");
    assert!(resp.ok, "{resp:?}");
    let config: ConfigIntegrityView =
        serde_json::from_value(resp.data).expect("config integrity view");
    assert!(config.status.baseline_ready);

    let resp = client
        .request(
            &ServiceRequest::new(QUERY_TRAFFIC, Value::Null),
            Duration::from_secs(2),
        )
        .expect("traffic query response");
    assert!(resp.ok, "{resp:?}");
    let traffic: TrafficView = serde_json::from_value(resp.data).expect("traffic view");
    assert_eq!(traffic.series.bytes_in.len(), 600);
    assert_eq!(traffic.series.bytes_out.len(), 600);
    assert!(!traffic.status.paused);

    let resp = client
        .request(
            &ServiceRequest::new(QUERY_ANTISCAN, Value::Null),
            Duration::from_secs(2),
        )
        .expect("antiscan query response");
    assert!(resp.ok, "{resp:?}");
    let antiscan: AntiScanView = serde_json::from_value(resp.data).expect("antiscan view");
    assert!(!antiscan.status.enabled);
    assert!(antiscan.events.is_empty());

    let resp = client
        .request(
            &ServiceRequest::new(QUERY_LAN, Value::Null),
            Duration::from_secs(2),
        )
        .expect("lan query response");
    assert!(resp.ok, "{resp:?}");
    let lan: LanView = serde_json::from_value(resp.data).expect("lan view");
    assert!(!lan.status.enabled);
    assert!(lan.events.is_empty());

    let resp = client
        .request(
            &ServiceRequest::new(QUERY_IDS_ALERTS, Value::Null),
            Duration::from_secs(2),
        )
        .expect("ids query response");
    assert!(resp.ok, "{resp:?}");
    let ids: IdsView = serde_json::from_value(resp.data).expect("ids view");
    assert!(!ids.settings.enabled);

    let resp = client
        .request(
            &ServiceRequest::new(QUERY_NETWORK_DETECTION, Value::Null),
            Duration::from_secs(2),
        )
        .expect("network detection query response");
    assert!(resp.ok, "{resp:?}");
    let network: NetworkDetectionView = serde_json::from_value(resp.data).expect("network view");
    assert!(!network.settings.enabled);

    let resp = client
        .request(
            &ServiceRequest::new(QUERY_INCIDENTS, Value::Null),
            Duration::from_secs(2),
        )
        .expect("incidents query response");
    assert!(resp.ok, "{resp:?}");
    let incidents: IncidentsView = serde_json::from_value(resp.data).expect("incidents view");
    assert!(incidents.incidents.is_empty());

    let resp = client
        .request(
            &ServiceRequest::new(QUERY_FIRST_REQUEST_PROMPTS, Value::Null),
            Duration::from_secs(2),
        )
        .expect("first request prompts query response");
    assert!(resp.ok, "{resp:?}");
    let prompts: FirstRequestPromptView =
        serde_json::from_value(resp.data).expect("first request view");
    assert!(prompts.enabled);
    assert!(prompts.pending.is_empty());

    let resp = client
        .request(
            &ServiceRequest::new(QUERY_PROCESS_PATHS, Value::Null),
            Duration::from_secs(2),
        )
        .expect("process paths query response");
    assert!(resp.ok, "{resp:?}");
    assert!(resp.data["paths"].is_object());

    // status 保护模式/新服务统计字段
    assert!(!status.protected_mode);
    assert_eq!(status.auth_rejections, 0);
    assert!(!status.ids_enabled);
    assert!(!status.network_detection_enabled);
    assert_eq!(status.incidents_active, 0);

    // 写命令对未提权的同进程管道客户端默认拒绝。若测试进程本身已提权（如管理员 CI），
    // 同进程管道客户端同样带提权令牌，服务端会正常受理写命令；提权判定逻辑由
    // router::tests::write_commands_require_elevation_and_work_when_elevated 确定性覆盖，
    // 这里只在非提权环境验证端到端的拒绝路径，避免在提权环境执行破坏性写命令。
    if !protected::is_current_process_elevated() {
        let resp = client
            .request(
                &ServiceRequest::new(contracts::commands::RULES_CLEAR_ALL, Value::Null),
                Duration::from_secs(2),
            )
            .expect("write command response");
        assert!(!resp.ok);
        assert_eq!(
            resp.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
    }

    assert!(paths.service_data_dir().is_dir());
    assert!(paths.service_logs_dir().is_dir());
    assert!(paths.local_data_dir().is_dir());

    // stop 幂等，停止后控制面不再响应
    runtime.stop();
    runtime.stop();
    let after = client.status(Duration::from_millis(250));
    assert!(after.is_err(), "运行时停止后不应再可连接: {after:?}");
}

#[test]
fn signal_stop_wakes_wait_for_stop_immediately() {
    let base = TempBase::new("signal");
    let (runtime, pipe_name, _) = start_runtime(&base.0, "signal");
    let client = PipeClient::with_pipe_name(pipe_name);
    let _ = wait_for_status(&client, Duration::from_secs(5));

    let started = Instant::now();
    runtime.signal_stop();
    runtime.wait_for_stop();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "停止事件应被唤醒且保持有信号状态"
    );
    runtime.stop();
}
