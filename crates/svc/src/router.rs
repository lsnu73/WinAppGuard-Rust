use crate::module::ServiceShared;
use crate::rules::{parse_action, parse_expiry, parse_scope, RuleManager};
use contracts::commands::{
    ACK_IDS_ALERT, ACK_NETWORK_ALERT, ALERT_IDS_ACK, ALERT_IDS_ACK_ALL, ALERT_IDS_CLEAR,
    ALERT_IDS_SUPPRESS, ALERT_NETWORK_ACK, ALERT_NETWORK_ACK_ALL, ALERT_NETWORK_CLEAR, AUDIT_CLEAR,
    AUDIT_CONFIGURE, AUTH_CHALLENGE, AUTH_CHECK, BLOCK_IDS_ALERT, BLOCK_IPV6, BLOCK_LAN_DHCP,
    BLOCK_NETWORK_ALERT, CLEANUP_TEST_DATA, CLEAR_ANTISCAN, CLEAR_CONFIG_INTEGRITY, CLEAR_DNS,
    CLEAR_DNS_SECURITY, CLEAR_IDS, CLEAR_IPV6_SECURITY, CLEAR_LAN, CLEAR_NAME_RESOLUTION,
    CLEAR_NETWORK_ALERTS, CLEAR_TRAFFIC, CONFIGURE_ANTISCAN, CONFIGURE_DNS_MONITOR,
    CONFIGURE_FIRST_REQUEST_PROMPTS, CONFIGURE_IDS, CONFIGURE_INCIDENTS, CONFIGURE_LAN,
    CONFIGURE_NETWORK_DETECTION, CONFIGURE_TRAFFIC, DECIDE_FIRST_REQUEST_PROMPT,
    GUARD_NEW_PROGRAM_BLOCK, GUARD_NEW_PROGRAM_RELEASE, INCIDENT_VERDICT, PING, QUERY_ANTISCAN,
    QUERY_AUDIT, QUERY_CONFIG_INTEGRITY, QUERY_DNS, QUERY_DNS_MONITOR, QUERY_DNS_SECURITY,
    QUERY_FIRST_REQUEST_PROMPTS, QUERY_IDS_ALERTS, QUERY_INCIDENT, QUERY_INCIDENTS,
    QUERY_IPV6_SECURITY, QUERY_LAN, QUERY_NAME_RESOLUTION, QUERY_NETWORK_DETECTION,
    QUERY_NETWORK_PERMISSIONS, QUERY_PROCESS_PATHS, QUERY_PROCESS_PROFILES, QUERY_TRAFFIC,
    REBASELINE_CONFIG_INTEGRITY, RELEASE_ALL_NETWORK_BLOCKS, RELEASE_ANTISCAN_BLOCK,
    RELEASE_NETWORK_BLOCK, RESET_IPV6_BASELINE, RESET_LAN_BASELINE, RULES_ADD_FOLDER, RULES_ADD_IP,
    RULES_ADD_PROGRAM, RULES_CLEAR_ALL, RULES_CLEAR_BLOCKLIST, RULES_CLEAR_WHITELIST, RULES_DELETE,
    RULES_DELETE_FOR_GROUP, RULES_DELETE_FOR_PROGRAM, RULES_EXPORT, RULES_IMPORT, RULES_LIST,
    RULES_PURGE_EXPIRED, RULES_SET_GROUP, SCAN_LAN, STATUS, STOP_LAN_SCAN, STRICT_DISABLE,
    STRICT_ENABLE, STRICT_LOCKDOWN, STRICT_REFRESH, SUPPRESS_IDS_ALERT, TRUST_IPV6, TRUST_LAN,
    UNTRUST_LAN,
};
use contracts::policy::{AccessLevel, ClientPermissions, CommandPolicyTable, RegisteredCommand};
use contracts::protocol::{ModuleStatus, ServiceRequest, ServiceResponse, StatusPayload};
use contracts::{
    commands::DECLARED_COMMANDS, AntiScanConfigureRequest, AuditConfigureRequest,
    AuditQueryRequest, AuthChallengeResponse, AuthCheckResponse, DnsMonitorConfigureRequest,
    DnsQueryRequest, ErrorCode, FirstRequestPromptConfigureRequest,
    FirstRequestPromptDecisionRequest, IdsCommandRequest, IncidentCommandRequest,
    IncidentQueryRequest, IncidentsQuery, LanBlockRequest, LanConfigureRequest, NetworkRequest,
    RuleAddRequest, RuleDeleteForGroupRequest, RuleDeleteForProgramRequest, RuleDeleteRequest,
    RuleExportRequest, RuleFolderRequest, RuleImportRequest, RuleSetGroupRequest,
    StrictCommandRequest, TrafficConfigRequest, ValueRequest, PROTOCOL_VERSION, SERVICE_NAME,
    SERVICE_VERSION,
};
use rules::RuleError;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Default, serde::Deserialize)]
struct PidsQuery {
    #[serde(default)]
    pids: Vec<u32>,
}

#[derive(Debug, Clone)]
pub struct HandlerError {
    pub code: ErrorCode,
    pub message: String,
}

impl HandlerError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub type Handler = Arc<dyn Fn(&ServiceRequest) -> Result<Value, HandlerError> + Send + Sync>;

struct HandlerEntry {
    module: String,
    handler: Handler,
}

fn map_rule_error(err: RuleError) -> HandlerError {
    let code = match &err {
        RuleError::Invalid(_) | RuleError::Protected(_) => ErrorCode::InvalidRequest,
        RuleError::NotFound(_) => ErrorCode::NotFound,
        RuleError::Conflict(_) => ErrorCode::Conflict,
        RuleError::Backend(_) => ErrorCode::Internal,
    };
    HandlerError::new(code, err.to_string())
}

fn map_guard_error(err: String) -> HandlerError {
    if err.contains("没有活动") {
        HandlerError::new(ErrorCode::NotFound, err)
    } else if err.contains("管理员") || err.contains("访问被拒绝") {
        HandlerError::new(ErrorCode::Forbidden, err)
    } else if err.contains("受保护")
        || err.contains("无效")
        || err.contains("不能为空")
        || err.contains("路径")
        || err.contains("exe")
        || err.contains("只能")
    {
        HandlerError::new(ErrorCode::InvalidRequest, err)
    } else {
        HandlerError::new(ErrorCode::Internal, err)
    }
}

fn parse_params<T>(request: &ServiceRequest) -> Result<T, HandlerError>
where
    T: DeserializeOwned + Default,
{
    if request.params.is_null() {
        return Ok(T::default());
    }
    serde_json::from_value(request.params.clone())
        .map_err(|e| HandlerError::new(ErrorCode::InvalidRequest, format!("请求参数不合法: {e}")))
}

fn to_value<T: serde::Serialize>(value: T) -> Result<Value, HandlerError> {
    serde_json::to_value(value)
        .map_err(|e| HandlerError::new(ErrorCode::Internal, format!("序列化响应失败: {e}")))
}

fn map_text_error(err: String) -> HandlerError {
    let code = if err.contains("未找到") {
        ErrorCode::NotFound
    } else if err.contains("已存在") {
        ErrorCode::Conflict
    } else if err.contains("不支持")
        || err.contains("需要")
        || err.contains("缺少")
        || err.contains("不合法")
        || err.contains("必须是")
        || err.contains("不能为空")
        || err.contains("无效")
    {
        ErrorCode::InvalidRequest
    } else {
        ErrorCode::Internal
    };
    HandlerError::new(code, err)
}

fn cleanup_service_files(root: &Path, notes: &mut Vec<String>) {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            notes.push("服务数据目录不存在".to_string());
            return;
        }
        Err(err) => {
            notes.push(format!("读取服务数据目录失败: {err}"));
            return;
        }
    };

    let mut deleted = 0usize;
    let mut failed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if name == "protected-mode" || name.starts_with("winappguard.db") {
            continue;
        }
        let path = entry.path();
        let result = if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        match result {
            Ok(()) => deleted += 1,
            Err(err) => {
                failed += 1;
                notes.push(format!("删除 {} 失败: {err}", path.display()));
            }
        }
    }
    notes.push(format!("服务数据文件:删除{deleted}项，失败{failed}项"));
}

/// 命令路由器：唯一注册点，启动期用 `CommandPolicyTable` 对账，分发时校验协议版本与权限。
pub struct CommandRouter {
    table: CommandPolicyTable,
    handlers: BTreeMap<String, HandlerEntry>,
    shared: Arc<ServiceShared>,
}

impl CommandRouter {
    pub fn new(shared: Arc<ServiceShared>) -> Result<Self, String> {
        let table = CommandPolicyTable::from_declared(DECLARED_COMMANDS).map_err(|errs| {
            errs.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        })?;
        let mut router = Self {
            table,
            handlers: BTreeMap::new(),
            shared,
        };

        router.register(
            PING,
            "system",
            Arc::new(|_req| Ok(json!({ "pong": true, "protocolVersion": PROTOCOL_VERSION }))),
        )?;

        let status_shared = router.shared.clone();
        router.register(
            STATUS,
            "system",
            Arc::new(move |_req| {
                let modules: Vec<ModuleStatus> = status_shared.modules_snapshot();
                let summary = status_shared.rules.summary();
                let (protected_mode, owner_sid, key_fingerprint, auth_rejections) =
                    status_shared.status_protected_fields();
                let ids_status = status_shared.ids.query().status;
                let network_view = status_shared.network.query();
                let incidents_status = status_shared
                    .incidents
                    .query(&IncidentsQuery::default())
                    .status;
                let process_health = status_shared.process.health();
                let dns_monitor_status = status_shared.dns_monitor.status();
                let payload = StatusPayload {
                    service_name: SERVICE_NAME.to_string(),
                    service_version: SERVICE_VERSION.to_string(),
                    protocol_version: PROTOCOL_VERSION,
                    started_unix_ms: status_shared.started_unix_ms,
                    uptime_ms: status_shared.uptime_ms(),
                    pid: std::process::id(),
                    modules,
                    block_rule_count: summary.block_rule_count,
                    allow_rule_count: summary.allow_rule_count,
                    ip_rule_count: summary.ip_rule_count,
                    strict_mode_active: summary.strict_mode_active,
                    strict_mode_permitted_count: summary.strict_mode_permitted_count,
                    strict_mode_lockdown_active: summary.strict_mode_lockdown_active,
                    strict_mode_lockdown_remaining_seconds: summary
                        .strict_mode_lockdown_remaining_seconds,
                    protected_mode,
                    owner_sid,
                    key_fingerprint,
                    auth_rejections,
                    ids_enabled: ids_status.enabled,
                    ids_collecting: ids_status.collecting,
                    ids_alerts_new: ids_status.alerts_new.min(u32::MAX as usize) as u32,
                    network_detection_enabled: network_view.settings.enabled,
                    network_detection_collecting: network_view.status.collecting,
                    network_alerts_new: network_view.status.alerts_new.min(u32::MAX as usize)
                        as u32,
                    incidents_active: incidents_status.active_incidents.min(u32::MAX as usize)
                        as u32,
                    process_monitor_running: process_health.monitor_running,
                    process_table_entries: process_health.table_entries,
                    process_events_seen: process_health.events_seen,
                    process_events_lost: process_health.events_lost,
                    process_lolbin_matches: process_health.lolbin_matches,
                    dns_bypass_count: dns_monitor_status.bypass_count,
                    dns_bypass_last_remote: dns_monitor_status.bypass_last_remote,
                    dns_bypass_last_unix_ms: dns_monitor_status.bypass_last_unix_ms,
                    dns_ttl_domains: dns_monitor_status.ttl_domains,
                    dns_ttl_short_domains: dns_monitor_status.ttl_short_domains,
                    dns_ttl_suspicious_domains: dns_monitor_status.ttl_suspicious_domains,
                    dns_monitor_enabled: dns_monitor_status.enabled,
                    dns_monitor_collecting: dns_monitor_status.collecting,
                };
                serde_json::to_value(payload).map_err(|e| {
                    HandlerError::new(ErrorCode::Internal, format!("序列化状态失败: {e}"))
                })
            }),
        )?;

        let challenge_shared = router.shared.clone();
        router.register(
            AUTH_CHALLENGE,
            "control-plane",
            Arc::new(move |_req| {
                if challenge_shared.protected.is_some() {
                    let (nonce, ttl) = challenge_shared
                        .nonces
                        .issue(std::time::Duration::from_secs(30));
                    to_value(AuthChallengeResponse {
                        nonce,
                        expires_in_seconds: ttl,
                        protected_mode: true,
                    })
                } else {
                    Err(HandlerError::new(
                        ErrorCode::Unauthorized,
                        "受保护模式握手尚未启用，auth.challenge 仅保留命令位。",
                    ))
                }
            }),
        )?;

        let check_shared = router.shared.clone();
        router.register(
            AUTH_CHECK,
            "control-plane",
            Arc::new(move |_req| {
                let protected_mode = check_shared.protected.is_some();
                to_value(AuthCheckResponse {
                    authenticated: true,
                    protected_mode,
                    owner: protected_mode,
                    elevated: false,
                })
            }),
        )?;

        router.register_rule_handlers()?;
        router.register_record_handlers()?;
        router.register_guard_handlers()?;
        router.register_antiscan_handlers()?;
        router.register_dns_monitor_handlers()?;
        router.register_lan_handlers()?;
        router.register_process_handlers()?;
        router.register_first_request_handlers()?;
        router.register_ids_handlers()?;
        router.register_network_handlers()?;
        router.register_incident_handlers()?;
        router.register_cleanup_handlers()?;
        router.validate()?;
        Ok(router)
    }

    fn register_rule_handlers(&mut self) -> Result<(), String> {
        let manager = self.shared.rules.clone();

        let list_manager: Arc<RuleManager> = manager.clone();
        self.register(
            RULES_LIST,
            "rules",
            Arc::new(move |_req| to_value(list_manager.list())),
        )?;

        let export_manager = manager.clone();
        self.register(
            RULES_EXPORT,
            "rules",
            Arc::new(move |req| {
                let params: RuleExportRequest = parse_params(req)?;
                let action = parse_action(params.action.as_deref()).map_err(map_rule_error)?;
                export_manager
                    .export(action)
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let add_program_manager = manager.clone();
        self.register(
            RULES_ADD_PROGRAM,
            "rules",
            Arc::new(move |req| {
                let params: RuleAddRequest = parse_params(req)?;
                let action = parse_action(params.action.as_deref()).map_err(map_rule_error)?;
                let expiry = parse_expiry(params.expiry.as_deref());
                let scope = parse_scope(params.scope.as_deref()).map_err(map_rule_error)?;
                let group = params.group.as_deref().unwrap_or("");
                let remote_ip = params
                    .remote_ip
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty());
                let result = if let Some(remote_ip) = remote_ip {
                    add_program_manager.add_program_target(
                        &params.value,
                        action,
                        remote_ip,
                        expiry,
                        scope,
                        group,
                    )
                } else {
                    add_program_manager.add_program(&params.value, action, expiry, scope, group)
                };
                result.map_err(map_rule_error).and_then(to_value)
            }),
        )?;

        let add_ip_manager = manager.clone();
        self.register(
            RULES_ADD_IP,
            "rules",
            Arc::new(move |req| {
                let params: RuleAddRequest = parse_params(req)?;
                let expiry = parse_expiry(params.expiry.as_deref());
                add_ip_manager
                    .add_ip(&params.value, expiry, params.group.as_deref().unwrap_or(""))
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let add_folder_manager = manager.clone();
        self.register(
            RULES_ADD_FOLDER,
            "rules",
            Arc::new(move |req| {
                let params: RuleFolderRequest = parse_params(req)?;
                let action = parse_action(params.action.as_deref()).map_err(map_rule_error)?;
                let expiry = parse_expiry(params.expiry.as_deref());
                add_folder_manager
                    .add_folder(
                        &params.value,
                        action,
                        expiry,
                        params.group.as_deref().unwrap_or(""),
                    )
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let delete_manager = manager.clone();
        self.register(
            RULES_DELETE,
            "rules",
            Arc::new(move |req| {
                let params: RuleDeleteRequest = parse_params(req)?;
                delete_manager
                    .delete_rule(&params.rule_name)
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let delete_program_manager = manager.clone();
        self.register(
            RULES_DELETE_FOR_PROGRAM,
            "rules",
            Arc::new(move |req| {
                let params: RuleDeleteForProgramRequest = parse_params(req)?;
                let action = parse_action(params.action.as_deref()).map_err(map_rule_error)?;
                delete_program_manager
                    .delete_for_program(&params.value, action)
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let delete_group_manager = manager.clone();
        self.register(
            RULES_DELETE_FOR_GROUP,
            "rules",
            Arc::new(move |req| {
                let params: RuleDeleteForGroupRequest = parse_params(req)?;
                let action = parse_action(params.action.as_deref()).map_err(map_rule_error)?;
                delete_group_manager
                    .delete_for_group(&params.value, action)
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let clear_block_manager = manager.clone();
        self.register(
            RULES_CLEAR_BLOCKLIST,
            "rules",
            Arc::new(move |_req| {
                clear_block_manager
                    .clear_action(rules::RuleAction::Block)
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let clear_allow_manager = manager.clone();
        self.register(
            RULES_CLEAR_WHITELIST,
            "rules",
            Arc::new(move |_req| {
                clear_allow_manager
                    .clear_action(rules::RuleAction::Allow)
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let clear_all_manager = manager.clone();
        self.register(
            RULES_CLEAR_ALL,
            "rules",
            Arc::new(move |_req| {
                clear_all_manager
                    .clear_all()
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let group_manager = manager.clone();
        self.register(
            RULES_SET_GROUP,
            "rules",
            Arc::new(move |req| {
                let params: RuleSetGroupRequest = parse_params(req)?;
                group_manager
                    .set_group(&params.rule_name, &params.group)
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let import_manager = manager.clone();
        self.register(
            RULES_IMPORT,
            "rules",
            Arc::new(move |req| {
                let params: RuleImportRequest = parse_params(req)?;
                let action = parse_action(params.action.as_deref()).map_err(map_rule_error)?;
                import_manager
                    .import(action, &params.json)
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let purge_manager = manager.clone();
        self.register(
            RULES_PURGE_EXPIRED,
            "rules",
            Arc::new(move |_req| {
                purge_manager
                    .purge_expired_command()
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let strict_enable_manager = manager.clone();
        self.register(
            STRICT_ENABLE,
            "strict",
            Arc::new(move |_req| {
                strict_enable_manager
                    .enable_strict()
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let strict_disable_manager = manager.clone();
        self.register(
            STRICT_DISABLE,
            "strict",
            Arc::new(move |_req| {
                strict_disable_manager
                    .disable_strict()
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let strict_refresh_manager = manager.clone();
        self.register(
            STRICT_REFRESH,
            "strict",
            Arc::new(move |_req| {
                strict_refresh_manager
                    .refresh_strict()
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let strict_lockdown_manager = manager;
        self.register(
            STRICT_LOCKDOWN,
            "strict",
            Arc::new(move |req| {
                let params: StrictCommandRequest = parse_params(req)?;
                let seconds = params.lockdown_seconds.ok_or_else(|| {
                    HandlerError::new(ErrorCode::InvalidRequest, "缺少 lockdownSeconds 参数。")
                })?;
                strict_lockdown_manager
                    .lockdown(seconds)
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let _ = manager;
        Ok(())
    }

    fn register_record_handlers(&mut self) -> Result<(), String> {
        let audit_query = self.shared.audit.clone();
        self.register(
            QUERY_AUDIT,
            "audit",
            Arc::new(move |req| {
                let params: AuditQueryRequest = parse_params(req)?;
                to_value(audit_query.query(&params))
            }),
        )?;

        let audit_configure = self.shared.audit.clone();
        let dns_after_configure = self.shared.dns.clone();
        self.register(
            AUDIT_CONFIGURE,
            "audit",
            Arc::new(move |req| {
                let params: AuditConfigureRequest = parse_params(req)?;
                let settings = audit_configure.configure(&params);
                dns_after_configure.apply_retention();
                to_value(settings)
            }),
        )?;

        let audit_clear = self.shared.audit.clone();
        self.register(
            AUDIT_CLEAR,
            "audit",
            Arc::new(move |_req| to_value(audit_clear.clear())),
        )?;

        let dns_query = self.shared.dns.clone();
        self.register(
            QUERY_DNS,
            "dns",
            Arc::new(move |req| {
                let params: DnsQueryRequest = parse_params(req)?;
                to_value(dns_query.query(&params))
            }),
        )?;

        let dns_clear = self.shared.dns.clone();
        self.register(
            CLEAR_DNS,
            "dns",
            Arc::new(move |_req| to_value(dns_clear.clear())),
        )?;

        let config_query = self.shared.config.clone();
        self.register(
            QUERY_CONFIG_INTEGRITY,
            "config-integrity",
            Arc::new(move |_req| to_value(config_query.query())),
        )?;

        let config_clear = self.shared.config.clone();
        self.register(
            CLEAR_CONFIG_INTEGRITY,
            "config-integrity",
            Arc::new(move |_req| to_value(config_clear.clear_events())),
        )?;

        let config_rebaseline = self.shared.config.clone();
        self.register(
            REBASELINE_CONFIG_INTEGRITY,
            "config-integrity",
            Arc::new(move |_req| to_value(config_rebaseline.rebaseline())),
        )?;

        let traffic_query = self.shared.traffic.clone();
        self.register(
            QUERY_TRAFFIC,
            "traffic",
            Arc::new(move |_req| to_value(traffic_query.query())),
        )?;

        let traffic_clear = self.shared.traffic.clone();
        self.register(
            CLEAR_TRAFFIC,
            "traffic",
            Arc::new(move |_req| to_value(traffic_clear.clear())),
        )?;

        let traffic_configure = self.shared.traffic.clone();
        self.register(
            CONFIGURE_TRAFFIC,
            "traffic",
            Arc::new(move |req| {
                let params: TrafficConfigRequest = parse_params(req)?;
                to_value(traffic_configure.configure(params))
            }),
        )?;

        Ok(())
    }

    fn register_guard_handlers(&mut self) -> Result<(), String> {
        let guard_block = self.shared.new_program_guard.clone();
        self.register(
            GUARD_NEW_PROGRAM_BLOCK,
            "new-program-guard",
            Arc::new(move |req| {
                let params: ValueRequest = parse_params(req)?;
                guard_block
                    .block(&params.value)
                    .map_err(map_guard_error)
                    .and_then(to_value)
            }),
        )?;

        let guard_release = self.shared.new_program_guard.clone();
        self.register(
            GUARD_NEW_PROGRAM_RELEASE,
            "new-program-guard",
            Arc::new(move |req| {
                let params: ValueRequest = parse_params(req)?;
                guard_release
                    .release(&params.value)
                    .map_err(map_guard_error)
                    .and_then(to_value)
            }),
        )?;
        Ok(())
    }

    fn register_antiscan_handlers(&mut self) -> Result<(), String> {
        let query = self.shared.antiscan.clone();
        self.register(
            QUERY_ANTISCAN,
            "antiscan",
            Arc::new(move |_req| to_value(query.query())),
        )?;

        let configure = self.shared.antiscan.clone();
        self.register(
            CONFIGURE_ANTISCAN,
            "antiscan",
            Arc::new(move |req| {
                let params: AntiScanConfigureRequest = parse_params(req)?;
                to_value(configure.configure(&params))
            }),
        )?;

        let release = self.shared.antiscan.clone();
        self.register(
            RELEASE_ANTISCAN_BLOCK,
            "antiscan",
            Arc::new(move |req| {
                let params: ValueRequest = parse_params(req)?;
                let trimmed = params.value.trim();
                let target = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                };
                to_value(release.release(target))
            }),
        )?;

        let clear = self.shared.antiscan.clone();
        self.register(
            CLEAR_ANTISCAN,
            "antiscan",
            Arc::new(move |_req| to_value(clear.clear())),
        )?;
        Ok(())
    }

    fn register_dns_monitor_handlers(&mut self) -> Result<(), String> {
        let query = self.shared.dns_monitor.clone();
        self.register(
            QUERY_DNS_MONITOR,
            "dns-monitor",
            Arc::new(move |_req| to_value(query.query())),
        )?;

        let configure = self.shared.dns_monitor.clone();
        self.register(
            CONFIGURE_DNS_MONITOR,
            "dns-monitor",
            Arc::new(move |req| {
                let params: DnsMonitorConfigureRequest = parse_params(req)?;
                to_value(configure.configure(&params))
            }),
        )?;
        Ok(())
    }

    fn register_lan_handlers(&mut self) -> Result<(), String> {
        let query = self.shared.lan.clone();
        self.register(
            QUERY_LAN,
            "lan",
            Arc::new(move |_req| to_value(query.query())),
        )?;

        let scan = self.shared.lan.clone();
        self.register(SCAN_LAN, "lan", Arc::new(move |_req| to_value(scan.scan())))?;

        let scan_stop = self.shared.lan.clone();
        self.register(
            STOP_LAN_SCAN,
            "lan",
            Arc::new(move |_req| to_value(scan_stop.scan_stop())),
        )?;

        let configure = self.shared.lan.clone();
        self.register(
            CONFIGURE_LAN,
            "lan",
            Arc::new(move |req| {
                let params: LanConfigureRequest = parse_params(req)?;
                to_value(configure.configure(&params))
            }),
        )?;

        let clear = self.shared.lan.clone();
        self.register(
            CLEAR_LAN,
            "lan",
            Arc::new(move |_req| to_value(clear.clear())),
        )?;

        let trust = self.shared.lan.clone();
        self.register(
            TRUST_LAN,
            "lan",
            Arc::new(move |req| {
                let params: ValueRequest = parse_params(req)?;
                to_value(trust.trust(&params.value))
            }),
        )?;

        let untrust = self.shared.lan.clone();
        self.register(
            UNTRUST_LAN,
            "lan",
            Arc::new(move |req| {
                let params: ValueRequest = parse_params(req)?;
                to_value(untrust.untrust(&params.value))
            }),
        )?;

        let block = self.shared.lan.clone();
        self.register(
            BLOCK_LAN_DHCP,
            "lan",
            Arc::new(move |req| {
                let params: LanBlockRequest = parse_params(req)?;
                block
                    .block(&params)
                    .map_err(|err| HandlerError::new(ErrorCode::InvalidRequest, err))
                    .and_then(to_value)
            }),
        )?;

        let reset = self.shared.lan.clone();
        self.register(
            RESET_LAN_BASELINE,
            "lan",
            Arc::new(move |_req| to_value(reset.reset_baseline())),
        )?;

        let dns_security = self.shared.lan.clone();
        self.register(
            QUERY_DNS_SECURITY,
            "dns-security",
            Arc::new(move |_req| to_value(dns_security.security_view("dns"))),
        )?;

        let dns_clear = self.shared.lan.clone();
        self.register(
            CLEAR_DNS_SECURITY,
            "dns-security",
            Arc::new(move |_req| to_value(dns_clear.clear_category("dns"))),
        )?;

        let ipv6_security = self.shared.lan.clone();
        self.register(
            QUERY_IPV6_SECURITY,
            "ipv6-security",
            Arc::new(move |_req| to_value(ipv6_security.security_view("ipv6"))),
        )?;

        let ipv6_clear = self.shared.lan.clone();
        self.register(
            CLEAR_IPV6_SECURITY,
            "ipv6-security",
            Arc::new(move |_req| {
                let _ = ipv6_clear.clear_category("ipv6");
                to_value(ipv6_clear.security_view("ipv6"))
            }),
        )?;

        let ipv6_trust = self.shared.lan.clone();
        self.register(
            TRUST_IPV6,
            "ipv6-security",
            Arc::new(move |req| {
                let params: ValueRequest = parse_params(req)?;
                to_value(ipv6_trust.trust_ipv6(&params.value))
            }),
        )?;

        let ipv6_reset = self.shared.lan.clone();
        self.register(
            RESET_IPV6_BASELINE,
            "ipv6-security",
            Arc::new(move |_req| to_value(ipv6_reset.reset_ipv6_baseline())),
        )?;

        let ipv6_block = self.shared.lan.clone();
        self.register(
            BLOCK_IPV6,
            "ipv6-security",
            Arc::new(move |req| {
                let params: LanBlockRequest = parse_params(req)?;
                ipv6_block
                    .block_ipv6(&params)
                    .map_err(|err| HandlerError::new(ErrorCode::InvalidRequest, err))
                    .and_then(to_value)
            }),
        )?;

        let name_security = self.shared.lan.clone();
        self.register(
            QUERY_NAME_RESOLUTION,
            "name-resolution",
            Arc::new(move |_req| to_value(name_security.security_view("name"))),
        )?;

        let name_clear = self.shared.lan.clone();
        self.register(
            CLEAR_NAME_RESOLUTION,
            "name-resolution",
            Arc::new(move |_req| to_value(name_clear.clear_category("name"))),
        )?;
        Ok(())
    }

    fn register_process_handlers(&mut self) -> Result<(), String> {
        let process = self.shared.process.clone();
        self.register(
            QUERY_PROCESS_PATHS,
            "process",
            Arc::new(move |req| {
                let params: PidsQuery = parse_params(req)?;
                let map = process.query_process_paths(&params.pids);
                let paths: BTreeMap<String, String> = map
                    .into_iter()
                    .map(|(pid, path)| (pid.to_string(), path))
                    .collect();
                to_value(json!({ "paths": paths }))
            }),
        )?;

        let process_profiles = self.shared.process.clone();
        self.register(
            QUERY_PROCESS_PROFILES,
            "process",
            Arc::new(move |_req| to_value(process_profiles.query_profiles())),
        )?;

        let permissions_process = self.shared.process.clone();
        let permissions_prompts = self.shared.first_request.clone();
        let permissions_rules = self.shared.rules.clone();
        self.register(
            QUERY_NETWORK_PERMISSIONS,
            "process",
            Arc::new(move |_req| {
                let prompts = permissions_prompts.query();
                let rules = permissions_rules.list();
                to_value(permissions_process.query_network_permissions(&prompts, &rules))
            }),
        )?;
        Ok(())
    }

    fn register_first_request_handlers(&mut self) -> Result<(), String> {
        let query = self.shared.first_request.clone();
        self.register(
            QUERY_FIRST_REQUEST_PROMPTS,
            "first-request-guard",
            Arc::new(move |_req| to_value(query.query())),
        )?;

        let configure = self.shared.first_request.clone();
        self.register(
            CONFIGURE_FIRST_REQUEST_PROMPTS,
            "first-request-guard",
            Arc::new(move |req| {
                let params: FirstRequestPromptConfigureRequest = parse_params(req)?;
                to_value(configure.configure(&params))
            }),
        )?;

        let decide = self.shared.first_request.clone();
        self.register(
            DECIDE_FIRST_REQUEST_PROMPT,
            "first-request-guard",
            Arc::new(move |req| {
                let params: FirstRequestPromptDecisionRequest = parse_params(req)?;
                decide
                    .decide(&params)
                    .map_err(map_text_error)
                    .and_then(to_value)
            }),
        )?;
        Ok(())
    }

    fn register_ids_handlers(&mut self) -> Result<(), String> {
        let query = self.shared.ids.clone();
        self.register(
            QUERY_IDS_ALERTS,
            "ids",
            Arc::new(move |_req| to_value(query.query())),
        )?;

        let configure = self.shared.ids.clone();
        self.register(
            CONFIGURE_IDS,
            "ids",
            Arc::new(move |req| {
                let params: IdsCommandRequest = parse_params(req)?;
                let settings = params.ids_settings.ok_or_else(|| {
                    HandlerError::new(ErrorCode::InvalidRequest, "缺少 idsSettings 参数。")
                })?;
                to_value(configure.configure(&settings))
            }),
        )?;

        for command in [ACK_IDS_ALERT, ALERT_IDS_ACK] {
            let ack = self.shared.ids.clone();
            self.register(
                command,
                "ids",
                Arc::new(move |req| {
                    let params: IdsCommandRequest = parse_params(req)?;
                    ack.ack(params.ids_alert_id.as_deref())
                        .map_err(map_text_error)
                        .and_then(to_value)
                }),
            )?;
        }

        let ack_all = self.shared.ids.clone();
        self.register(
            ALERT_IDS_ACK_ALL,
            "ids",
            Arc::new(move |_req| ack_all.ack(None).map_err(map_text_error).and_then(to_value)),
        )?;

        for command in [SUPPRESS_IDS_ALERT, ALERT_IDS_SUPPRESS] {
            let suppress = self.shared.ids.clone();
            self.register(
                command,
                "ids",
                Arc::new(move |req| {
                    let params: IdsCommandRequest = parse_params(req)?;
                    suppress
                        .suppress(&params)
                        .map_err(map_text_error)
                        .and_then(to_value)
                }),
            )?;
        }

        for command in [CLEAR_IDS, ALERT_IDS_CLEAR] {
            let clear = self.shared.ids.clone();
            self.register(
                command,
                "ids",
                Arc::new(move |_req| to_value(clear.clear())),
            )?;
        }

        let block = self.shared.ids.clone();
        self.register(
            BLOCK_IDS_ALERT,
            "ids",
            Arc::new(move |req| {
                let params: IdsCommandRequest = parse_params(req)?;
                let alert_id = params
                    .ids_alert_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        HandlerError::new(ErrorCode::InvalidRequest, "缺少 idsAlertId 参数。")
                    })?;
                block
                    .block_alert(alert_id, params.ids_block_minutes)
                    .map_err(map_text_error)
                    .and_then(to_value)
            }),
        )?;
        Ok(())
    }

    fn register_network_handlers(&mut self) -> Result<(), String> {
        let query = self.shared.network.clone();
        self.register(
            QUERY_NETWORK_DETECTION,
            "network",
            Arc::new(move |_req| to_value(query.query())),
        )?;

        let configure = self.shared.network.clone();
        self.register(
            CONFIGURE_NETWORK_DETECTION,
            "network",
            Arc::new(move |req| {
                let params: NetworkRequest = parse_params(req)?;
                let settings = params.network_detection_settings.ok_or_else(|| {
                    HandlerError::new(
                        ErrorCode::InvalidRequest,
                        "缺少 networkDetectionSettings 参数。",
                    )
                })?;
                to_value(configure.configure(&settings))
            }),
        )?;

        for command in [ACK_NETWORK_ALERT, ALERT_NETWORK_ACK] {
            let ack = self.shared.network.clone();
            self.register(
                command,
                "network",
                Arc::new(move |req| {
                    let params: NetworkRequest = parse_params(req)?;
                    let alert_id = params
                        .network_alert_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .ok_or_else(|| {
                            HandlerError::new(
                                ErrorCode::InvalidRequest,
                                "缺少 networkAlertId 参数。",
                            )
                        })?;
                    ack.ack(alert_id).map_err(map_text_error).and_then(to_value)
                }),
            )?;
        }

        for command in [CLEAR_NETWORK_ALERTS, ALERT_NETWORK_CLEAR] {
            let clear = self.shared.network.clone();
            self.register(
                command,
                "network",
                Arc::new(move |_req| to_value(clear.clear_alerts())),
            )?;
        }

        let ack_all = self.shared.network.clone();
        self.register(
            ALERT_NETWORK_ACK_ALL,
            "network",
            Arc::new(move |_req| to_value(ack_all.ack_all())),
        )?;

        let block = self.shared.network.clone();
        self.register(
            BLOCK_NETWORK_ALERT,
            "network",
            Arc::new(move |req| {
                let params: NetworkRequest = parse_params(req)?;
                let alert_id = params
                    .network_alert_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        HandlerError::new(ErrorCode::InvalidRequest, "缺少 networkAlertId 参数。")
                    })?;
                block
                    .block_alert(
                        alert_id,
                        params.network_block_kind.as_deref(),
                        params.network_block_target.as_deref(),
                        params.network_block_minutes,
                    )
                    .map_err(map_text_error)
                    .and_then(to_value)
            }),
        )?;

        let release = self.shared.network.clone();
        self.register(
            RELEASE_NETWORK_BLOCK,
            "network",
            Arc::new(move |req| {
                let params: NetworkRequest = parse_params(req)?;
                let block_id = params
                    .network_block_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        HandlerError::new(ErrorCode::InvalidRequest, "缺少 networkBlockId 参数。")
                    })?;
                to_value(release.release_block(block_id))
            }),
        )?;

        let release_all = self.shared.network.clone();
        self.register(
            RELEASE_ALL_NETWORK_BLOCKS,
            "network",
            Arc::new(move |_req| to_value(release_all.release_all_blocks())),
        )?;
        Ok(())
    }

    fn register_incident_handlers(&mut self) -> Result<(), String> {
        let query = self.shared.incidents.clone();
        self.register(
            QUERY_INCIDENTS,
            "incidents",
            Arc::new(move |req| {
                let params: IncidentsQuery = parse_params(req)?;
                to_value(query.query(&params))
            }),
        )?;

        let detail = self.shared.incidents.clone();
        self.register(
            QUERY_INCIDENT,
            "incidents",
            Arc::new(move |req| {
                let params: IncidentQueryRequest = parse_params(req)?;
                to_value(detail.query_detail(&params))
            }),
        )?;

        let configure = self.shared.incidents.clone();
        self.register(
            CONFIGURE_INCIDENTS,
            "incidents",
            Arc::new(move |req| {
                let params: IncidentCommandRequest = parse_params(req)?;
                let settings = params.incident_settings.ok_or_else(|| {
                    HandlerError::new(ErrorCode::InvalidRequest, "缺少 incidentSettings 参数。")
                })?;
                to_value(configure.configure(&settings))
            }),
        )?;

        let verdict = self.shared.incidents.clone();
        self.register(
            INCIDENT_VERDICT,
            "incidents",
            Arc::new(move |req| {
                let params: IncidentCommandRequest = parse_params(req)?;
                verdict
                    .verdict(&params)
                    .map_err(map_text_error)
                    .and_then(to_value)
            }),
        )?;
        Ok(())
    }

    fn register_cleanup_handlers(&mut self) -> Result<(), String> {
        let shared = self.shared.clone();
        self.register(
            CLEANUP_TEST_DATA,
            "cleanup",
            Arc::new(move |_req| {
                let mut notes = Vec::new();

                match shared.rules.clear_all() {
                    Ok(result) => notes.push(format!("规则:{}", result.affected)),
                    Err(err) => notes.push(format!("规则清理失败: {err}")),
                }
                notes.push(format!("审计:{}", shared.audit.clear().deleted));
                notes.push(format!("DNS:{}", shared.dns.clear().deleted));
                shared.dns_monitor.clear_data();
                notes.push("DNS监控:已清理".to_string());
                shared.config.clear_events();
                notes.push("配置完整性:已清理".to_string());
                notes.push(format!("流量:{}", shared.traffic.clear().deleted_programs));
                shared.antiscan.clear();
                notes.push("反扫描:已清理".to_string());
                shared.lan.clear();
                for category in ["dns", "ipv6", "name-resolution"] {
                    shared.lan.clear_category(category);
                }
                notes.push("局域网安全:已清理".to_string());
                shared.ids.clear();
                notes.push("IDS:已清理".to_string());
                shared.network.clear_alerts();
                shared.network.release_all_blocks();
                notes.push("网络检测:已清理".to_string());
                shared.incidents.clear();
                notes.push("事件链:已清理".to_string());
                notes.push(format!("程序画像:{}", shared.process.clear_profiles()));
                shared.first_request.clear_data();
                notes.push("首次请求:已清理".to_string());
                let _ = shared.new_program_guard.release("");
                notes.push("新程序临时拦截:已释放".to_string());

                shared.ids.stop();
                shared.network.stop();
                cleanup_service_files(shared.paths.service_data_dir(), &mut notes);
                Ok(json!({ "notes": notes }))
            }),
        )?;
        Ok(())
    }

    fn register(
        &mut self,
        name: &'static str,
        module: &'static str,
        handler: Handler,
    ) -> Result<(), String> {
        let decl = self
            .table
            .policy_for(name)
            .ok_or_else(|| format!("命令 {name} 未在协议中声明"))?;
        if decl.module != module {
            return Err(format!(
                "命令 {name} 模块不一致：声明 {}，注册 {module}",
                decl.module
            ));
        }
        if self.handlers.contains_key(name) {
            return Err(format!("命令 {name} 被重复注册"));
        }
        self.handlers.insert(
            name.to_string(),
            HandlerEntry {
                module: module.to_string(),
                handler,
            },
        );
        Ok(())
    }

    fn validate(&self) -> Result<(), String> {
        let registered: Vec<RegisteredCommand> = self
            .handlers
            .iter()
            .map(|(name, entry)| RegisteredCommand::new(name.clone(), entry.module.clone()))
            .collect();
        self.table.validate_against(&registered).map_err(|errs| {
            errs.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        })
    }

    pub fn registered_commands(&self) -> Vec<RegisteredCommand> {
        self.handlers
            .iter()
            .map(|(name, entry)| RegisteredCommand::new(name.clone(), entry.module.clone()))
            .collect()
    }

    pub fn command_count(&self) -> usize {
        self.handlers.len()
    }

    /// 测试/默认调用：按交互用户身份分发（只读命令可用，写命令返回 NotElevated）。
    pub fn dispatch(&self, request: &ServiceRequest) -> ServiceResponse {
        self.dispatch_with_permissions(request, ClientPermissions::interactive_user())
    }

    pub fn dispatch_with_permissions(
        &self,
        request: &ServiceRequest,
        permissions: ClientPermissions,
    ) -> ServiceResponse {
        if request.protocol_version != PROTOCOL_VERSION {
            return ServiceResponse::error(
                request.id,
                ErrorCode::VersionMismatch,
                format!(
                    "协议版本不匹配：请求 {}，服务端 {}。请使用与当前服务匹配的客户端。",
                    request.protocol_version, PROTOCOL_VERSION
                ),
            );
        }

        let Some(decl) = self.table.policy_for(&request.command) else {
            return ServiceResponse::error(
                request.id,
                ErrorCode::UnknownCommand,
                format!("未知命令: {}", request.command),
            );
        };

        let Some(entry) = self.handlers.get(&request.command) else {
            return ServiceResponse::error(
                request.id,
                ErrorCode::Internal,
                format!("命令 {} 缺少处理器", request.command),
            );
        };

        if !permissions.allows(decl.policy) {
            let code = if decl.policy == AccessLevel::Write && !permissions.elevated {
                ErrorCode::NotElevated
            } else {
                ErrorCode::Forbidden
            };
            return ServiceResponse::error(
                request.id,
                code,
                format!(
                    "权限不足：命令 {} 需要 {:?} 权限，当前调用方不满足。",
                    request.command, decl.policy
                ),
            );
        }

        match (entry.handler)(request) {
            Ok(data) => ServiceResponse::ok(request.id, data),
            Err(err) => ServiceResponse::error(request.id, err.code, err.message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module::HostConfig;
    use crate::rules::{MemoryBackend, RuleManager};
    use contracts::commands::{GUARD_NEW_PROGRAM_BLOCK, RULES_ADD_PROGRAM};
    use contracts::ModuleState;
    use contracts::{RuleWriteResult, RulesView, StrictStatusResult};
    use corelib::{AppPaths, FileLog};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    struct NoopModule(&'static str);
    impl crate::module::ServiceModule for NoopModule {
        fn name(&self) -> &'static str {
            self.0
        }
        fn order(&self) -> u32 {
            1
        }
        fn start(&self, _shared: &Arc<ServiceShared>) -> Result<String, String> {
            Ok("ok".to_string())
        }
        fn stop(&self) {}
    }

    fn setup_with_backend() -> (
        Arc<crate::module::ModuleHost>,
        Arc<CommandRouter>,
        Arc<ServiceShared>,
        MemoryBackend,
        std::path::PathBuf,
    ) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "router-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let backend = MemoryBackend::new();
        let manager = Arc::new(RuleManager::new(
            &paths,
            log.clone(),
            Arc::new(backend.clone()),
        ));
        let shared = ServiceShared::with_rules(paths, log, manager);
        let host = Arc::new(crate::module::ModuleHost::new(
            vec![Arc::new(NoopModule("system")) as Arc<dyn crate::module::ServiceModule>],
            shared.clone(),
            HostConfig {
                max_restarts: 0,
                retry_interval: Duration::from_millis(5),
            },
        ));
        shared.bind_host(&host);
        host.start();
        let router = Arc::new(CommandRouter::new(shared.clone()).expect("router"));
        (host, router, shared, backend, base)
    }

    fn setup() -> (
        Arc<crate::module::ModuleHost>,
        Arc<CommandRouter>,
        Arc<ServiceShared>,
        std::path::PathBuf,
    ) {
        let (host, router, shared, _backend, base) = setup_with_backend();
        (host, router, shared, base)
    }

    fn temp_exe(tag: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "router-exe-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("App.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        (dir, exe.to_string_lossy().into_owned())
    }

    #[test]
    fn router_registers_all_declared_commands() {
        let (host, router, _shared, base) = setup();
        let declarations = DECLARED_COMMANDS;
        assert_eq!(router.command_count(), declarations.len());
        let names: Vec<String> = router
            .registered_commands()
            .into_iter()
            .map(|c| c.name)
            .collect();
        let mut expected: Vec<String> = declarations.iter().map(|c| c.name.to_string()).collect();
        expected.sort();
        assert_eq!(names, expected);
        assert!(names.iter().any(|n| n == RULES_LIST));
        assert!(names.iter().any(|n| n == STRICT_LOCKDOWN));
        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn ping_status_and_auth_challenge() {
        let (host, router, _shared, base) = setup();

        let ping = ServiceRequest::new(PING, Value::Null);
        let resp = router.dispatch(&ping);
        assert!(resp.ok, "{:?}", resp);
        assert_eq!(resp.data["pong"], true);

        let status_req = ServiceRequest::new(STATUS, Value::Null);
        let resp = router.dispatch(&status_req);
        assert!(resp.ok, "{:?}", resp);
        let payload: StatusPayload = serde_json::from_value(resp.data).expect("status payload");
        assert_eq!(payload.service_name, SERVICE_NAME);
        assert_eq!(payload.protocol_version, PROTOCOL_VERSION);
        assert_eq!(payload.pid, std::process::id());
        assert_eq!(payload.modules.len(), 1);
        assert_eq!(payload.modules[0].state, ModuleState::Running);
        assert_eq!(payload.service_version, SERVICE_VERSION);
        assert_eq!(payload.block_rule_count, 0);
        assert!(!payload.strict_mode_active);

        let auth = ServiceRequest::new(AUTH_CHALLENGE, Value::Null);
        let resp = router.dispatch(&auth);
        assert!(!resp.ok);
        assert_eq!(
            resp.error_code.as_deref(),
            Some(ErrorCode::Unauthorized.as_str())
        );

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn unknown_version_mismatch_and_undeclared_commands() {
        let (host, router, _shared, base) = setup();

        let unknown = ServiceRequest::new("no.such.command", Value::Null);
        let resp = router.dispatch(&unknown);
        assert!(!resp.ok);
        assert_eq!(resp.error_code.as_deref(), Some("unknown_command"));

        let mut mismatch = ServiceRequest::new(PING, Value::Null);
        mismatch.protocol_version = PROTOCOL_VERSION + 1;
        let resp = router.dispatch(&mismatch);
        assert!(!resp.ok);
        assert_eq!(resp.error_code.as_deref(), Some("version_mismatch"));

        // P4 命令已注册：交互用户缺少 owner 权限被拒绝，而不是未知命令
        let guard = ServiceRequest::new(GUARD_NEW_PROGRAM_BLOCK, Value::Null);
        let resp = router.dispatch(&guard);
        assert!(!resp.ok);
        assert_eq!(resp.error_code.as_deref(), Some("forbidden"));

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn response_ids_are_echoed() {
        let (host, router, _shared, base) = setup();
        let req = ServiceRequest::new(PING, Value::Null).with_id(4242);
        let resp = router.dispatch(&req);
        assert_eq!(resp.id, 4242);
        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn write_commands_require_elevation_and_work_when_elevated() {
        let (host, router, _shared, backend, base) = setup_with_backend();
        let (dir, exe) = temp_exe("write");

        let add = ServiceRequest::new(RULES_ADD_PROGRAM, json!({"value": exe, "action": "block"}));
        let denied = router.dispatch(&add);
        assert!(!denied.ok);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );

        let allowed = router.dispatch_with_permissions(&add, ClientPermissions::elevated_admin());
        assert!(allowed.ok, "{allowed:?}");
        let result: RuleWriteResult = serde_json::from_value(allowed.data).unwrap();
        assert_eq!(result.affected, 1);
        assert_eq!(backend.state().applied.len(), 1);

        let list = router.dispatch(&ServiceRequest::new(RULES_LIST, Value::Null));
        assert!(list.ok);
        let view: RulesView = serde_json::from_value(list.data).unwrap();
        assert_eq!(view.rules.len(), 1);
        assert_eq!(view.rules[0].action, "block");

        host.stop_all();
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn rule_lifecycle_group_import_export_and_purge_commands() {
        let (host, router, _shared, _backend, base) = setup_with_backend();
        let elevated = ClientPermissions::elevated_admin();
        let (dir, exe) = temp_exe("lifecycle");

        let add = ServiceRequest::new(
            RULES_ADD_PROGRAM,
            json!({"value": exe, "action": "allow", "group": "work"}),
        );
        let resp = router.dispatch_with_permissions(&add, elevated);
        assert!(resp.ok, "{resp:?}");
        let list_resp = router.dispatch(&ServiceRequest::new(RULES_LIST, Value::Null));
        let view: RulesView = serde_json::from_value(list_resp.data).unwrap();
        let name = view.rules[0].name.clone();

        let set_group = ServiceRequest::new(
            RULES_SET_GROUP,
            json!({"ruleName": name, "group": "new-group"}),
        );
        let resp = router.dispatch_with_permissions(&set_group, elevated);
        assert!(resp.ok, "{resp:?}");
        let list_resp = router.dispatch(&ServiceRequest::new(RULES_LIST, Value::Null));
        let view: RulesView = serde_json::from_value(list_resp.data).unwrap();
        assert_eq!(view.rules[0].group, "new-group");

        let export = router.dispatch(&ServiceRequest::new(
            RULES_EXPORT,
            json!({"action": "allow"}),
        ));
        assert!(export.ok, "{export:?}");
        let export_json = export.data["json"].as_str().unwrap().to_string();
        assert!(export_json.contains("WinAppGuard.Rules"));

        let clear = router.dispatch_with_permissions(
            &ServiceRequest::new(RULES_CLEAR_WHITELIST, Value::Null),
            elevated,
        );
        assert!(clear.ok, "{clear:?}");

        let import = router.dispatch_with_permissions(
            &ServiceRequest::new(
                RULES_IMPORT,
                json!({"action": "allow", "json": export_json}),
            ),
            elevated,
        );
        assert!(import.ok, "{import:?}");
        let result: RuleWriteResult = serde_json::from_value(import.data).unwrap();
        assert_eq!(result.affected, 1);

        let import_block = router.dispatch_with_permissions(
            &ServiceRequest::new(RULES_IMPORT, json!({"action": "block", "json": "{}"})),
            elevated,
        );
        assert!(!import_block.ok);
        assert_eq!(
            import_block.error_code.as_deref(),
            Some(ErrorCode::InvalidRequest.as_str())
        );

        let delete_group = router.dispatch_with_permissions(
            &ServiceRequest::new(
                RULES_DELETE_FOR_GROUP,
                json!({"value": "new-group", "action": "allow"}),
            ),
            elevated,
        );
        assert!(delete_group.ok, "{delete_group:?}");

        let purge = router.dispatch_with_permissions(
            &ServiceRequest::new(RULES_PURGE_EXPIRED, Value::Null),
            elevated,
        );
        assert!(purge.ok, "{purge:?}");

        let add_ip = router.dispatch_with_permissions(
            &ServiceRequest::new(RULES_ADD_IP, json!({"value": "1.2.3.4"})),
            elevated,
        );
        assert!(add_ip.ok, "{add_ip:?}");
        let delete = router.dispatch_with_permissions(
            &ServiceRequest::new(
                RULES_DELETE,
                json!({"ruleName": "AppGuard_BlockIp_1.2.3.4"}),
            ),
            elevated,
        );
        assert!(delete.ok, "{delete:?}");
        let missing = router.dispatch_with_permissions(
            &ServiceRequest::new(RULES_DELETE, json!({"ruleName": "nope"})),
            elevated,
        );
        assert!(!missing.ok);
        assert_eq!(missing.error_code.as_deref(), Some("not_found"));

        let clear_all = router.dispatch_with_permissions(
            &ServiceRequest::new(RULES_CLEAR_ALL, Value::Null),
            elevated,
        );
        assert!(clear_all.ok);

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
        host.stop_all();
    }

    #[test]
    fn strict_commands_manage_state_and_lockdown_params() {
        let (host, router, _shared, backend, base) = setup_with_backend();
        let elevated = ClientPermissions::elevated_admin();

        let enable = router
            .dispatch_with_permissions(&ServiceRequest::new(STRICT_ENABLE, Value::Null), elevated);
        assert!(enable.ok, "{enable:?}");
        let status: StrictStatusResult = serde_json::from_value(enable.data).unwrap();
        assert!(status.strict_mode_active);
        assert!(backend.state().strict_active);

        let status_resp = router.dispatch(&ServiceRequest::new(STATUS, Value::Null));
        let payload: StatusPayload = serde_json::from_value(status_resp.data).unwrap();
        assert!(payload.strict_mode_active);

        let refresh = router
            .dispatch_with_permissions(&ServiceRequest::new(STRICT_REFRESH, Value::Null), elevated);
        assert!(refresh.ok);

        let bad_lockdown = router.dispatch_with_permissions(
            &ServiceRequest::new(STRICT_LOCKDOWN, json!({"lockdownSeconds": 30})),
            elevated,
        );
        assert!(!bad_lockdown.ok);
        assert_eq!(
            bad_lockdown.error_code.as_deref(),
            Some(ErrorCode::InvalidRequest.as_str())
        );

        let disable = router
            .dispatch_with_permissions(&ServiceRequest::new(STRICT_DISABLE, Value::Null), elevated);
        assert!(disable.ok);
        let status: StrictStatusResult = serde_json::from_value(disable.data).unwrap();
        assert!(!status.strict_mode_active);
        assert!(!backend.state().strict_active);

        let lockdown = router.dispatch_with_permissions(
            &ServiceRequest::new(STRICT_LOCKDOWN, json!({"lockdownSeconds": 3600})),
            elevated,
        );
        assert!(lockdown.ok, "{lockdown:?}");
        let status: StrictStatusResult = serde_json::from_value(lockdown.data).unwrap();
        assert!(status.lockdown_active);
        assert!(status.lockdown_remaining_seconds > 3500);

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn audit_commands_permission_configure_and_clear() {
        let (host, router, shared, base) = setup();
        let elevated = ClientPermissions::elevated_admin();

        let resp = router.dispatch(&ServiceRequest::new(QUERY_AUDIT, Value::Null));
        assert!(resp.ok, "{resp:?}");
        let result: contracts::AuditQueryResult = serde_json::from_value(resp.data).unwrap();
        assert_eq!(result.total, 0);
        assert!(result.settings.enabled);
        assert!(!result.collecting);

        let now = corelib::clock::now_unix_ms();
        shared.audit.record_block_event(
            &wfp::BlockEvent {
                time_unix_ms: now,
                process_path: r"C:\Apps\Bad.exe".to_string(),
                remote_address: "203.0.113.5".to_string(),
                remote_port: 80,
                protocol: 6,
                filter_id: 42,
                layer_id: 0,
            },
            now,
        );
        let resp = router.dispatch(&ServiceRequest::new(
            QUERY_AUDIT,
            json!({"kind": "blocked", "page": 1, "size": 10}),
        ));
        assert!(resp.ok, "{resp:?}");
        let result: contracts::AuditQueryResult = serde_json::from_value(resp.data).unwrap();
        assert_eq!(result.total, 1);
        assert_eq!(result.events[0].filter_id, 42);
        assert_eq!(result.page, 1);
        assert_eq!(result.size, 10);

        let configure = ServiceRequest::new(
            AUDIT_CONFIGURE,
            json!({
                "auditEnabled": false,
                "auditDomainLookup": false,
                "auditRetentionDays": 99,
                "dnsRetentionDays": 3
            }),
        );
        let denied = router.dispatch(&configure);
        assert!(!denied.ok);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&configure, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let settings: contracts::AuditSettingsDto = serde_json::from_value(allowed.data).unwrap();
        assert!(!settings.enabled);
        assert!(!settings.domain_lookup);
        assert_eq!(settings.retention_days, 7);
        assert_eq!(settings.dns_retention_days, 3);
        assert_eq!(shared.settings.current(), settings);

        let clear = ServiceRequest::new(AUDIT_CLEAR, Value::Null);
        let denied = router.dispatch(&clear);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let cleared = router.dispatch_with_permissions(&clear, elevated);
        assert!(cleared.ok, "{cleared:?}");
        let result: contracts::ClearResult = serde_json::from_value(cleared.data).unwrap();
        assert_eq!(result.deleted, 1);
        let resp = router.dispatch(&ServiceRequest::new(QUERY_AUDIT, Value::Null));
        let result: contracts::AuditQueryResult = serde_json::from_value(resp.data).unwrap();
        assert_eq!(result.total, 0);

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn dns_commands_permission_query_and_clear() {
        let (host, router, shared, base) = setup();
        let elevated = ClientPermissions::elevated_admin();

        let resp = router.dispatch(&ServiceRequest::new(QUERY_DNS, Value::Null));
        assert!(resp.ok, "{resp:?}");
        let result: contracts::DnsQueryResult = serde_json::from_value(resp.data).unwrap();
        assert_eq!(result.total, 0);
        assert!(!result.collecting);
        assert_eq!(result.retention_days, 7);

        let now = corelib::clock::now_unix_ms();
        shared.dns.record_event(&contracts::DnsRecordDto {
            time_unix_ms: now,
            pid: 1234,
            process_path: r"C:\Apps\Browser.exe".to_string(),
            process_name: "Browser.exe".to_string(),
            query_name: "example.com".to_string(),
            status: "OK".to_string(),
            event_id: 3008,
        });
        let resp = router.dispatch(&ServiceRequest::new(
            QUERY_DNS,
            json!({"search": "example.com", "limit": 10, "offset": 0}),
        ));
        assert!(resp.ok, "{resp:?}");
        let result: contracts::DnsQueryResult = serde_json::from_value(resp.data).unwrap();
        assert_eq!(result.total, 1);
        assert_eq!(result.records[0].query_name, "example.com");

        let clear = ServiceRequest::new(CLEAR_DNS, Value::Null);
        let denied = router.dispatch(&clear);
        assert!(!denied.ok);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let cleared = router.dispatch_with_permissions(&clear, elevated);
        assert!(cleared.ok, "{cleared:?}");
        let result: contracts::ClearResult = serde_json::from_value(cleared.data).unwrap();
        assert_eq!(result.deleted, 1);
        let resp = router.dispatch(&ServiceRequest::new(QUERY_DNS, Value::Null));
        let result: contracts::DnsQueryResult = serde_json::from_value(resp.data).unwrap();
        assert_eq!(result.total, 0);

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn config_integrity_commands_permission_query_and_rebaseline() {
        let (host, router, _shared, base) = setup();
        let elevated = ClientPermissions::elevated_admin();

        let resp = router.dispatch(&ServiceRequest::new(QUERY_CONFIG_INTEGRITY, Value::Null));
        assert!(resp.ok, "{resp:?}");
        let view: contracts::ConfigIntegrityView = serde_json::from_value(resp.data).unwrap();
        assert!(!view.status.baseline_ready);
        assert_eq!(view.status.event_count, 0);

        let rebaseline = ServiceRequest::new(REBASELINE_CONFIG_INTEGRITY, Value::Null);
        let denied = router.dispatch(&rebaseline);
        assert!(!denied.ok);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&rebaseline, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::ConfigIntegrityView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.status.baseline_ready);
        assert_eq!(view.status.changed_count, 0);
        assert!(view.status.baseline_unix_ms.is_some());

        let clear = ServiceRequest::new(CLEAR_CONFIG_INTEGRITY, Value::Null);
        let denied = router.dispatch(&clear);
        assert!(!denied.ok);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&clear, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::ConfigIntegrityView = serde_json::from_value(allowed.data).unwrap();
        assert_eq!(view.status.event_count, 0);
        assert!(view.status.baseline_ready);

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn traffic_commands_permission_query_configure_and_clear() {
        let (host, router, shared, base) = setup();
        let elevated = ClientPermissions::elevated_admin();

        let resp = router.dispatch(&ServiceRequest::new(QUERY_TRAFFIC, Value::Null));
        assert!(resp.ok, "{resp:?}");
        let view: contracts::TrafficView = serde_json::from_value(resp.data).unwrap();
        assert!(!view.status.paused);
        assert!(!view.status.collecting);
        assert_eq!(view.series.bytes_in.len(), traffic::SERIES_POINTS);
        assert_eq!(view.series.bytes_out.len(), traffic::SERIES_POINTS);
        assert!(view.programs.is_empty());

        let now = corelib::clock::now_unix_ms();
        let packet = npcap::packet::ParsedPacket {
            protocol: npcap::packet::TransportProtocol::Tcp,
            src_ip: "192.0.2.1".parse().unwrap(),
            dst_ip: "198.51.100.2".parse().unwrap(),
            src_port: 51515,
            dst_port: 443,
        };
        let owner = traffic::PortOwner::new(1234, r"C:\Apps\Browser.exe");
        shared.traffic.ingest_with_direction_for_test(
            "dev0",
            &packet,
            1500,
            traffic::TrafficDirection::Outbound,
            Some(&owner),
            now,
        );
        let resp = router.dispatch(&ServiceRequest::new(QUERY_TRAFFIC, Value::Null));
        assert!(resp.ok, "{resp:?}");
        let view: contracts::TrafficView = serde_json::from_value(resp.data).unwrap();
        assert_eq!(view.programs.len(), 1);
        assert_eq!(view.programs[0].bytes_out, 1500);
        assert_eq!(
            view.programs[0].path.as_deref(),
            Some(r"C:\Apps\Browser.exe")
        );

        let configure = ServiceRequest::new(
            CONFIGURE_TRAFFIC,
            json!({"paused": true, "defaultRouteOnly": true, "deviceName": "Ethernet"}),
        );
        let denied = router.dispatch(&configure);
        assert!(!denied.ok);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&configure, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::TrafficView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.status.paused);
        assert!(view.status.default_route_only);
        assert_eq!(view.status.device_name.as_deref(), Some("Ethernet"));
        assert!(!view.status.collecting);

        let clear = ServiceRequest::new(CLEAR_TRAFFIC, Value::Null);
        let denied = router.dispatch(&clear);
        assert!(!denied.ok);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&clear, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let result: contracts::TrafficClearResult = serde_json::from_value(allowed.data).unwrap();
        assert_eq!(result.deleted_programs, 1);
        assert!(result.view.programs.is_empty());
        assert!(result.view.status.started_unix_ms > 0);

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn dns_monitor_and_profiles_commands_and_status_health_fields() {
        let (host, router, _shared, base) = setup();
        let elevated = ClientPermissions::elevated_admin();

        let resp = router.dispatch(&ServiceRequest::new(QUERY_DNS_MONITOR, Value::Null));
        assert!(resp.ok, "{resp:?}");
        let view: contracts::DnsMonitorView = serde_json::from_value(resp.data).unwrap();
        assert!(!view.settings.enabled);
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);
        assert_eq!(view.status.bypass_count, 0);
        assert_eq!(view.status.ttl_domains, 0);

        let configure = ServiceRequest::new(CONFIGURE_DNS_MONITOR, json!({"enabled": true}));
        let denied = router.dispatch(&configure);
        assert!(!denied.ok);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&configure, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::DnsMonitorView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.settings.enabled);
        assert!(view.status.enabled);
        let disable = ServiceRequest::new(CONFIGURE_DNS_MONITOR, json!({"enabled": false}));
        let allowed = router.dispatch_with_permissions(&disable, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::DnsMonitorView = serde_json::from_value(allowed.data).unwrap();
        assert!(!view.settings.enabled);

        let profiles = router.dispatch(&ServiceRequest::new(QUERY_PROCESS_PROFILES, Value::Null));
        assert!(profiles.ok, "{profiles:?}");
        let view: contracts::ProcessProfilesView = serde_json::from_value(profiles.data).unwrap();
        assert_eq!(view.total, view.profiles.len());

        let status = router.dispatch(&ServiceRequest::new(STATUS, Value::Null));
        assert!(status.ok, "{status:?}");
        let payload: StatusPayload = serde_json::from_value(status.data).unwrap();
        assert!(!payload.dns_monitor_enabled);
        assert_eq!(payload.dns_bypass_count, 0);
        assert!(payload.process_events_lost == 0 || payload.process_events_seen > 0);

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn guard_commands_require_owner_and_map_errors_without_panic() {
        let (host, router, shared, base) = setup();
        let elevated = ClientPermissions::elevated_admin();
        let owner_unelevated = ClientPermissions::owner_unelevated();

        let block = ServiceRequest::new(
            GUARD_NEW_PROGRAM_BLOCK,
            json!({"value": r"C:\nonexistent\App.exe"}),
        );
        let denied = router.dispatch(&block);
        assert!(!denied.ok);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::Forbidden.as_str())
        );

        // elevated admin 拥有 owner 权限；非法/不存在路径返回 InvalidRequest
        let bad_path = router.dispatch_with_permissions(&block, elevated);
        assert!(!bad_path.ok, "{bad_path:?}");
        assert_eq!(
            bad_path.error_code.as_deref(),
            Some(ErrorCode::InvalidRequest.as_str())
        );

        // 无活动会话时 release 返回 NotFound
        let release = ServiceRequest::new(GUARD_NEW_PROGRAM_RELEASE, json!({"value": ""}));
        let no_session = router.dispatch_with_permissions(&release, elevated);
        assert!(!no_session.ok, "{no_session:?}");
        assert_eq!(
            no_session.error_code.as_deref(),
            Some(ErrorCode::NotFound.as_str())
        );

        // 非管理员但具备 owner 身份（owner 免提权路径）：WFP 失败应映射为错误而非 panic
        let (dir, exe) = temp_exe("guard");
        let real = ServiceRequest::new(GUARD_NEW_PROGRAM_BLOCK, json!({"value": exe}));
        let resp = router.dispatch_with_permissions(&real, owner_unelevated);
        if resp.ok {
            let result: contracts::GuardResult = serde_json::from_value(resp.data).unwrap();
            assert_eq!(result.affected, 1);
            let release_req = ServiceRequest::new(GUARD_NEW_PROGRAM_RELEASE, json!({"value": exe}));
            let released = router.dispatch_with_permissions(&release_req, elevated);
            assert!(released.ok, "{released:?}");
            shared.new_program_guard.stop();
        } else {
            assert!(
                matches!(
                    resp.error_code.as_deref(),
                    Some("forbidden") | Some("internal") | Some("invalid_request")
                ),
                "unexpected error: {resp:?}"
            );
            assert!(resp.message.as_deref().is_some_and(|m| !m.is_empty()));
        }

        host.stop_all();
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn antiscan_commands_query_configure_release_clear_and_permissions() {
        let (host, router, shared, base) = setup();
        let elevated = ClientPermissions::elevated_admin();

        let resp = router.dispatch(&ServiceRequest::new(QUERY_ANTISCAN, Value::Null));
        assert!(resp.ok, "{resp:?}");
        let view: contracts::AntiScanView = serde_json::from_value(resp.data).unwrap();
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);

        let configure = ServiceRequest::new(
            CONFIGURE_ANTISCAN,
            json!({
                "enabled": false,
                "sensitivity": "conservative",
                "autoBlock": true,
                "blockTtlMinutes": 30,
                "allowList": [" 192.0.2.1 ", "192.0.2.1", ""]
            }),
        );
        let denied = router.dispatch(&configure);
        assert!(!denied.ok);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&configure, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::AntiScanView = serde_json::from_value(allowed.data).unwrap();
        assert_eq!(view.settings.sensitivity, "conservative");
        assert_eq!(view.settings.block_ttl_minutes, 30);
        assert_eq!(view.settings.allow_list, vec!["192.0.2.1"]);

        let now = corelib::clock::now_unix_ms();
        shared.antiscan.observe_alert_for_test(
            antiscan::Alert {
                source_ip: "203.0.113.8".to_string(),
                severity: "high".to_string(),
                unique_ports: 60,
                unique_local_ips: 1,
                protocol: "tcp".to_string(),
                probe_count: 60,
                summary: "端口扫描".to_string(),
            },
            now,
        );
        let resp = router.dispatch(&ServiceRequest::new(QUERY_ANTISCAN, Value::Null));
        let view: contracts::AntiScanView = serde_json::from_value(resp.data).unwrap();
        assert_eq!(view.events.len(), 1);
        assert_eq!(view.blocks.len(), 1);

        let release = ServiceRequest::new(RELEASE_ANTISCAN_BLOCK, json!({"value": "203.0.113.8"}));
        let denied = router.dispatch(&release);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&release, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::AntiScanView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.blocks.is_empty());
        assert_eq!(view.events.len(), 1);

        let clear = ServiceRequest::new(CLEAR_ANTISCAN, Value::Null);
        let denied = router.dispatch(&clear);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&clear, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::AntiScanView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.events.is_empty());
        assert!(view.blocks.is_empty());

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn lan_commands_query_configure_trust_block_and_security_views() {
        let (host, router, _shared, base) = setup();
        let elevated = ClientPermissions::elevated_admin();

        let resp = router.dispatch(&ServiceRequest::new(QUERY_LAN, Value::Null));
        assert!(resp.ok, "{resp:?}");
        let view: contracts::LanView = serde_json::from_value(resp.data).unwrap();
        assert!(!view.status.enabled);

        let scan = router.dispatch(&ServiceRequest::new(SCAN_LAN, Value::Null));
        assert!(scan.ok, "{scan:?}");
        let stop_scan = router.dispatch(&ServiceRequest::new(STOP_LAN_SCAN, Value::Null));
        assert!(stop_scan.ok, "{stop_scan:?}");

        let configure = ServiceRequest::new(
            CONFIGURE_LAN,
            json!({"enabled": false, "autoBlockDhcp": true, "retentionDays": 3}),
        );
        let denied = router.dispatch(&configure);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&configure, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::LanView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.settings.auto_block_dhcp);
        assert_eq!(view.settings.retention_days, 3);

        let trust = ServiceRequest::new(TRUST_LAN, json!({"value": " 192.168.1.5 "}));
        let denied = router.dispatch(&trust);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&trust, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::LanView = serde_json::from_value(allowed.data).unwrap();
        assert_eq!(view.trusted, vec!["192.168.1.5"]);

        let untrust = ServiceRequest::new(UNTRUST_LAN, json!({"value": "192.168.1.5"}));
        let allowed = router.dispatch_with_permissions(&untrust, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::LanView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.trusted.is_empty());

        let block = ServiceRequest::new(
            BLOCK_LAN_DHCP,
            json!({"sourceIp": "192.168.1.9", "minutes": 5}),
        );
        let denied = router.dispatch(&block);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&block, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::LanView = serde_json::from_value(allowed.data).unwrap();
        assert_eq!(view.status.blocked_count, 1);

        let bad_block = ServiceRequest::new(BLOCK_LAN_DHCP, json!({"sourceIp": "bad-ip"}));
        let bad = router.dispatch_with_permissions(&bad_block, elevated);
        assert!(!bad.ok);
        assert_eq!(
            bad.error_code.as_deref(),
            Some(ErrorCode::InvalidRequest.as_str())
        );

        let reset = ServiceRequest::new(RESET_LAN_BASELINE, Value::Null);
        let denied = router.dispatch(&reset);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&reset, elevated);
        assert!(allowed.ok, "{allowed:?}");

        let clear = ServiceRequest::new(CLEAR_LAN, Value::Null);
        let allowed = router.dispatch_with_permissions(&clear, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::LanView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.events.is_empty());

        // dns-security
        let resp = router.dispatch(&ServiceRequest::new(QUERY_DNS_SECURITY, Value::Null));
        assert!(resp.ok, "{resp:?}");
        let _view: contracts::SecurityView = serde_json::from_value(resp.data).unwrap();
        let clear_dns = ServiceRequest::new(CLEAR_DNS_SECURITY, Value::Null);
        let denied = router.dispatch(&clear_dns);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&clear_dns, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let _result: contracts::ClearResult = serde_json::from_value(allowed.data).unwrap();

        // ipv6-security
        let resp = router.dispatch(&ServiceRequest::new(QUERY_IPV6_SECURITY, Value::Null));
        assert!(resp.ok, "{resp:?}");
        let _view: contracts::SecurityView = serde_json::from_value(resp.data).unwrap();
        let trust6 = ServiceRequest::new(TRUST_IPV6, json!({"value": "2001:db8::1"}));
        let denied = router.dispatch(&trust6);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&trust6, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::SecurityView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.trusted.contains(&"2001:db8::1".to_string()));

        let block6 = ServiceRequest::new(BLOCK_IPV6, json!({"sourceIp": "2001:db8::2"}));
        let allowed = router.dispatch_with_permissions(&block6, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::SecurityView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.blocks.iter().any(|b| b.category == "ipv6"));

        let clear6 = ServiceRequest::new(CLEAR_IPV6_SECURITY, Value::Null);
        let allowed = router.dispatch_with_permissions(&clear6, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::SecurityView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.blocks.is_empty());

        let reset6 = ServiceRequest::new(RESET_IPV6_BASELINE, Value::Null);
        let allowed = router.dispatch_with_permissions(&reset6, elevated);
        assert!(allowed.ok, "{allowed:?}");

        // name-resolution
        let resp = router.dispatch(&ServiceRequest::new(QUERY_NAME_RESOLUTION, Value::Null));
        assert!(resp.ok, "{resp:?}");
        let _view: contracts::SecurityView = serde_json::from_value(resp.data).unwrap();
        let clear_name = ServiceRequest::new(CLEAR_NAME_RESOLUTION, Value::Null);
        let denied = router.dispatch(&clear_name);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&clear_name, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let _result: contracts::ClearResult = serde_json::from_value(allowed.data).unwrap();

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn process_auth_check_and_first_request_commands_flow_and_permissions() {
        let (host, router, shared, backend, base) = setup_with_backend();
        let elevated = ClientPermissions::elevated_admin();
        let owner = ClientPermissions::owner_unelevated();

        // process.paths（只读）
        let resp = router.dispatch(&ServiceRequest::new(
            QUERY_PROCESS_PATHS,
            json!({"pids": [std::process::id()]}),
        ));
        assert!(resp.ok, "{resp:?}");
        assert!(resp.data["paths"]
            .as_object()
            .unwrap()
            .contains_key(&std::process::id().to_string()));
        let empty = router.dispatch(&ServiceRequest::new(QUERY_PROCESS_PATHS, Value::Null));
        assert!(empty.ok);

        // auth.check 未保护模式
        let check = router.dispatch(&ServiceRequest::new(AUTH_CHECK, Value::Null));
        assert!(check.ok, "{check:?}");
        let check_payload: AuthCheckResponse = serde_json::from_value(check.data).unwrap();
        assert!(check_payload.authenticated);
        assert!(!check_payload.protected_mode);
        assert!(!check_payload.owner);
        assert!(!check_payload.elevated);

        // first-request query 默认启用但不活动
        let query = router.dispatch(&ServiceRequest::new(
            QUERY_FIRST_REQUEST_PROMPTS,
            Value::Null,
        ));
        assert!(query.ok, "{query:?}");
        let view: contracts::FirstRequestPromptView = serde_json::from_value(query.data).unwrap();
        assert!(view.enabled);
        assert!(!view.active);

        // configure 是 Write：交互用户 NotElevated，提权可调用
        let configure = ServiceRequest::new(
            CONFIGURE_FIRST_REQUEST_PROMPTS,
            json!({"enabled": true, "allowLan": true, "resetBaseline": false}),
        );
        let denied = router.dispatch(&configure);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&configure, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let configured: contracts::FirstRequestPromptView =
            serde_json::from_value(allowed.data).unwrap();
        assert!(configured.allow_lan);

        // 注入待处理提示
        let (dir, exe) = temp_exe("firstreq");
        shared.first_request.ingest_block_event_for_test(
            wfp::BlockEvent {
                time_unix_ms: 123456,
                process_path: exe.clone(),
                remote_address: "203.0.113.44".to_string(),
                remote_port: 443,
                protocol: 6,
                filter_id: 1,
                layer_id: 0,
            },
            123456,
        );
        let query = router.dispatch(&ServiceRequest::new(
            QUERY_FIRST_REQUEST_PROMPTS,
            Value::Null,
        ));
        let view: contracts::FirstRequestPromptView = serde_json::from_value(query.data).unwrap();
        assert_eq!(view.pending.len(), 1);
        let prompt_id = view.pending[0].id.clone();

        // decide 是 Alert：交互用户拒绝；owner 免提权允许
        let decide = ServiceRequest::new(
            DECIDE_FIRST_REQUEST_PROMPT,
            json!({"promptId": prompt_id, "action": "allow"}),
        );
        let denied = router.dispatch(&decide);
        assert!(!denied.ok);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::Forbidden.as_str())
        );
        let allowed = router.dispatch_with_permissions(&decide, owner);
        assert!(allowed.ok, "{allowed:?}");
        let view: contracts::FirstRequestPromptView = serde_json::from_value(allowed.data).unwrap();
        assert!(view.pending.is_empty());
        assert_eq!(view.history.last().unwrap().status, "allowed");
        assert!(view.history.last().unwrap().decision_target.is_none());
        assert!(backend
            .state()
            .applied
            .iter()
            .any(|name| name.contains("Allow")));
        assert!(!backend
            .state()
            .applied
            .iter()
            .any(|name| name.contains("Block")));

        // 未知提示 → not_found
        let missing = router.dispatch_with_permissions(
            &ServiceRequest::new(
                DECIDE_FIRST_REQUEST_PROMPT,
                json!({"promptId": "fr-999", "action": "allow"}),
            ),
            owner,
        );
        assert!(!missing.ok);
        assert_eq!(
            missing.error_code.as_deref(),
            Some(ErrorCode::NotFound.as_str())
        );

        let _ = std::fs::remove_dir_all(dir);
        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn ids_network_and_incident_commands_flow_and_permissions() {
        let (host, router, shared, _backend, base) = setup_with_backend();
        let elevated = ClientPermissions::elevated_admin();
        let owner = ClientPermissions::owner_unelevated();

        // ids 默认关闭
        let ids_query = router.dispatch(&ServiceRequest::new(QUERY_IDS_ALERTS, Value::Null));
        assert!(ids_query.ok, "{ids_query:?}");
        let ids: contracts::IdsView = serde_json::from_value(ids_query.data).unwrap();
        assert!(!ids.settings.enabled);
        let configure_ids = ServiceRequest::new(
            CONFIGURE_IDS,
            json!({"idsSettings": {"enabled": true, "sensitivity": "standard", "retentionDays": 7}}),
        );
        assert_eq!(
            router.dispatch(&configure_ids).error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&configure_ids, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let ids: contracts::IdsView = serde_json::from_value(allowed.data).unwrap();
        assert!(ids.settings.enabled);
        // 缺少 idsSettings
        let bad_configure = router
            .dispatch_with_permissions(&ServiceRequest::new(CONFIGURE_IDS, json!({})), elevated);
        assert_eq!(
            bad_configure.error_code.as_deref(),
            Some(ErrorCode::InvalidRequest.as_str())
        );
        // alert.ids.clear：交互用户拒绝，owner 允许
        let clear_alert = ServiceRequest::new(ALERT_IDS_CLEAR, Value::Null);
        assert_eq!(
            router.dispatch(&clear_alert).error_code.as_deref(),
            Some(ErrorCode::Forbidden.as_str())
        );
        assert!(router.dispatch_with_permissions(&clear_alert, owner).ok);
        // ack 单条不存在 → not_found
        let ack_missing = router.dispatch_with_permissions(
            &ServiceRequest::new(ACK_IDS_ALERT, json!({"idsAlertId": "ids-404"})),
            elevated,
        );
        assert_eq!(
            ack_missing.error_code.as_deref(),
            Some(ErrorCode::NotFound.as_str())
        );

        // network 默认关闭、配置权限与持久化、告警注入与封禁/释放
        let net_query = router.dispatch(&ServiceRequest::new(QUERY_NETWORK_DETECTION, Value::Null));
        assert!(net_query.ok, "{net_query:?}");
        let net: contracts::NetworkDetectionView = serde_json::from_value(net_query.data).unwrap();
        assert!(!net.settings.enabled);
        let configure_net = ServiceRequest::new(
            CONFIGURE_NETWORK_DETECTION,
            json!({"networkDetectionSettings": {"enabled": true, "ruleProfile": "standard", "retentionDays": 3}}),
        );
        assert_eq!(
            router.dispatch(&configure_net).error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&configure_net, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let net: contracts::NetworkDetectionView = serde_json::from_value(allowed.data).unwrap();
        assert!(net.settings.enabled);
        assert_eq!(net.settings.rule_profile, "standard");
        assert_eq!(net.settings.retention_days, 3);
        assert!(!net.status.running, "未安装 Suricata 时不应运行");
        assert!(net.status.last_error.is_some());

        let line = r#"{"event_type":"alert","src_ip":"192.0.2.10","src_port":50000,"dest_ip":"203.0.113.66","dest_port":443,"proto":"TCP","timestamp":"2026-12-17T00:00:00Z","flow_id":7,"alert":{"signature_id":9001,"signature":"ET MALWARE Test C2","category":"Malware","severity":1}}"#;
        let alert = shared
            .network
            .ingest_eve_line_for_test(line, corelib::clock::now_unix_ms())
            .unwrap()
            .expect("alert");
        let block = router.dispatch_with_permissions(
            &ServiceRequest::new(
                BLOCK_NETWORK_ALERT,
                json!({"networkAlertId": alert.id, "networkBlockMinutes": 15}),
            ),
            elevated,
        );
        assert!(block.ok, "{block:?}");
        let net: contracts::NetworkDetectionView = serde_json::from_value(block.data).unwrap();
        assert_eq!(net.blocks.len(), 1);
        assert_eq!(net.alerts[0].block_state, "blocked");
        let block_id = net.blocks[0].id.clone();
        let release = router.dispatch_with_permissions(
            &ServiceRequest::new(RELEASE_NETWORK_BLOCK, json!({"networkBlockId": block_id})),
            elevated,
        );
        assert!(release.ok, "{release:?}");
        let net: contracts::NetworkDetectionView = serde_json::from_value(release.data).unwrap();
        assert!(net.blocks.is_empty());
        assert_eq!(net.alerts[0].block_state, "none");
        let clear_net = ServiceRequest::new(ALERT_NETWORK_CLEAR, Value::Null);
        assert_eq!(
            router.dispatch(&clear_net).error_code.as_deref(),
            Some(ErrorCode::Forbidden.as_str())
        );
        let cleared = router.dispatch_with_permissions(&clear_net, owner);
        assert!(cleared.ok, "{cleared:?}");
        let net: contracts::NetworkDetectionView = serde_json::from_value(cleared.data).unwrap();
        assert!(net.alerts.is_empty());

        // incidents 查询/配置/裁决
        let inc_query = router.dispatch(&ServiceRequest::new(QUERY_INCIDENTS, Value::Null));
        assert!(inc_query.ok, "{inc_query:?}");
        let inc: contracts::IncidentsView = serde_json::from_value(inc_query.data).unwrap();
        assert!(inc.settings.script_delivery_enabled);
        assert!(inc.incidents.is_empty());
        let detail = router.dispatch(&ServiceRequest::new(
            QUERY_INCIDENT,
            json!({"incidentId": 42}),
        ));
        assert!(detail.ok, "{detail:?}");
        let detail: contracts::IncidentDetailView = serde_json::from_value(detail.data).unwrap();
        assert!(detail.incident.is_none());
        let configure_inc = ServiceRequest::new(
            CONFIGURE_INCIDENTS,
            json!({"incidentSettings": {"scriptDeliveryEnabled": false, "lolbinC2Enabled": true, "blockEvasionEnabled": false}}),
        );
        assert_eq!(
            router.dispatch(&configure_inc).error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );
        let allowed = router.dispatch_with_permissions(&configure_inc, elevated);
        assert!(allowed.ok, "{allowed:?}");
        let inc: contracts::IncidentsView = serde_json::from_value(allowed.data).unwrap();
        assert!(!inc.settings.script_delivery_enabled);
        assert!(!inc.settings.block_evasion_enabled);
        let verdict_missing = router.dispatch_with_permissions(
            &ServiceRequest::new(
                INCIDENT_VERDICT,
                json!({"incidentId": 999, "incidentVerdict": "allowed"}),
            ),
            elevated,
        );
        assert_eq!(
            verdict_missing.error_code.as_deref(),
            Some(ErrorCode::NotFound.as_str())
        );
        let verdict_bad = router.dispatch_with_permissions(
            &ServiceRequest::new(
                INCIDENT_VERDICT,
                json!({"incidentId": 1, "incidentVerdict": "bogus"}),
            ),
            elevated,
        );
        assert_eq!(
            verdict_bad.error_code.as_deref(),
            Some(ErrorCode::InvalidRequest.as_str())
        );

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }
}
