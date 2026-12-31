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
    RULES_DELETE_FOR_GROUP, RULES_DELETE_FOR_PROGRAM, RULES_DELETE_INVALID,
    RULES_DELETE_INVALID_PROGRAM, RULES_EXPORT, RULES_IMPORT, RULES_LIST,
    RULES_PURGE_EXPIRED, RULES_SAVE_POLICY, RULES_SET_ENABLED, RULES_SET_GROUP, SCAN_LAN,
    SET_FEATURE_ENABLED, STATUS, STOP_LAN_SCAN, STRICT_DISABLE,
    STRICT_ENABLE, STRICT_LOCKDOWN, STRICT_REFRESH, SUPPRESS_IDS_ALERT, TRUST_IPV6, TRUST_LAN,
    UNTRUST_LAN,
};
use contracts::policy::{AccessLevel, ClientPermissions, CommandPolicyTable, RegisteredCommand};
use contracts::protocol::{ModuleStatus, ServiceRequest, ServiceResponse, StatusPayload};
use contracts::{
    commands::DECLARED_COMMANDS, AntiScanConfigureRequest, AuditConfigureRequest,
    AuditQueryRequest, AuthChallengeResponse, AuthCheckResponse, DnsMonitorConfigureRequest,
    DnsQueryRequest, ErrorCode, FeatureSwitchRequest, FirstRequestPromptConfigureRequest,
    FirstRequestPromptDecisionRequest, IdsCommandRequest, IncidentCommandRequest,
    IncidentQueryRequest, IncidentsQuery, LanBlockRequest, LanConfigureRequest, NetworkRequest,
    RuleAddRequest, RuleDeleteForGroupRequest, RuleDeleteForProgramRequest, RuleDeleteRequest,
    RuleDeleteInvalidProgramRequest, RuleExportRequest, RuleFolderRequest, RuleImportRequest,
    RulePolicyRequest,
    RuleSetEnabledRequest, RuleSetGroupRequest,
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

fn operation_label(command: &str) -> &'static str {
    match command {
        RULES_ADD_PROGRAM => "添加程序或目标规则",
        RULES_ADD_IP => "添加 IP 阻止规则",
        RULES_ADD_FOLDER => "添加文件夹规则",
        RULES_DELETE => "删除规则",
        RULES_DELETE_FOR_PROGRAM => "按程序删除规则",
        RULES_DELETE_FOR_GROUP => "按分组删除规则",
        RULES_CLEAR_BLOCKLIST => "清空阻止规则",
        RULES_CLEAR_WHITELIST => "清空允许规则",
        RULES_CLEAR_ALL => "清空全部规则",
        RULES_DELETE_INVALID => "删除无效进程规则",
        RULES_DELETE_INVALID_PROGRAM => "删除无效进程路径",
        RULES_SET_GROUP => "修改规则分组",
        RULES_IMPORT => "导入规则",
        RULES_PURGE_EXPIRED => "清理过期规则",
        RULES_SAVE_POLICY => "保存策略规则",
        RULES_SET_ENABLED => "启用或停用规则",
        STRICT_ENABLE => "启用严格模式",
        STRICT_DISABLE => "关闭严格模式",
        STRICT_REFRESH => "刷新严格模式白名单",
        STRICT_LOCKDOWN => "开启临时锁网",
        AUDIT_CONFIGURE => "修改审计/DNS 设置",
        AUDIT_CLEAR => "清空审计记录",
        CLEAR_DNS => "清空 DNS 记录",
        CLEAR_CONFIG_INTEGRITY => "清空配置完整性事件",
        REBASELINE_CONFIG_INTEGRITY => "重新生成配置初始快照",
        CLEAR_TRAFFIC => "清空流量统计",
        CONFIGURE_TRAFFIC => "修改流量统计设置",
        GUARD_NEW_PROGRAM_BLOCK => "临时阻止新程序",
        GUARD_NEW_PROGRAM_RELEASE => "释放新程序阻止",
        CONFIGURE_ANTISCAN => "修改反扫描设置",
        RELEASE_ANTISCAN_BLOCK => "释放反扫描封禁",
        CLEAR_ANTISCAN => "清空反扫描记录",
        CONFIGURE_LAN => "修改局域网安全设置",
        CLEAR_LAN => "清空局域网安全记录",
        TRUST_LAN => "信任局域网设备",
        UNTRUST_LAN => "取消信任局域网设备",
        BLOCK_LAN_DHCP => "阻止局域网 DHCP 设备",
        RESET_LAN_BASELINE => "重置局域网已知设备",
        CLEAR_DNS_SECURITY => "清空 DNS 安全记录",
        CLEAR_IPV6_SECURITY => "清空 IPv6 安全记录",
        TRUST_IPV6 => "信任 IPv6 设备",
        RESET_IPV6_BASELINE => "重置 IPv6 已学习记录",
        BLOCK_IPV6 => "阻止 IPv6 设备",
        CLEAR_NAME_RESOLUTION => "清空名称解析记录",
        CONFIGURE_IDS => "修改 IDS 设置",
        ACK_IDS_ALERT | ALERT_IDS_ACK => "确认 IDS 告警",
        ALERT_IDS_ACK_ALL => "确认全部 IDS 告警",
        SUPPRESS_IDS_ALERT | ALERT_IDS_SUPPRESS => "抑制 IDS 告警",
        CLEAR_IDS | ALERT_IDS_CLEAR => "清空 IDS 告警",
        BLOCK_IDS_ALERT => "封禁 IDS 告警目标",
        CONFIGURE_NETWORK_DETECTION => "修改网络检测设置",
        ACK_NETWORK_ALERT | ALERT_NETWORK_ACK => "确认网络检测告警",
        ALERT_NETWORK_ACK_ALL => "确认全部网络检测告警",
        CLEAR_NETWORK_ALERTS | ALERT_NETWORK_CLEAR => "清空网络检测告警",
        BLOCK_NETWORK_ALERT => "封禁网络检测告警目标",
        RELEASE_NETWORK_BLOCK => "解除网络检测封禁",
        RELEASE_ALL_NETWORK_BLOCKS => "解除全部网络检测封禁",
        CONFIGURE_DNS_MONITOR => "修改 DNS 监控设置",
        CONFIGURE_INCIDENTS => "修改事件链设置",
        INCIDENT_VERDICT => "提交事件链裁决",
        CONFIGURE_FIRST_REQUEST_PROMPTS => "修改防火墙/局域网放行设置",
        DECIDE_FIRST_REQUEST_PROMPT => "处理首次联网申请",
        SET_FEATURE_ENABLED => "切换功能开关",
        CLEANUP_TEST_DATA => "清理测试数据",
        _ => "执行用户操作",
    }
}

fn summarize_operation_params(params: &Value) -> String {
    if params.is_null() {
        return String::new();
    }
    if params.as_object().is_some_and(|map| map.is_empty()) {
        return String::new();
    }
    let raw = params.to_string().replace(['\r', '\n'], " ");
    let mut chars = raw.chars();
    let mut preview: String = chars.by_ref().take(240).collect();
    if chars.next().is_some() {
        preview.push('…');
    }
    preview
}

fn describe_operation(command: &str, params: &Value) -> String {
    let summary = summarize_operation_params(params);
    if summary.is_empty() {
        format!("{}（{command}）", operation_label(command))
    } else {
        format!("{}（{command}）参数={summary}", operation_label(command))
    }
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

mod handlers_detect;
mod handlers_features;
mod handlers_lan;
mod handlers_rules;
#[cfg(test)]
mod tests;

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
        router.register_feature_handlers()?;
        router.register_cleanup_handlers()?;
        router.validate()?;
        Ok(router)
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

        let is_user_action = decl.policy != AccessLevel::Read;
        if !permissions.allows(decl.policy) {
            if is_user_action {
                self.shared.log.warn(
                    "WAG-OP-002",
                    format!(
                        "用户操作被拒绝: {}: 权限不足（需要 {:?}）",
                        describe_operation(&request.command, &request.params),
                        decl.policy
                    ),
                );
            }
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
            Ok(data) => {
                if is_user_action {
                    self.shared.log.info(
                        "WAG-OP-001",
                        format!(
                            "用户操作成功: {}",
                            describe_operation(&request.command, &request.params)
                        ),
                    );
                }
                ServiceResponse::ok(request.id, data)
            }
            Err(err) => {
                if is_user_action {
                    self.shared.log.warn(
                        "WAG-OP-002",
                        format!(
                            "用户操作失败: {}: {}",
                            describe_operation(&request.command, &request.params),
                            err.message
                        ),
                    );
                }
                ServiceResponse::error(request.id, err.code, err.message)
            }
        }
    }
}
