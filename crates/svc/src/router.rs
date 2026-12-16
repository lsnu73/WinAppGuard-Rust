use crate::module::ServiceShared;
use crate::rules::{parse_action, parse_expiry, parse_scope, RuleManager};
use contracts::commands::{
    AUDIT_CLEAR, AUDIT_CONFIGURE, AUTH_CHALLENGE, BLOCK_IPV6, BLOCK_LAN_DHCP, CLEAR_ANTISCAN,
    CLEAR_CONFIG_INTEGRITY, CLEAR_DNS, CLEAR_DNS_SECURITY, CLEAR_IPV6_SECURITY, CLEAR_LAN,
    CLEAR_NAME_RESOLUTION, CLEAR_TRAFFIC, CONFIGURE_ANTISCAN, CONFIGURE_LAN, CONFIGURE_TRAFFIC,
    GUARD_NEW_PROGRAM_BLOCK, GUARD_NEW_PROGRAM_RELEASE, PING, QUERY_ANTISCAN, QUERY_AUDIT,
    QUERY_CONFIG_INTEGRITY, QUERY_DNS, QUERY_DNS_SECURITY, QUERY_IPV6_SECURITY, QUERY_LAN,
    QUERY_NAME_RESOLUTION, QUERY_TRAFFIC, REBASELINE_CONFIG_INTEGRITY, RELEASE_ANTISCAN_BLOCK,
    RESET_IPV6_BASELINE, RESET_LAN_BASELINE, RULES_ADD_FOLDER, RULES_ADD_IP, RULES_ADD_PROGRAM,
    RULES_CLEAR_ALL, RULES_CLEAR_BLOCKLIST, RULES_CLEAR_WHITELIST, RULES_DELETE,
    RULES_DELETE_FOR_GROUP, RULES_DELETE_FOR_PROGRAM, RULES_EXPORT, RULES_IMPORT, RULES_LIST,
    RULES_PURGE_EXPIRED, RULES_SET_GROUP, SCAN_LAN, STATUS, STOP_LAN_SCAN, STRICT_DISABLE,
    STRICT_ENABLE, STRICT_LOCKDOWN, STRICT_REFRESH, TRUST_IPV6, TRUST_LAN, UNTRUST_LAN,
};
use contracts::policy::{AccessLevel, ClientPermissions, CommandPolicyTable, RegisteredCommand};
use contracts::protocol::{ModuleStatus, ServiceRequest, ServiceResponse, StatusPayload};
use contracts::{
    commands::DECLARED_COMMANDS, AntiScanConfigureRequest, AuditConfigureRequest,
    AuditQueryRequest, DnsQueryRequest, ErrorCode, LanBlockRequest, LanConfigureRequest,
    RuleAddRequest, RuleDeleteForGroupRequest, RuleDeleteForProgramRequest, RuleDeleteRequest,
    RuleExportRequest, RuleFolderRequest, RuleImportRequest, RuleSetGroupRequest,
    StrictCommandRequest, TrafficConfigRequest, ValueRequest, PROTOCOL_VERSION, SERVICE_NAME,
    SERVICE_VERSION,
};
use rules::RuleError;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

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
                };
                serde_json::to_value(payload).map_err(|e| {
                    HandlerError::new(ErrorCode::Internal, format!("序列化状态失败: {e}"))
                })
            }),
        )?;

        router.register(
            AUTH_CHALLENGE,
            "control-plane",
            Arc::new(|_req| {
                Err(HandlerError::new(
                    ErrorCode::Unauthorized,
                    "受保护模式握手尚未启用，auth.challenge 仅保留命令位。",
                ))
            }),
        )?;

        router.register_rule_handlers()?;
        router.register_record_handlers()?;
        router.register_guard_handlers()?;
        router.register_antiscan_handlers()?;
        router.register_lan_handlers()?;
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
                add_program_manager
                    .add_program(
                        &params.value,
                        action,
                        expiry,
                        scope,
                        params.group.as_deref().unwrap_or(""),
                    )
                    .map_err(map_rule_error)
                    .and_then(to_value)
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
        assert_eq!(view.series.bytes_in.len(), 300);
        assert_eq!(view.series.bytes_out.len(), 300);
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
}
