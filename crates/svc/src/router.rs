use crate::module::ServiceShared;
use contracts::commands::{AUTH_CHALLENGE, PING, STATUS};
use contracts::policy::{ClientPermissions, CommandPolicyTable, RegisteredCommand};
use contracts::protocol::{ModuleStatus, ServiceRequest, ServiceResponse, StatusPayload};
use contracts::{
    commands::DECLARED_COMMANDS, ErrorCode, PROTOCOL_VERSION, SERVICE_NAME, SERVICE_VERSION,
};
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
                let payload = StatusPayload {
                    service_name: SERVICE_NAME.to_string(),
                    service_version: SERVICE_VERSION.to_string(),
                    protocol_version: PROTOCOL_VERSION,
                    started_unix_ms: status_shared.started_unix_ms,
                    uptime_ms: status_shared.uptime_ms(),
                    pid: std::process::id(),
                    modules,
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
                    "受保护模式握手在 P0 尚未启用，auth.challenge 仅保留命令位。",
                ))
            }),
        )?;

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

    pub fn dispatch(&self, request: &ServiceRequest) -> ServiceResponse {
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

        // P0：未接入真实令牌与受保护模式签名，按交互用户能力判定（失败关闭）。
        let permissions = ClientPermissions::interactive_user();
        if !permissions.allows(decl.policy) {
            return ServiceResponse::error(
                request.id,
                ErrorCode::Forbidden,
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
    use contracts::commands::GUARD_NEW_PROGRAM_BLOCK;
    use contracts::ModuleState;
    use corelib::{AppPaths, FileLog};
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

    fn setup() -> (
        Arc<crate::module::ModuleHost>,
        Arc<CommandRouter>,
        Arc<ServiceShared>,
        std::path::PathBuf,
    ) {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let base = std::env::temp_dir().join(format!(
            "router-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let shared = ServiceShared::new(paths, log);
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
        (host, router, shared, base)
    }

    #[test]
    fn router_registers_all_declared_commands() {
        let (host, router, _shared, base) = setup();
        assert_eq!(router.command_count(), DECLARED_COMMANDS.len());
        let names: Vec<String> = router
            .registered_commands()
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(names, vec!["auth.challenge", "ping", "status"]);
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

        // P4 命令尚未注册：属于未知命令而不是内部错误
        let guard = ServiceRequest::new(GUARD_NEW_PROGRAM_BLOCK, Value::Null);
        let resp = router.dispatch(&guard);
        assert!(!resp.ok);
        assert_eq!(resp.error_code.as_deref(), Some("unknown_command"));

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
}
