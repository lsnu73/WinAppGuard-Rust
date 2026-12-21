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
        assert!(!net.status.rules_ready);
        if net.status.suricata_path.is_none() || !net.status.rules_ready {
            assert!(
                net.status.last_error.is_none(),
                "缺少可执行文件或规则时由诊断字段提示，不记录界面 last_error: {:?}",
                net.status
            );
        }
        assert!(!net.status.rules_dir.is_empty());
        assert!(!net.status.suricata_candidates.is_empty());

        let line = r#"{"event_type":"alert","src_ip":"192.0.2.10","src_port":50000,"dest_ip":"203.0.113.66","dest_port":443,"proto":"TCP","timestamp":"2026-12-17T00:00:00Z","flow_id":7,"alert":{"signature_id":9001,"signature":"ET MALWARE Test C2","category":"Malware","severity":1}}"#.replace(
            "2026-12-17T00:00:00Z",
            &chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        );
        let alert = shared
            .network
            .ingest_eve_line_for_test(&line, corelib::clock::now_unix_ms())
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

    #[test]
    fn owner_unelevated_write_actions_are_allowed_and_logged() {
        let (host, router, shared, base) = setup();
        let configure = ServiceRequest::new(CONFIGURE_DNS_MONITOR, json!({"enabled": false}));

        let denied = router.dispatch(&configure);
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );

        let allowed =
            router.dispatch_with_permissions(&configure, ClientPermissions::owner_unelevated());
        assert!(allowed.ok, "{allowed:?}");

        host.stop_all();
        let content: String = std::fs::read_dir(shared.paths.service_logs_dir())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| std::fs::read_to_string(entry.path()).unwrap_or_default())
            .collect();
        assert!(content.contains("WAG-OP-002"), "{content}");
        assert!(content.contains("用户操作被拒绝"), "{content}");
        assert!(content.contains("WAG-OP-001"), "{content}");
        assert!(content.contains("修改 DNS 监控设置"), "{content}");
        assert!(content.contains("\"enabled\":false"), "{content}");
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn feature_switch_requires_write_and_toggles_service_settings() {
        let (host, router, shared, base) = setup();
        let elevated = ClientPermissions::elevated_admin();
        let request = |feature: &str, enabled: bool| {
            ServiceRequest::new(
                SET_FEATURE_ENABLED,
                json!({ "feature": feature, "enabled": enabled }),
            )
        };

        let denied = router.dispatch(&request("audit", false));
        assert_eq!(
            denied.error_code.as_deref(),
            Some(ErrorCode::NotElevated.as_str())
        );

        let turned_off = router.dispatch_with_permissions(&request("audit", false), elevated);
        assert!(turned_off.ok, "{turned_off:?}");
        let result: contracts::FeatureSwitchResult =
            serde_json::from_value(turned_off.data).unwrap();
        assert_eq!(result.feature, "audit");
        assert!(!result.enabled);
        assert!(!shared.settings.current().enabled);

        let dns_off = router.dispatch_with_permissions(&request("dns", false), elevated);
        assert!(dns_off.ok, "{dns_off:?}");
        assert!(!shared.settings.current().dns_enabled);

        let traffic_off = router.dispatch_with_permissions(&request("traffic", false), elevated);
        assert!(traffic_off.ok, "{traffic_off:?}");
        assert!(shared.traffic.query().status.paused);

        let incidents_off =
            router.dispatch_with_permissions(&request("incidents", false), elevated);
        assert!(incidents_off.ok, "{incidents_off:?}");
        assert!(
            !shared
                .incidents
                .query(&IncidentsQuery::default())
                .settings
                .enabled
        );

        let invalid = router.dispatch_with_permissions(&request("storage", false), elevated);
        assert_eq!(
            invalid.error_code.as_deref(),
            Some(ErrorCode::InvalidRequest.as_str())
        );

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }
