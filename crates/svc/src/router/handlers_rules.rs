use super::*;

impl CommandRouter {
pub(super) fn register_rule_handlers(&mut self) -> Result<(), String> {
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

        let delete_invalid_manager = manager.clone();
        self.register(
            RULES_DELETE_INVALID,
            "rules",
            Arc::new(move |_req| {
                delete_invalid_manager
                    .delete_invalid_programs()
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let delete_invalid_program_manager = manager.clone();
        self.register(
            RULES_DELETE_INVALID_PROGRAM,
            "rules",
            Arc::new(move |req| {
                let params: RuleDeleteInvalidProgramRequest = parse_params(req)?;
                delete_invalid_program_manager
                    .delete_invalid_program(&params.rule_name, &params.path)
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

        let policy_manager = manager.clone();
        self.register(
            RULES_SAVE_POLICY,
            "rules",
            Arc::new(move |req| {
                let params: RulePolicyRequest = parse_params(req)?;
                policy_manager
                    .save_policy(&params)
                    .map_err(map_rule_error)
                    .and_then(to_value)
            }),
        )?;

        let enabled_manager = manager.clone();
        self.register(
            RULES_SET_ENABLED,
            "rules",
            Arc::new(move |req| {
                let params: RuleSetEnabledRequest = parse_params(req)?;
                enabled_manager
                    .set_enabled(&params.rule_name, params.enabled)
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

    pub(super) fn register_record_handlers(&mut self) -> Result<(), String> {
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

    pub(super) fn register_guard_handlers(&mut self) -> Result<(), String> {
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

    pub(super) fn register_antiscan_handlers(&mut self) -> Result<(), String> {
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

    pub(super) fn register_dns_monitor_handlers(&mut self) -> Result<(), String> {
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
}
