use super::*;

impl CommandRouter {
pub(super) fn register_lan_handlers(&mut self) -> Result<(), String> {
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

    pub(super) fn register_process_handlers(&mut self) -> Result<(), String> {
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

    pub(super) fn register_first_request_handlers(&mut self) -> Result<(), String> {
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
}
