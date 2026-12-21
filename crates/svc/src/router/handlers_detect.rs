use super::*;
use contracts::commands::{IMPORT_IDS_IOC, IMPORT_NETWORK_RULES, SET_NETWORK_SURICATA};

impl CommandRouter {
pub(super) fn register_ids_handlers(&mut self) -> Result<(), String> {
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

        let import_ioc = self.shared.ids.clone();
        self.register(
            IMPORT_IDS_IOC,
            "ids",
            Arc::new(move |req| {
                let params: IdsCommandRequest = parse_params(req)?;
                let source = params
                    .source_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        HandlerError::new(ErrorCode::InvalidRequest, "缺少 sourcePath 参数。")
                    })?;
                import_ioc
                    .import_ioc(source)
                    .map_err(map_text_error)
                    .and_then(to_value)
            }),
        )?;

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

    pub(super) fn register_network_handlers(&mut self) -> Result<(), String> {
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

        let import_rules = self.shared.network.clone();
        self.register(
            IMPORT_NETWORK_RULES,
            "network",
            Arc::new(move |req| {
                let params: NetworkRequest = parse_params(req)?;
                let source = params
                    .source_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        HandlerError::new(ErrorCode::InvalidRequest, "缺少 sourcePath 参数。")
                    })?;
                import_rules
                    .import_rules(source)
                    .map_err(map_text_error)
                    .and_then(to_value)
            }),
        )?;

        let set_suricata = self.shared.network.clone();
        self.register(
            SET_NETWORK_SURICATA,
            "network",
            Arc::new(move |req| {
                let params: NetworkRequest = parse_params(req)?;
                let source = params
                    .source_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        HandlerError::new(ErrorCode::InvalidRequest, "缺少 sourcePath 参数。")
                    })?;
                set_suricata
                    .set_suricata_exe(source)
                    .map_err(map_text_error)
                    .and_then(to_value)
            }),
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

    pub(super) fn register_incident_handlers(&mut self) -> Result<(), String> {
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

    pub(super) fn register_cleanup_handlers(&mut self) -> Result<(), String> {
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

                let (_, ids_started) = shared.ids.module_status();
                shared.ids.stop();
                shared.network.stop();
                cleanup_service_files(shared.paths.service_data_dir(), &mut notes);
                if ids_started {
                    if let Err(err) = shared.ids.start() {
                        notes.push(format!("IDS 恢复启动失败: {err}"));
                    }
                }
                Ok(json!({ "notes": notes }))
            }),
        )?;
        Ok(())
    }
}
