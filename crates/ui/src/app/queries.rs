use super::*;

pub(crate) fn fetch_rules() -> Result<RulesView, String> {
    let request = ServiceRequest::new(RULES_LIST, Value::Null);
    let response = PipeClient::new()
        .request(&request, Duration::from_secs(2))
        .map_err(|err| err.to_string())?;
    if !response.ok {
        return Err(response
            .message
            .or(response.error_code)
            .unwrap_or_else(|| "规则查询失败".to_string()));
    }
    serde_json::from_value(response.data).map_err(|err| err.to_string())
}

pub(crate) fn fetch_query<T: DeserializeOwned>(command: &str, params: Value) -> Result<T, String> {
    let request = ServiceRequest::new(command, params);
    let response = PipeClient::new()
        .request(&request, Duration::from_secs(3))
        .map_err(|err| err.to_string())?;
    if !response.ok {
        return Err(response
            .message
            .or(response.error_code)
            .unwrap_or_else(|| "查询失败".to_string()));
    }
    serde_json::from_value(response.data).map_err(|err| err.to_string())
}

pub(crate) fn audit_query_params(kind: &str, search: &str, page: u32) -> Value {
    let mut params = serde_json::Map::new();
    let kind = kind.trim();
    if !kind.is_empty() {
        params.insert("kind".to_string(), Value::String(kind.to_string()));
    }
    let search = search.trim();
    if !search.is_empty() {
        params.insert("search".to_string(), Value::String(search.to_string()));
    }
    params.insert("page".to_string(), json!(page.max(1)));
    params.insert("size".to_string(), json!(AUDIT_PAGE_SIZE));
    Value::Object(params)
}

pub(crate) fn dns_query_params(search: &str, offset: u32) -> Value {
    let mut params = serde_json::Map::new();
    let search = search.trim();
    if !search.is_empty() {
        params.insert("search".to_string(), Value::String(search.to_string()));
    }
    params.insert("limit".to_string(), json!(DNS_PAGE_SIZE));
    params.insert("offset".to_string(), json!(offset));
    Value::Object(params)
}

pub(crate) fn missing_process_pids(connections: &[TcpConnection]) -> Vec<u32> {
    let mut seen = HashSet::new();
    connections
        .iter()
        .filter(|connection| {
            connection.pid != 0
                && connection.process.path.trim().is_empty()
                && seen.insert(connection.pid)
        })
        .map(|connection| connection.pid)
        .collect()
}

pub(crate) fn parse_process_paths_payload(data: &Value) -> HashMap<u32, String> {
    let mut paths = HashMap::new();
    let Some(map) = data.get("paths").and_then(Value::as_object) else {
        return paths;
    };
    for (pid_text, value) in map {
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        let Some(path) = value
            .as_str()
            .map(str::trim)
            .filter(|path| !path.is_empty())
        else {
            continue;
        };
        paths.insert(pid, path.to_string());
    }
    paths
}

pub(crate) fn apply_unknown_process_paths(
    connections: &mut [TcpConnection],
    paths: &HashMap<u32, String>,
) -> usize {
    let mut filled = 0usize;
    for connection in connections.iter_mut() {
        if !connection.process.path.trim().is_empty() {
            continue;
        }
        let Some(path) = paths
            .get(&connection.pid)
            .map(|path| path.trim())
            .filter(|path| !path.is_empty())
        else {
            continue;
        };
        connection.process.path = path.to_string();
        connection.process.process_name = Path::new(path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        filled += 1;
    }
    filled
}

fn fetch_service_process_paths(pids: &[u32]) -> Result<HashMap<u32, String>, String> {
    if pids.is_empty() {
        return Ok(HashMap::new());
    }
    let request = ServiceRequest::new(QUERY_PROCESS_PATHS, json!({ "pids": pids }));
    let response = PipeClient::new()
        .request(&request, Duration::from_millis(800))
        .map_err(|err| err.to_string())?;
    if !response.ok {
        return Err(response
            .message
            .or(response.error_code)
            .unwrap_or_else(|| "进程路径查询失败".to_string()));
    }
    Ok(parse_process_paths_payload(&response.data))
}

impl WagApp {
    pub(crate) fn spawn_status_request(&mut self) {
        let tx = self.status_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-status".to_string())
            .spawn(move || {
                let timeout = Duration::from_millis(800);
                let result = PipeClient::new()
                    .status(timeout)
                    .map_err(|err| err.to_string());
                let _ = tx.send(StatusMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::ServiceStatus);
            self.service = ServiceState::Offline("无法创建状态查询线程".to_string());
        }
    }

    pub(crate) fn spawn_rules_request(&mut self) {
        let tx = self.rules_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-rules".to_string())
            .spawn(move || {
                let result = fetch_rules();
                let _ = tx.send(RulesMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Rules);
            self.rules_error = Some("无法创建规则查询线程".to_string());
        }
    }

    pub(crate) fn spawn_connections_scan(&mut self) {
        let tx = self.conn_tx.clone();
        let mut cache = std::mem::take(&mut self.path_cache);
        let mut signatures = self.signature_cache.clone();
        let mut companies = self.company_cache.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-conn-scan".to_string())
            .spawn(move || {
                let started = Instant::now();
                let result = corelib::scan_tcp_connections_with_cache(&mut cache)
                    .map_err(|err| err.to_string())
                    .map(|mut connections| {
                        let missing = missing_process_pids(&connections);
                        if !missing.is_empty() {
                            if let Ok(paths) = fetch_service_process_paths(&missing) {
                                apply_unknown_process_paths(&mut connections, &paths);
                            }
                        }
                        connections
                    });
                if let Ok(connections) = &result {
                    for conn in connections {
                        let path = conn.process.path.as_str();
                        if path.is_empty() {
                            continue;
                        }
                        if !signatures.contains_key(path) {
                            signatures.insert(path.to_string(), verify_authenticode(path));
                        }
                        if !companies.contains_key(path) {
                            companies.insert(path.to_string(), corelib::file_company_name(path));
                        }
                    }
                }
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let _ = tx.send(ConnMsg {
                    result,
                    cache,
                    signatures,
                    companies,
                    elapsed_ms,
                });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Connections);
            self.connections_error = Some("无法创建连接扫描线程".to_string());
        }
    }

    pub(crate) fn spawn_audit_query(&mut self) {
        self.audit_requery_pending = false;
        let tx = self.audit_tx.clone();
        let params = audit_query_params(&self.audit_kind, &self.audit_search, self.audit_page);
        let spawned = std::thread::Builder::new()
            .name("ui-audit".to_string())
            .spawn(move || {
                let result = fetch_query::<AuditQueryResult>(QUERY_AUDIT, params);
                let _ = tx.send(AuditMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Audit);
            self.audit_view = None;
            self.audit_error = Some("无法创建审计查询线程".to_string());
        }
    }

    pub(crate) fn spawn_dns_query(&mut self) {
        self.dns_requery_pending = false;
        let tx = self.dns_tx.clone();
        let params = dns_query_params(&self.dns_search, self.dns_offset);
        let spawned = std::thread::Builder::new()
            .name("ui-dns".to_string())
            .spawn(move || {
                let result = fetch_query::<DnsQueryResult>(QUERY_DNS, params);
                let _ = tx.send(DnsMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Dns);
            self.dns_view = None;
            self.dns_error = Some("无法创建 DNS 查询线程".to_string());
        }
    }

    pub(crate) fn spawn_config_query(&mut self) {
        let tx = self.config_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-config".to_string())
            .spawn(move || {
                let result =
                    fetch_query::<ConfigIntegrityView>(QUERY_CONFIG_INTEGRITY, Value::Null);
                let _ = tx.send(ConfigMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::ConfigIntegrity);
            self.config_view = None;
            self.config_error = Some("无法创建配置完整性查询线程".to_string());
        }
    }

    pub(crate) fn spawn_traffic_query(&mut self) {
        let tx = self.traffic_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-traffic".to_string())
            .spawn(move || {
                let request = ServiceRequest::new(QUERY_TRAFFIC, Value::Null);
                let result = PipeClient::new()
                    .request(&request, Duration::from_secs(3))
                    .map_err(|err| err.to_string())
                    .and_then(|response| {
                        if !response.ok {
                            return Err(response
                                .message
                                .or(response.error_code)
                                .unwrap_or_else(|| "流量查询失败".to_string()));
                        }
                        serde_json::from_value::<TrafficView>(response.data)
                            .map_err(|err| err.to_string())
                    });
                let _ = tx.send(TrafficMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Traffic);
            self.traffic_view = None;
            self.traffic_error = Some("无法创建流量查询线程".to_string());
        }
    }

    pub(crate) fn spawn_antiscan_query(&mut self) {
        let tx = self.antiscan_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-antiscan".to_string())
            .spawn(move || {
                let result = fetch_query::<AntiScanView>(QUERY_ANTISCAN, Value::Null);
                let _ = tx.send(AntiScanMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::AntiScan);
            self.antiscan_view = None;
            self.antiscan_error = Some("无法创建反扫描查询线程".to_string());
        }
    }

    pub(crate) fn spawn_lan_tab_query(&mut self) {
        match self.lan_sub_tab {
            LanSubTab::Devices => self.spawn_lan_query(),
            LanSubTab::Ipv6 => self.spawn_ipv6_query(),
            LanSubTab::DnsSecurity => self.spawn_dns_security_query(),
            LanSubTab::NameResolution => self.spawn_name_resolution_query(),
        }
    }

    pub(crate) fn spawn_lan_query(&mut self) {
        let tx = self.lan_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-lan".to_string())
            .spawn(move || {
                let result = fetch_query::<LanView>(QUERY_LAN, Value::Null);
                let _ = tx.send(LanMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Lan);
            self.lan_view = None;
            self.lan_error = Some("无法创建局域网查询线程".to_string());
        }
    }

    pub(crate) fn spawn_ipv6_query(&mut self) {
        let tx = self.ipv6_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-ipv6".to_string())
            .spawn(move || {
                let result = fetch_query::<SecurityView>(QUERY_IPV6_SECURITY, Value::Null);
                let _ = tx.send(Ipv6SecurityMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Lan);
            self.ipv6_view = None;
            self.ipv6_error = Some("无法创建 IPv6 安全查询线程".to_string());
        }
    }

    pub(crate) fn spawn_dns_security_query(&mut self) {
        let tx = self.dns_sec_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-dns-sec".to_string())
            .spawn(move || {
                let result = fetch_query::<SecurityView>(QUERY_DNS_SECURITY, Value::Null);
                let _ = tx.send(DnsSecurityMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Lan);
            self.dns_security_view = None;
            self.dns_security_error = Some("无法创建 DNS 安全查询线程".to_string());
        }
    }

    pub(crate) fn spawn_name_resolution_query(&mut self) {
        let tx = self.name_res_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-name-res".to_string())
            .spawn(move || {
                let result = fetch_query::<SecurityView>(QUERY_NAME_RESOLUTION, Value::Null);
                let _ = tx.send(NameResolutionMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Lan);
            self.name_res_view = None;
            self.name_res_error = Some("无法创建名称解析查询线程".to_string());
        }
    }

    pub(crate) fn spawn_ids_query(&mut self) {
        let tx = self.ids_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-ids".to_string())
            .spawn(move || {
                let result = fetch_query::<IdsView>(QUERY_IDS_ALERTS, Value::Null);
                let _ = tx.send(IdsMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Ids);
            self.ids_error = Some("无法创建 IDS 查询线程".to_string());
        }
    }

    pub(crate) fn spawn_network_query(&mut self) {
        let tx = self.network_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-network".to_string())
            .spawn(move || {
                let result =
                    fetch_query::<NetworkDetectionView>(QUERY_NETWORK_DETECTION, Value::Null);
                let _ = tx.send(NetworkMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::NetworkDetection);
            self.network_error = Some("无法创建网络检测查询线程".to_string());
        }
    }

    pub(crate) fn spawn_incidents_query(&mut self) {
        let tx = self.incidents_tx.clone();
        let params = incidents_query_params(
            &self.incidents_status_filter,
            &self.incidents_story_filter,
            self.incidents_min_confidence_input,
        );
        let spawned = std::thread::Builder::new()
            .name("ui-incidents".to_string())
            .spawn(move || {
                let result = fetch_query::<IncidentsView>(QUERY_INCIDENTS, params);
                let _ = tx.send(IncidentsMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Incidents);
            self.incidents_error = Some("无法创建事件链查询线程".to_string());
        }
    }

    pub(crate) fn spawn_incident_detail_query(&mut self, incident_id: i64) {
        let tx = self.incident_detail_tx.clone();
        let params = serde_json::to_value(IncidentQueryRequest { incident_id })
            .unwrap_or_else(|_| json!({ "incidentId": incident_id }));
        let spawned = std::thread::Builder::new()
            .name("ui-incident-detail".to_string())
            .spawn(move || {
                let result = fetch_query::<IncidentDetailView>(QUERY_INCIDENT, params);
                let _ = tx.send(IncidentDetailMsg {
                    result,
                    verdict_label: None,
                });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.incident_detail_error = Some("无法创建事件链详情查询线程".to_string());
        }
    }

    pub(crate) fn spawn_incident_verdict(&mut self, incident_id: i64) {
        let tx = self.incident_detail_tx.clone();
        let label = format!(
            "{} {incident_id}",
            self.lang.pick("提交事件链裁决", "Submit incident verdict")
        );
        let reason = self.incident_verdict_reason_input.trim().to_string();
        let request = IncidentCommandRequest {
            incident_id,
            incident_verdict: Some(self.incident_verdict_input.clone()),
            incident_verdict_reason: if reason.is_empty() {
                None
            } else {
                Some(reason)
            },
            incident_settings: None,
        };
        let params =
            serde_json::to_value(request).unwrap_or_else(|_| json!({ "incidentId": incident_id }));
        let spawned = std::thread::Builder::new()
            .name("ui-incident-verdict".to_string())
            .spawn(move || {
                let result = elevation::send_command(INCIDENT_VERDICT, params).and_then(|resp| {
                    if resp.ok {
                        serde_json::from_value::<IncidentDetailView>(resp.data)
                            .map_err(|err| err.to_string())
                    } else {
                        Err(resp
                            .message
                            .or(resp.error_code)
                            .unwrap_or_else(|| "未知错误".to_string()))
                    }
                });
                let _ = tx.send(IncidentDetailMsg {
                    result,
                    verdict_label: Some(label),
                });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.push_toast(false, "无法创建裁决提交线程".to_string());
        }
    }

    pub(crate) fn spawn_profiles_query(&mut self) {
        let tx = self.profiles_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-profiles".to_string())
            .spawn(move || {
                let result =
                    fetch_query::<NetworkPermissionsView>(QUERY_NETWORK_PERMISSIONS, Value::Null);
                let _ = tx.send(ProfilesMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Profiles);
            self.profiles_error = Some("无法创建联网权限查询线程".to_string());
        }
    }

    pub(crate) fn spawn_dns_monitor_query(&mut self) {
        let tx = self.dns_monitor_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-dns-monitor".to_string())
            .spawn(move || {
                let result = fetch_query::<DnsMonitorView>(QUERY_DNS_MONITOR, Value::Null);
                let _ = tx.send(DnsMonitorMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::DnsMonitor);
            self.dns_monitor_error = Some("无法创建 DNS 监控查询线程".to_string());
        }
    }

    pub(crate) fn spawn_update_check(&mut self) {
        if self.update_checking
            || self.update_download_progress.is_some()
            || self.update_installing
        {
            return;
        }
        self.update_checking = true;
        self.update_check_error = None;
        self.notify_page_error("settings.update_check", None);
        self.update_up_to_date = None;
        self.update_release = None;
        self.update_download_error = None;
        self.notify_page_error("settings.update_download", None);
        self.update_downloaded = None;
        let tx = self.update_check_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-update-check".to_string())
            .spawn(move || {
                let result = crate::update::fetch_latest_release();
                let _ = tx.send(UpdateCheckMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.update_checking = false;
            let message = self
                .lang
                .pick(
                    "检查更新失败：无法创建更新检查线程",
                    "Update check failed: could not start thread",
                )
                .to_string();
            self.update_check_error = Some(message.clone());
            self.notify_page_error("settings.update_check", Some(message));
        }
    }

    pub(crate) fn spawn_update_download(&mut self) {
        if self.update_download_progress.is_some() || self.update_installing {
            return;
        }
        let Some(release) = self.update_release.clone() else {
            return;
        };
        let progress = UpdateDownloadProgress::new();
        let worker_progress = progress.clone();
        let local_dir = self.paths.local_data_dir().to_path_buf();
        let dest = crate::update::update_download_path(
            &local_dir,
            &release.asset_name,
            &release.version,
        );
        let tx = self.update_download_tx.clone();
        let version = release.version.clone();
        let url = release.download_url.clone();
        self.update_download_error = None;
        self.notify_page_error("settings.update_download", None);
        self.update_downloaded = None;
        self.update_download_progress = Some(progress);
        let spawned = std::thread::Builder::new()
            .name("ui-update-download".to_string())
            .spawn(move || {
                let outcome = crate::update::download_release_asset(
                    &url,
                    &dest,
                    &mut |received, total| {
                        worker_progress.update(received, total);
                        request_ui_repaint();
                    },
                );
                let result = outcome.map(|_| dest);
                let _ = tx.send(UpdateDownloadMsg { version, result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.update_download_progress = None;
            let message = self
                .lang
                .pick(
                    "下载更新失败：无法创建更新下载线程",
                    "Update download failed: could not start thread",
                )
                .to_string();
            self.update_download_error = Some(message.clone());
            self.notify_page_error("settings.update_download", Some(message));
        }
    }

    pub(crate) fn spawn_update_install(&mut self, version: String, path: PathBuf) {
        if self.update_installing || self.update_download_progress.is_some() {
            return;
        }
        self.update_installing = true;
        self.update_download_error = None;
        self.notify_page_error("settings.update_download", None);
        let tx = self.update_install_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-update-install".to_string())
            .spawn(move || {
                let result = crate::shell_ops::launch_installer(&path);
                let _ = tx.send(UpdateInstallMsg { version, result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.update_installing = false;
            let message = self
                .lang
                .pick(
                    "启动安装程序失败：无法创建安装线程",
                    "Failed to launch installer: could not start thread",
                )
                .to_string();
            self.update_download_error = Some(message.clone());
            self.notify_page_error("settings.update_download", Some(message));
        }
    }

    pub(crate) fn spawn_network_rules_download(&mut self) {
        let lang = self.lang;
        let label = lang
            .pick(
                "自动下载并安装 ET Open 规则",
                "Download and install ET Open rules",
            )
            .to_string();
        let progress = RulesDownloadProgress::new();
        let worker_progress = progress.clone();
        let spawned = self.spawn_op(move || {
            let paths = AppPaths::from_env();
            let dest = crate::download::et_rules_download_path(paths.local_data_dir());
            let result = crate::download::download_et_rules_with_progress(
                &dest,
                &mut |received, total| {
                    worker_progress.update_download(received, total);
                    request_ui_repaint();
                },
            )
            .and_then(|_| {
                worker_progress.mark_installing();
                request_ui_repaint();
                let params = json!({"sourcePath": dest.to_string_lossy()});
                elevation::send_command(IMPORT_NETWORK_RULES, params).and_then(|resp| {
                    if resp.ok {
                        Ok(())
                    } else {
                        Err(resp
                            .message
                            .or(resp.error_code)
                            .unwrap_or_else(|| "未知错误".to_string()))
                    }
                })
            });
            match result {
                Ok(()) => OpMsg {
                    success: true,
                    message: format!("{label}: OK"),
                    feature_toggle: None,
                    protected_refresh: false,
                },
                Err(err) => OpMsg {
                    success: false,
                    message: format!("{label}: {err}"),
                    feature_toggle: None,
                    protected_refresh: false,
                },
            }
        });
        if spawned {
            self.network_rules_download = Some(progress);
        }
    }

    pub(crate) fn spawn_first_request_query(&mut self) {
        let tx = self.first_request_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-first-request".to_string())
            .spawn(move || {
                let result =
                    fetch_query::<FirstRequestPromptView>(QUERY_FIRST_REQUEST_PROMPTS, Value::Null);
                let _ = tx.send(FirstRequestMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler
                .mark_finished(RefreshTask::FirstRequestPrompt);
            self.first_request_error = Some("无法创建首次联网请求查询线程".to_string());
        }
    }

    pub(crate) fn spawn_first_request_op(
        &mut self,
        command: &'static str,
        params: Value,
        label: String,
        decided_prompt_id: Option<String>,
    ) {
        if self.first_request_busy {
            return;
        }
        self.first_request_busy = true;
        let from_prompt = decided_prompt_id.is_some();
        let tx = self.first_request_op_tx.clone();
        let thread_label = label.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-first-request-op".to_string())
            .spawn(move || {
                let result = elevation::send_command(command, params).and_then(|resp| {
                    if resp.ok {
                        serde_json::from_value::<FirstRequestPromptView>(resp.data)
                            .map_err(|err| err.to_string())
                    } else {
                        Err(resp
                            .message
                            .or(resp.error_code)
                            .unwrap_or_else(|| "未知错误".to_string()))
                    }
                });
                let _ = tx.send(FirstRequestOpMsg {
                    result,
                    label: thread_label,
                    decided_prompt_id,
                });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.first_request_busy = false;
            let message = format!("{label}: 无法创建操作线程");
            if from_prompt {
                self.first_request_action_error = Some(message);
            } else {
                self.push_toast(false, message);
            }
        }
    }

    pub(crate) fn spawn_first_request_decision(
        &mut self,
        prompt: &FirstRequestPromptDto,
        action: &'static str,
    ) {
        self.first_request_action_error = None;
        let (action_label_zh, action_label_en) = first_request_action_label(action);
        let name = if prompt.process_name.trim().is_empty() {
            prompt.process_path.as_str()
        } else {
            prompt.process_name.as_str()
        };
        let label = format!(
            "{} {name} ({action_label_zh}/{action_label_en})",
            self.lang.pick("首次联网请求", "First network request")
        );
        let params = first_request_decision_params(prompt, action);
        self.spawn_first_request_op(
            DECIDE_FIRST_REQUEST_PROMPT,
            params,
            label,
            Some(prompt.id.clone()),
        );
    }

    pub(crate) fn apply_first_request_view(&mut self, view: FirstRequestPromptView) {
        let pending_ids: HashSet<String> = view.pending.iter().map(|p| p.id.clone()).collect();
        self.first_request_dismissed
            .retain(|id| pending_ids.contains(id));
        self.first_request_view = Some(view);
    }

    pub(crate) fn sync_ids_inputs(&mut self, settings: &IdsSettingsDto) {
        self.ids_enabled_input = settings.enabled;
        self.ids_sensitivity_input = if settings.sensitivity == "conservative" {
            "conservative".to_string()
        } else {
            "standard".to_string()
        };
        self.ids_retention_input = IDS_RETENTION_DAYS
            .iter()
            .copied()
            .find(|days| *days == settings.retention_days)
            .unwrap_or(30);
        self.ids_beaconing_input = settings.beaconing_rule;
        self.ids_scan_input = settings.scan_rule;
        self.ids_lateral_input = settings.lateral_rule;
        self.ids_dns_input = settings.dns_rule;
        self.ids_ioc_input = settings.ioc_rule;
        self.ids_ioc_min_confidence_input =
            if IDS_IOC_MIN_CONFIDENCE.contains(&settings.ioc_min_confidence) {
                settings.ioc_min_confidence
            } else {
                75
            };
    }

    pub(crate) fn sync_network_inputs(&mut self, settings: &NetworkDetectionSettingsDto) {
        self.network_enabled_input = settings.enabled;
        self.network_profile_input = if NETWORK_PROFILES.contains(&settings.rule_profile.as_str()) {
            settings.rule_profile.clone()
        } else {
            "curated".to_string()
        };
        self.network_notify_input = settings.notify;
        self.network_retention_input = NETWORK_RETENTION_DAYS
            .iter()
            .copied()
            .find(|days| *days == settings.retention_days)
            .unwrap_or(30);
        for (index, category) in NETWORK_RULE_CATEGORIES.iter().enumerate() {
            self.network_categories_input[index] = settings
                .enabled_rule_categories
                .iter()
                .any(|enabled| enabled.eq_ignore_ascii_case(category));
        }
        self.network_device_input = settings.capture_device_id.clone();
    }

    pub(crate) fn sync_incident_inputs(&mut self, settings: &IncidentSettingsDto) {
        self.incidents_enabled_input = settings.enabled;
        self.incidents_script_input = settings.script_delivery_enabled;
        self.incidents_lolbin_input = settings.lolbin_c2_enabled;
        self.incidents_evasion_input = settings.block_evasion_enabled;
    }
}
