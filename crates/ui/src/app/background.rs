use super::*;

pub(crate) fn should_preserve_local_data_file(name: &str) -> bool {
    name.eq_ignore_ascii_case(LOCAL_DATA_SETTINGS_FILE)
}

impl WagApp {
    pub(crate) fn poll_background(&mut self) {
        while let Ok(msg) = self.status_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::ServiceStatus);
            self.service = match msg.result {
                Ok(payload) => ServiceState::Online(Box::new(payload)),
                Err(err) => ServiceState::Offline(err),
            };
        }
        while let Ok(msg) = self.conn_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Connections);
            self.path_cache = msg.cache;
            self.signature_cache = msg.signatures;
            self.company_cache = msg.companies;
            self.last_scan_duration_ms = Some(msg.elapsed_ms);
            match msg.result {
                Ok(connections) => {
                    self.connections = connections;
                    self.connections_error = None;
                }
                Err(err) => self.connections_error = Some(err),
            }
        }
        while let Ok(msg) = self.rules_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Rules);
            match msg.result {
                Ok(view) => {
                    self.rules = view.rules;
                    self.rules_conflicts = view.conflicts;
                    self.rules_error = None;
                }
                Err(err) => self.rules_error = Some(err),
            }
        }
        while let Ok(msg) = self.audit_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Audit);
            match msg.result {
                Ok(view) => {
                    if !self.audit_input_synced {
                        self.audit_enabled_input = view.settings.enabled;
                        self.audit_domain_lookup_input = view.settings.domain_lookup;
                        self.audit_retention_input = retention_index(view.settings.retention_days);
                        self.audit_input_synced = true;
                    }
                    self.audit_view = Some(view);
                    self.audit_error = None;
                }
                Err(err) => self.audit_error = Some(err),
            }
        }
        while let Ok(msg) = self.dns_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Dns);
            match msg.result {
                Ok(view) => {
                    if !self.dns_input_synced {
                        self.dns_retention_input = retention_index(view.retention_days);
                        self.dns_enabled_input = view.enabled;
                        self.dns_input_synced = true;
                    }
                    self.dns_view = Some(view);
                    self.dns_error = None;
                }
                Err(err) => self.dns_error = Some(err),
            }
        }
        while let Ok(msg) = self.config_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::ConfigIntegrity);
            match msg.result {
                Ok(view) => {
                    self.config_view = Some(view);
                    self.config_error = None;
                }
                Err(err) => self.config_error = Some(err),
            }
        }
        while let Ok(msg) = self.traffic_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Traffic);
            match msg.result {
                Ok(view) => {
                    self.traffic_view = Some(view);
                    self.traffic_error = None;
                }
                Err(err) => self.traffic_error = Some(err),
            }
        }
        while let Ok(msg) = self.antiscan_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::AntiScan);
            match msg.result {
                Ok(view) => {
                    if !self.antiscan_input_synced {
                        self.antiscan_enabled_input = view.settings.enabled;
                        self.antiscan_sensitivity_input =
                            if view.settings.sensitivity == "conservative" {
                                "conservative".to_string()
                            } else {
                                "standard".to_string()
                            };
                        self.antiscan_auto_block_input = view.settings.auto_block;
                        self.antiscan_ttl_input = view.settings.block_ttl_minutes;
                        self.antiscan_allow_list_input = view.settings.allow_list.join("\n");
                        self.antiscan_detect_udp_input = view.settings.detect_udp;
                        self.antiscan_detect_icmp_input = view.settings.detect_icmp;
                        self.antiscan_input_synced = true;
                    } else if !self.op_in_flight && self.auto_save_pending.is_none() {
                        // 允许名单还可能由扫描事件右键等入口修改，空闲时以服务端为准刷新本地展示。
                        self.antiscan_allow_list_input = view.settings.allow_list.join("\n");
                    }
                    self.antiscan_view = Some(view);
                    self.antiscan_error = None;
                }
                Err(err) => self.antiscan_error = Some(err),
            }
        }
        while let Ok(msg) = self.lan_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Lan);
            match msg.result {
                Ok(view) => {
                    if !self.lan_input_synced {
                        self.lan_enabled_input = view.settings.enabled;
                        self.lan_auto_block_dhcp_input = view.settings.auto_block_dhcp;
                        self.lan_retention_days_input = view.settings.retention_days;
                        self.lan_input_synced = true;
                    }
                    self.lan_view = Some(view);
                    self.lan_error = None;
                }
                Err(err) => self.lan_error = Some(err),
            }
        }
        while let Ok(msg) = self.ipv6_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Lan);
            match msg.result {
                Ok(view) => {
                    self.ipv6_view = Some(view);
                    self.ipv6_error = None;
                }
                Err(err) => self.ipv6_error = Some(err),
            }
        }
        while let Ok(msg) = self.dns_sec_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Lan);
            match msg.result {
                Ok(view) => {
                    self.dns_security_view = Some(view);
                    self.dns_security_error = None;
                }
                Err(err) => self.dns_security_error = Some(err),
            }
        }
        while let Ok(msg) = self.name_res_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Lan);
            match msg.result {
                Ok(view) => {
                    self.name_res_view = Some(view);
                    self.name_res_error = None;
                }
                Err(err) => self.name_res_error = Some(err),
            }
        }
        while let Ok(msg) = self.ids_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Ids);
            match msg.result {
                Ok(view) => {
                    if !self.ids_input_synced {
                        self.sync_ids_inputs(&view.settings);
                        self.ids_input_synced = true;
                    }
                    self.ids_view = Some(view);
                    self.ids_error = None;
                }
                Err(err) => self.ids_error = Some(err),
            }
        }
        while let Ok(msg) = self.network_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::NetworkDetection);
            match msg.result {
                Ok(view) => {
                    if !self.network_input_synced {
                        self.sync_network_inputs(&view.settings);
                        self.network_input_synced = true;
                    }
                    self.network_view = Some(view);
                    self.network_error = None;
                }
                Err(err) => self.network_error = Some(err),
            }
        }
        let mut incidents_refresh_needed = false;
        while let Ok(msg) = self.incidents_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Incidents);
            match msg.result {
                Ok(view) => {
                    if !self.incidents_settings_synced {
                        self.sync_incident_inputs(&view.settings);
                        self.incidents_settings_synced = true;
                    }
                    if let Some(incident) = detect_new_active_incidents(
                        &view.incidents,
                        &mut self.seen_active_incidents,
                    ) {
                        self.incident_banner = Some(incident);
                        self.update_tray_tooltip();
                    }
                    self.incidents_view = Some(view);
                    self.incidents_error = None;
                }
                Err(err) => self.incidents_error = Some(err),
            }
        }
        while let Ok(msg) = self.incident_detail_rx.try_recv() {
            match msg.result {
                Ok(detail) => {
                    self.incident_detail = Some(detail);
                    self.incident_detail_error = None;
                    if let Some(label) = msg.verdict_label {
                        self.push_toast(true, format!("{label}: OK"));
                        incidents_refresh_needed = true;
                    }
                }
                Err(err) => {
                    if let Some(label) = msg.verdict_label {
                        self.push_toast(false, format!("{label}: {err}"));
                    } else {
                        self.incident_detail_error = Some(err);
                    }
                }
            }
        }
        if incidents_refresh_needed {
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::Incidents, now) {
                self.spawn_incidents_query();
            }
        }
        while let Ok(msg) = self.first_request_rx.try_recv() {
            self.scheduler
                .mark_finished(RefreshTask::FirstRequestPrompt);
            match msg.result {
                Ok(view) => {
                    self.apply_first_request_view(view);
                    self.first_request_error = None;
                }
                Err(err) => self.first_request_error = Some(err),
            }
        }
        while let Ok(msg) = self.first_request_op_rx.try_recv() {
            self.first_request_busy = false;
            match msg.result {
                Ok(view) => {
                    self.apply_first_request_view(view);
                    if let Some(id) = &msg.decided_prompt_id {
                        self.first_request_dismissed.remove(id);
                        self.first_request_action_error = None;
                    }
                    self.push_toast(true, format!("{}: OK", msg.label));
                }
                Err(err) => {
                    if msg.decided_prompt_id.is_some() {
                        self.first_request_action_error = Some(format!("{}: {err}", msg.label));
                    } else {
                        self.push_toast(false, format!("{}: {err}", msg.label));
                    }
                    if self
                        .scheduler
                        .force_start(RefreshTask::FirstRequestPrompt, self.now_ms())
                    {
                        self.spawn_first_request_query();
                    }
                }
            }
        }
        while let Ok(msg) = self.profiles_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Profiles);
            match msg.result {
                Ok(view) => {
                    self.profiles_view = Some(view);
                    self.profiles_error = None;
                }
                Err(err) => self.profiles_error = Some(err),
            }
        }
        while let Ok(msg) = self.dns_monitor_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::DnsMonitor);
            match msg.result {
                Ok(view) => {
                    if view.settings.enabled {
                        self.dns_monitor_confirm_enable = false;
                    }
                    if !self.dns_monitor_settings_synced {
                        self.dns_monitor_max_records_input = view.settings.max_records;
                        self.dns_monitor_settings_synced = true;
                    }
                    self.dns_monitor_view = Some(view);
                    self.dns_monitor_error = None;
                }
                Err(err) => self.dns_monitor_error = Some(err),
            }
        }
        while let Ok(msg) = self.update_check_rx.try_recv() {
            self.update_checking = false;
            match msg.result {
                Ok(release) => {
                    let current = env!("CARGO_PKG_VERSION");
                    if crate::update::is_newer_version(current, &release.version) {
                        let message = new_version_message(self.lang, &release.version);
                        self.update_release = Some(release);
                        self.update_up_to_date = None;
                        self.update_check_error = None;
                        self.notify_page_error("settings.update_check", None);
                        self.push_toast(true, message);
                    } else {
                        let message = up_to_date_message(self.lang, current);
                        self.update_release = None;
                        self.update_up_to_date = Some(release.version);
                        self.update_check_error = None;
                        self.notify_page_error("settings.update_check", None);
                        self.push_toast(true, message);
                    }
                }
                Err(err) => {
                    let message = crate::update::check_error_message(self.lang, &err);
                    self.update_release = None;
                    self.update_up_to_date = None;
                    self.update_check_error = Some(message.clone());
                    self.notify_page_error("settings.update_check", Some(message));
                }
            }
        }
        while let Ok(msg) = self.update_download_rx.try_recv() {
            self.update_download_progress = None;
            match msg.result {
                Ok(path) => {
                    let message = download_complete_message(self.lang, &msg.version);
                    self.update_download_error = None;
                    self.notify_page_error("settings.update_download", None);
                    self.update_downloaded = Some((msg.version.clone(), path.clone()));
                    self.push_toast(true, message);
                    self.spawn_update_install(msg.version, path);
                }
                Err(err) => {
                    let message = crate::update::download_error_message(self.lang, &err);
                    self.update_download_error = Some(message.clone());
                    self.notify_page_error("settings.update_download", Some(message));
                }
            }
        }
        while let Ok(msg) = self.update_install_rx.try_recv() {
            self.update_installing = false;
            match msg.result {
                Ok(()) => {
                    self.update_download_error = None;
                    self.notify_page_error("settings.update_download", None);
                    self.push_toast(true, installer_starting_message(self.lang, &msg.version));
                    self.quit_for_update = true;
                }
                Err(err) => {
                    let message = crate::update::installer_launch_error_message(self.lang, &err);
                    self.update_download_error = Some(message.clone());
                    self.notify_page_error("settings.update_download", Some(message));
                }
            }
        }
        while let Ok(result) = self.admin_relaunch_rx.try_recv() {
            match result {
                Ok(()) => {
                    self.quit_after_admin_restart = true;
                }
                Err(err) => {
                    let message = match self.lang {
                        Lang::Zh => format!("以管理员身份运行失败：{err}"),
                        Lang::En => format!("Failed to run as administrator: {err}"),
                    };
                    self.push_toast(false, message);
                }
            }
        }
        let mut op_finished = false;
        while let Ok(msg) = self.op_rx.try_recv() {
            self.op_in_flight = false;
            self.network_rules_download = None;
            if let Some(feature) = msg.feature_toggle.as_deref() {
                self.reset_feature_input_sync(feature);
            }
            if msg.protected_refresh {
                self.refresh_protected_info();
            }
            self.push_toast(msg.success, msg.message);
            op_finished = true;
        }
        if op_finished {
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::ServiceStatus, now) {
                self.spawn_status_request();
            }
            if self.scheduler.force_start(RefreshTask::Rules, now) {
                self.spawn_rules_request();
            }
            if self.connections_refresh_needed()
                && self.scheduler.force_start(RefreshTask::Connections, now)
            {
                self.spawn_connections_scan();
            }
            if self.page == UiPage::Logs && self.scheduler.force_start(RefreshTask::Audit, now) {
                self.spawn_audit_query();
            }
            if self.page == UiPage::Dns && self.scheduler.force_start(RefreshTask::Dns, now) {
                self.spawn_dns_query();
            }
            self.refresh_protection_visible(now, true);
            self.refresh_aux_visible(now, true);
            if self.page == UiPage::Traffic && self.scheduler.force_start(RefreshTask::Traffic, now)
            {
                self.spawn_traffic_query();
            }
            if self.page == UiPage::Ids && self.scheduler.force_start(RefreshTask::Ids, now) {
                self.spawn_ids_query();
            }
            if self.page == UiPage::NetworkDetection
                && self
                    .scheduler
                    .force_start(RefreshTask::NetworkDetection, now)
            {
                self.spawn_network_query();
            }
            if self.page == UiPage::Incidents
                && self.scheduler.force_start(RefreshTask::Incidents, now)
            {
                self.spawn_incidents_query();
            }
            if self
                .scheduler
                .force_start(RefreshTask::FirstRequestPrompt, now)
            {
                self.spawn_first_request_query();
            }
        }
    }

    pub(crate) fn connections_refresh_needed(&self) -> bool {
        self.page == UiPage::Connections
    }

    pub(crate) fn refresh_aux_visible(&mut self, now_ms: u64, force: bool) {
        let start = |scheduler: &mut UiRefreshScheduler, task: RefreshTask| {
            if force {
                scheduler.force_start(task, now_ms)
            } else {
                scheduler.try_start(task, now_ms)
            }
        };
        let dns_monitor_visible = self.page == UiPage::Health
            || (self.page == UiPage::Protection
                && self.protection_tab == ProtectionTab::Lan
                && self.lan_sub_tab == LanSubTab::DnsSecurity);
        if dns_monitor_visible && start(&mut self.scheduler, RefreshTask::DnsMonitor) {
            self.spawn_dns_monitor_query();
        }
        if (self.page == UiPage::Profiles || self.page == UiPage::Rules)
            && start(&mut self.scheduler, RefreshTask::Profiles)
        {
            self.spawn_profiles_query();
        }
    }

    pub(crate) fn refresh_protection_visible(&mut self, now_ms: u64, force: bool) {
        if self.page != UiPage::Protection {
            return;
        }
        let start = |scheduler: &mut UiRefreshScheduler, task: RefreshTask| {
            if force {
                scheduler.force_start(task, now_ms)
            } else {
                scheduler.try_start(task, now_ms)
            }
        };
        match self.protection_tab {
            ProtectionTab::ConfigIntegrity => {
                if start(&mut self.scheduler, RefreshTask::ConfigIntegrity) {
                    self.spawn_config_query();
                }
            }
            ProtectionTab::AntiScan => {
                if start(&mut self.scheduler, RefreshTask::AntiScan) {
                    self.spawn_antiscan_query();
                }
            }
            ProtectionTab::Lan => {
                if start(&mut self.scheduler, RefreshTask::Lan) {
                    self.spawn_lan_tab_query();
                }
            }
        }
    }

    pub(crate) fn force_refresh_protection(&mut self, now_ms: u64) {
        self.refresh_protection_visible(now_ms, true);
    }

    pub(crate) fn maybe_start_refresh(&mut self, now_ms: u64) {
        if self.scheduler.try_start(RefreshTask::ServiceStatus, now_ms) {
            self.spawn_status_request();
        }
        if self.scheduler.try_start(RefreshTask::Rules, now_ms) {
            self.spawn_rules_request();
        }
        if self.connections_refresh_needed()
            && self.scheduler.try_start(RefreshTask::Connections, now_ms)
        {
            self.spawn_connections_scan();
        }
        if self.page == UiPage::Logs && self.scheduler.try_start(RefreshTask::Audit, now_ms) {
            self.spawn_audit_query();
        }
        if self.page == UiPage::Dns && self.scheduler.try_start(RefreshTask::Dns, now_ms) {
            self.spawn_dns_query();
        }
        self.refresh_protection_visible(now_ms, false);
        self.refresh_aux_visible(now_ms, false);
        if self.page == UiPage::Traffic && self.scheduler.try_start(RefreshTask::Traffic, now_ms) {
            self.spawn_traffic_query();
        }
        if self.page == UiPage::Ids && self.scheduler.try_start(RefreshTask::Ids, now_ms) {
            self.spawn_ids_query();
        }
        if self.page == UiPage::NetworkDetection
            && self
                .scheduler
                .try_start(RefreshTask::NetworkDetection, now_ms)
        {
            self.spawn_network_query();
        }
        if self.page == UiPage::Incidents
            && self.scheduler.try_start(RefreshTask::Incidents, now_ms)
        {
            self.spawn_incidents_query();
        }
        if self
            .scheduler
            .try_start_always(RefreshTask::FirstRequestPrompt, now_ms)
        {
            self.spawn_first_request_query();
        }
    }

    pub(crate) fn request_manual_refresh(&mut self, now_ms: u64) {
        if self
            .scheduler
            .force_start(RefreshTask::ServiceStatus, now_ms)
        {
            self.spawn_status_request();
        }
        if self.scheduler.force_start(RefreshTask::Rules, now_ms) {
            self.spawn_rules_request();
        }
        if self.connections_refresh_needed()
            && self.scheduler.force_start(RefreshTask::Connections, now_ms)
        {
            self.spawn_connections_scan();
        }
        if self.page == UiPage::Logs && self.scheduler.force_start(RefreshTask::Audit, now_ms) {
            self.spawn_audit_query();
        }
        if self.page == UiPage::Dns && self.scheduler.force_start(RefreshTask::Dns, now_ms) {
            self.spawn_dns_query();
        }
        self.refresh_protection_visible(now_ms, true);
        self.refresh_aux_visible(now_ms, true);
        if self.page == UiPage::Traffic && self.scheduler.force_start(RefreshTask::Traffic, now_ms)
        {
            self.spawn_traffic_query();
        }
        if self.page == UiPage::Ids && self.scheduler.force_start(RefreshTask::Ids, now_ms) {
            self.spawn_ids_query();
        }
        if self.page == UiPage::NetworkDetection
            && self
                .scheduler
                .force_start(RefreshTask::NetworkDetection, now_ms)
        {
            self.spawn_network_query();
        }
        if self.page == UiPage::Incidents
            && self.scheduler.force_start(RefreshTask::Incidents, now_ms)
        {
            self.spawn_incidents_query();
        }
        if self
            .scheduler
            .force_start(RefreshTask::FirstRequestPrompt, now_ms)
        {
            self.spawn_first_request_query();
        }
    }

    pub(crate) fn maybe_update_system_theme(&mut self, ctx: &egui::Context, now_ms: u64) {
        if self.theme_mode != ThemeMode::Auto {
            return;
        }
        if now_ms.saturating_sub(self.last_theme_check_ms) < 3000 {
            return;
        }
        self.last_theme_check_ms = now_ms;
        let system_dark = theme::system_prefers_dark();
        if system_dark != self.last_system_dark {
            self.last_system_dark = system_dark;
            theme::apply_resolved(ctx, theme::resolve_dark(self.theme_mode, system_dark));
        }
    }

    pub(crate) fn spawn_op<F>(&mut self, work: F) -> bool
    where
        F: FnOnce() -> OpMsg + Send + 'static,
    {
        if self.op_in_flight {
            self.push_toast(
                false,
                self.lang
                    .pick("请等待当前操作完成", "Another operation is still running")
                    .to_string(),
            );
            return false;
        }
        self.op_in_flight = true;
        let tx = self.op_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-op".to_string())
            .spawn(move || {
                let msg = work();
                let _ = tx.send(msg);
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.op_in_flight = false;
            self.push_toast(
                false,
                self.lang
                    .pick("无法创建操作线程", "Failed to spawn operation thread")
                    .to_string(),
            );
        }
        spawned
    }

    pub(crate) fn schedule_auto_save(&mut self, action: PendingAction) {
        self.auto_save_pending = Some(action);
    }

    pub(crate) fn flush_auto_save(&mut self) {
        if self.op_in_flight {
            return;
        }
        if let Some(action) = self.auto_save_pending.take() {
            self.flush_actions(vec![action]);
        }
    }

    pub(crate) fn flush_actions(&mut self, mut actions: Vec<PendingAction>) {
        if actions.is_empty() {
            return;
        }
        let action = actions.remove(0);
        self.spawn_op(move || {
            let message = match elevation::send_command(action.command, action.params) {
                Ok(resp) if resp.ok => format!("{}: OK", action.label),
                Ok(resp) => {
                    let detail = resp
                        .message
                        .or(resp.error_code)
                        .unwrap_or_else(|| "未知错误".to_string());
                    format!("{}: {detail}", action.label)
                }
                Err(err) => format!("{}: {err}", action.label),
            };
            let success = message.ends_with(": OK");
            OpMsg {
                success,
                message,
                feature_toggle: None,
                protected_refresh: false,
            }
        });
    }

    pub(crate) fn spawn_feature_toggle(&mut self, feature: &str, enabled: bool) {
        let lang = self.lang;
        let label = feature_switch_action_label(feature, enabled, lang);
        let feature_id = feature.to_string();
        let request = FeatureSwitchRequest {
            feature: feature_id.clone(),
            enabled,
        };
        let params = serde_json::to_value(request).unwrap_or_else(|_| {
            json!({
                "feature": feature_id,
                "enabled": enabled,
            })
        });
        self.spawn_op(move || {
            let message = match elevation::send_command(SET_FEATURE_ENABLED, params) {
                Ok(resp) if resp.ok => format!("{label}: OK"),
                Ok(resp) => {
                    let detail = resp
                        .message
                        .or(resp.error_code)
                        .unwrap_or_else(|| "未知错误".to_string());
                    format!("{label}: {detail}")
                }
                Err(err) => format!("{label}: {err}"),
            };
            let success = message.ends_with(": OK");
            OpMsg {
                success,
                message,
                feature_toggle: Some(feature_id),
                protected_refresh: false,
            }
        });
    }

    pub(crate) fn reset_feature_input_sync(&mut self, feature: &str) {
        match feature {
            "audit" => self.audit_input_synced = false,
            "dns" => self.dns_input_synced = false,
            "antiscan" => self.antiscan_input_synced = false,
            "lan" => self.lan_input_synced = false,
            "ids" => self.ids_input_synced = false,
            "network" => self.network_input_synced = false,
            "incidents" => self.incidents_settings_synced = false,
            _ => {}
        }
    }

    pub(crate) fn spawn_start_service(&mut self) {
        let lang = self.lang;
        let label = lang.pick("启动服务", "Start service").to_string();
        self.spawn_op(move || match crate::shell_ops::start_service_elevated() {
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
        });
    }

    pub(crate) fn refresh_protected_info(&mut self) {
        self.protected_info = crate::init_protected_mode(&self.paths);
        if self.protected_info.configured || protected::is_current_process_elevated() {
            self.privilege_advice_open = false;
        }
    }

    pub(crate) fn spawn_enable_protected_mode(&mut self) {
        let lang = self.lang;
        let label = lang
            .pick("开启受保护模式", "Enable protected mode")
            .to_string();
        self.spawn_op(move || match crate::shell_ops::run_svc_command("--enable-protected-mode") {
            Ok(()) => OpMsg {
                success: true,
                message: format!("{label}: OK"),
                feature_toggle: None,
                protected_refresh: true,
            },
            Err(err) => OpMsg {
                success: false,
                message: format!("{label}: {err}"),
                feature_toggle: None,
                protected_refresh: true,
            },
        });
    }

    pub(crate) fn spawn_disable_protected_mode(&mut self) {
        let lang = self.lang;
        let label = lang
            .pick("关闭受保护模式", "Disable protected mode")
            .to_string();
        self.spawn_op(move || match crate::shell_ops::run_svc_command("--disable-protected-mode") {
            Ok(()) => OpMsg {
                success: true,
                message: format!("{label}: OK"),
                feature_toggle: None,
                protected_refresh: true,
            },
            Err(err) => OpMsg {
                success: false,
                message: format!("{label}: {err}"),
                feature_toggle: None,
                protected_refresh: true,
            },
        });
    }

    pub(crate) fn apply_imported_ui_config(&mut self, imported: &ImportedConfig) {
        self.lang = Lang::from_code(&imported.language);
        self.theme_mode = imported.theme_mode;
        self.ip_ownership_enabled = imported.ip_geolocation_enabled;
        self.ip_ownership_confirm = false;
        if imported.ip_geolocation_enabled {
            self.ip_ownership_notice_shown = true;
        }
        self.close_action = imported.close_action;
        self.run_as_admin_enabled = imported.run_as_admin;
        match autostart::set_enabled(imported.autostart_enabled) {
            Ok(()) => {
                self.autostart_enabled = imported.autostart_enabled;
                self.autostart_error = None;
            }
            Err(err) => {
                self.autostart_error = Some(err);
            }
        }
        self.save_settings();
    }

    pub(crate) fn spawn_import_configuration(&mut self, imported: ImportedConfig) {
        let lang = self.lang;
        let label = lang
            .pick("导入规则与配置", "Import rules & config")
            .to_string();
        self.spawn_op(move || {
            let mut notes = Vec::new();
            let mut success = true;
            let mut import_rules = |action: &'static str, json: Option<String>, note: &str| {
                let Some(json) = json else {
                    notes.push(format!("{note}: 未包含"));
                    return;
                };
                match elevation::send_command(
                    RULES_IMPORT,
                    json!({ "action": action, "json": json }),
                ) {
                    Ok(resp) if resp.ok => notes.push(format!("{note}: OK")),
                    Ok(resp) => {
                        success = false;
                        let detail = resp
                            .message
                            .or(resp.error_code)
                            .unwrap_or_else(|| "未知错误".to_string());
                        notes.push(format!("{note}: {detail}"));
                    }
                    Err(err) => {
                        success = false;
                        notes.push(format!("{note}: {err}"));
                    }
                }
            };
            import_rules(
                "allow",
                imported.rules_allow_json,
                lang.pick("导入允许规则", "Import allow rules"),
            );
            import_rules(
                "block",
                imported.rules_block_json,
                lang.pick("导入阻止规则", "Import block rules"),
            );
            drop(import_rules);
            match elevation::send_command(
                CONFIGURE_FIRST_REQUEST_PROMPTS,
                json!({
                    "enabled": imported.firewall_enabled,
                    "allowLan": imported.firewall_allow_lan,
                }),
            ) {
                Ok(resp) if resp.ok => notes.push(lang.pick("导入防火墙配置", "Import firewall config").to_string() + ": OK"),
                Ok(resp) => {
                    success = false;
                    let detail = resp
                        .message
                        .or(resp.error_code)
                        .unwrap_or_else(|| "未知错误".to_string());
                    notes.push(format!(
                        "{}: {detail}",
                        lang.pick("导入防火墙配置", "Import firewall config")
                    ));
                }
                Err(err) => {
                    success = false;
                    notes.push(format!(
                        "{}: {err}",
                        lang.pick("导入防火墙配置", "Import firewall config")
                    ));
                }
            }
            OpMsg {
                success,
                message: format!("{label}: {}", notes.join("；")),
                feature_toggle: None,
                protected_refresh: false,
            }
        });
    }

    pub(crate) fn spawn_export_configuration(&mut self, dest: PathBuf) {
        let lang = self.lang;
        let label = lang
            .pick("导出规则与配置", "Export rules & config")
            .to_string();
        let language = self.lang.code().to_string();
        let theme_mode = match self.theme_mode {
            ThemeMode::Auto => "auto",
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
        }
        .to_string();
        let ip_geolocation_enabled = self.ip_ownership_enabled;
        let close_action = match self.close_action {
            Some(CloseAction::MinimizeToTray) => Some("minimize_to_tray".to_string()),
            Some(CloseAction::Close) => Some("close".to_string()),
            Some(CloseAction::ExitDirectly) => Some("exit_directly".to_string()),
            None => None,
        };
        let autostart_enabled = self.autostart_enabled;
        let run_as_admin_enabled = self.run_as_admin_enabled;
        let fallback_firewall = self
            .first_request_view
            .as_ref()
            .map(|view| (view.enabled, view.allow_lan))
            .unwrap_or((true, false));
        let app_version = env!("CARGO_PKG_VERSION").to_string();
        self.spawn_op(move || {
            let mut warnings = Vec::new();
            let rules_allow = match fetch_query::<contracts::RuleExportResult>(
                RULES_EXPORT,
                json!({ "action": "allow" }),
            ) {
                Ok(result) => Some(result.json),
                Err(err) => {
                    warnings.push(format!("导出允许规则失败: {err}"));
                    None
                }
            };
            let rules_block = match fetch_query::<contracts::RuleExportResult>(
                RULES_EXPORT,
                json!({ "action": "block" }),
            ) {
                Ok(result) => Some(result.json),
                Err(err) => {
                    warnings.push(format!("导出阻止规则失败: {err}"));
                    None
                }
            };
            let (firewall_enabled, firewall_allow_lan) = match fetch_query::<
                contracts::FirstRequestPromptView,
            >(QUERY_FIRST_REQUEST_PROMPTS, Value::Null)
            {
                Ok(view) => (view.enabled, view.allow_lan),
                Err(err) => {
                    warnings.push(format!("读取防火墙配置失败，已使用当前界面缓存: {err}"));
                    fallback_firewall
                }
            };
            let exported_utc = chrono::Utc::now()
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string();
            let snapshot = ConfigExportSnapshot {
                language: &language,
                theme_mode: &theme_mode,
                ip_geolocation_enabled,
                close_action: close_action.as_deref(),
                autostart_enabled,
                run_as_admin_enabled,
                firewall_enabled,
                firewall_allow_lan,
                rules_allow_json: rules_allow.as_deref(),
                rules_block_json: rules_block.as_deref(),
                exported_utc: &exported_utc,
                app_version: &app_version,
                warnings,
            };
            let result = build_config_export_json(&snapshot).and_then(|json| {
                if let Some(parent) = dest.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|err| format!("创建导出目录失败: {err}"))?;
                    }
                }
                std::fs::write(&dest, json)
                    .map_err(|err| format!("写入导出文件失败 {}: {err}", dest.display()))?;
                Ok(dest)
            });
            match result {
                Ok(path) => OpMsg {
                    success: true,
                    message: format!("{label}: {}", path.display()),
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
    }

    pub(crate) fn spawn_cleanup_test_data(&mut self) {
        let lang = self.lang;
        let label = lang
            .pick("删除软件产生的数据", "Delete generated data")
            .to_string();
        let local_dir = self.paths.local_data_dir().to_path_buf();
        self.spawn_op(move || {
            let mut notes = Vec::new();
            let mut success = true;

            match elevation::send_command(CLEANUP_TEST_DATA, Value::Null) {
                Ok(resp) if resp.ok => {
                    if let Some(values) = resp.data.get("notes").and_then(Value::as_array) {
                        notes.extend(
                            values
                                .iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string),
                        );
                    }
                }
                Ok(resp) => {
                    success = false;
                    let detail = resp
                        .message
                        .or(resp.error_code)
                        .unwrap_or_else(|| "服务清理失败".to_string());
                    notes.push(detail);
                }
                Err(err) => {
                    success = false;
                    notes.push(format!("服务清理请求失败: {err}"));
                }
            }

            let mut local_deleted = 0usize;
            let mut local_failed = 0usize;
            match std::fs::read_dir(&local_dir) {
                Ok(entries) => {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_lowercase();
                        if should_preserve_local_data_file(&name) {
                            continue;
                        }
                        let path = entry.path();
                        let result = if path.is_dir() {
                            std::fs::remove_dir_all(&path)
                        } else {
                            std::fs::remove_file(&path)
                        };
                        match result {
                            Ok(()) => local_deleted += 1,
                            Err(err) => {
                                local_failed += 1;
                                notes.push(format!("删除 {} 失败: {err}", path.display()));
                            }
                        }
                    }
                    notes.push(format!(
                        "本地数据:删除{local_deleted}项，失败{local_failed}项，保留设置文件"
                    ));
                    success &= local_failed == 0;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    notes.push(format!("本地数据目录不存在: {}", local_dir.display()));
                }
                Err(err) => {
                    success = false;
                    notes.push(format!(
                        "读取本地数据目录失败: {} ({err})",
                        local_dir.display()
                    ));
                }
            }

            OpMsg {
                success,
                message: format!("{label}: {}", notes.join("；")),
                feature_toggle: None,
                protected_refresh: false,
            }
        });
    }
}
