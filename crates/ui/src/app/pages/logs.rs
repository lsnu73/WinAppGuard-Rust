use super::super::*;
use crate::design::ResponseTooltipExt as _;

impl WagApp {
    pub(crate) fn logs_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.audit_view.clone();
        let local_error = self.audit_error.clone();
        let mut requery = false;

        let total = view.as_ref().map_or(0, |v| v.total);
        let connect_count = view.as_ref().map_or(0, |v| v.connect_count);
        let blocked_count = view.as_ref().map_or(0, |v| v.blocked_count);
        let collecting_cell = match view.as_ref().map(|v| v.collecting) {
            Some(true) => design::stat_tone(
                lang.pick("采集", "Collecting"),
                lang.pick("采集中", "Collecting"),
                design::Tone::Ok,
            ),
            Some(false) => design::stat_tone(
                lang.pick("采集", "Collecting"),
                lang.pick("未采集", "Not collecting"),
                design::Tone::Warn,
            ),
            None => design::stat_tone(lang.pick("采集", "Collecting"), "-", design::Tone::Mute),
        };
        design::stats_strip(
            ui,
            &[
                design::stat(lang.pick("总条数", "Total"), total.to_string()),
                design::stat(
                    lang.pick("连接数", "Connections"),
                    connect_count.to_string(),
                ),
                design::stat_tone(
                    lang.pick("拦截数", "Blocked"),
                    blocked_count.to_string(),
                    if blocked_count > 0 {
                        design::Tone::Bad
                    } else {
                        design::Tone::Mute
                    },
                ),
                collecting_cell,
            ],
        );
        let last_error = view
            .as_ref()
            .and_then(|v| v.last_error.clone())
            .or(local_error);
        if let Some(err) = &last_error {
            ui.colored_label(
                design::pal(ui).bad,
                format!("{}: {err}", lang.pick("最近错误", "Last error")),
            );
            ui.add_space(8.0);
        }

        let dns_retention = view.as_ref().map_or(7, |v| v.settings.dns_retention_days);
        let before_audit = (
            self.audit_enabled_input,
            self.audit_domain_lookup_input,
            self.audit_retention_input,
        );
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("审计设置", "Audit settings"), |_| {});
            design::form_grid_with_columns(ui, 2, |grid| {
                grid.item(lang.pick("采集选项", "Collection options"), None, |ui| {
                    ui.checkbox(
                        &mut self.audit_enabled_input,
                        lang.pick("启用审计", "Enable audit"),
                    );
                    ui.checkbox(
                        &mut self.audit_domain_lookup_input,
                        lang.pick("域名推测", "Domain lookup"),
                    );
                });
                grid.item(lang.pick("审计保留期", "Audit retention"), None, |ui| {
                    let selected = retention_label(self.audit_retention_input, lang);
                    egui::ComboBox::from_id_salt("audit_retention")
                        .selected_text(selected)
                        .show_ui(ui, |ui| {
                            for index in 0..RETENTION_VALUES.len() {
                                let label = retention_label(index, lang);
                                ui.selectable_value(&mut self.audit_retention_input, index, label);
                            }
                        });
                });
            });
        });
        let after_audit = (
            self.audit_enabled_input,
            self.audit_domain_lookup_input,
            self.audit_retention_input,
        );
        if before_audit != after_audit {
            self.schedule_auto_save(PendingAction {
                command: AUDIT_CONFIGURE,
                params: json!({
                    "auditEnabled": self.audit_enabled_input,
                    "auditDomainLookup": self.audit_domain_lookup_input,
                    "auditRetentionDays": retention_value(self.audit_retention_input),
                    "dnsRetentionDays": dns_retention,
                }),
                label: lang
                    .pick("应用审计设置", "Apply audit settings")
                    .to_string(),
            });
        }
        ui.add_space(12.0);

        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                lang.pick("本地时间", "Local time"),
                lang.pick("类型", "Kind"),
                lang.pick("进程", "Process"),
                lang.pick("远端", "Remote"),
                lang.pick("域名", "Domain"),
            ];
            let widths = [150.0, 64.0, 160.0, 160.0, 240.0];
            let mut plan_slot = None;
            design::panel_head(ui, lang.pick("审计记录", "Audit records"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "audit_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                let clear_response =
                    design::danger_button(ui, lang.pick("清空记录", "Clear records"));
                if design::confirm_popup(
                    ui,
                    &clear_response,
                    "audit_clear",
                    lang.pick("确认清空全部审计记录？", "Clear all audit records?"),
                    lang.pick("确认清空", "Confirm clear"),
                    lang.pick("取消", "Cancel"),
                ) {
                    pending.push(PendingAction {
                        command: AUDIT_CLEAR,
                        params: Value::Null,
                        label: lang.pick("清空审计记录", "Clear audit records").to_string(),
                    });
                }
            });
            design::panel_toolbar(ui, |ui| {
                ui.label(lang.pick("类型", "Kind"));
                let before_kind = self.audit_kind.clone();
                egui::ComboBox::from_id_salt("audit_kind_filter")
                    .selected_text(audit_filter_label(&before_kind, lang))
                    .show_ui(ui, |ui| {
                        for kind in AUDIT_KINDS {
                            ui.selectable_value(
                                &mut self.audit_kind,
                                kind.to_string(),
                                audit_filter_label(kind, lang),
                            );
                        }
                    });
                if self.audit_kind != before_kind {
                    self.audit_page = 1;
                    requery = true;
                }
                let response = ui.add(
                    egui::TextEdit::singleline(&mut self.audit_search_input)
                        .hint_text(
                            lang.pick("搜索进程、地址或域名", "Search process, address or domain"),
                        )
                        .desired_width(240.0),
                );
                if response.changed() {
                    self.audit_search = self.audit_search_input.trim().to_string();
                    self.audit_page = 1;
                    requery = true;
                }
            });
            match &view {
                None => {
                    design::empty(ui, lang.pick("暂无审计记录。", "No audit records yet."));
                }
                Some(view) if view.events.is_empty() => {
                    design::empty(
                        ui,
                        lang.pick(
                            "没有匹配当前条件的审计记录。",
                            "No audit records match the current filter.",
                        ),
                    );
                }
                Some(view) => {
                    let mut events = view.events.clone();
                    let Some(plan) = plan_slot else {
                        return;
                    };
                    render_plan_table_with(
                        ui,
                        lang,
                        plan,
                        &mut events,
                        |event, column| match column {
                            0 => event.time_unix_ms.to_string(),
                            1 => event.kind.clone(),
                            2 => event.process_path.clone(),
                            3 => format!("{}:{}", event.remote_address, event.remote_port),
                            _ => event.domain.clone().unwrap_or_default(),
                        },
                        |ui, event, column| match column {
                            0 => {
                                ui.label(design::mono(format_local_time(event.time_unix_ms)));
                            }
                            1 => {
                                let tone = match event.kind.as_str() {
                                    "connect" => Some(design::Tone::Ok),
                                    "blocked" => Some(design::Tone::Bad),
                                    _ => None,
                                };
                                match tone {
                                    Some(tone) => {
                                        design::chip(ui, audit_kind_label(&event.kind, lang), tone);
                                    }
                                    None => {
                                        ui.label(audit_kind_label(&event.kind, lang));
                                    }
                                }
                            }
                            2 => match display_file_name(&event.process_path) {
                                Some(name) => {
                                    design::label_with_tooltip(ui, name, &event.process_path);
                                }
                                None => {
                                    if let Some(label) =
                                        audit_process_placeholder(&event.kind, lang)
                                    {
                                        let response = ui.label(design::muted(label));
                                        if event.kind.eq_ignore_ascii_case("blocked") {
                                            response.hover_tip(lang.pick(
                                                "该拦截事件没有进程映像路径，常见于系统或内核流量（如 ICMPv6、邻居发现等）。",
                                                "This blocked event has no process image path, typically system or kernel traffic such as ICMPv6 or neighbor discovery.",
                                            ));
                                        }
                                    } else {
                                        ui.label("-");
                                    }
                                }
                            },
                            3 => {
                                let remote = if event.remote_address.trim().is_empty() {
                                    "-".to_string()
                                } else {
                                    format!("{}:{}", event.remote_address, event.remote_port)
                                };
                                design::hover_label(ui, design::mono(remote));
                            }
                            _ => {
                                let domain = audit_domain_label(
                                    event.domain.as_deref(),
                                    event.domain_is_guess,
                                    lang,
                                );
                                design::hover_label(ui, domain);
                            }
                        },
                        |_, _| {},
                        None,
                    );
                }
            }
        });
        if requery {
            self.audit_requery_pending = true;
        }
        if self.audit_requery_pending {
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::Audit, now) {
                self.spawn_audit_query();
            }
        }
        self.flush_actions(pending);
    }
}
