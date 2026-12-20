use super::super::*;
use crate::design::ResponseTooltipExt as _;

impl WagApp {
    pub(crate) fn dns_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.dns_view.clone();
        let local_error = self.dns_error.clone();
        let mut requery = false;

        let total = view.as_ref().map_or(0, |v| v.total);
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
        }
        .with_tooltip(tip_text(Tip::DnsCollectingStat, lang));
        design::stats_strip(
            ui,
            &[
                design::stat(lang.pick("总条数", "Total"), total.to_string()),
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

        let before_dns_retention = self.dns_retention_input;
        let before_dns_enabled = self.dns_enabled_input;
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("采集设置", "Collection settings"), |_| {});
            design::form_grid(ui, |grid| {
                grid.item_tooltip(
                    lang.pick("DNS 采集", "DNS collection"),
                    tip_text(Tip::DnsCollection, lang),
                    |ui| {
                        ui.checkbox(
                            &mut self.dns_enabled_input,
                            lang.pick("启用", "Enable"),
                        );
                    },
                );
                grid.item(lang.pick("DNS 保留期", "DNS retention"), None, |ui| {
                    let selected = retention_label(self.dns_retention_input, lang);
                    egui::ComboBox::from_id_salt("dns_retention")
                        .selected_text(selected)
                        .show_ui(ui, |ui| {
                            for index in 0..RETENTION_VALUES.len() {
                                let label = retention_label(index, lang);
                                ui.selectable_value(&mut self.dns_retention_input, index, label);
                            }
                        });
                });
            });
        });
        if before_dns_retention != self.dns_retention_input
            || before_dns_enabled != self.dns_enabled_input
        {
            if let Some(view) = self.dns_view.as_mut() {
                view.enabled = self.dns_enabled_input;
                view.collecting = self.dns_enabled_input;
            }
            self.schedule_auto_save(PendingAction {
                command: AUDIT_CONFIGURE,
                params: json!({
                    "dnsEnabled": self.dns_enabled_input,
                    "dnsRetentionDays": retention_value(self.dns_retention_input),
                }),
                label: lang.pick("应用 DNS 设置", "Apply DNS settings").to_string(),
            });
        }
        ui.add_space(12.0);

        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                lang.pick("本地时间", "Local time"),
                lang.pick("进程", "Process"),
                "PID",
                lang.pick("查询域名", "Query name"),
                lang.pick("状态", "Status"),
            ];
            let widths = [150.0, 160.0, 64.0, 240.0, 110.0];
            let mut plan_slot = None;
            design::panel_head(ui, lang.pick("DNS 记录", "DNS records"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "dns_records_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                let clear_response =
                    design::danger_button(ui, lang.pick("清空 DNS 记录", "Clear DNS records"));
                if design::confirm_popup(
                    ui,
                    &clear_response,
                    "dns_records_clear",
                    lang.pick("确认清空全部 DNS 记录？", "Clear all DNS records?"),
                    lang.pick("确认清空", "Confirm clear"),
                    lang.pick("取消", "Cancel"),
                ) {
                    pending.push(PendingAction {
                        command: CLEAR_DNS,
                        params: Value::Null,
                        label: lang.pick("清空 DNS 记录", "Clear DNS records").to_string(),
                    });
                }
            });
            design::panel_toolbar(ui, |ui| {
                let response = ui.add(
                    egui::TextEdit::singleline(&mut self.dns_search_input)
                        .hint_text(lang.pick("搜索进程或域名", "Search process or domain"))
                        .desired_width(280.0),
                );
                if response.changed() {
                    self.dns_search = self.dns_search_input.trim().to_string();
                    self.dns_offset = 0;
                    requery = true;
                }
            });
            match &view {
                None => {
                    design::empty(ui, lang.pick("暂无 DNS 记录。", "No DNS records yet."));
                }
                Some(view) if view.records.is_empty() => {
                    design::empty(
                        ui,
                        lang.pick(
                            "没有匹配当前条件的 DNS 记录。",
                            "No DNS records match the current filter.",
                        ),
                    );
                }
                Some(view) => {
                    let mut records = view.records.clone();
                    let Some(plan) = plan_slot else {
                        return;
                    };
                    render_plan_table_with(
                        ui,
                        lang,
                        plan,
                        &mut records,
                        |record, column| match column {
                            0 => record.time_unix_ms.to_string(),
                            1 => record.process_name.clone(),
                            2 => record.pid.to_string(),
                            3 => record.query_name.clone(),
                            _ => record.status.clone(),
                        },
                        |ui, record, column| match column {
                            0 => {
                                ui.label(design::mono(format_local_time(record.time_unix_ms)));
                            }
                            1 => {
                                let name = if record.process_name.trim().is_empty() {
                                    format!("PID {}", record.pid)
                                } else {
                                    record.process_name.clone()
                                };
                                let hover = if record.process_path.trim().is_empty() {
                                    name.clone()
                                } else {
                                    record.process_path.clone()
                                };
                                design::label_with_tooltip(ui, name, hover);
                            }
                            2 => {
                                design::num_cell(ui, record.pid.to_string());
                            }
                            3 => {
                                design::hover_label(ui, design::mono(record.query_name.clone()));
                            }
                            _ => {
                                let status = record.status.trim();
                                if status.is_empty() {
                                    ui.label("-");
                                } else {
                                    let tone = dns_status_tone(status);
                                    let label = dns_status_label(status, lang);
                                    design::chip(ui, &label, tone).hover_tip(status);
                                }
                            }
                        },
                        |_, _| {},
                        None,
                    );
                }
            }
        });
        if requery {
            self.dns_requery_pending = true;
        }
        if self.dns_requery_pending {
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::Dns, now) {
                self.spawn_dns_query();
            }
        }
        self.flush_actions(pending);
    }
}
