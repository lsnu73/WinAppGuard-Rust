use super::super::*;

impl WagApp {
    pub(crate) fn health_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let op_in_flight = self.op_in_flight;
        let mut toggle_request: Option<(String, bool)> = None;
        self.notify_page_error(
            "health.service",
            match &self.service {
                ServiceState::Offline(err) => Some(format!(
                    "{}: {err}",
                    lang.pick("服务离线", "Service offline")
                )),
                _ => None,
            },
        );
        match &self.service {
            ServiceState::Online(payload) => {
                let bypass_count = payload.dns_bypass_count;
                let ttl_domains = payload.dns_ttl_domains;
                let ttl_short = payload.dns_ttl_short_domains;
                let ttl_suspicious = payload.dns_ttl_suspicious_domains;
                let dns_enabled = payload.dns_monitor_enabled;
                let dns_collecting = payload.dns_monitor_collecting;
                let mut modules = payload.modules.clone();
                let module_detail = |name: &str, detail: &str| -> String {
                    if name == "dns-monitor" {
                        dns_monitor_detail_text(
                            detail,
                            dns_enabled,
                            dns_collecting,
                            bypass_count,
                            ttl_domains,
                            ttl_short,
                            ttl_suspicious,
                            lang,
                        )
                    } else {
                        module_detail_text(detail)
                    }
                };
                let running_count = modules
                    .iter()
                    .filter(|module| module.state == ModuleState::Running)
                    .count();
                let total_count = modules.len();
                design::panel(ui, |ui| {
                    let p = design::pal(ui);
                    let view_width = ui.available_width();
                    let labels = [
                        lang.pick("模块", "Module"),
                        lang.pick("中文名称", "Chinese name"),
                        lang.pick("状态", "State"),
                        lang.pick("开关", "Switch"),
                        lang.pick("重启", "Restarts"),
                        lang.pick("详情", "Detail"),
                    ];
                    let widths = [140.0, 140.0, 84.0, 84.0, 56.0, 300.0];
                    let mut plan_slot: Option<TablePlan> = None;
                    design::panel_head(ui, lang.pick("功能总控", "Feature control"), |ui| {
                        if !modules.is_empty() {
                            plan_slot = Some(head_table_plan(
                                ui,
                                lang,
                                "health_modules_table",
                                &labels,
                                &widths,
                                view_width,
                            ));
                        }
                        ui.label(
                            design::muted(format!(
                                "{}/{} {}",
                                running_count,
                                total_count,
                                lang.pick("运行中", "running")
                            ))
                            .color(p.text3),
                        );
                    });
                    if modules.is_empty() {
                        design::empty(ui, lang.pick("暂无模块状态。", "No module status yet."));
                    } else if let Some(plan) = plan_slot {
                        let table_height = (ui.available_height() - 60.0).max(40.0);
                        render_plan_table_with(
                            ui,
                            lang,
                            plan,
                            &mut modules,
                            |module, column| match column {
                                0 => module.name.clone(),
                                1 => module_chinese_name(&module.name).to_string(),
                                2 => module_state_text(module.state, lang).to_string(),
                                3 => module
                                    .enabled
                                    .map(|enabled| {
                                        feature_toggle_button_label(enabled, lang).to_string()
                                    })
                                    .unwrap_or_default(),
                                4 => module.restarts.to_string(),
                                _ => module_detail(&module.name, &module.detail),
                            },
                            |ui, module, column| match column {
                                0 => {
                                    ui.label(design::mono(module.name.clone()));
                                }
                                1 => {
                                    ui.label(module_chinese_name(&module.name));
                                }
                                2 => {
                                    let tone = match module.state {
                                        ModuleState::Running => design::Tone::Ok,
                                        ModuleState::Failed => design::Tone::Bad,
                                        _ => design::Tone::Mute,
                                    };
                                    design::chip(ui, module_state_text(module.state, lang), tone);
                                }
                                3 => {
                                    let Some(enabled) = module.enabled else {
                                        ui.label(
                                            design::muted("—").color(design::pal(ui).text3),
                                        );
                                        return;
                                    };
                                    let label = feature_toggle_button_label(enabled, lang);
                                    let response = ui
                                        .add_enabled_ui(!op_in_flight, |ui| {
                                            design::button(ui, label)
                                        })
                                        .inner;
                                    if module.name == "dns-monitor" && !enabled {
                                        let (confirmed, _) = design::confirm_popup_state(
                                            ui,
                                            &response,
                                            "health_dns_monitor_enable",
                                            lang.pick(
                                                "开启后将启动独立 Npcap 抓包，仅解析 DNS 元数据（域名/TTL/绕过目标），不保存原始报文、不改变流量统计口径；启用后需重新确认隐私边界。",
                                                "Enabling starts a separate Npcap capture for DNS metadata only (domains/TTL/bypass target); raw packets are not stored and traffic statistics are unchanged.",
                                            ),
                                            lang.pick("确认开启", "Confirm enable"),
                                            lang.pick("取消", "Cancel"),
                                        );
                                        if confirmed {
                                            toggle_request =
                                                Some((module.name.clone(), true));
                                        }
                                    } else if response.clicked() {
                                        toggle_request =
                                            Some((module.name.clone(), !enabled));
                                    }
                                }
                                4 => {
                                    design::num_cell(ui, module.restarts.to_string());
                                }
                                _ => {
                                    let detail = module_detail(&module.name, &module.detail);
                                    design::hover_label(ui, detail);
                                }
                            },
                            |_, _| {},
                            Some(table_height),
                        );
                    }
                });
            }
            ServiceState::Offline(_) => {
                design::empty(
                    ui,
                    lang.pick(
                        "服务离线，请检查服务状态。",
                        "Service offline; check service status.",
                    ),
                );
            }
            ServiceState::Connecting => {
                ui.label(lang.pick("正在连接服务…", "Connecting to service…"));
            }
        }
        if let Some((feature, enabled)) = toggle_request {
            self.spawn_feature_toggle(&feature, enabled);
        }
    }
}
