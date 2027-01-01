use super::super::*;
use crate::design::ResponseTooltipExt as _;

impl WagApp {
    pub(crate) fn protection_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut switch_tab: Option<ProtectionTab> = None;
        let p = design::pal(ui);
        let full_width = ui.available_width();
        let x_left = ui.cursor().min.x;
        let tabs = ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for tab in ProtectionTab::ALL {
                if design::sub_tab(ui, tab.label(lang), self.protection_tab == tab).clicked()
                    && self.protection_tab != tab
                {
                    switch_tab = Some(tab);
                }
            }
        });
        ui.painter().hline(
            egui::Rangef::new(x_left, x_left + full_width),
            tabs.response.rect.bottom(),
            egui::Stroke::new(1.0, p.border),
        );
        if let Some(tab) = switch_tab {
            self.protection_tab = tab;
            self.clear_page_error_notifications();
            let now = self.now_ms();
            self.force_refresh_protection(now);
        }
        ui.add_space(12.0);
        match self.protection_tab {
            ProtectionTab::ConfigIntegrity => self.config_integrity_section(ui),
            ProtectionTab::AntiScan => self.antiscan_section(ui),
            ProtectionTab::Lan => self.lan_section(ui),
        }
    }

    pub(crate) fn config_integrity_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.config_view.clone();
        let local_error = self.config_error.clone();

        if let Some(view) = &view {
            let status = &view.status;
            let baseline_time = status
                .baseline_unix_ms
                .map(format_local_time)
                .unwrap_or_else(|| "—".to_string());
            let mut cells = vec![
                design::stat_tone(
                    lang.pick("初始快照", "Snapshot"),
                    if status.baseline_ready {
                        lang.pick("快照已建立", "Snapshot ready")
                    } else {
                        lang.pick("快照未建立", "Snapshot missing")
                    },
                    if status.baseline_ready {
                        design::Tone::Ok
                    } else {
                        design::Tone::Warn
                    },
                )
                .with_tooltip(tip_text(Tip::ConfigSnapshot, lang)),
                design::stat(lang.pick("快照时间", "Snapshot time"), baseline_time),
                design::stat(lang.pick("项数", "Items"), status.item_count.to_string()),
            ];
            if status.changed_count > 0 {
                cells.push(design::stat_tone(
                    lang.pick("变化项", "Changed"),
                    status.changed_count.to_string(),
                    design::Tone::Warn,
                ));
            } else {
                cells.push(design::stat(
                    lang.pick("变化项", "Changed"),
                    status.changed_count.to_string(),
                ));
            }
            cells.push(design::stat(
                lang.pick("事件数", "Events"),
                status.event_count.to_string(),
            ));
            design::stats_strip(ui, &cells);
        }
        let last_error = view
            .as_ref()
            .and_then(|v| v.status.last_error.clone())
            .or(local_error);
        self.notify_page_error(
            "config.last_error",
            last_error
                .map(|err| format!("{}: {err}", lang.pick("最近错误", "Last error"))),
        );

        let selected = self.config_list_tab;
        let mut next_tab = selected;
        let tabs = [
            (ConfigListTab::Items, ConfigListTab::Items.label(lang)),
            (ConfigListTab::Events, ConfigListTab::Events.label(lang)),
        ];
        match selected {
            ConfigListTab::Items => {
                let labels = [
                    lang.pick("类型", "Kind"),
                    lang.pick("生效范围", "Applies to"),
                    lang.pick("状态变化", "Change"),
                    lang.pick("当前值", "Current"),
                    lang.pick("初始值", "Initial value"),
                ];
                let widths = [110.0, 180.0, 80.0, 240.0, 240.0];
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let mut items_plan = None;
                    design::panel_head_tabs(
                        ui,
                        |ui| {
                            next_tab = tab_switch(ui, selected, &tabs);
                        },
                        |ui| {
                            items_plan = Some(head_table_plan(
                                ui,
                                lang,
                                "config_items_table",
                                &labels,
                                &widths,
                                full_width,
                            ));
                            let clear_response =
                                design::button(ui, lang.pick("清空事件", "Clear events"));
                            if design::confirm_popup(
                                ui,
                                &clear_response,
                                "config_clear",
                                lang.pick(
                                    "确认清空本机配置完整性事件记录？",
                                    "Clear all local config integrity events?",
                                ),
                                lang.pick("确认清空", "Confirm clear"),
                                lang.pick("取消", "Cancel"),
                            ) {
                                pending.push(PendingAction {
                                    command: CLEAR_CONFIG_INTEGRITY,
                                    params: Value::Null,
                                    label: lang
                                        .pick("清空配置完整性事件", "Clear config events")
                                        .to_string(),
                                });
                            }
                            if design::primary_button(
                                ui,
                                lang.pick("重新生成快照", "New snapshot"),
                            )
                            .clicked()
                            {
                                pending.push(PendingAction {
                                    command: REBASELINE_CONFIG_INTEGRITY,
                                    params: Value::Null,
                                    label: lang.pick("重新生成快照", "New snapshot").to_string(),
                                });
                            }
                        },
                    );
                    let list_h = list_height(ui);
                    let Some(view) = &view else {
                        design::empty(
                            ui,
                            lang.pick(
                                "暂无本机配置完整性数据。",
                                "No local config integrity data yet.",
                            ),
                        );
                        return;
                    };
                    if view.items.is_empty() {
                        design::empty(
                            ui,
                            lang.pick("暂无配置项数据。", "No config items yet."),
                        );
                        return;
                    }
                    let mut plan = items_plan.expect("config items table plan");
                    let mut items = view.items.clone();
                    table_sorted_rows(&mut items, &plan, |item, column| match column {
                        0 => item.kind.clone(),
                        1 => config_scope_label(&item.kind, &item.scope, lang),
                        2 => item.changed.to_string(),
                        3 => item.current.clone(),
                        _ => item.baseline.clone(),
                    });
                    let visible = plan.visible.clone();
                    let mut pending_sort = None;
                    table_scroll_ui(ui, "config_items_table", |ui| {
                        let table = egui_extras::TableBuilder::new(ui)
                            .id_salt("config_items_table")
                            .striped(false)
                            .resizable(true)
                            .auto_shrink([false, false])
                            .min_scrolled_height(0.0)
                            .max_scroll_height(list_h)
                            .sense(egui::Sense::click())
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                        let table = table_add_columns(table, &plan.widths);
                        table
                            .header(28.0, |header| {
                                table_sortable_header(header, lang, &plan, &mut pending_sort);
                            })
                            .body(|body| {
                                body.rows(32.0, items.len(), |mut row| {
                                    let item = &items[row.index()];
                                    for column in &visible {
                                        row.col(|ui| match column {
                                            0 => {
                                                design::hover_label(
                                                    ui,
                                                    design::mono(item.kind.clone()),
                                                );
                                            }
                                            1 => {
                                                let scope =
                                                    config_scope_label(&item.kind, &item.scope, lang);
                                                design::hover_label(ui, scope);
                                            }
                                            2 => {
                                                let text = if item.changed {
                                                    lang.pick("已变化", "Changed")
                                                } else {
                                                    lang.pick("未变化", "Unchanged")
                                                };
                                                let tone = if item.changed {
                                                    design::Tone::Warn
                                                } else {
                                                    design::Tone::Mute
                                                };
                                                let response = design::chip(ui, text, tone);
                                                if !item.severity.trim().is_empty() {
                                                    response.hover_tip(&item.severity);
                                                }
                                            }
                                            3 => {
                                                let text = if item.current.is_empty() {
                                                    "—"
                                                } else {
                                                    item.current.as_str()
                                                };
                                                design::hover_label(ui, design::mono(text));
                                            }
                                            _ => {
                                                let text = if !item.baseline_exists
                                                    || item.baseline.is_empty()
                                                {
                                                    "—"
                                                } else {
                                                    item.baseline.as_str()
                                                };
                                                design::hover_label(ui, design::mono(text));
                                            }
                                        });
                                    }
                                });
                            });
                    });
                    table_finish_sort(ui, &mut plan, pending_sort);
                });
            }
            ConfigListTab::Events => {
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let labels = [
                        lang.pick("本地时间", "Local time"),
                        lang.pick("类型", "Kind"),
                        lang.pick("生效范围", "Applies to"),
                        lang.pick("摘要", "Summary"),
                        lang.pick("旧值", "Old"),
                        lang.pick("新值", "New"),
                    ];
                    let widths = [150.0, 100.0, 160.0, 240.0, 120.0, 120.0];
                    let mut plan_slot = None;
                    design::panel_head_tabs(
                        ui,
                        |ui| {
                            next_tab = tab_switch(ui, selected, &tabs);
                        },
                        |ui| {
                            plan_slot = Some(head_table_plan(
                                ui,
                                lang,
                                "config_events_table",
                                &labels,
                                &widths,
                                full_width,
                            ));
                            if let Some(view) = &view {
                                ui.label(
                                    design::muted(view.events.len().to_string())
                                        .color(design::pal(ui).text3),
                                );
                            }
                        },
                    );
                    let list_h = list_height(ui);
                    let Some(view) = &view else {
                        design::empty(
                            ui,
                            lang.pick(
                                "暂无本机配置完整性数据。",
                                "No local config integrity data yet.",
                            ),
                        );
                        return;
                    };
                    if view.events.is_empty() {
                        design::empty(
                            ui,
                            lang.pick("暂无配置变更事件。", "No config change events yet."),
                        );
                        return;
                    }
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
                            2 => config_scope_label(&event.kind, &event.scope, lang),
                            3 => event.summary.clone(),
                            4 => event.old_value.clone(),
                            _ => event.new_value.clone(),
                        },
                        |ui, event, column| match column {
                            0 => {
                                ui.label(design::mono(format_local_time(event.time_unix_ms)));
                            }
                            1 => {
                                design::hover_label(ui, design::mono(event.kind.clone()));
                            }
                            2 => {
                                let scope =
                                    config_scope_label(&event.kind, &event.scope, lang);
                                design::hover_label(ui, scope);
                            }
                            3 => {
                                design::hover_label(ui, event.summary.clone());
                            }
                            4 => {
                                let text = if event.old_value.is_empty() {
                                    "—"
                                } else {
                                    event.old_value.as_str()
                                };
                                design::hover_label(ui, design::mono(text));
                            }
                            _ => {
                                let text = if event.new_value.is_empty() {
                                    "—"
                                } else {
                                    event.new_value.as_str()
                                };
                                design::hover_label(ui, design::mono(text));
                            }
                        },
                        |_, _| {},
                        Some(list_h),
                    );
                });
            }
        }
        if next_tab != selected {
            self.config_list_tab = next_tab;
        }
        self.flush_actions(pending);
    }

    pub(crate) fn antiscan_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.antiscan_view.clone();
        let local_error = self.antiscan_error.clone();
        let status_error = view
            .as_ref()
            .and_then(|view| view.status.last_error.as_deref())
            .map(str::trim)
            .filter(|err| !err.is_empty())
            .map(str::to_string);
        self.notify_page_error(
            "antiscan.last_error",
            status_error.map(|err| format!("{}: {err}", lang.pick("最近错误", "Last error"))),
        );
        self.notify_page_error(
            "antiscan.query",
            local_error
                .clone()
                .map(|err| format!("{}: {err}", lang.pick("查询失败", "Query failed"))),
        );

        if let Some(view) = &view {
            let status = &view.status;
            let status_tone = if status.collecting {
                design::Tone::Ok
            } else {
                design::Tone::Warn
            };
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("状态", "Status"),
                        antiscan_status_text(status.enabled, status.collecting, lang),
                        status_tone,
                    )
                    .with_tooltip(tip_text(Tip::AntiScanStatus, lang)),
                    design::stat_tone(
                        "Npcap",
                        if status.npcap_available {
                            lang.pick("可用", "available")
                        } else {
                            lang.pick("不可用", "unavailable")
                        },
                        if status.npcap_available {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    )
                    .with_tooltip(tip_text(Tip::Npcap, lang)),
                    design::stat(
                        lang.pick("封禁数", "Blocked"),
                        status.blocked_count.to_string(),
                    ),
                    design::stat(lang.pick("事件数", "Events"), status.event_count.to_string()),
                    design::stat(
                        lang.pick("UDP 检测", "UDP detect"),
                        if status.detect_udp {
                            lang.pick("开", "on")
                        } else {
                            lang.pick("关", "off")
                        },
                    )
                    .with_tooltip(tip_text(Tip::AntiScanUdp, lang)),
                    design::stat(
                        lang.pick("ICMP 检测", "ICMP detect"),
                        if status.detect_icmp {
                            lang.pick("开", "on")
                        } else {
                            lang.pick("关", "off")
                        },
                    )
                    .with_tooltip(tip_text(Tip::AntiScanIcmp, lang)),
                ],
            );
            if status.udp_paused {
                ui.colored_label(
                    design::pal(ui).warn,
                    lang.pick(
                        "UDP 检测已暂停（丢包率过高）",
                        "UDP detection paused (high drops)",
                    ),
                );
            }
        } else if local_error.is_none() {
            ui.label(design::muted(lang.pick(
                "正在查询反扫描状态…",
                "Loading anti-scan status…",
            )));
        }

        let before_antiscan = (
            self.antiscan_enabled_input,
            self.antiscan_sensitivity_input.clone(),
            self.antiscan_detect_udp_input,
            self.antiscan_detect_icmp_input,
            self.antiscan_auto_block_input,
            self.antiscan_ttl_input,
            self.antiscan_allow_list_input.clone(),
        );
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("检测设置", "Detection settings"), |_| {});
            design::form_grid(ui, |grid| {
                grid.item(lang.pick("启用反扫描", "Enable anti-scan"), None, |ui| {
                    ui.checkbox(
                        &mut self.antiscan_enabled_input,
                        lang.pick("启用", "Enable"),
                    );
                });
                grid.item_tooltip(
                    lang.pick("敏感度", "Sensitivity"),
                    tip_text(Tip::AntiScanSensitivity, lang),
                    |ui| {
                        let current = if self.antiscan_sensitivity_input == "conservative" {
                            "conservative"
                        } else {
                            "standard"
                        };
                        egui::ComboBox::from_id_salt("antiscan_sensitivity")
                            .selected_text(antiscan_sensitivity_label(current, lang))
                            .show_ui(ui, |ui| {
                                for option in ANTISCAN_SENSITIVITIES {
                                    ui.selectable_value(
                                        &mut self.antiscan_sensitivity_input,
                                        option.to_string(),
                                        antiscan_sensitivity_label(option, lang),
                                    );
                                }
                            });
                    },
                );
                grid.item_full_row(lang.pick("检测与响应", "Detect & respond"), None, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(
                            &mut self.antiscan_detect_udp_input,
                            lang.pick("检测 UDP 扫描", "Detect UDP scans"),
                        )
                        .hover_tip(tip_text(Tip::AntiScanUdp, lang));
                        ui.checkbox(
                            &mut self.antiscan_detect_icmp_input,
                            lang.pick("检测 ICMP 扫描", "Detect ICMP scans"),
                        )
                        .hover_tip(tip_text(Tip::AntiScanIcmp, lang));
                    });
                });
                grid.item(
                    lang.pick("封禁时长", "Block TTL"),
                    None,
                    |ui| {
                        let ttl_unit = lang.pick("分钟", "min");
                        egui::ComboBox::from_id_salt("antiscan_ttl")
                            .selected_text(format!("{} {ttl_unit}", self.antiscan_ttl_input))
                            .show_ui(ui, |ui| {
                                for option in ANTISCAN_TTL_OPTIONS {
                                    ui.selectable_value(
                                        &mut self.antiscan_ttl_input,
                                        option,
                                        format!("{option} {ttl_unit}"),
                                    );
                                }
                            });
                        ui.checkbox(
                            &mut self.antiscan_auto_block_input,
                            lang.pick("自动封禁扫描源", "Auto-block scanners"),
                        );
                    },
                );
                grid.item_tooltip(
                    lang.pick("允许名单", "Allow list"),
                    tip_text(Tip::AntiScanAllowList, lang),
                    |ui| {
                        let entries = parse_allow_list(&self.antiscan_allow_list_input);
                        if design::button(ui, allow_list_summary(&entries, lang)).clicked() {
                            self.antiscan_allow_list_open = true;
                        }
                    },
                );
            });
        });
        if self.antiscan_allow_list_open {
            self.antiscan_allow_list_modal(ui, lang);
        }
        let after_antiscan = (
            self.antiscan_enabled_input,
            self.antiscan_sensitivity_input.clone(),
            self.antiscan_detect_udp_input,
            self.antiscan_detect_icmp_input,
            self.antiscan_auto_block_input,
            self.antiscan_ttl_input,
            self.antiscan_allow_list_input.clone(),
        );
        if before_antiscan != after_antiscan {
            let allow_list = parse_allow_list(&self.antiscan_allow_list_input);
            let sensitivity = if self.antiscan_sensitivity_input == "conservative" {
                "conservative"
            } else {
                "standard"
            };
            self.schedule_auto_save(PendingAction {
                command: CONFIGURE_ANTISCAN,
                params: json!({
                    "enabled": self.antiscan_enabled_input,
                    "sensitivity": sensitivity,
                    "detectUdp": self.antiscan_detect_udp_input,
                    "detectIcmp": self.antiscan_detect_icmp_input,
                    "autoBlock": self.antiscan_auto_block_input,
                    "blockTtlMinutes": self.antiscan_ttl_input,
                    "allowList": allow_list,
                }),
                label: lang
                    .pick("应用反扫描设置", "Apply anti-scan settings")
                    .to_string(),
            });
        }
        ui.add_space(12.0);

        let selected = self.antiscan_list_tab;
        let mut next_tab = selected;
        let tabs = [
            (AntiScanListTab::Events, AntiScanListTab::Events.label(lang)),
            (AntiScanListTab::Blocks, AntiScanListTab::Blocks.label(lang)),
        ];
        match selected {
            AntiScanListTab::Events => {
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let labels = [
                        lang.pick("时间", "Time"),
                        lang.pick("来源 IP", "Source IP"),
                        lang.pick("协议", "Proto"),
                        lang.pick("级别", "Severity"),
                        lang.pick("探测数", "Probes"),
                        lang.pick("端口数", "Ports"),
                        lang.pick("本机 IP 数", "Local IPs"),
                        lang.pick("摘要", "Summary"),
                    ];
                    let widths = [150.0, 130.0, 60.0, 70.0, 70.0, 70.0, 80.0, 240.0];
                    let mut plan_slot = None;
                    design::panel_head_tabs(
                        ui,
                        |ui| {
                            next_tab = tab_switch(ui, selected, &tabs);
                        },
                        |ui| {
                            plan_slot = Some(head_table_plan(
                                ui,
                                lang,
                                "antiscan_events_table",
                                &labels,
                                &widths,
                                full_width,
                            ));
                            let clear_response =
                                design::button(ui, lang.pick("清空事件", "Clear events"));
                            if design::confirm_popup(
                                ui,
                                &clear_response,
                                "antiscan_clear",
                                lang.pick(
                                    "确认清空全部反扫描事件？",
                                    "Clear all anti-scan events?",
                                ),
                                lang.pick("确认清空", "Confirm clear"),
                                lang.pick("取消", "Cancel"),
                            ) {
                                pending.push(PendingAction {
                                    command: CLEAR_ANTISCAN,
                                    params: Value::Null,
                                    label: lang
                                        .pick("清空反扫描事件", "Clear anti-scan events")
                                        .to_string(),
                                });
                            }
                        },
                    );
                    let list_h = list_height(ui);
                    let Some(view) = &view else {
                        design::empty(ui, lang.pick("暂无扫描事件。", "No scan events yet."));
                        return;
                    };
                    if view.events.is_empty() {
                        design::empty(ui, lang.pick("暂无扫描事件。", "No scan events yet."));
                        return;
                    }
                    let mut events = view.events.clone();
                    let mut settings = view.settings.clone();
                    // 右键加入允许名单以界面上的名单为准，避免用滞后的服务端快照覆盖刚改的条目。
                    settings.allow_list = parse_allow_list(&self.antiscan_allow_list_input);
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
                            1 => event.source_ip.clone(),
                            2 => event.protocol.clone(),
                            3 => event.severity.clone(),
                            4 => event.probe_count.to_string(),
                            5 => event.unique_ports.to_string(),
                            6 => event.unique_local_ips.to_string(),
                            _ => event.summary.clone(),
                        },
                        |ui, event, column| match column {
                            0 => {
                                ui.label(design::mono(format_local_time(event.time_unix_ms)));
                            }
                            1 => {
                                design::label_with_tooltip(
                                    ui,
                                    design::mono(event.source_ip.clone()),
                                    &event.source_ip,
                                );
                            }
                            2 => {
                                ui.label(event.protocol.to_ascii_uppercase());
                            }
                            3 => {
                                let tone = match event.severity.to_ascii_lowercase().as_str() {
                                    "high" => design::Tone::Bad,
                                    "medium" => design::Tone::Warn,
                                    _ => design::Tone::Mute,
                                };
                                design::chip(ui, &event.severity, tone);
                            }
                            4 => {
                                design::num_cell(ui, event.probe_count.to_string());
                            }
                            5 => {
                                design::num_cell(ui, event.unique_ports.to_string());
                            }
                            6 => {
                                design::num_cell(ui, event.unique_local_ips.to_string());
                            }
                            _ => {
                                design::hover_label(ui, &event.summary);
                            }
                        },
                        |event, response| {
                            antiscan_event_context_menu(
                                response,
                                &event.source_ip,
                                &settings,
                                lang,
                                &mut pending,
                                &mut self.antiscan_allow_list_input,
                            );
                        },
                        Some(list_h),
                    );
                });
            }
            AntiScanListTab::Blocks => {
                let block_count = view.as_ref().map(|v| v.blocks.len()).unwrap_or(0);
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let labels = [
                        lang.pick("来源 IP", "Source IP"),
                        lang.pick("创建时间", "Created"),
                        lang.pick("到期时间", "Expires"),
                        lang.pick("摘要", "Summary"),
                    ];
                    let widths = [130.0, 150.0, 150.0, 220.0];
                    let mut plan_slot = None;
                    design::panel_head_tabs(
                        ui,
                        |ui| {
                            next_tab = tab_switch(ui, selected, &tabs);
                        },
                        |ui| {
                            plan_slot = Some(head_table_plan(
                                ui,
                                lang,
                                "antiscan_blocks_table",
                                &labels,
                                &widths,
                                full_width,
                            ));
                            if design::button(ui, lang.pick("解除全部封禁", "Release all blocks"))
                                .clicked()
                            {
                                pending.push(PendingAction {
                                    command: RELEASE_ANTISCAN_BLOCK,
                                    params: json!({ "value": "" }),
                                    label: lang
                                        .pick("解除全部反扫描封禁", "Release all anti-scan blocks")
                                        .to_string(),
                                });
                            }
                            ui.label(
                                design::muted(block_count.to_string())
                                    .color(design::pal(ui).text3),
                            );
                        },
                    );
                    let list_h = list_height(ui);
                    let Some(view) = &view else {
                        design::empty(
                            ui,
                            lang.pick("当前没有封禁来源。", "No blocked sources."),
                        );
                        return;
                    };
                    if view.blocks.is_empty() {
                        design::empty(
                            ui,
                            lang.pick("当前没有封禁来源。", "No blocked sources."),
                        );
                        return;
                    }
                    let mut blocks: Vec<AntiScanBlockDto> = view.blocks.clone();
                    let Some(plan) = plan_slot else {
                        return;
                    };
                    render_plan_table_with(
                        ui,
                        lang,
                        plan,
                        &mut blocks,
                        |block, column| match column {
                            0 => block.source_ip.clone(),
                            1 => block.created_unix_ms.to_string(),
                            2 => block.expires_unix_ms.to_string(),
                            _ => block.summary.clone(),
                        },
                        |ui, block, column| match column {
                            0 => {
                                design::label_with_tooltip(
                                    ui,
                                    design::mono(block.source_ip.clone()),
                                    &block.source_ip,
                                );
                            }
                            1 => {
                                ui.label(design::mono(format_local_time(block.created_unix_ms)));
                            }
                            2 => {
                                ui.label(design::mono(format_local_time(block.expires_unix_ms)));
                            }
                            _ => {
                                design::hover_label(ui, &block.summary);
                            }
                        },
                        |block, response| {
                            antiscan_block_context_menu(
                                response,
                                &block.source_ip,
                                lang,
                                &mut pending,
                            );
                        },
                        Some(list_h),
                    );
                });
            }
        }
        if next_tab != selected {
            self.antiscan_list_tab = next_tab;
        }
        self.flush_actions(pending);
    }

    fn antiscan_allow_list_modal(&mut self, ui: &mut egui::Ui, lang: Lang) {
        use crate::design;

        let mut entries = parse_allow_list(&self.antiscan_allow_list_input);
        let mut changed = false;
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::unique("wag_antiscan_allow_list_modal"))
            .backdrop_color(egui::Color32::from_black_alpha(110))
            .frame(
                egui::Frame::new()
                    .fill(design::pal(ui).panel)
                    .stroke(egui::Stroke::new(1.0, design::pal(ui).border))
                    .inner_margin(egui::Margin::same(16))
                    .corner_radius(egui::CornerRadius::same(6)),
            )
            .show(ui.ctx(), |ui| {
                ui.set_width(520.0);
                ui.horizontal(|ui| {
                    ui.label(design::title(lang.pick("允许名单", "Allow list")));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if design::button(ui, lang.pick("关闭", "Close")).clicked() {
                            close = true;
                        }
                    });
                });
                ui.add_space(8.0);
                if entries.is_empty() {
                    design::empty(
                        ui,
                        lang.pick(
                            "名单为空，扫描来源都会被检测并可能被封禁。",
                            "Empty; every scanner is detected and may be blocked.",
                        ),
                    );
                } else {
                    let mut remove_index: Option<usize> = None;
                    egui::ScrollArea::vertical()
                        .id_salt("wag_antiscan_allow_list_scroll")
                        .max_height(260.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            for (index, entry) in entries.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    ui.label(design::mono(entry.clone()));
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if design::button(
                                                ui,
                                                lang.pick("移除", "Remove"),
                                            )
                                            .clicked()
                                            {
                                                remove_index = Some(index);
                                            }
                                        },
                                    );
                                });
                                if index + 1 < entries.len() {
                                    design::field_row_divider(ui);
                                }
                            }
                        });
                    if let Some(index) = remove_index {
                        entries = allow_list_removed(&entries, index);
                        changed = true;
                    }
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    design::singleline_input(
                        ui,
                        &mut self.antiscan_allow_list_add_input,
                        lang.pick("IP 或网段", "IP or subnet"),
                        240.0,
                    );
                    if design::primary_button(ui, lang.pick("添加", "Add")).clicked() {
                        if let Some(updated) =
                            allow_list_added(&entries, &self.antiscan_allow_list_add_input)
                        {
                            entries = updated;
                            self.antiscan_allow_list_add_input.clear();
                            changed = true;
                        }
                    }
                });
            });
        if modal.should_close() || close {
            self.antiscan_allow_list_open = false;
        }
        if changed {
            self.antiscan_allow_list_input = allow_list_join(&entries);
        }
    }
}
