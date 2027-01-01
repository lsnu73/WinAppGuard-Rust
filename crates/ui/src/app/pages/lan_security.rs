use super::super::*;

impl WagApp {
    pub(crate) fn ipv6_security_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.ipv6_view.clone();
        let local_error = self.ipv6_error.clone();
        let status_error = view
            .as_ref()
            .and_then(|view| view.status.last_error.as_deref())
            .map(str::trim)
            .filter(|err| !err.is_empty())
            .map(str::to_string);
        self.notify_page_error(
            "ipv6.last_error",
            status_error.map(|err| format!("{}: {err}", lang.pick("最近错误", "Last error"))),
        );
        self.notify_page_error(
            "ipv6.query",
            local_error
                .clone()
                .map(|err| format!("{}: {err}", lang.pick("查询失败", "Query failed"))),
        );

        if let Some(view) = &view {
            let status = &view.status;
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("状态", "Status"),
                        if status.enabled {
                            lang.pick("已启用", "Enabled")
                        } else {
                            lang.pick("未启用", "Disabled")
                        },
                        if status.enabled {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat(lang.pick("事件数", "Events"), status.event_count.to_string()),
                    design::stat(
                        lang.pick("封禁数", "Blocked"),
                        status.blocked_count.to_string(),
                    ),
                ],
            );
        } else if local_error.is_none() {
            ui.label(design::muted(lang.pick(
                "正在查询 IPv6 安全状态…",
                "Loading IPv6 security status…",
            )));
        }

        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("IPv6 防护操作", "IPv6 actions"), |ui| {
                let clear_response = design::button(ui, lang.pick("清空事件", "Clear events"));
                if design::confirm_popup(
                    ui,
                    &clear_response,
                    "ipv6_clear",
                    lang.pick(
                        "确认清空全部 IPv6 安全事件？",
                        "Clear all IPv6 security events?",
                    ),
                    lang.pick("确认清空", "Confirm clear"),
                    lang.pick("取消", "Cancel"),
                ) {
                    pending.push(PendingAction {
                        command: CLEAR_IPV6_SECURITY,
                        params: Value::Null,
                        label: lang
                            .pick("清空 IPv6 安全事件", "Clear IPv6 security events")
                            .to_string(),
                    });
                }
                if design::button(ui, lang.pick("重置已学习记录", "Reset learned entries")).clicked()
                {
                    pending.push(PendingAction {
                        command: RESET_IPV6_BASELINE,
                        params: Value::Null,
                        label: lang
                            .pick("重置 IPv6 已学习记录", "Reset learned IPv6 entries")
                            .to_string(),
                    });
                }
            });
            design::panel_body(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(design::label(lang.pick("信任 IPv6 地址", "Trust IPv6 address")));
                    design::singleline_input(ui, &mut self.ipv6_trust_input, "", 220.0);
                    let value = self.ipv6_trust_input.trim().to_string();
                    if design::button(ui, lang.pick("添加信任", "Trust")).clicked()
                        && !value.is_empty()
                    {
                        pending.push(PendingAction {
                            command: TRUST_IPV6,
                            params: json!({ "value": value.clone() }),
                            label: format!("{} {value}", lang.pick("信任 IPv6", "Trust IPv6")),
                        });
                    }
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(design::label(lang.pick("封禁 IPv6 来源", "Block IPv6 source")));
                    design::singleline_input(ui, &mut self.ipv6_block_ip_input, "", 220.0);
                    ui.label(design::muted(lang.pick("分钟", "Minutes")));
                    ui.add(
                        egui::DragValue::new(&mut self.ipv6_block_minutes_input).range(1..=1440),
                    );
                    let ip = self.ipv6_block_ip_input.trim().to_string();
                    if design::danger_button(ui, lang.pick("封禁", "Block")).clicked()
                        && !ip.is_empty()
                    {
                        pending.push(PendingAction {
                            command: BLOCK_IPV6,
                            params: json!({
                                "sourceIp": ip.clone(),
                                "category": "ipv6",
                                "minutes": self.ipv6_block_minutes_input,
                            }),
                            label: format!("{} {ip}", lang.pick("封禁 IPv6", "Block IPv6")),
                        });
                    }
                });
            });
        });
        ui.add_space(12.0);

        if let Some(view) = &view {
            if !view.trusted.is_empty() {
                ui.label(
                    design::muted(format!(
                        "{}: {}",
                        lang.pick("已信任", "Trusted"),
                        view.trusted.join(", ")
                    ))
                    .color(design::pal(ui).text2),
                );
                ui.add_space(8.0);
            }
            let selected = self.lan_security_list_tab;
            let mut next_tab = selected;
            let tabs = [
                (
                    LanSecurityListTab::Events,
                    LanSecurityListTab::Events.label(lang),
                ),
                (
                    LanSecurityListTab::Blocks,
                    LanSecurityListTab::Blocks.label(lang),
                ),
            ];
            match selected {
                LanSecurityListTab::Events => {
                    let ipv6_events: Vec<LanEventDto> = view
                        .events
                        .iter()
                        .filter(|event| event.category.eq_ignore_ascii_case("ipv6"))
                        .cloned()
                        .collect();
                    design::panel(ui, |ui| {
                        let full_width = ui.available_width();
                        let mut plan_slot = None;
                        design::panel_head_tabs(
                            ui,
                            |ui| {
                                next_tab = tab_switch(ui, selected, &tabs);
                            },
                            |ui| {
                                plan_slot = Some(lan_events_table_plan(
                                    ui,
                                    lang,
                                    "lan_events_table",
                                    full_width,
                                ));
                                ui.label(
                                    design::muted(ipv6_events.len().to_string())
                                        .color(design::pal(ui).text3),
                                );
                            },
                        );
                        if ipv6_events.is_empty() {
                            design::empty(ui, lang.pick("暂无 IPv6 事件。", "No IPv6 events yet."));
                        } else if let Some(plan) = plan_slot {
                            lan_events_table(ui, lang, plan, &ipv6_events, None, &mut pending);
                        }
                    });
                }
                LanSecurityListTab::Blocks => {
                    design::panel(ui, |ui| {
                        let full_width = ui.available_width();
                        let mut plan_slot = None;
                        design::panel_head_tabs(
                            ui,
                            |ui| {
                                next_tab = tab_switch(ui, selected, &tabs);
                            },
                            |ui| {
                                plan_slot = Some(lan_blocks_table_plan(
                                    ui,
                                    lang,
                                    "lan_blocks_table",
                                    full_width,
                                ));
                                ui.label(
                                    design::muted(view.blocks.len().to_string())
                                        .color(design::pal(ui).text3),
                                );
                            },
                        );
                        if view.blocks.is_empty() {
                            design::empty(ui, lang.pick("当前没有 IPv6 封禁。", "No IPv6 blocks."));
                        } else if let Some(plan) = plan_slot {
                            lan_blocks_table(ui, lang, plan, &view.blocks);
                        }
                    });
                }
            }
            if next_tab != selected {
                self.lan_security_list_tab = next_tab;
            }
        }
        self.flush_actions(pending);
    }

    pub(crate) fn dns_security_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.dns_security_view.clone();
        let local_error = self.dns_security_error.clone();
        let mut open_ip_detail: Option<String> = None;
        let status_error = view
            .as_ref()
            .and_then(|view| view.status.last_error.as_deref())
            .map(str::trim)
            .filter(|err| !err.is_empty())
            .map(str::to_string);
        self.notify_page_error(
            "dns_security.last_error",
            status_error.map(|err| format!("{}: {err}", lang.pick("最近错误", "Last error"))),
        );
        self.notify_page_error(
            "dns_security.query",
            local_error
                .clone()
                .map(|err| format!("{}: {err}", lang.pick("查询失败", "Query failed"))),
        );
        self.notify_page_error(
            "dns_security.monitor_query",
            self.dns_monitor_error.clone().map(|err| {
                format!(
                    "{}: {err}",
                    lang.pick("DNS 监控查询失败", "DNS monitor query failed")
                )
            }),
        );
        let monitor_status_error = self
            .dns_monitor_view
            .as_ref()
            .and_then(|monitor| monitor.status.last_error.as_deref())
            .map(str::trim)
            .filter(|err| !err.is_empty())
            .map(str::to_string);
        self.notify_page_error(
            "dns_security.monitor_status",
            monitor_status_error
                .map(|err| format!("{}: {err}", lang.pick("最近错误", "Last error"))),
        );

        let monitor = self.dns_monitor_view.clone();
        let mut stats_cells: Vec<design::StatCell> = Vec::new();
        if let Some(view) = &view {
            let status = &view.status;
            stats_cells.push(
                design::stat_tone(
                    lang.pick("状态", "Status"),
                    if status.enabled {
                        lang.pick("已启用", "Enabled")
                    } else {
                        lang.pick("未启用", "Disabled")
                    },
                    if status.enabled {
                        design::Tone::Ok
                    } else {
                        design::Tone::Warn
                    },
                )
                .with_tooltip(tip_text(Tip::LanSecurityStatus, lang)),
            );
            stats_cells.push(design::stat(
                lang.pick("事件数", "Events"),
                status.event_count.to_string(),
            ));
            stats_cells.push(design::stat(
                lang.pick("封禁数", "Blocked"),
                status.blocked_count.to_string(),
            ));
        }
        if let Some(monitor) = &monitor {
            stats_cells.extend(dns_monitor_stat_cells(&monitor.status, lang));
        }
        if !stats_cells.is_empty() {
            design::stats_strip(ui, &stats_cells);
        } else if local_error.is_none() {
            ui.label(design::muted(lang.pick(
                "正在查询 DNS 安全状态…",
                "Loading DNS security status…",
            )));
        }
        if let Some(monitor) = &monitor {
            let mut desired = monitor.settings.enabled || self.dns_monitor_confirm_enable;
            let mut enable_confirmed = false;
            let mut enable_popup_open = false;
            let before_max_records = self.dns_monitor_max_records_input;
            ui.add_space(8.0);
            design::panel(ui, |ui| {
                design::panel_head(
                    ui,
                    lang.pick("DNS 监控设置", "DNS monitor settings"),
                    |_| {},
                );
                design::form_grid(ui, |grid| {
                    grid.item_tooltip(
                        lang.pick("启用独立 DNS 监控", "Enable independent DNS monitor"),
                        tip_text(Tip::DnsMonitor, lang),
                        |ui| {
                            let response = ui.checkbox(&mut desired, lang.pick("启用", "Enable"));
                            if response.changed() {
                                if desired && !monitor.settings.enabled {
                                    self.dns_monitor_confirm_enable = true;
                                } else if !desired && monitor.settings.enabled {
                                    self.dns_monitor_confirm_enable = false;
                                    pending.push(PendingAction {
                                        command: CONFIGURE_DNS_MONITOR,
                                        params: json!({ "enabled": false }),
                                        label: lang
                                            .pick(
                                                "关闭独立 DNS 监控",
                                                "Disable independent DNS monitor",
                                            )
                                            .to_string(),
                                    });
                                    if let Some(view) = self.dns_monitor_view.as_mut() {
                                        view.settings.enabled = false;
                                        view.status.enabled = false;
                                        view.status.collecting = false;
                                    }
                                }
                            }
                            if self.dns_monitor_confirm_enable && !monitor.settings.enabled {
                                let (confirmed, open) = design::confirm_popup_state(
                                    ui,
                                    &response,
                                    "dns_monitor_enable",
                                    lang.pick(
                                        "开启后将启动独立 Npcap 抓包，仅解析 DNS 元数据（域名/TTL/绕过目标），不保存原始报文、不改变流量统计口径；启用后需重新确认隐私边界。",
                                        "Enabling starts a separate Npcap capture for DNS metadata only (domains/TTL/bypass target); raw packets are not stored and traffic statistics are unchanged.",
                                    ),
                                    lang.pick("确认开启", "Confirm enable"),
                                    lang.pick("取消", "Cancel"),
                                );
                                if confirmed {
                                    enable_confirmed = true;
                                }
                                enable_popup_open = open;
                            }
                        },
                    );
                    grid.item_tooltip(
                        lang.pick("最大记录数量", "Max records"),
                        tip_text(Tip::DnsMonitorMaxRecords, lang),
                        |ui| {
                            ui.add(
                                egui::DragValue::new(&mut self.dns_monitor_max_records_input)
                                    .range(
                                        contracts::DNS_MONITOR_MIN_MAX_RECORDS
                                            ..=contracts::DNS_MONITOR_MAX_MAX_RECORDS,
                                    )
                                    .speed(16),
                            );
                            ui.label(design::muted(lang.pick("条", "records")));
                        },
                    );
                });
            });
            let normalized =
                contracts::clamp_dns_monitor_max_records(self.dns_monitor_max_records_input);
            if normalized != self.dns_monitor_max_records_input {
                self.dns_monitor_max_records_input = normalized;
            }
            if self.dns_monitor_max_records_input != before_max_records {
                if let Some(view) = self.dns_monitor_view.as_mut() {
                    view.settings.max_records = self.dns_monitor_max_records_input;
                }
                self.schedule_auto_save(PendingAction {
                    command: CONFIGURE_DNS_MONITOR,
                    params: json!({ "maxRecords": self.dns_monitor_max_records_input }),
                    label: lang
                        .pick("应用 DNS 监控设置", "Apply DNS monitor settings")
                        .to_string(),
                });
            }
            if enable_confirmed {
                pending.push(PendingAction {
                    command: CONFIGURE_DNS_MONITOR,
                    params: json!({ "enabled": true }),
                    label: lang
                        .pick("开启独立 DNS 监控", "Enable independent DNS monitor")
                        .to_string(),
                });
                self.dns_monitor_confirm_enable = false;
                if let Some(view) = self.dns_monitor_view.as_mut() {
                    view.settings.enabled = true;
                    view.status.enabled = true;
                }
            } else if self.dns_monitor_confirm_enable && !enable_popup_open {
                self.dns_monitor_confirm_enable = false;
            }
        } else if view.is_some() && self.dns_monitor_error.is_none() {
            ui.add_space(4.0);
            ui.label(design::muted(lang.pick(
                "正在查询独立 DNS 监控状态…",
                "Loading DNS monitor status…",
            )));
        }
        ui.add_space(12.0);

        if let Some(view) = &view {
            let selected = self.lan_security_list_tab;
            let mut next_tab = selected;
            let tabs = [
                (
                    LanSecurityListTab::Events,
                    LanSecurityListTab::Events.label(lang),
                ),
                (
                    LanSecurityListTab::Blocks,
                    LanSecurityListTab::Blocks.label(lang),
                ),
            ];
            match selected {
                LanSecurityListTab::Events => {
                    design::panel(ui, |ui| {
                        let full_width = ui.available_width();
                        let mut plan_slot = None;
                        design::panel_head_tabs(
                            ui,
                            |ui| {
                                next_tab = tab_switch(ui, selected, &tabs);
                            },
                            |ui| {
                                plan_slot = Some(dns_events_table_plan(
                                    ui,
                                    lang,
                                    "dns_security_events_table",
                                    full_width,
                                ));
                                let clear_response =
                                    design::button(ui, lang.pick("清空事件", "Clear events"));
                                if design::confirm_popup(
                                    ui,
                                    &clear_response,
                                    "dns_security_clear",
                                    lang.pick(
                                        "确认清空全部 DNS 安全事件？",
                                        "Clear all DNS security events?",
                                    ),
                                    lang.pick("确认清空", "Confirm clear"),
                                    lang.pick("取消", "Cancel"),
                                ) {
                                    pending.push(PendingAction {
                                        command: CLEAR_DNS_SECURITY,
                                        params: Value::Null,
                                        label: lang
                                            .pick("清空 DNS 安全事件", "Clear DNS security events")
                                            .to_string(),
                                    });
                                }
                            },
                        );
                        if view.events.is_empty() {
                            design::empty(
                                ui,
                                lang.pick("暂无 DNS 安全事件。", "No DNS security events yet."),
                            );
                        } else if let Some(plan) = plan_slot {
                            let ip_ownership_enabled = self.ip_ownership_enabled;
                            dns_events_table(
                                ui,
                                lang,
                                plan,
                                &view.events,
                                ip_ownership_enabled,
                                &self.ip_ownership,
                                &self.ip_geo,
                                &mut open_ip_detail,
                            );
                        }
                    });
                }
                LanSecurityListTab::Blocks => {
                    design::panel(ui, |ui| {
                        let full_width = ui.available_width();
                        let mut plan_slot = None;
                        design::panel_head_tabs(
                            ui,
                            |ui| {
                                next_tab = tab_switch(ui, selected, &tabs);
                            },
                            |ui| {
                                plan_slot = Some(lan_blocks_table_plan(
                                    ui,
                                    lang,
                                    "lan_blocks_table",
                                    full_width,
                                ));
                                ui.label(
                                    design::muted(view.blocks.len().to_string())
                                        .color(design::pal(ui).text3),
                                );
                            },
                        );
                        if view.blocks.is_empty() {
                            design::empty(ui, lang.pick("当前没有 DNS 封禁。", "No DNS blocks."));
                        } else if let Some(plan) = plan_slot {
                            lan_blocks_table(ui, lang, plan, &view.blocks);
                        }
                    });
                }
            }
            if next_tab != selected {
                self.lan_security_list_tab = next_tab;
            }
        }
        if let Some(ip) = open_ip_detail {
            self.ip_detail = Some(ip);
            self.ip_detail_from_first_request = false;
        }
        self.flush_actions(pending);
    }

    pub(crate) fn name_resolution_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.name_res_view.clone();
        let local_error = self.name_res_error.clone();
        let status_error = view
            .as_ref()
            .and_then(|view| view.status.last_error.as_deref())
            .map(str::trim)
            .filter(|err| !err.is_empty())
            .map(str::to_string);
        self.notify_page_error(
            "name_resolution.last_error",
            status_error.map(|err| format!("{}: {err}", lang.pick("最近错误", "Last error"))),
        );
        self.notify_page_error(
            "name_resolution.query",
            local_error
                .clone()
                .map(|err| format!("{}: {err}", lang.pick("查询失败", "Query failed"))),
        );

        if let Some(view) = &view {
            let status = &view.status;
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("状态", "Status"),
                        if status.enabled {
                            lang.pick("已启用", "Enabled")
                        } else {
                            lang.pick("未启用", "Disabled")
                        },
                        if status.enabled {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat(lang.pick("事件数", "Events"), status.event_count.to_string()),
                    design::stat(
                        lang.pick("封禁数", "Blocked"),
                        status.blocked_count.to_string(),
                    ),
                ],
            );
        } else if local_error.is_none() {
            ui.label(design::muted(lang.pick(
                "正在查询名称解析安全状态…",
                "Loading name resolution security status…",
            )));
        }

        if let Some(view) = &view {
            if !view.trusted.is_empty() {
                ui.label(
                    design::muted(format!(
                        "{}: {}",
                        lang.pick("已信任 / 学习到的名称", "Trusted / learned names"),
                        view.trusted.join(", ")
                    ))
                    .color(design::pal(ui).text2),
                );
                ui.add_space(8.0);
            }
            let selected = self.lan_security_list_tab;
            let mut next_tab = selected;
            let tabs = [
                (
                    LanSecurityListTab::Events,
                    LanSecurityListTab::Events.label(lang),
                ),
                (
                    LanSecurityListTab::Blocks,
                    LanSecurityListTab::Blocks.label(lang),
                ),
            ];
            match selected {
                LanSecurityListTab::Events => {
                    design::panel(ui, |ui| {
                        let full_width = ui.available_width();
                        let mut plan_slot = None;
                        design::panel_head_tabs(
                            ui,
                            |ui| {
                                next_tab = tab_switch(ui, selected, &tabs);
                            },
                            |ui| {
                                plan_slot = Some(lan_events_table_plan(
                                    ui,
                                    lang,
                                    "lan_events_table",
                                    full_width,
                                ));
                                let clear_response =
                                    design::button(ui, lang.pick("清空事件", "Clear events"));
                                if design::confirm_popup(
                                    ui,
                                    &clear_response,
                                    "name_resolution_clear",
                                    lang.pick(
                                        "确认清空全部名称解析安全事件？",
                                        "Clear all name resolution security events?",
                                    ),
                                    lang.pick("确认清空", "Confirm clear"),
                                    lang.pick("取消", "Cancel"),
                                ) {
                                    pending.push(PendingAction {
                                        command: CLEAR_NAME_RESOLUTION,
                                        params: Value::Null,
                                        label: lang
                                            .pick(
                                                "清空名称解析安全事件",
                                                "Clear name resolution events",
                                            )
                                            .to_string(),
                                    });
                                }
                                ui.label(
                                    design::muted(view.events.len().to_string())
                                        .color(design::pal(ui).text3),
                                );
                            },
                        );
                        if view.events.is_empty() {
                            design::empty(
                                ui,
                                lang.pick(
                                    "暂无名称解析安全事件。",
                                    "No name resolution events yet.",
                                ),
                            );
                        } else if let Some(plan) = plan_slot {
                            lan_events_table(ui, lang, plan, &view.events, None, &mut pending);
                        }
                    });
                }
                LanSecurityListTab::Blocks => {
                    design::panel(ui, |ui| {
                        let full_width = ui.available_width();
                        let mut plan_slot = None;
                        design::panel_head_tabs(
                            ui,
                            |ui| {
                                next_tab = tab_switch(ui, selected, &tabs);
                            },
                            |ui| {
                                plan_slot = Some(lan_blocks_table_plan(
                                    ui,
                                    lang,
                                    "lan_blocks_table",
                                    full_width,
                                ));
                                ui.label(
                                    design::muted(view.blocks.len().to_string())
                                        .color(design::pal(ui).text3),
                                );
                            },
                        );
                        if view.blocks.is_empty() {
                            design::empty(
                                ui,
                                lang.pick("当前没有名称解析封禁。", "No name resolution blocks."),
                            );
                        } else if let Some(plan) = plan_slot {
                            lan_blocks_table(ui, lang, plan, &view.blocks);
                        }
                    });
                }
            }
            if next_tab != selected {
                self.lan_security_list_tab = next_tab;
            }
        }
        self.flush_actions(pending);
    }
}

fn dns_monitor_stat_cells(
    status: &contracts::DnsMonitorStatusDto,
    lang: Lang,
) -> Vec<crate::design::StatCell> {
    use crate::design;
    let mut cells = vec![
        design::stat_tone(
            lang.pick("DNS 监控", "DNS monitor"),
            if status.enabled {
                lang.pick("已启用", "Enabled")
            } else {
                lang.pick("未启用", "Disabled")
            },
            if status.enabled {
                design::Tone::Ok
            } else {
                design::Tone::Warn
            },
        )
        .with_tooltip(tip_text(Tip::DnsMonitorSwitch, lang)),
        design::stat_tone(
            lang.pick("采集", "Collecting"),
            if status.collecting {
                lang.pick("采集中", "Collecting")
            } else {
                lang.pick("未采集", "Not collecting")
            },
            if status.collecting {
                design::Tone::Ok
            } else {
                design::Tone::Warn
            },
        )
        .with_tooltip(tip_text(Tip::DnsMonitorCollecting, lang)),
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
        design::stat_tone(
            lang.pick("DNS 绕过", "DNS bypass"),
            status.bypass_count.to_string(),
            if status.bypass_count > 0 {
                design::Tone::Warn
            } else {
                design::Tone::Mute
            },
        )
        .with_tooltip(tip_text(Tip::DnsBypass, lang)),
        design::stat(
            lang.pick("TTL 域名", "TTL domains"),
            status.ttl_domains.to_string(),
        )
        .with_tooltip(tip_text(Tip::DnsTtl, lang)),
        design::stat_tone(
            lang.pick("短 TTL", "Short TTL"),
            status.ttl_short_domains.to_string(),
            if status.ttl_short_domains > 0 {
                design::Tone::Warn
            } else {
                design::Tone::Mute
            },
        )
        .with_tooltip(tip_text(Tip::DnsTtl, lang)),
        design::stat_tone(
            lang.pick("可疑 TTL", "Suspicious TTL"),
            status.ttl_suspicious_domains.to_string(),
            if status.ttl_suspicious_domains > 0 {
                design::Tone::Bad
            } else {
                design::Tone::Mute
            },
        )
        .with_tooltip(tip_text(Tip::DnsTtl, lang)),
    ];
    if let Some(remote) = status
        .bypass_last_remote
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let value = match status.bypass_last_unix_ms {
            Some(ts) => format!("{remote} {}", format_local_time(ts)),
            None => remote.to_string(),
        };
        cells.push(
            design::stat(
                lang.pick("最近 DNS 绕过目标", "Last DNS bypass target"),
                value,
            )
            .with_tooltip(tip_text(Tip::DnsBypass, lang)),
        );
    }
    cells
}

#[cfg(test)]
mod tests {
    use super::dns_monitor_stat_cells;
    use crate::design::Tone;
    use crate::i18n::Lang;
    use contracts::DnsMonitorStatusDto;

    fn sample_status() -> DnsMonitorStatusDto {
        DnsMonitorStatusDto {
            enabled: true,
            collecting: true,
            npcap_available: true,
            bypass_count: 3,
            bypass_last_remote: Some("8.8.8.8:53/udp".to_string()),
            bypass_last_unix_ms: None,
            ttl_domains: 10,
            ttl_short_domains: 2,
            ttl_suspicious_domains: 1,
            last_error: None,
        }
    }

    #[test]
    fn dns_monitor_stats_show_enabled_counts_and_target() {
        let cells = dns_monitor_stat_cells(&sample_status(), Lang::Zh);
        let labels: Vec<&str> = cells.iter().map(|cell| cell.label.as_str()).collect();
        assert_eq!(
            labels,
            vec![
                "DNS 监控",
                "采集",
                "Npcap",
                "DNS 绕过",
                "TTL 域名",
                "短 TTL",
                "可疑 TTL",
                "最近 DNS 绕过目标",
            ]
        );
        assert_eq!(cells[0].value, "已启用");
        assert_eq!(cells[0].tone, Some(Tone::Ok));
        assert_eq!(cells[1].value, "采集中");
        assert_eq!(cells[1].tone, Some(Tone::Ok));
        assert_eq!(cells[2].value, "可用");
        assert_eq!(cells[2].tone, Some(Tone::Ok));
        assert_eq!(cells[3].value, "3");
        assert_eq!(cells[3].tone, Some(Tone::Warn));
        assert_eq!(cells[4].value, "10");
        assert_eq!(cells[5].value, "2");
        assert_eq!(cells[5].tone, Some(Tone::Warn));
        assert_eq!(cells[6].value, "1");
        assert_eq!(cells[6].tone, Some(Tone::Bad));
        assert_eq!(cells[7].value, "8.8.8.8:53/udp");
        assert!(cells[0].tooltip.is_some());
        assert!(cells[2].tooltip.is_some());
        assert!(cells[3].tooltip.is_some());
        assert!(cells[4].tooltip.is_some());
        assert!(cells[5].tooltip.is_some());
        assert!(cells[6].tooltip.is_some());
    }

    #[test]
    fn dns_monitor_stats_handle_disabled_state_without_target() {
        let status = DnsMonitorStatusDto {
            enabled: false,
            collecting: false,
            npcap_available: false,
            bypass_count: 0,
            ttl_domains: 0,
            ttl_short_domains: 0,
            ttl_suspicious_domains: 0,
            ..DnsMonitorStatusDto::default()
        };
        let cells = dns_monitor_stat_cells(&status, Lang::En);
        let labels: Vec<&str> = cells.iter().map(|cell| cell.label.as_str()).collect();
        assert_eq!(
            labels,
            vec![
                "DNS monitor",
                "Collecting",
                "Npcap",
                "DNS bypass",
                "TTL domains",
                "Short TTL",
                "Suspicious TTL",
            ]
        );
        assert_eq!(cells[0].value, "Disabled");
        assert_eq!(cells[0].tone, Some(Tone::Warn));
        assert_eq!(cells[1].value, "Not collecting");
        assert_eq!(cells[1].tone, Some(Tone::Warn));
        assert_eq!(cells[2].value, "unavailable");
        assert_eq!(cells[2].tone, Some(Tone::Warn));
        assert_eq!(cells[3].value, "0");
        assert_eq!(cells[3].tone, Some(Tone::Mute));
        assert_eq!(cells[4].value, "0");
        assert_eq!(cells[5].value, "0");
        assert_eq!(cells[5].tone, Some(Tone::Mute));
        assert_eq!(cells[6].value, "0");
        assert_eq!(cells[6].tone, Some(Tone::Mute));
    }

    #[test]
    fn dns_monitor_stats_blank_target_is_omitted() {
        let status = DnsMonitorStatusDto {
            bypass_last_remote: Some("  ".to_string()),
            bypass_last_unix_ms: Some(1_700_000_000_000),
            ..sample_status()
        };
        let cells = dns_monitor_stat_cells(&status, Lang::Zh);
        assert_eq!(cells.len(), 7);
    }
}
