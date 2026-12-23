use super::super::*;

impl WagApp {
    pub(crate) fn lan_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut switch_sub: Option<LanSubTab> = None;
        design::segmented_frame(ui, |ui| {
            for (index, sub) in LanSubTab::ALL.iter().enumerate() {
                let first = index == 0;
                let last = index + 1 == LanSubTab::ALL.len();
                if design::seg_item(ui, sub.label(lang), self.lan_sub_tab == *sub, first, last)
                    .clicked()
                    && self.lan_sub_tab != *sub
                {
                    switch_sub = Some(*sub);
                }
            }
        });
        if let Some(sub) = switch_sub {
            self.lan_sub_tab = sub;
            self.clear_page_error_notifications();
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::Lan, now) {
                self.spawn_lan_tab_query();
            }
        }
        ui.add_space(12.0);
        match self.lan_sub_tab {
            LanSubTab::Devices => self.lan_devices_section(ui),
            LanSubTab::Ipv6 => self.ipv6_security_section(ui),
            LanSubTab::DnsSecurity => self.dns_security_section(ui),
            LanSubTab::NameResolution => self.name_resolution_section(ui),
        }
    }

    pub(crate) fn lan_devices_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.lan_view.clone();
        let local_error = self.lan_error.clone();
        let status_error = view
            .as_ref()
            .and_then(|view| view.status.last_error.as_deref())
            .map(str::trim)
            .filter(|err| !err.is_empty())
            .map(str::to_string);
        self.notify_page_error(
            "lan.last_error",
            status_error.map(|err| format!("{}: {err}", lang.pick("最近错误", "Last error"))),
        );
        self.notify_page_error(
            "lan.query",
            local_error
                .clone()
                .map(|err| format!("{}: {err}", lang.pick("查询失败", "Query failed"))),
        );
        let scanning = view.as_ref().map(|v| v.scanning).unwrap_or(false);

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
                    .with_tooltip(tip_text(Tip::LanCollecting, lang)),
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
                        lang.pick("设备数", "Devices"),
                        status.device_count.to_string(),
                    ),
                    design::stat(lang.pick("事件数", "Events"), status.event_count.to_string()),
                    design::stat(
                        lang.pick("信任数", "Trusted"),
                        status.trusted_count.to_string(),
                    ),
                    design::stat(
                        lang.pick("封禁数", "Blocked"),
                        status.blocked_count.to_string(),
                    ),
                ],
            );
            if view.scanning {
                ui.colored_label(
                    design::pal(ui).warn,
                    lang.pick("主动扫描中…", "Scanning…"),
                );
            }
        } else if local_error.is_none() {
            ui.label(design::muted(lang.pick(
                "正在查询局域网状态…",
                "Loading LAN status…",
            )));
        }

        // 左栏：防护设置 + 扫描与已知设备。
        fn lan_left(
            ui: &mut egui::Ui,
            app: &mut WagApp,
            pending: &mut Vec<PendingAction>,
            scanning: bool,
            lang: Lang,
        ) {
            let before_lan = (
                app.lan_enabled_input,
                app.lan_auto_block_dhcp_input,
                app.lan_retention_days_input,
            );
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("防护设置", "Protection settings"), |_| {});
                design::form_grid(ui, |grid| {
                    grid.item(
                        lang.pick("启用局域网防护", "Enable LAN protection"),
                        None,
                        |ui| {
                            ui.checkbox(&mut app.lan_enabled_input, lang.pick("启用", "Enable"));
                        },
                    );
                    grid.item_tooltip(
                        lang.pick("自动封禁非法 DHCP", "Auto-block rogue DHCP"),
                        tip_text(Tip::LanAutoBlockDhcp, lang),
                        |ui| {
                            ui.checkbox(
                                &mut app.lan_auto_block_dhcp_input,
                                lang.pick("启用", "Enable"),
                            );
                        },
                    );
                    grid.item(lang.pick("保留天数", "Retention"), None, |ui| {
                        let unit = lang.pick("天", "days");
                        egui::ComboBox::from_id_salt("lan_retention")
                            .selected_text(format!("{} {unit}", app.lan_retention_days_input))
                            .show_ui(ui, |ui| {
                                for days in LAN_RETENTION_DAYS {
                                    ui.selectable_value(
                                        &mut app.lan_retention_days_input,
                                        days,
                                        format!("{days} {unit}"),
                                    );
                                }
                            });
                    });
                });
            });
            let after_lan = (
                app.lan_enabled_input,
                app.lan_auto_block_dhcp_input,
                app.lan_retention_days_input,
            );
            if before_lan != after_lan {
                app.schedule_auto_save(PendingAction {
                    command: CONFIGURE_LAN,
                    params: json!({
                        "enabled": app.lan_enabled_input,
                        "autoBlockDhcp": app.lan_auto_block_dhcp_input,
                        "retentionDays": app.lan_retention_days_input,
                    }),
                    label: lang
                        .pick("应用局域网设置", "Apply LAN settings")
                        .to_string(),
                });
            }
            ui.add_space(12.0);
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("扫描与已知设备", "Scan & known devices"), |_| {});
                design::panel_body(ui, |ui| {
                    let p = design::pal(ui);
                    ui.horizontal_wrapped(|ui| {
                        let scan_button = egui::Button::new(
                            design::label(lang.pick("主动扫描", "Scan now"))
                                .color(egui::Color32::WHITE),
                        )
                        .fill(p.accent)
                        .stroke(egui::Stroke::new(1.0, p.accent))
                        .min_size(egui::Vec2::new(0.0, 28.0))
                        .corner_radius(egui::CornerRadius::same(4));
                        if ui.add_enabled(!scanning, scan_button).clicked() {
                            pending.push(PendingAction {
                                command: SCAN_LAN,
                                params: Value::Null,
                                label: lang.pick("主动扫描局域网", "Scan LAN").to_string(),
                            });
                        }
                        if ui
                            .add_enabled(
                                scanning,
                                egui::Button::new(design::label(lang.pick(
                                    "停止扫描",
                                    "Stop scan",
                                )))
                                .min_size(egui::Vec2::new(0.0, 28.0)),
                            )
                            .clicked()
                        {
                            pending.push(PendingAction {
                                command: STOP_LAN_SCAN,
                                params: Value::Null,
                                label: lang.pick("停止局域网扫描", "Stop LAN scan").to_string(),
                            });
                        }
                        let reset_response =
                            design::button(ui, lang.pick("重置已知设备", "Reset known devices"));
                        if design::confirm_popup(
                            ui,
                            &reset_response,
                            "lan_baseline",
                            lang.pick(
                                "确认重置局域网已知设备列表？",
                                "Reset the known LAN device list?",
                            ),
                            lang.pick("确认重置", "Confirm reset"),
                            lang.pick("取消", "Cancel"),
                        ) {
                            pending.push(PendingAction {
                                command: RESET_LAN_BASELINE,
                                params: Value::Null,
                                label: lang
                                    .pick("重置局域网已知设备", "Reset known LAN devices")
                                    .to_string(),
                            });
                        }
                        let clear_response =
                            design::button(ui, lang.pick("清空事件", "Clear events"));
                        if design::confirm_popup(
                            ui,
                            &clear_response,
                            "lan_clear",
                            lang.pick("确认清空全部局域网事件？", "Clear all LAN events?"),
                            lang.pick("确认清空", "Confirm clear"),
                            lang.pick("取消", "Cancel"),
                        ) {
                            pending.push(PendingAction {
                                command: CLEAR_LAN,
                                params: Value::Null,
                                label: lang.pick("清空局域网事件", "Clear LAN events").to_string(),
                            });
                        }
                    });
                });
            });
        }

        // 右栏：信任设备 + 临时封禁。
        fn lan_right(
            ui: &mut egui::Ui,
            app: &mut WagApp,
            pending: &mut Vec<PendingAction>,
            lang: Lang,
        ) {
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("信任设备", "Trusted devices"), |ui| {
                    ui.label(
                        design::muted(lang.pick("MAC/IP", "MAC/IP"))
                            .color(design::pal(ui).text3),
                    );
                });
                design::panel_body(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut app.lan_trust_input)
                                .hint_text(lang.pick("MAC 或 IP", "MAC or IP"))
                                .desired_width(200.0),
                        );
                        let value = app.lan_trust_input.trim().to_string();
                        if design::button(ui, lang.pick("添加信任", "Trust")).clicked()
                            && !value.is_empty()
                        {
                            pending.push(PendingAction {
                                command: TRUST_LAN,
                                params: json!({ "value": value.clone() }),
                                label: format!(
                                    "{} {value}",
                                    lang.pick("信任设备", "Trust device")
                                ),
                            });
                        }
                        if design::button(ui, lang.pick("移除信任", "Untrust")).clicked()
                            && !value.is_empty()
                        {
                            pending.push(PendingAction {
                                command: UNTRUST_LAN,
                                params: json!({ "value": value.clone() }),
                                label: format!(
                                    "{} {value}",
                                    lang.pick("移除信任", "Untrust device")
                                ),
                            });
                        }
                    });
                });
            });
            ui.add_space(12.0);
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("临时封禁", "Temporary block"), |_| {});
                design::panel_body(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut app.lan_block_ip_input)
                                .hint_text(lang.pick("来源 IP", "Source IP"))
                                .desired_width(160.0),
                        );
                        let current_category = app.lan_block_category_input.clone();
                        egui::ComboBox::from_id_salt("lan_block_category")
                            .selected_text(current_category)
                            .show_ui(ui, |ui| {
                                for category in LAN_BLOCK_CATEGORIES {
                                    ui.selectable_value(
                                        &mut app.lan_block_category_input,
                                        category.to_string(),
                                        category,
                                    );
                                }
                            });
                        ui.add(
                            egui::DragValue::new(&mut app.lan_block_minutes_input)
                                .range(1..=1440),
                        );
                        ui.label(
                            design::muted(lang.pick("分钟", "Minutes"))
                                .color(design::pal(ui).text3),
                        );
                        let ip = app.lan_block_ip_input.trim().to_string();
                        if design::danger_button(ui, lang.pick("封禁", "Block")).clicked()
                            && !ip.is_empty()
                        {
                            pending.push(PendingAction {
                                command: BLOCK_LAN_DHCP,
                                params: json!({
                                    "sourceIp": ip.clone(),
                                    "category": app.lan_block_category_input.clone(),
                                    "minutes": app.lan_block_minutes_input,
                                }),
                                label: format!("{} {ip}", lang.pick("临时封禁", "Block IP")),
                            });
                        }
                    });
                });
            });
        }

        if ui.available_width() >= 960.0 {
            design::split_columns(ui, 2, 12.0, |cols| {
                cols[0].spacing_mut().item_spacing.y = 0.0;
                cols[1].spacing_mut().item_spacing.y = 0.0;
                lan_left(&mut cols[0], self, &mut pending, scanning, lang);
                lan_right(&mut cols[1], self, &mut pending, lang);
            });
        } else {
            lan_left(ui, self, &mut pending, scanning, lang);
            ui.add_space(12.0);
            lan_right(ui, self, &mut pending, lang);
        }
        ui.add_space(12.0);

        let selected = self.lan_devices_list_tab;
        let mut next_tab = selected;
        let tabs = [
            (
                LanDevicesListTab::Devices,
                LanDevicesListTab::Devices.label(lang),
            ),
            (
                LanDevicesListTab::Gateways,
                LanDevicesListTab::Gateways.label(lang),
            ),
            (LanDevicesListTab::Dhcp, LanDevicesListTab::Dhcp.label(lang)),
            (
                LanDevicesListTab::Events,
                LanDevicesListTab::Events.label(lang),
            ),
        ];
        match selected {
            LanDevicesListTab::Devices => {
                let device_count = view.as_ref().map(|v| v.devices.len()).unwrap_or(0);
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let labels = [
                        "MAC",
                        lang.pick("IP", "IP"),
                        lang.pick("主机名", "Hostname"),
                        lang.pick("厂商", "Vendor"),
                        lang.pick("首次发现", "First seen"),
                        lang.pick("最近发现", "Last seen"),
                        lang.pick("信任", "Trusted"),
                    ];
                    let widths = [130.0, 120.0, 130.0, 130.0, 145.0, 145.0, 70.0];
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
                                "lan_devices_table",
                                &labels,
                                &widths,
                                full_width,
                            ));
                            ui.label(
                                design::muted(device_count.to_string())
                                    .color(design::pal(ui).text3),
                            );
                        },
                    );
                    let Some(view) = &view else {
                        design::empty(ui, lang.pick("暂无设备记录。", "No devices yet."));
                        return;
                    };
                    if !view.trusted.is_empty() {
                        egui::Frame::new()
                            .inner_margin(egui::Margin::symmetric(14, 8))
                            .show(ui, |ui| {
                                ui.label(
                                    design::muted(format!(
                                        "{}: {}",
                                        lang.pick("已信任", "Trusted"),
                                        view.trusted.join(", ")
                                    ))
                                    .color(design::pal(ui).text2),
                                );
                            });
                    }
                    if view.devices.is_empty() {
                        design::empty(ui, lang.pick("暂无设备记录。", "No devices yet."));
                        return;
                    }
                    let mut devices = view.devices.clone();
                    let trusted = view.trusted.clone();
                    let Some(plan) = plan_slot else {
                        return;
                    };
                    let list_h = list_height(ui);
                    render_plan_table_with(
                        ui,
                        lang,
                        plan,
                        &mut devices,
                        |device, column| match column {
                            0 => device.mac.clone(),
                            1 => device.ip.clone(),
                            2 => device.hostname.clone(),
                            3 => device.vendor.clone(),
                            4 => device.first_seen_unix_ms.to_string(),
                            5 => device.last_seen_unix_ms.to_string(),
                            _ => device.trusted.to_string(),
                        },
                        |ui, device, column| {
                            let trusted_by_mac = trusted.iter().any(|entry| {
                                !entry.trim().is_empty()
                                    && entry.trim().eq_ignore_ascii_case(device.mac.trim())
                            });
                            let trusted_by_ip = !device.ip.trim().is_empty()
                                && trusted
                                    .iter()
                                    .any(|entry| entry.trim().eq_ignore_ascii_case(device.ip.trim()));
                            let is_trusted = device.trusted || trusted_by_mac || trusted_by_ip;
                            match column {
                                0 => {
                                    design::label_with_tooltip(
                                        ui,
                                        design::mono(device.mac.clone()),
                                        &device.mac,
                                    );
                                }
                                1 => {
                                    let ip = if device.ip.is_empty() {
                                        "-"
                                    } else {
                                        device.ip.as_str()
                                    };
                                    design::hover_label(ui, design::mono(ip));
                                }
                                2 => {
                                    let host = if device.hostname.is_empty() {
                                        "-"
                                    } else {
                                        device.hostname.as_str()
                                    };
                                    design::hover_label(ui, host);
                                }
                                3 => {
                                    design::hover_label(ui, &device.vendor);
                                }
                                4 => {
                                    ui.label(design::mono(format_local_time(
                                        device.first_seen_unix_ms,
                                    )));
                                }
                                5 => {
                                    ui.label(design::mono(format_local_time(
                                        device.last_seen_unix_ms,
                                    )));
                                }
                                6 => {
                                    if is_trusted {
                                        design::chip(
                                            ui,
                                            lang.pick("已信任", "Trusted"),
                                            design::Tone::Ok,
                                        );
                                    } else {
                                        ui.label("-");
                                    }
                                }
                                _ => {}
                            }
                        },
                        |device, response| {
                            let trusted_by_mac = trusted.iter().any(|entry| {
                                !entry.trim().is_empty()
                                    && entry.trim().eq_ignore_ascii_case(device.mac.trim())
                            });
                            let trusted_by_ip = !device.ip.trim().is_empty()
                                && trusted
                                    .iter()
                                    .any(|entry| entry.trim().eq_ignore_ascii_case(device.ip.trim()));
                            let is_trusted = device.trusted || trusted_by_mac || trusted_by_ip;
                            let trust_token = if trusted_by_ip && !trusted_by_mac {
                                device.ip.clone()
                            } else if !device.mac.trim().is_empty() {
                                device.mac.clone()
                            } else {
                                device.ip.clone()
                            };
                            lan_trust_context_menu(
                                response,
                                &trust_token,
                                is_trusted,
                                lang,
                                &mut pending,
                            );
                        },
                        Some(list_h),
                    );
                });
            }
            LanDevicesListTab::Gateways => {
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let labels = [
                        lang.pick("网关 IP", "Gateway IP"),
                        "MAC",
                        lang.pick("网卡", "Adapter"),
                        lang.pick("信任", "Trusted"),
                    ];
                    let widths = [140.0, 140.0, 220.0, 70.0];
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
                                "lan_gateways_table",
                                &labels,
                                &widths,
                                full_width,
                            ));
                        },
                    );
                    let Some(view) = &view else {
                        design::empty(
                            ui,
                            lang.pick("暂无网关信息。", "No gateway information yet."),
                        );
                        return;
                    };
                    if view.gateways.is_empty() {
                        design::empty(
                            ui,
                            lang.pick("暂无网关信息。", "No gateway information yet."),
                        );
                        return;
                    }
                    let mut gateways = view.gateways.clone();
                    let Some(plan) = plan_slot else {
                        return;
                    };
                    let list_h = list_height(ui);
                    render_plan_table_with(
                        ui,
                        lang,
                        plan,
                        &mut gateways,
                        |gateway, column| match column {
                            0 => gateway.ip.clone(),
                            1 => gateway.mac.clone(),
                            2 => gateway.adapter.clone(),
                            _ => gateway.trusted.to_string(),
                        },
                        |ui, gateway, column| match column {
                            0 => {
                                design::label_with_tooltip(
                                    ui,
                                    design::mono(gateway.ip.clone()),
                                    &gateway.ip,
                                );
                            }
                            1 => {
                                design::label_with_tooltip(
                                    ui,
                                    design::mono(gateway.mac.clone()),
                                    &gateway.mac,
                                );
                            }
                            2 => {
                                design::hover_label(ui, &gateway.adapter);
                            }
                            3 => {
                                if gateway.trusted {
                                    design::chip(
                                        ui,
                                        lang.pick("已信任", "Trusted"),
                                        design::Tone::Ok,
                                    );
                                } else {
                                    ui.label("-");
                                }
                            }
                            _ => {}
                        },
                        |gateway, response| {
                            let token = if !gateway.ip.trim().is_empty() {
                                gateway.ip.clone()
                            } else {
                                gateway.mac.clone()
                            };
                            lan_trust_context_menu(
                                response,
                                &token,
                                gateway.trusted,
                                lang,
                                &mut pending,
                            );
                        },
                        Some(list_h),
                    );
                });
            }
            LanDevicesListTab::Dhcp => {
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let labels = [
                        lang.pick("服务器 IP", "Server IP"),
                        "MAC",
                        lang.pick("网关", "Gateway"),
                        "DNS",
                        lang.pick("租期(秒)", "Lease(s)"),
                        lang.pick("信任", "Trusted"),
                    ];
                    let widths = [140.0, 140.0, 120.0, 160.0, 70.0, 70.0];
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
                                "lan_dhcp_table",
                                &labels,
                                &widths,
                                full_width,
                            ));
                        },
                    );
                    let Some(view) = &view else {
                        design::empty(
                            ui,
                            lang.pick("暂无 DHCP 服务器信息。", "No DHCP server information yet."),
                        );
                        return;
                    };
                    if view.dhcp_servers.is_empty() {
                        design::empty(
                            ui,
                            lang.pick("暂无 DHCP 服务器信息。", "No DHCP server information yet."),
                        );
                        return;
                    }
                    let mut dhcp_servers = view.dhcp_servers.clone();
                    let Some(plan) = plan_slot else {
                        return;
                    };
                    let list_h = list_height(ui);
                    render_plan_table_with(
                        ui,
                        lang,
                        plan,
                        &mut dhcp_servers,
                        |server, column| match column {
                            0 => server.server_ip.clone(),
                            1 => server.mac.clone(),
                            2 => server.gateway.clone(),
                            3 => server.dns.clone(),
                            4 => server.lease_seconds.to_string(),
                            _ => server.trusted.to_string(),
                        },
                        |ui, server, column| match column {
                            0 => {
                                design::label_with_tooltip(
                                    ui,
                                    design::mono(server.server_ip.clone()),
                                    &server.server_ip,
                                );
                            }
                            1 => {
                                design::label_with_tooltip(
                                    ui,
                                    design::mono(server.mac.clone()),
                                    &server.mac,
                                );
                            }
                            2 => {
                                design::label_with_tooltip(
                                    ui,
                                    design::mono(server.gateway.clone()),
                                    &server.gateway,
                                );
                            }
                            3 => {
                                design::label_with_tooltip(
                                    ui,
                                    design::mono(server.dns.clone()),
                                    &server.dns,
                                );
                            }
                            4 => {
                                design::num_cell(ui, server.lease_seconds.to_string());
                            }
                            5 => {
                                if server.trusted {
                                    design::chip(
                                        ui,
                                        lang.pick("已信任", "Trusted"),
                                        design::Tone::Ok,
                                    );
                                } else {
                                    ui.label("-");
                                }
                            }
                            _ => {}
                        },
                        |server, response| {
                            let token = if !server.server_ip.trim().is_empty() {
                                server.server_ip.clone()
                            } else {
                                server.mac.clone()
                            };
                            lan_trust_context_menu(
                                response,
                                &token,
                                server.trusted,
                                lang,
                                &mut pending,
                            );
                        },
                        Some(list_h),
                    );
                });
            }
            LanDevicesListTab::Events => {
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
                            if let Some(view) = &view {
                                ui.label(
                                    design::muted(view.events.len().to_string())
                                        .color(design::pal(ui).text3),
                                );
                            }
                        },
                    );
                    let Some(view) = &view else {
                        design::empty(ui, lang.pick("暂无局域网事件。", "No LAN events yet."));
                        return;
                    };
                    if view.events.is_empty() {
                        design::empty(ui, lang.pick("暂无局域网事件。", "No LAN events yet."));
                        return;
                    }
                    let events = view.events.clone();
                    let category = self.lan_block_category_input.clone();
                    let minutes = self.lan_block_minutes_input;
                    let Some(plan) = plan_slot else {
                        return;
                    };
                    lan_events_table(
                        ui,
                        lang,
                        plan,
                        &events,
                        Some((BLOCK_LAN_DHCP, category.as_str(), minutes)),
                        &mut pending,
                    );
                });
            }
        }
        if next_tab != selected {
            self.lan_devices_list_tab = next_tab;
        }
        self.flush_actions(pending);
    }
}
