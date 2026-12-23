use super::super::*;
use crate::design::ResponseTooltipExt as _;

impl WagApp {
    pub(crate) fn traffic_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.traffic_view.clone();
        let local_error = self.traffic_error.clone();

        if let Some(view) = &view {
            let status = &view.status;
            if !status.npcap_available {
                let warning = format!(
                    "{}: {}",
                    lang.pick(
                        "未检测到 Npcap，流量统计不可用",
                        "Npcap is not available; traffic stats are disabled",
                    ),
                    lang.pick(
                        "请安装 Npcap（安装时勾选 WinPcap 兼容模式），并确认 WinAppGuard 服务以管理员权限运行。",
                        "Install Npcap (enable WinPcap compatible mode) and ensure the WinAppGuard service runs as administrator.",
                    ),
                );
                egui::Frame::group(ui.style())
                    .stroke(egui::Stroke::new(1.0, TRAFFIC_WARN_COLOR))
                    .show(ui, |ui| {
                        ui.colored_label(TRAFFIC_WARN_COLOR, egui::RichText::new(warning).strong());
                    });
                ui.add_space(4.0);
            } else {
                ui.horizontal(|ui| {
                    let version = status
                        .npcap_version
                        .as_deref()
                        .map(str::trim)
                        .filter(|version| !version.is_empty());
                    let text = match version {
                        Some(version) => format!("Npcap {version}"),
                        None => "Npcap".to_string(),
                    };
                    let resp = ui.add(egui::Label::new(text).show_tooltip_when_elided(false));
                    if let Some(path) = status
                        .wpcap_path
                        .as_deref()
                        .map(str::trim)
                        .filter(|path| !path.is_empty())
                    {
                        resp.hover_tip(format!("wpcap: {path}"));
                    }
                });
            }

            let (state_text, state_tone) = if !status.collecting {
                (lang.pick("未采集", "Not collecting"), design::Tone::Warn)
            } else if status.paused {
                (lang.pick("已暂停", "Paused"), design::Tone::Warn)
            } else {
                (lang.pick("采集中", "Collecting"), design::Tone::Ok)
            };
            let adapter_value = if status.failed_adapter_count > 0 {
                format!(
                    "{} ({} {})",
                    status.adapter_count,
                    lang.pick("失败", "failed"),
                    status.failed_adapter_count
                )
            } else {
                status.adapter_count.to_string()
            };
            let adapter_cell = if status.failed_adapter_count > 0 {
                design::stat_tone(
                    lang.pick("网卡", "Adapters"),
                    adapter_value,
                    design::Tone::Warn,
                )
            } else {
                design::stat(lang.pick("网卡", "Adapters"), adapter_value)
            };
            let pps_value = if status.sampled {
                format!("~{}", status.pps)
            } else {
                status.pps.to_string()
            };
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("采集状态", "Capture status"),
                        state_text,
                        state_tone,
                    ),
                    design::stat(
                        lang.pick("上传速率", "Upload rate"),
                        format!("{}/s", format_bytes(status.rate_out_bps)),
                    ),
                    design::stat(
                        lang.pick("下载速率", "Download rate"),
                        format!("{}/s", format_bytes(status.rate_in_bps)),
                    ),
                    adapter_cell,
                    design::stat(
                        lang.pick("程序数", "Programs"),
                        view.programs.len().to_string(),
                    ),
                    design::stat("PPS", pps_value),
                    design::stat(lang.pick("丢包", "Dropped"), status.dropped.to_string()),
                ],
            );
        }
        let status_error = view
            .as_ref()
            .and_then(|v| v.status.last_error.as_deref())
            .map(str::trim)
            .filter(|err| !err.is_empty())
            .map(str::to_string);
        self.notify_page_error(
            "traffic.status",
            status_error.map(|err| format!("{}: {err}", lang.pick("最近错误", "Last error"))),
        );
        self.notify_page_error(
            "traffic.query",
            if view.is_none() {
                local_error.map(|err| {
                    format!(
                        "{}: {err}",
                        lang.pick("流量查询失败", "Traffic query failed")
                    )
                })
            } else {
                None
            },
        );
        ui.add_space(4.0);

        if let Some(view) = &view {
            let status = &view.status;
            let adapter_hover = view
                .adapters
                .iter()
                .map(|adapter| {
                    let mut line =
                        format!("{} ({}) {}", adapter.device, adapter.name, adapter.state);
                    if let Some(err) = adapter
                        .last_error
                        .as_deref()
                        .map(str::trim)
                        .filter(|err| !err.is_empty())
                    {
                        line.push_str(" - ");
                        line.push_str(err);
                    }
                    line
                })
                .collect::<Vec<_>>()
                .join("\n");
            let adapter_tooltip = if adapter_hover.is_empty() {
                lang.pick(
                    "选择用于流量统计的 Npcap 网卡，默认使用全部活动网卡。",
                    "Choose the Npcap adapter used for traffic stats; all active adapters are used by default.",
                )
                .to_string()
            } else {
                adapter_hover
            };
            let selected_device = status
                .device_name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty());
            let mut device_options: Vec<(String, String)> = view
                .devices
                .iter()
                .map(|device| (device.device.clone(), device.name.clone()))
                .collect();
            for adapter in &view.adapters {
                if !device_options
                    .iter()
                    .any(|(device, _)| device.eq_ignore_ascii_case(adapter.device.as_str()))
                {
                    device_options.push((adapter.device.clone(), adapter.name.clone()));
                }
            }
            let selected_text = if status.default_route_only {
                lang.pick("默认路由网卡", "Default route adapter")
                    .to_string()
            } else if let Some(name) = selected_device {
                device_options
                    .iter()
                    .find(|(device, description)| {
                        device.eq_ignore_ascii_case(name)
                            || description.eq_ignore_ascii_case(name)
                    })
                    .map(|(device, description)| {
                        if description.trim().is_empty() {
                            device.clone()
                        } else {
                            description.clone()
                        }
                    })
                    .unwrap_or_else(|| name.to_string())
            } else {
                lang.pick("全部网卡", "All adapters").to_string()
            };
            let mut selection: Option<(String, bool)> = None;
            let mut toggle_enabled: Option<bool> = None;
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("采集设置", "Collection settings"), |_| {});
                design::form_grid(ui, |grid| {
                    let mut enabled = !status.paused;
                    grid.item_tooltip(
                        lang.pick("流量采集", "Traffic collection"),
                        lang.pick(
                            "开启后通过 Npcap 抓包统计各程序与网卡的流量；关闭后暂停采集并保留已有统计。",
                            "When enabled, collects per-program and per-adapter traffic through Npcap; disabling pauses collection and keeps existing totals.",
                        ),
                        |ui| {
                            if ui
                                .checkbox(&mut enabled, lang.pick("启用", "Enable"))
                                .changed()
                            {
                                toggle_enabled = Some(enabled);
                            }
                        },
                    );
                    grid.item_tooltip(
                        lang.pick("监听网卡", "Capture adapter"),
                        &adapter_tooltip,
                        |ui| {
                            egui::ComboBox::from_id_salt("traffic_adapter_select")
                                .selected_text(selected_text.as_str())
                                .show_ui(ui, |ui| {
                                    if ui
                                        .selectable_label(
                                            selected_device.is_none() && !status.default_route_only,
                                            lang.pick("全部网卡", "All adapters"),
                                        )
                                        .clicked()
                                    {
                                        selection = Some((String::new(), false));
                                    }
                                    if ui
                                        .selectable_label(
                                            status.default_route_only,
                                            lang.pick("默认路由网卡", "Default route adapter"),
                                        )
                                        .clicked()
                                    {
                                        selection = Some((String::new(), true));
                                    }
                                    for (device, description) in &device_options {
                                        let label = if description.trim().is_empty() {
                                            device.clone()
                                        } else {
                                            description.clone()
                                        };
                                        let selected = selected_device.is_some_and(|name| {
                                            device.eq_ignore_ascii_case(name)
                                                || description.eq_ignore_ascii_case(name)
                                        });
                                        if ui.selectable_label(selected, label).clicked() {
                                            selection = Some((device.clone(), false));
                                        }
                                    }
                                });
                        },
                    );
                });
            });
            if let Some(enabled) = toggle_enabled {
                let label = if enabled {
                    lang.pick("继续采集", "Resume")
                } else {
                    lang.pick("暂停采集", "Pause")
                };
                pending.push(PendingAction {
                    command: CONFIGURE_TRAFFIC,
                    params: json!({ "paused": !enabled }),
                    label: label.to_string(),
                });
            }
            if let Some((device_name, default_route_only)) = selection {
                pending.push(PendingAction {
                    command: CONFIGURE_TRAFFIC,
                    params: json!({
                        "deviceName": device_name,
                        "defaultRouteOnly": default_route_only,
                    }),
                    label: lang
                        .pick("切换流量采集网卡", "Change traffic capture adapter")
                        .to_string(),
                });
            }
        }
        ui.add_space(12.0);
        if let Some(view) = &view {
            if view.status.sampled {
                egui::Frame::group(ui.style())
                    .stroke(egui::Stroke::new(1.0, TRAFFIC_CAUTION_COLOR))
                    .show(ui, |ui| {
                        ui.colored_label(
                            TRAFFIC_CAUTION_COLOR,
                            egui::RichText::new(lang.pick(
                                "高流量采样估算中（1/N 估算，数值为近似值）",
                                "High traffic sampling active (estimated values)",
                            ))
                            .strong(),
                        );
                    });
                ui.add_space(4.0);
            }
        }
        ui.add_space(6.0);

        let Some(view) = view else {
            if self.traffic_error.is_some() {
                design::empty(
                    ui,
                    lang.pick("暂无流量统计数据。", "No traffic data available."),
                );
            } else {
                ui.label(lang.pick(
                    "暂无流量统计数据，等待服务采集…",
                    "No traffic stats yet; waiting for the service to collect.",
                ));
            }
            self.flush_actions(pending);
            return;
        };

        design::panel(ui, |ui| {
            let peak_in = traffic_series_peak(&view.series.bytes_in);
            let peak_out = traffic_series_peak(&view.series.bytes_out);
            let p = design::pal(ui);
            let peak_text = format!(
                "{} {} · {} {}",
                lang.pick("下载峰值", "Download peak"),
                format_bytes(peak_in),
                lang.pick("上传峰值", "Upload peak"),
                format_bytes(peak_out)
            );
            design::panel_head_tabs(
                ui,
                |ui| {
                    ui.label(design::title(lang.pick("实时速率", "Real-time rate")));
                    ui.add_space(12.0);
                    ui.label(design::muted(peak_text).color(p.text3));
                },
                |ui| {
                    let clear_response = design::button(ui, lang.pick("清空", "Clear"));
                    if design::confirm_popup(
                        ui,
                        &clear_response,
                        "traffic_clear",
                        lang.pick(
                            "确认清空全部流量统计（累计值清零并重置趋势图）？",
                            "Clear all traffic stats (totals reset and chart cleared)?",
                        ),
                        lang.pick("确认清空", "Confirm clear"),
                        lang.pick("取消", "Cancel"),
                    ) {
                        pending.push(PendingAction {
                            command: CLEAR_TRAFFIC,
                            params: Value::Null,
                            label: lang.pick("清空流量统计", "Clear traffic stats").to_string(),
                        });
                    }
                },
            );
            design::panel_body(ui, |ui| {
                if peak_in.max(peak_out) == 0 {
                    design::empty(
                        ui,
                        lang.pick("暂无可绘制的流量数据", "No traffic data to plot yet"),
                    );
                } else {
                    traffic_series_chart(ui, lang, &view.series);
                }
                ui.vertical_centered(|ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        let (line_rect, _) = ui
                            .allocate_exact_size(egui::vec2(28.0, 18.0), egui::Sense::hover());
                        ui.painter().line_segment(
                            [
                                egui::pos2(line_rect.left(), line_rect.center().y),
                                egui::pos2(line_rect.right(), line_rect.center().y),
                            ],
                            egui::Stroke::new(2.0, TRAFFIC_IN_COLOR),
                        );
                        ui.label(design::label(lang.pick("下载", "Download")).color(TRAFFIC_IN_COLOR));
                        ui.add_space(20.0);
                        let (line_rect, _) = ui
                            .allocate_exact_size(egui::vec2(28.0, 18.0), egui::Sense::hover());
                        ui.painter().line_segment(
                            [
                                egui::pos2(line_rect.left(), line_rect.center().y),
                                egui::pos2(line_rect.right(), line_rect.center().y),
                            ],
                            egui::Stroke::new(2.0, TRAFFIC_OUT_COLOR),
                        );
                        ui.label(design::label(lang.pick("上传", "Upload")).color(TRAFFIC_OUT_COLOR));
                    });
                });
            });
        });
        ui.add_space(12.0);

        let view_programs = view.programs.clone();
        let view_adapters = view.adapters.clone();
        let mut new_search = self.traffic_search.clone();

        let mut render_programs = |ui: &mut egui::Ui| {
            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let labels = vec![
                    lang.text(Text::ColumnProcess),
                    lang.text(Text::ColumnPath),
                    lang.pick("上传", "Upload"),
                    lang.pick("下载", "Download"),
                    lang.pick("总计", "Total"),
                    lang.pick("最后活动", "Last active"),
                ];
                let defaults = vec![150.0, 220.0, 86.0, 86.0, 86.0, 150.0];
                let mut head_plan = None;
                let p = design::pal(ui);
                let head = ui.horizontal(|ui| {
                    ui.set_min_height(36.0);
                    ui.add_space(14.0);
                    ui.label(design::title(lang.pick("程序流量", "Program traffic")));
                    ui.add(
                        egui::TextEdit::singleline(&mut new_search)
                            .hint_text(lang.pick(
                                "按程序名、路径或 PID 过滤",
                                "Filter by program, path or PID",
                            ))
                            .desired_width(240.0),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(14.0);
                        head_plan = Some(head_table_plan(
                            ui,
                            lang,
                            "traffic_programs",
                            &labels,
                            &defaults,
                            full_width,
                        ));
                    });
                });
                ui.painter().hline(
                    head.response.rect.x_range(),
                    head.response.rect.bottom(),
                    egui::Stroke::new(1.0, p.border),
                );
                let mut plan = head_plan.expect("traffic programs table plan");
                if view_programs.is_empty() {
                    design::empty(
                        ui,
                        lang.pick(
                            "本次服务运行以来还没有统计到任何程序流量",
                            "No program traffic has been recorded since the service started",
                        ),
                    );
                    return;
                }
                let search = new_search.trim().to_string();
                let mut filtered = filtered_traffic_programs(&view_programs, &search);
                if filtered.is_empty() {
                    design::empty(
                        ui,
                        lang.pick(
                            "没有匹配当前过滤条件的程序流量。",
                            "No program traffic matches the current filter.",
                        ),
                    );
                    return;
                }
                table_sorted_rows(&mut filtered, &plan, |program, column| match column {
                    0 => program.name.clone(),
                    1 => program
                        .path
                        .as_deref()
                        .map(str::to_string)
                        .unwrap_or_default(),
                    2 => format!("{:020}", program.bytes_out),
                    3 => format!("{:020}", program.bytes_in),
                    4 => format!("{:020}", program.bytes_in.saturating_add(program.bytes_out)),
                    5 => format!("{:020}", program.last_seen_unix_ms.max(0)),
                    _ => String::new(),
                });
                let visible = plan.visible.clone();
                let mut pending_sort = None;
                table_scroll_ui(ui, "traffic_programs", |ui| {
                    let table = egui_extras::TableBuilder::new(ui)
                        .id_salt("traffic_programs")
                        .striped(false)
                        .resizable(true)
                        .auto_shrink([false, false])
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                    let table = table_add_columns(table, &plan.widths);
                    table
                        .header(28.0, |header| {
                            table_sortable_header(header, lang, &plan, &mut pending_sort);
                        })
                        .body(|body| {
                            body.rows(32.0, filtered.len(), |mut row| {
                                let program = filtered[row.index()];
                                for column in &visible {
                                    match column {
                                        0 => row.col(|ui| {
                                            let name = if program.name.trim().is_empty() {
                                                program.key.as_str()
                                            } else {
                                                program.name.as_str()
                                            };
                                            let mut hover = name.to_string();
                                            if !program.pids.is_empty() {
                                                let pids = program
                                                    .pids
                                                    .iter()
                                                    .map(u32::to_string)
                                                    .collect::<Vec<_>>()
                                                    .join(", ");
                                                hover.push_str(&format!("\nPID: {pids}"));
                                            }
                                            if !program.key.trim().is_empty() {
                                                hover.push_str(&format!("\n{}", program.key));
                                            }
                                            design::label_with_tooltip(ui, name, hover);
                                        }),
                                        1 => row.col(|ui| {
                                            let path = program
                                                .path
                                                .as_deref()
                                                .map(str::trim)
                                                .filter(|path| !path.is_empty());
                                            match path {
                                                Some(path) if program.is_path_known => {
                                                    design::hover_label(ui, design::mono(path));
                                                }
                                                Some(path) => {
                                                    design::label_with_tooltip(
                                                        ui,
                                                        lang.pick("(无法获取)", "(unavailable)"),
                                                        path,
                                                    );
                                                }
                                                None => {
                                                    design::label_with_tooltip(
                                                        ui,
                                                        lang.pick("(无法获取)", "(unavailable)"),
                                                        program.key.as_str(),
                                                    );
                                                }
                                            }
                                        }),
                                        2 => row.col(|ui| {
                                            design::num_cell(ui, format_bytes(program.bytes_out));
                                        }),
                                        3 => row.col(|ui| {
                                            design::num_cell(ui, format_bytes(program.bytes_in));
                                        }),
                                        4 => row.col(|ui| {
                                            design::num_cell(
                                                ui,
                                                format_bytes(
                                                    program
                                                        .bytes_in
                                                        .saturating_add(program.bytes_out),
                                                ),
                                            );
                                        }),
                                        5 => row.col(|ui| {
                                            let last = if program.last_seen_unix_ms > 0 {
                                                format_local_time(program.last_seen_unix_ms)
                                            } else {
                                                "-".to_string()
                                            };
                                            ui.label(design::mono(last));
                                        }),
                                        _ => row.col(|_ui| {}),
                                    };
                                }
                            });
                        });
                });
                table_finish_sort(ui, &mut plan, pending_sort);
            });
        };

        let render_adapters = |ui: &mut egui::Ui| {
            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let labels = vec![
                    lang.pick("设备", "Device"),
                    lang.pick("名称", "Name"),
                    lang.pick("状态", "State"),
                    lang.pick("上传", "Upload"),
                    lang.pick("下载", "Download"),
                    lang.pick("TCP 包", "TCP pkts"),
                    lang.pick("UDP 包", "UDP pkts"),
                    lang.pick("接收", "Received"),
                    lang.pick("丢包", "Dropped"),
                    lang.pick("错误", "Error"),
                ];
                let defaults = vec![
                    110.0, 110.0, 64.0, 78.0, 78.0, 72.0, 72.0, 78.0, 68.0, 100.0,
                ];
                let mut head_plan = None;
                design::panel_head(ui, lang.pick("网卡统计", "Adapter stats"), |ui| {
                    head_plan = Some(head_table_plan(
                        ui,
                        lang,
                        "traffic_adapters",
                        &labels,
                        &defaults,
                        full_width,
                    ));
                });
                let mut plan = head_plan.expect("traffic adapters table plan");
                if view_adapters.is_empty() {
                    design::empty(
                        ui,
                        lang.pick(
                            "暂无网卡统计（未采集或未找到 Npcap）。",
                            "No adapter stats yet (not collecting or Npcap not found).",
                        ),
                    );
                    return;
                }
                let mut adapters = view_adapters.clone();
                table_sorted_rows(&mut adapters, &plan, |adapter, column| match column {
                    0 => adapter.device.clone(),
                    1 => adapter.name.clone(),
                    2 => adapter.state.clone(),
                    3 => format!("{:020}", adapter.bytes_out),
                    4 => format!("{:020}", adapter.bytes_in),
                    5 => format!("{:020}", adapter.tcp_packets),
                    6 => format!("{:020}", adapter.udp_packets),
                    7 => format!("{:020}", adapter.received),
                    8 => format!("{:020}", adapter.dropped),
                    9 => adapter.last_error.clone().unwrap_or_default(),
                    _ => String::new(),
                });
                let visible = plan.visible.clone();
                let mut pending_sort = None;
                table_scroll_ui(ui, "traffic_adapters", |ui| {
                    let table = egui_extras::TableBuilder::new(ui)
                        .id_salt("traffic_adapters")
                        .striped(false)
                        .resizable(true)
                        .auto_shrink([false, false])
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                    let table = table_add_columns(table, &plan.widths);
                    table
                        .header(28.0, |header| {
                            table_sortable_header(header, lang, &plan, &mut pending_sort);
                        })
                        .body(|body| {
                            body.rows(32.0, adapters.len(), |mut row| {
                                let adapter = &adapters[row.index()];
                                for column in &visible {
                                    match column {
                                        0 => row.col(|ui| {
                                            design::hover_label(
                                                ui,
                                                design::mono(adapter.device.as_str()),
                                            );
                                        }),
                                        1 => row.col(|ui| {
                                            design::hover_label(ui, &adapter.name);
                                        }),
                                        2 => row.col(|ui| {
                                            let tone = match adapter.state.as_str() {
                                                "running" => design::Tone::Ok,
                                                "failed" => design::Tone::Bad,
                                                _ => design::Tone::Mute,
                                            };
                                            design::chip(ui, &adapter.state, tone)
                                                .hover_tip(&adapter.state);
                                        }),
                                        3 => row.col(|ui| {
                                            design::num_cell(ui, format_bytes(adapter.bytes_out));
                                        }),
                                        4 => row.col(|ui| {
                                            design::num_cell(ui, format_bytes(adapter.bytes_in));
                                        }),
                                        5 => row.col(|ui| {
                                            design::num_cell(ui, adapter.tcp_packets.to_string());
                                        }),
                                        6 => row.col(|ui| {
                                            design::num_cell(ui, adapter.udp_packets.to_string());
                                        }),
                                        7 => row.col(|ui| {
                                            design::num_cell(ui, adapter.received.to_string());
                                        }),
                                        8 => row.col(|ui| {
                                            design::num_cell(ui, adapter.dropped.to_string());
                                        }),
                                        9 => row.col(|ui| {
                                            match adapter
                                                .last_error
                                                .as_deref()
                                                .map(str::trim)
                                                .filter(|err| !err.is_empty())
                                            {
                                                Some(err) => {
                                                    design::label_with_tooltip(
                                                        ui,
                                                        design::label(err)
                                                            .color(TRAFFIC_WARN_COLOR),
                                                        err,
                                                    );
                                                }
                                                None => {
                                                    ui.label("-");
                                                }
                                            }
                                        }),
                                        _ => row.col(|_ui| {}),
                                    };
                                }
                            });
                        });
                });
                table_finish_sort(ui, &mut plan, pending_sort);
            });
        };

        if ui.available_width() >= 960.0 {
            design::split_columns(ui, 2, 12.0, |columns| {
                render_programs(&mut columns[0]);
                render_adapters(&mut columns[1]);
            });
        } else {
            render_programs(ui);
            ui.add_space(12.0);
            render_adapters(ui);
        }
        self.traffic_search = new_search;
        self.flush_actions(pending);
    }
}
