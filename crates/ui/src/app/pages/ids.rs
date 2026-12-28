use super::super::*;
use crate::design::ResponseTooltipExt as _;

impl WagApp {
    pub(crate) fn ids_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.ids_view.clone();
        let local_error = self.ids_error.clone();
        self.notify_page_error(
            "ids.query",
            local_error
                .clone()
                .map(|err| format!("{}: {err}", lang.pick("查询失败", "Query failed"))),
        );
        let ioc_error = view
            .as_ref()
            .and_then(|view| view.status.ioc_last_error.as_deref())
            .map(str::trim)
            .filter(|err| !err.is_empty())
            .map(str::to_string);
        self.notify_page_error(
            "ids.ioc",
            ioc_error.map(|err| format!("{}: {err}", lang.pick("IOC 最近错误", "IOC last error"))),
        );
        if let Some(view) = &view {
            let status = &view.status;
            let mut cells = vec![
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
                .with_tooltip(tip_text(Tip::IdsCollecting, lang)),
                design::stat(
                    lang.pick("敏感度", "Sensitivity"),
                    ids_sensitivity_label(&status.sensitivity, lang),
                )
                .with_tooltip(tip_text(Tip::IdsSensitivity, lang)),
                design::stat(lang.pick("流数量", "Flows"), status.flow_count.to_string())
                    .with_tooltip(tip_text(Tip::IdsFlowCount, lang)),
                design::stat(
                    lang.pick("事件 / 丢失", "Events / lost"),
                    format!("{} / {}", status.events_seen, status.events_lost),
                )
                .with_tooltip(tip_text(Tip::IdsEventsLost, lang)),
                design::stat_tone(
                    lang.pick("告警（新/总）", "Alerts (new/total)"),
                    format!("{} / {}", status.alerts_new, status.alerts_total),
                    if status.alerts_new > 0 {
                        design::Tone::Warn
                    } else {
                        design::Tone::Mute
                    },
                )
                .with_tooltip(tip_text(Tip::IdsAlerts, lang)),
                design::stat(
                    lang.pick("抑制数", "Suppressions"),
                    status.suppression_count.to_string(),
                )
                .with_tooltip(tip_text(Tip::IdsSuppressions, lang)),
                design::stat_tone(
                    "IOC",
                    if status.ioc_loaded {
                        lang.pick("已加载", "loaded")
                    } else {
                        lang.pick("未加载", "not loaded")
                    },
                    if status.ioc_loaded {
                        design::Tone::Ok
                    } else {
                        design::Tone::Mute
                    },
                )
                .with_tooltip(tip_text(Tip::IdsIocLoaded, lang)),
                design::stat(
                    lang.pick("IOC 匹配 / 坏行", "IOC matches / bad"),
                    format!("{} / {}", status.ioc_matches, status.ioc_bad_lines),
                )
                .with_tooltip(tip_text(Tip::IdsIocMatches, lang)),
                design::stat_tone(
                    lang.pick("IOC 来源时间", "IOC source"),
                    status
                        .ioc_source_unix_ms
                        .map(format_local_time)
                        .unwrap_or_else(|| "-".to_string()),
                    design::Tone::Mute,
                )
                .with_tooltip(tip_text(Tip::IdsIocSource, lang)),
            ];
            if status.ioc_dataset_ip_count > 0 || status.ioc_dataset_domain_count > 0 {
                cells.push(
                    design::stat(
                        lang.pick("IOC 数据集", "IOC dataset"),
                        format!(
                            "{} IP / {} {}",
                            status.ioc_dataset_ip_count,
                            status.ioc_dataset_domain_count,
                            lang.pick("域名", "domains")
                        ),
                    )
                    .with_tooltip(tip_text(Tip::IdsIocDataset, lang)),
                );
            }
            if let Some(last_alert) = status.last_alert_unix_ms {
                cells.push(design::stat(
                    lang.pick("最近告警", "Last alert"),
                    format_local_time(last_alert),
                ));
            }
            design::stats_strip(ui, &cells);
        } else if local_error.is_none() {
            ui.label(lang.pick("正在查询 IDS 状态…", "Loading IDS status…"));
            ui.add_space(8.0);
        }

        if let Some(view) = view.as_ref() {
            let status = &view.status;
            let ioc_state = ioc_panel_state(status);
            if matches!(
                ioc_state,
                IocPanelState::MissingFile | IocPanelState::NoEntries
            ) {
                let mut open_threatfox = false;
                let mut pick_ioc = false;
                design::panel(ui, |ui| {
                    design::panel_head(
                        ui,
                        lang.pick("IOC 数据缺失", "IOC data missing"),
                        |_| {},
                    );
                    design::panel_body(ui, |ui| {
                        let reason = if matches!(ioc_state, IocPanelState::NoEntries) {
                            lang.pick(
                                "IOC 文件存在但未解析出可用条目，请检查文件格式或调整最低置信度后重试。",
                                "The IOC file exists but no usable entries were parsed; check the file format or adjust the minimum confidence.",
                            )
                            .to_string()
                        } else {
                            format!(
                                "{}：{}",
                                lang.pick(
                                    "未找到 ThreatFox IOC 数据文件",
                                    "ThreatFox IOC data file not found"
                                ),
                                status.ioc_expected_path
                            )
                        };
                        ui.add(
                            egui::Label::new(design::label(reason).color(design::pal(ui).warn))
                                .wrap(),
                        );
                        ui.add(
                            egui::Label::new(
                                design::muted(lang.pick(
                                    "程序不会自动下载 IOC 文件；请打开下载页面导出 full.csv，或选择已下载的 CSV 文件导入。",
                                    "The app does not auto-download IOC data. Open the download page to export full.csv, or select a downloaded CSV file to import.",
                                ))
                                .color(design::pal(ui).text3),
                            )
                            .wrap(),
                        );
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            if design::button(
                                ui,
                                lang.pick(
                                    "打开 ThreatFox 下载页面",
                                    "Open ThreatFox download page",
                                ),
                            )
                            .clicked()
                            {
                                open_threatfox = true;
                            }
                            if design::primary_button(
                                ui,
                                lang.pick(
                                    "选择已下载的 CSV 文件",
                                    "Select downloaded CSV file",
                                ),
                            )
                            .clicked()
                            {
                                pick_ioc = true;
                            }
                        });
                        ui.add_space(4.0);
                        ui.label(
                            design::muted(format!(
                                "{}: {}",
                                lang.pick("目标路径", "Target path"),
                                status.ioc_expected_path
                            ))
                            .color(design::pal(ui).text3),
                        );
                    });
                });
                ui.add_space(12.0);
                if open_threatfox {
                    if let Err(err) =
                        crate::shell_ops::open_url("https://threatfox.abuse.ch/export/#csv")
                    {
                        self.push_toast(false, err);
                    }
                }
                if pick_ioc {
                    if let Some(path) = crate::file_dialog::pick_file(
                        lang.pick(
                            "选择 ThreatFox IOC CSV 文件",
                            "Select ThreatFox IOC CSV file",
                        ),
                        lang.pick("CSV 文件", "CSV files"),
                        "*.csv",
                    ) {
                        pending.push(PendingAction {
                            command: IMPORT_IDS_IOC,
                            params: json!({"sourcePath": path}),
                            label: lang
                                .pick("导入 ThreatFox IOC", "Import ThreatFox IOC")
                                .to_string(),
                        });
                    }
                }
            } else if matches!(
                ioc_state,
                IocPanelState::IdsDisabled | IocPanelState::RuleDisabled
            ) {
                let message = match ioc_state {
                    IocPanelState::IdsDisabled => lang.pick(
                        "IDS 尚未启用，因此不会加载 IOC 数据。",
                        "IDS is not enabled, so IOC data is not loaded.",
                    ),
                    _ => lang.pick(
                        "IOC 检测规则当前未勾选，因此不会加载 IOC 数据。",
                        "The IOC detection rule is unchecked, so IOC data is not loaded.",
                    ),
                };
                ui.label(design::muted(message).color(design::pal(ui).text3));
                ui.add_space(8.0);
            }
        }

        let ioc_count = view.as_ref().map(|v| v.status.ioc_count).unwrap_or(0);
        let before_ids = (
            self.ids_enabled_input,
            self.ids_sensitivity_input.clone(),
            self.ids_retention_input,
            self.ids_beaconing_input,
            self.ids_scan_input,
            self.ids_lateral_input,
            self.ids_dns_input,
            self.ids_ioc_input,
            self.ids_ioc_min_confidence_input,
        );
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("检测设置", "Detection settings"), |_| {});
            design::form_grid(ui, |grid| {
                grid.item(lang.pick("启用 IDS", "Enable IDS"), None, |ui| {
                    ui.checkbox(&mut self.ids_enabled_input, lang.pick("启用", "Enable"));
                });
                grid.item_tooltip(
                    lang.pick("敏感度", "Sensitivity"),
                    tip_text(Tip::IdsSensitivity, lang),
                    |ui| {
                        egui::ComboBox::from_id_salt("ids_sensitivity")
                            .selected_text(ids_sensitivity_label(&self.ids_sensitivity_input, lang))
                            .show_ui(ui, |ui| {
                                for option in IDS_SENSITIVITIES {
                                    ui.selectable_value(
                                        &mut self.ids_sensitivity_input,
                                        option.to_string(),
                                        ids_sensitivity_label(option, lang),
                                    );
                                }
                            });
                    },
                );
                grid.item_tooltip(
                    lang.pick("保留", "Retention"),
                    tip_text(Tip::IdsRetention, lang),
                    |ui| {
                        let unit = lang.pick("天", "days");
                        egui::ComboBox::from_id_salt("ids_retention")
                            .selected_text(format!("{} {unit}", self.ids_retention_input))
                            .show_ui(ui, |ui| {
                                for days in IDS_RETENTION_DAYS {
                                    ui.selectable_value(
                                        &mut self.ids_retention_input,
                                        days,
                                        format!("{days} {unit}"),
                                    );
                                }
                            });
                    },
                );
                grid.item_full_row_tooltip(
                    lang.pick("检测项", "Detection rules"),
                    tip_text(Tip::IdsRules, lang),
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(
                                &mut self.ids_beaconing_input,
                                lang.pick("Beaconing 检测", "Beaconing rule"),
                            )
                            .hover_tip(tip_text(Tip::IdsBeaconing, lang));
                            ui.checkbox(
                                &mut self.ids_scan_input,
                                lang.pick("扫描检测", "Scan rule"),
                            )
                            .hover_tip(tip_text(Tip::IdsScan, lang));
                            ui.checkbox(
                                &mut self.ids_lateral_input,
                                lang.pick("横向移动检测", "Lateral movement rule"),
                            )
                            .hover_tip(tip_text(Tip::IdsLateral, lang));
                            ui.checkbox(
                                &mut self.ids_dns_input,
                                lang.pick("DNS 检测", "DNS rule"),
                            )
                            .hover_tip(tip_text(Tip::IdsDnsRule, lang));
                            ui.checkbox(
                                &mut self.ids_ioc_input,
                                lang.pick("IOC 检测", "IOC rule"),
                            )
                            .hover_tip(tip_text(Tip::IdsIocRule, lang));
                        });
                    },
                );
                grid.item_tooltip(
                    lang.pick("IOC 最低置信度", "IOC min confidence"),
                    tip_text(Tip::IdsIocMinConfidence, lang),
                    |ui| {
                        egui::ComboBox::from_id_salt("ids_ioc_min_confidence")
                            .selected_text(self.ids_ioc_min_confidence_input.to_string())
                            .show_ui(ui, |ui| {
                                for value in IDS_IOC_MIN_CONFIDENCE {
                                    ui.selectable_value(
                                        &mut self.ids_ioc_min_confidence_input,
                                        value,
                                        value.to_string(),
                                    );
                                }
                            });
                        ui.label(
                            design::muted(format!("{} {}", lang.pick("条数", "count"), ioc_count))
                                .color(design::pal(ui).text3),
                        );
                    },
                );
            });
        });
        let after_ids = (
            self.ids_enabled_input,
            self.ids_sensitivity_input.clone(),
            self.ids_retention_input,
            self.ids_beaconing_input,
            self.ids_scan_input,
            self.ids_lateral_input,
            self.ids_dns_input,
            self.ids_ioc_input,
            self.ids_ioc_min_confidence_input,
        );
        if before_ids != after_ids {
            let settings = IdsSettingsDto {
                enabled: self.ids_enabled_input,
                sensitivity: if self.ids_sensitivity_input == "conservative" {
                    "conservative".to_string()
                } else {
                    "standard".to_string()
                },
                retention_days: self.ids_retention_input,
                beaconing_rule: self.ids_beaconing_input,
                scan_rule: self.ids_scan_input,
                lateral_rule: self.ids_lateral_input,
                dns_rule: self.ids_dns_input,
                ioc_rule: self.ids_ioc_input,
                ioc_min_confidence: self.ids_ioc_min_confidence_input,
            };
            let request = IdsCommandRequest {
                ids_settings: Some(settings),
                ..Default::default()
            };
            self.schedule_auto_save(PendingAction {
                command: CONFIGURE_IDS,
                params: serde_json::to_value(request).unwrap_or(Value::Null),
                label: lang.pick("应用 IDS 设置", "Apply IDS settings").to_string(),
            });
        }
        ui.add_space(12.0);

        let selected_tab = self.ids_list_tab;
        let mut next_tab = selected_tab;
        let tabs = [
            (IdsListTab::Alerts, IdsListTab::Alerts.label(lang)),
            (
                IdsListTab::Suppressions,
                IdsListTab::Suppressions.label(lang),
            ),
        ];
        let mut add_suppression = false;
        let mut open_ip_detail: Option<String> = None;
        match selected_tab {
            IdsListTab::Alerts => {
                let alerts_new = view.as_ref().map(|v| v.status.alerts_new).unwrap_or(0);
                let alerts_total = view.as_ref().map(|v| v.status.alerts_total).unwrap_or(0);
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let labels = [
                        lang.pick("时间", "Time"),
                        lang.pick("级别", "Severity"),
                        lang.pick("规则", "Rule"),
                        lang.pick("进程", "Process"),
                        "PID",
                        lang.pick("目标", "Target"),
                        lang.pick("证据", "Evidence"),
                        lang.pick("状态", "Status"),
                        lang.pick("远端", "Remote"),
                    ];
                    let widths = [140.0, 58.0, 120.0, 120.0, 54.0, 120.0, 160.0, 64.0, 130.0];
                    let mut plan_slot = None;
                    design::panel_head_tabs(
                        ui,
                        |ui| {
                            next_tab = tab_switch(ui, selected_tab, &tabs);
                        },
                        |ui| {
                            plan_slot = Some(head_table_plan(
                                ui,
                                lang,
                                "ids_alerts_table",
                                &labels,
                                &widths,
                                full_width,
                            ));
                            let clear_response =
                                design::danger_button(ui, lang.pick("清空", "Clear"));
                            if design::confirm_popup(
                                ui,
                                &clear_response,
                                "ids_clear",
                                lang.pick("确认清空全部 IDS 告警？", "Clear all IDS alerts?"),
                                lang.pick("确认清空", "Confirm clear"),
                                lang.pick("取消", "Cancel"),
                            ) {
                                pending.push(PendingAction {
                                    command: ALERT_IDS_CLEAR,
                                    params: Value::Null,
                                    label: lang
                                        .pick("清空 IDS 告警", "Clear IDS alerts")
                                        .to_string(),
                                });
                            }
                            if design::button(ui, lang.pick("全部已读", "Ack all")).clicked() {
                                pending.push(PendingAction {
                                    command: ALERT_IDS_ACK_ALL,
                                    params: Value::Null,
                                    label: lang
                                        .pick("全部 IDS 告警标为已读", "Ack all IDS alerts")
                                        .to_string(),
                                });
                            }
                            ui.label(
                                design::muted(format!(
                                    "{} {} / {} {}",
                                    lang.pick("新", "new"),
                                    alerts_new,
                                    lang.pick("总", "total"),
                                    alerts_total
                                ))
                                .color(design::pal(ui).text3),
                            );
                        },
                    );
                    design::panel_toolbar(ui, |ui| {
                        design::singleline_input(
                            ui,
                            &mut self.ids_search,
                            lang.pick(
                                "搜索规则、进程、目标、证据或远端",
                                "Filter by rule, process, target, evidence or remote",
                            ),
                            220.0,
                        );
                        ui.checkbox(
                            &mut self.ids_only_unread,
                            lang.pick("只看未读", "Only unread"),
                        );
                        ui.label(lang.pick("临时封禁分钟", "Block minutes"));
                        ui.add(
                            egui::DragValue::new(&mut self.ids_block_minutes_input).range(1..=1440),
                        );
                    });
                    if let Some(view) = &view {
                        let alerts = view.alerts.clone();
                        if alerts.is_empty() {
                            design::empty(ui, lang.pick("暂无 IDS 告警。", "No IDS alerts yet."));
                        } else {
                            let mut filtered: Vec<IdsAlertDto> =
                                filtered_ids_alerts(&alerts, &self.ids_search, self.ids_only_unread)
                                    .into_iter()
                                    .cloned()
                                    .collect();
                            if filtered.is_empty() {
                                design::empty(
                                    ui,
                                    lang.pick(
                                        "没有匹配当前条件的 IDS 告警。",
                                        "No IDS alerts match the current filter.",
                                    ),
                                );
                            } else {
                                let minutes = self.ids_block_minutes_input;
                                let ip_ownership_enabled = self.ip_ownership_enabled;
                                let ip_ownership = &self.ip_ownership;
                                let ip_geo = &self.ip_geo;
                                let list_h = list_height(ui);
                                let Some(plan) = plan_slot else {
                                    return;
                                };
                                render_plan_table_with(
                                    ui,
                                    lang,
                                    plan,
                                    &mut filtered,
                                    |alert, column| match column {
                                        0 => alert.time_unix_ms.to_string(),
                                        1 => alert.severity.clone(),
                                        2 => alert.rule_name.clone(),
                                        3 => alert.process_name.clone(),
                                        4 => alert.pid.to_string(),
                                        5 => alert.target.clone(),
                                        6 => alert.evidence.clone(),
                                        7 => alert.status.clone(),
                                        _ => alert.remote_address.clone().unwrap_or_default(),
                                    },
                                    |ui, alert, column| match column {
                                        0 => {
                                            ui.label(design::mono(format_local_time(
                                                alert.time_unix_ms,
                                            )));
                                        }
                                        1 => {
                                            ui.colored_label(
                                                severity_color(&alert.severity),
                                                &alert.severity,
                                            );
                                        }
                                        2 => {
                                            let rule = if alert.rule_name.trim().is_empty() {
                                                alert.rule_id.as_str()
                                            } else {
                                                alert.rule_name.as_str()
                                            };
                                            design::label_with_tooltip(
                                                ui,
                                                rule,
                                                format!("{} / {}", alert.rule_id, alert.rule_name),
                                            );
                                        }
                                        3 => {
                                            let name = if alert.process_name.trim().is_empty() {
                                                format!("PID {}", alert.pid)
                                            } else {
                                                alert.process_name.clone()
                                            };
                                            let hover = alert
                                                .process_path
                                                .clone()
                                                .unwrap_or_else(|| name.clone());
                                            design::label_with_tooltip(ui, name, hover);
                                        }
                                        4 => {
                                            design::num_cell(ui, alert.pid.to_string());
                                        }
                                        5 => {
                                            design::hover_label(ui, &alert.target);
                                        }
                                        6 => {
                                            design::hover_label(ui, &alert.evidence);
                                        }
                                        7 => {
                                            ui.label(ids_alert_status_label(&alert.status, lang));
                                        }
                                        _ => {
                                            let remote = format_remote(
                                                alert.remote_address.as_deref(),
                                                alert.remote_port,
                                            );
                                            remote_ip_cell(
                                                ui,
                                                lang,
                                                &remote,
                                                alert.remote_address.as_deref().unwrap_or(""),
                                                ip_ownership_enabled,
                                                ip_ownership,
                                                ip_geo,
                                                &mut open_ip_detail,
                                            );
                                        }
                                    },
                                    |alert, response| {
                                        ids_alert_context_menu(
                                            response,
                                            &alert.id,
                                            minutes,
                                            lang,
                                            &mut pending,
                                        );
                                    },
                                    Some(list_h),
                                );
                            }
                        }
                    }
                });
            }
            IdsListTab::Suppressions => {
                let suppression_count = view.as_ref().map(|v| v.suppressions.len()).unwrap_or(0);
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let labels = [
                        "ID",
                        lang.pick("规则", "Rule"),
                        lang.pick("进程", "Process"),
                        lang.pick("目标", "Target"),
                        lang.pick("到期", "Expires"),
                    ];
                    let widths = [120.0, 110.0, 180.0, 130.0, 160.0];
                    let mut plan_slot = None;
                    design::panel_head_tabs(
                        ui,
                        |ui| {
                            next_tab = tab_switch(ui, selected_tab, &tabs);
                        },
                        |ui| {
                            plan_slot = Some(head_table_plan(
                                ui,
                                lang,
                                "ids_suppressions_table",
                                &labels,
                                &widths,
                                full_width,
                            ));
                            ui.label(
                                design::muted(suppression_count.to_string())
                                    .color(design::pal(ui).text3),
                            );
                        },
                    );
                    design::panel_toolbar(ui, |ui| {
                        design::singleline_input(
                            ui,
                            &mut self.ids_supp_rule_input,
                            lang.pick("规则 ID *", "Rule ID *"),
                            120.0,
                        );
                        design::singleline_input(
                            ui,
                            &mut self.ids_supp_process_input,
                            lang.pick("进程路径/名", "Process path/name"),
                            200.0,
                        );
                        design::singleline_input(
                            ui,
                            &mut self.ids_supp_target_input,
                            lang.pick("目标", "Target"),
                            160.0,
                        );
                        egui::ComboBox::from_id_salt("ids_supp_duration")
                            .selected_text(ids_suppress_duration_label(
                                self.ids_supp_duration_input,
                                lang,
                            ))
                            .show_ui(ui, |ui| {
                                for index in 0..3 {
                                    ui.selectable_value(
                                        &mut self.ids_supp_duration_input,
                                        index,
                                        ids_suppress_duration_label(index, lang),
                                    );
                                }
                            });
                        if design::button(ui, lang.pick("添加抑制", "Add suppression")).clicked() {
                            add_suppression = true;
                        }
                    });
                    let list_h = list_height(ui);
                    if let Some(view) = &view {
                        if view.suppressions.is_empty() {
                            design::empty(ui, lang.pick("暂无抑制规则。", "No suppressions yet."));
                        } else {
                            let mut suppressions = view.suppressions.clone();
                            let Some(plan) = plan_slot else {
                                return;
                            };
                            render_plan_table_with(
                                ui,
                                lang,
                                plan,
                                &mut suppressions,
                                |suppression, column| match column {
                                    0 => suppression.id.clone(),
                                    1 => suppression.rule_id.clone(),
                                    2 => suppression.process_path.clone().unwrap_or_default(),
                                    3 => suppression.target.clone().unwrap_or_default(),
                                    4 => suppression
                                        .until_unix_ms
                                        .map(|ts| ts.to_string())
                                        .unwrap_or_default(),
                                    _ => String::new(),
                                },
                                |ui, suppression, column| match column {
                                    0 => {
                                        design::label_with_tooltip(
                                            ui,
                                            design::mono(suppression.id.clone()),
                                            &suppression.id,
                                        );
                                    }
                                    1 => {
                                        ui.label(&suppression.rule_id);
                                    }
                                    2 => {
                                        let process = suppression
                                            .process_path
                                            .clone()
                                            .or_else(|| suppression.process_name.clone())
                                            .unwrap_or_default();
                                        let text = if process.is_empty() {
                                            "-"
                                        } else {
                                            process.as_str()
                                        };
                                        design::hover_label(ui, text);
                                    }
                                    3 => {
                                        let target = suppression.target.as_deref().unwrap_or("-");
                                        design::hover_label(ui, target);
                                    }
                                    4 => {
                                        let text = suppression
                                            .until_unix_ms
                                            .map(format_local_time)
                                            .unwrap_or_else(|| {
                                                lang.pick("永久", "Permanent").to_string()
                                            });
                                        ui.label(design::mono(text));
                                    }
                                    _ => {}
                                },
                                |suppression, response| {
                                    ids_suppression_context_menu(
                                        response,
                                        &suppression.id,
                                        lang,
                                        &mut pending,
                                    );
                                },
                                Some(list_h),
                            );
                        }
                    }
                });
            }
        }
        if let Some(ip) = open_ip_detail {
            self.ip_detail = Some(ip);
            self.ip_detail_from_first_request = false;
        }
        if next_tab != selected_tab {
            self.ids_list_tab = next_tab;
        }
        if add_suppression {
            let rule_id = if self.ids_supp_rule_input.trim().is_empty() {
                "*".to_string()
            } else {
                self.ids_supp_rule_input.trim().to_string()
            };
            let process_input = self.ids_supp_process_input.trim().to_string();
            let process_path = if process_input.contains('\\') || process_input.contains('/') {
                Some(process_input.clone())
            } else {
                None
            };
            let process_name = if process_input.is_empty() || process_path.is_some() {
                None
            } else {
                Some(process_input.clone())
            };
            let target = self.ids_supp_target_input.trim().to_string();
            let suppress_hours = match self.ids_supp_duration_input {
                0 => Some(1),
                1 => Some(24),
                _ => None,
            };
            let suppression = IdsSuppressionDto {
                id: String::new(),
                rule_id,
                process_path,
                process_name,
                target: if target.is_empty() {
                    None
                } else {
                    Some(target)
                },
                until_unix_ms: None,
            };
            let request = IdsCommandRequest {
                ids_suppression: Some(suppression),
                ids_suppress_hours: suppress_hours,
                ..Default::default()
            };
            pending.push(PendingAction {
                command: ALERT_IDS_SUPPRESS,
                params: serde_json::to_value(request).unwrap_or(Value::Null),
                label: lang
                    .pick("添加 IDS 抑制规则", "Add IDS suppression")
                    .to_string(),
            });
        }
        self.flush_actions(pending);
    }
}
