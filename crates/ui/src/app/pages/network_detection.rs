use super::super::*;
use crate::design::ResponseTooltipExt as _;

impl WagApp {
    pub(crate) fn network_detection_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.network_view.clone();
        let local_error = self.network_error.clone();
        if let Some(err) = &local_error {
            ui.colored_label(
                design::pal(ui).bad,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
            ui.add_space(8.0);
        }
        if let Some(view) = &view {
            let status = &view.status;
            let engine_base = if status.running {
                lang.pick("运行中", "Running")
            } else if status.preparing {
                lang.pick("准备中", "Preparing")
            } else {
                lang.pick("停止", "Stopped")
            };
            let engine_value = if status.collecting {
                format!("{engine_base} · {}", lang.pick("采集中", "collecting"))
            } else {
                engine_base.to_string()
            };
            let engine_tone = if status.running {
                design::Tone::Ok
            } else if status.preparing {
                design::Tone::Warn
            } else {
                design::Tone::Mute
            };
            let capture_value = match status.capture_device_name.as_deref() {
                Some(name) if status.capture_device_fallback => {
                    format!("{name} ({})", lang.pick("已回退网卡", "fallback"))
                }
                Some(name) => name.to_string(),
                None => network_capture_selected_label(
                    &view.settings.capture_device_id,
                    &view.devices,
                    lang,
                ),
            };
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
                    )
                    .with_tooltip(tip_text(Tip::NetworkStatus, lang)),
                    design::stat_tone(lang.pick("引擎", "Engine"), engine_value, engine_tone)
                        .with_tooltip(tip_text(Tip::NetworkEngine, lang)),
                    design::stat(
                        lang.pick("Suricata / 规则版本", "Suricata / rules"),
                        format!(
                            "{} / {}",
                            status.suricata_version.as_deref().unwrap_or("-"),
                            status.rules_version.as_deref().unwrap_or("-")
                        ),
                    )
                    .with_tooltip(tip_text(Tip::NetworkSuricataVersion, lang)),
                    design::stat(
                        lang.pick("规则数", "Rule count"),
                        format!(
                            "{} ({})",
                            status.rule_count,
                            network_profile_label(&status.rule_profile, lang)
                        ),
                    )
                    .with_tooltip(tip_text(Tip::NetworkRuleCount, lang)),
                    design::stat(
                        lang.pick("事件 / 丢失", "Events / lost"),
                        format!("{} / {}", status.events_seen, status.events_lost),
                    )
                    .with_tooltip(tip_text(Tip::NetworkEvents, lang)),
                    design::stat_tone(
                        lang.pick("告警（新/总）", "Alerts (new/total)"),
                        format!("{} / {}", status.alerts_new, status.alerts_total),
                        if status.alerts_new > 0 {
                            design::Tone::Warn
                        } else {
                            design::Tone::Mute
                        },
                    )
                    .with_tooltip(tip_text(Tip::NetworkAlerts, lang)),
                    design::stat(
                        lang.pick("活动封禁", "Active blocks"),
                        status.active_blocks.to_string(),
                    )
                    .with_tooltip(tip_text(Tip::NetworkActiveBlocks, lang)),
                    design::stat_tone(
                        lang.pick("捕获网卡", "Capture device"),
                        capture_value,
                        design::Tone::Mute,
                    )
                    .with_tooltip(tip_text(Tip::NetworkCaptureDevice, lang)),
                    design::stat_tone(
                        "EVE",
                        status.eve_path.as_deref().unwrap_or("-"),
                        design::Tone::Mute,
                    )
                    .with_tooltip(tip_text(Tip::NetworkEve, lang)),
                ],
            );
            if let Some(note) = status
                .capture_device_note
                .as_deref()
                .map(str::trim)
                .filter(|note| !note.is_empty())
            {
                ui.label(design::muted(note).color(design::pal(ui).text3));
            }
            if let Some(err) = status
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|err| !err.is_empty() && !is_missing_rules_error_message(err))
            {
                ui.colored_label(
                    design::pal(ui).bad,
                    format!("{}: {err}", lang.pick("最近错误", "Last error")),
                );
            }
            ui.add_space(8.0);
        } else if local_error.is_none() {
            ui.label(lang.pick(
                "正在查询网络检测状态…",
                "Loading network detection status…",
            ));
            ui.add_space(8.0);
        }

        let mut open_suricata_page = false;
        let mut open_rules_page = false;
        let mut pick_rules = false;
        let mut auto_download_rules = false;
        let mut restart_network = false;
        let download_state = self
            .network_rules_download
            .as_ref()
            .map(RulesDownloadProgress::snapshot);
        let rules_downloading = download_state.is_some();
        let download_button_label = rules_download_button_label(lang, download_state);
        if let Some(view) = view.as_ref() {
            let status = &view.status;
            let engine_stopped = status.enabled && !status.running && !status.preparing;
            let suricata_missing = status.enabled && status.suricata_path.is_none();
            let rules_missing = status.enabled
                && (!status.rules_ready || !status.missing_rule_files.is_empty());
            if rules_missing {
                let message = network_missing_rules_toast(
                    lang,
                    status.rules_ready,
                    &status.rules_dir,
                    &status.missing_rule_files,
                );
                if self.network_rules_missing_toast.as_deref() != Some(message.as_str()) {
                    self.push_toast(false, message.clone());
                    self.network_rules_missing_toast = Some(message);
                }
            } else {
                self.network_rules_missing_toast = None;
            }
            if engine_stopped || suricata_missing || rules_missing {
                let op_busy = self.op_in_flight || rules_downloading;
                design::panel(ui, |ui| {
                    let palette = design::pal(ui);
                    design::panel_head(
                        ui,
                        lang.pick(
                            "引擎停止原因与解决办法",
                            "Engine stopped: reasons and fixes",
                        ),
                        |_| {},
                    );
                    design::panel_body(ui, |ui| {
                        if suricata_missing {
                            ui.add(
                                egui::Label::new(
                                    design::label(lang.pick(
                                        "未找到 Suricata 可执行文件 suricata.exe，引擎无法启动。",
                                        "Suricata executable suricata.exe was not found, so the engine cannot start.",
                                    ))
                                    .color(palette.warn),
                                )
                                .wrap(),
                            );
                            ui.label(
                                design::muted(lang.pick(
                                    "程序已查找以下路径：",
                                    "Searched paths:",
                                ))
                                .color(palette.text3),
                            );
                            for candidate in &status.suricata_candidates {
                                ui.label(design::mono(candidate.clone()).color(palette.text2));
                            }
                            ui.add(
                                egui::Label::new(
                                    design::muted(lang.pick(
                                        "请打开下载页面下载并安装 Suricata，安装完成后点击下方“重新检测并启动”。",
                                        "Open the download page to download and install Suricata, then click Re-check and start below.",
                                    ))
                                    .color(palette.text3),
                                )
                                .wrap(),
                            );
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if design::button(
                                    ui,
                                    lang.pick(
                                        "打开 Suricata 下载页面",
                                        "Open Suricata download page",
                                    ),
                                )
                                .clicked()
                                {
                                    open_suricata_page = true;
                                }
                            });
                            ui.add_space(8.0);
                        }
                        if rules_missing {
                            let title = if status.rules_ready {
                                lang.pick(
                                    "部分规则分类缺失：",
                                    "Some rule categories are missing:",
                                )
                            } else {
                                lang.pick("缺少 Suricata 规则文件：", "Suricata rule files are missing:")
                            };
                            ui.add(
                                egui::Label::new(
                                    design::label(format!("{title}{}", status.rules_dir))
                                        .color(palette.warn),
                                )
                                .wrap(),
                            );
                            if !status.missing_rule_files.is_empty() {
                                ui.label(
                                    design::mono(status.missing_rule_files.join(", "))
                                        .color(palette.text2),
                                );
                            }
                            ui.add(
                                egui::Label::new(
                                    design::muted(lang.pick(
                                        "可自动下载 ET Open 规则包并解压安装，也可打开下载链接手动下载后选择 .tar.gz 或 .rules 文件导入。",
                                        "You can auto-download and extract the ET Open rules archive, or open the download link and select a downloaded .tar.gz or .rules file to import.",
                                    ))
                                    .color(palette.text3),
                                )
                                .wrap(),
                            );
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.add_enabled_ui(!op_busy, |ui| {
                                    if design::primary_button(ui, download_button_label.clone())
                                        .clicked()
                                    {
                                        auto_download_rules = true;
                                    }
                                });
                                if design::button(
                                    ui,
                                    lang.pick("打开规则下载页面", "Open rules download page"),
                                )
                                .clicked()
                                {
                                    open_rules_page = true;
                                }
                                if design::button(
                                    ui,
                                    lang.pick(
                                        "选择规则包或 .rules 文件",
                                        "Select rules archive or .rules file",
                                    ),
                                )
                                .clicked()
                                {
                                    pick_rules = true;
                                }
                            });
                            ui.add_space(8.0);
                        }
                        if engine_stopped && !suricata_missing && !rules_missing {
                            ui.add(
                                egui::Label::new(
                                    design::label(lang.pick(
                                        "所需组件已就绪，但引擎尚未运行；点击下方按钮重新检测并启动。",
                                        "Required components are present but the engine is not running; re-check and start below.",
                                    ))
                                    .color(palette.warn),
                                )
                                .wrap(),
                            );
                        }
                        if engine_stopped {
                            if design::button(
                                ui,
                                lang.pick("重新检测并启动", "Re-check and start"),
                            )
                            .clicked()
                            {
                                restart_network = true;
                            }
                        }
                    });
                });
                ui.add_space(12.0);
            }
        }
        if open_suricata_page {
            if let Err(err) = crate::shell_ops::open_url(
                "https://www.openinfosecfoundation.org/download/windows/",
            ) {
                self.push_toast(false, err);
            }
        }
        if open_rules_page {
            if let Err(err) = crate::shell_ops::open_url(crate::download::ET_RULES_URL) {
                self.push_toast(false, err);
            }
        }
        if auto_download_rules {
            self.spawn_network_rules_download();
        }
        if pick_rules {
            if let Some(path) = crate::file_dialog::pick_file(
                lang.pick(
                    "选择 ET Open 规则包或规则文件",
                    "Select ET Open rules archive or rules file",
                ),
                lang.pick("规则包或规则文件", "Rules archive or .rules file"),
                "*.tar.gz;*.tgz;*.rules",
            ) {
                pending.push(PendingAction {
                    command: IMPORT_NETWORK_RULES,
                    params: json!({"sourcePath": path}),
                    label: lang
                        .pick("导入 Suricata 规则", "Import Suricata rules")
                        .to_string(),
                });
            }
        }
        if restart_network {
            let settings = view
                .as_ref()
                .map(|view| view.settings.clone())
                .unwrap_or_else(|| {
                    let categories: Vec<String> = NETWORK_RULE_CATEGORIES
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| self.network_categories_input[*index])
                        .map(|(_, category)| (*category).to_string())
                        .collect();
                    NetworkDetectionSettingsDto {
                        enabled: self.network_enabled_input,
                        rule_profile: self.network_profile_input.clone(),
                        notify: self.network_notify_input,
                        retention_days: self.network_retention_input,
                        enabled_rule_categories: categories,
                        capture_device_id: self.network_device_input.trim().to_string(),
                    }
                });
            let request = NetworkRequest {
                network_detection_settings: Some(settings),
                ..Default::default()
            };
            pending.push(PendingAction {
                command: CONFIGURE_NETWORK_DETECTION,
                params: serde_json::to_value(request).unwrap_or(Value::Null),
                label: lang
                    .pick("重新检测并启动网络检测", "Re-check and start network detection")
                    .to_string(),
            });
        }

        let capture_devices = view
            .as_ref()
            .map(|view| view.devices.clone())
            .unwrap_or_default();
        let capture_hint = capture_devices.is_empty().then_some(lang.pick(
            "未检测到 Npcap 网卡，仅可使用自动选择",
            "No Npcap adapter detected; automatic only",
        ));
        let before_network = (
            self.network_enabled_input,
            self.network_notify_input,
            self.network_profile_input.clone(),
            self.network_retention_input,
            self.network_categories_input,
            self.network_device_input.clone(),
        );
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("检测设置", "Detection settings"), |_| {});
            design::form_flow(ui, |flow| {
                flow.item(
                    420.0,
                    lang.pick("启用网络检测", "Enable network detection"),
                    None,
                    |ui| {
                        ui.checkbox(&mut self.network_enabled_input, lang.pick("启用", "Enable"));
                        ui.checkbox(
                            &mut self.network_notify_input,
                            lang.pick("弹窗通知", "Notify"),
                        );
                    },
                );
                flow.item_tooltip(
                    240.0,
                    lang.pick("档位", "Profile"),
                    tip_text(Tip::NetworkProfile, lang),
                    |ui| {
                        egui::ComboBox::from_id_salt("network_profile")
                            .selected_text(network_profile_label(&self.network_profile_input, lang))
                            .show_ui(ui, |ui| {
                                for profile in NETWORK_PROFILES {
                                    ui.selectable_value(
                                        &mut self.network_profile_input,
                                        profile.to_string(),
                                        network_profile_label(profile, lang),
                                    );
                                }
                            });
                    },
                );
                flow.item_tooltip(
                    220.0,
                    lang.pick("保留", "Retention"),
                    tip_text(Tip::NetworkRetention, lang),
                    |ui| {
                        let unit = lang.pick("天", "days");
                        egui::ComboBox::from_id_salt("network_retention")
                            .selected_text(format!("{} {unit}", self.network_retention_input))
                            .show_ui(ui, |ui| {
                                for days in NETWORK_RETENTION_DAYS {
                                    ui.selectable_value(
                                        &mut self.network_retention_input,
                                        days,
                                        format!("{days} {unit}"),
                                    );
                                }
                            });
                    },
                );
                flow.item_with_tooltip(
                    420.0,
                    lang.pick("监听网卡", "Capture adapter"),
                    capture_hint,
                    tip_text(Tip::NetworkAdapter, lang),
                    |ui| {
                        let selected_text = network_capture_selected_label(
                            &self.network_device_input,
                            &capture_devices,
                            lang,
                        );
                        egui::ComboBox::from_id_salt("network_capture_device")
                            .selected_text(selected_text)
                            .show_ui(ui, |ui| {
                                let auto_label = lang.pick("自动选择", "Automatic");
                                if ui
                                    .selectable_label(
                                        self.network_device_input.trim().is_empty(),
                                        auto_label,
                                    )
                                    .clicked()
                                {
                                    self.network_device_input.clear();
                                }
                                let mut listed = false;
                                for device in &capture_devices {
                                    let selected = self
                                        .network_device_input
                                        .eq_ignore_ascii_case(device.device.as_str());
                                    if selected {
                                        listed = true;
                                    }
                                    let label = network_capture_device_label(device);
                                    if ui
                                        .selectable_label(selected, label)
                                        .hover_tip(device.device.as_str())
                                        .clicked()
                                    {
                                        self.network_device_input = device.device.clone();
                                    }
                                }
                                let current = self.network_device_input.trim().to_string();
                                if !current.is_empty() && !listed {
                                    let label = network_capture_selected_label(
                                        &current,
                                        &capture_devices,
                                        lang,
                                    );
                                    if ui.selectable_label(true, label).clicked() {
                                        self.network_device_input = current;
                                    }
                                }
                            });
                    },
                );
                flow.item_full_row_tooltip(
                    lang.pick("规则分类", "Rule categories"),
                    tip_text(Tip::NetworkCategories, lang),
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            for (index, category) in NETWORK_RULE_CATEGORIES.iter().enumerate() {
                                ui.checkbox(
                                    &mut self.network_categories_input[index],
                                    network_category_label(category, lang),
                                );
                            }
                        });
                    },
                );
            });
        });
        let after_network = (
            self.network_enabled_input,
            self.network_notify_input,
            self.network_profile_input.clone(),
            self.network_retention_input,
            self.network_categories_input,
            self.network_device_input.clone(),
        );
        if before_network != after_network {
            let categories: Vec<String> = NETWORK_RULE_CATEGORIES
                .iter()
                .enumerate()
                .filter(|(index, _)| self.network_categories_input[*index])
                .map(|(_, category)| (*category).to_string())
                .collect();
            let settings = NetworkDetectionSettingsDto {
                enabled: self.network_enabled_input,
                rule_profile: self.network_profile_input.clone(),
                notify: self.network_notify_input,
                retention_days: self.network_retention_input,
                enabled_rule_categories: categories,
                capture_device_id: self.network_device_input.trim().to_string(),
            };
            let request = NetworkRequest {
                network_detection_settings: Some(settings),
                ..Default::default()
            };
            self.schedule_auto_save(PendingAction {
                command: CONFIGURE_NETWORK_DETECTION,
                params: serde_json::to_value(request).unwrap_or(Value::Null),
                label: lang
                    .pick("应用网络检测设置", "Apply network detection settings")
                    .to_string(),
            });
        }
        ui.add_space(12.0);

        let selected_tab = self.network_list_tab;
        let mut next_tab = selected_tab;
        let tabs = [
            (NetworkListTab::Alerts, NetworkListTab::Alerts.label(lang)),
            (NetworkListTab::Blocks, NetworkListTab::Blocks.label(lang)),
        ];
        let mut open_ip_detail: Option<String> = None;
        match selected_tab {
            NetworkListTab::Alerts => {
                let alerts_new = view.as_ref().map(|v| v.status.alerts_new).unwrap_or(0);
                let alerts_total = view.as_ref().map(|v| v.status.alerts_total).unwrap_or(0);
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let labels = [
                        lang.pick("时间", "Time"),
                        lang.pick("级别", "Severity"),
                        lang.pick("分类", "Category"),
                        lang.pick("置信度", "Confidence"),
                        lang.pick("规则", "Signature"),
                        lang.pick("协议", "Protocol"),
                        lang.pick("本机", "Local"),
                        lang.pick("远端", "Remote"),
                        lang.pick("进程", "Process"),
                        lang.pick("证据", "Evidence"),
                        lang.pick("状态", "Status"),
                        lang.pick("拦截", "Block"),
                    ];
                    let widths = [
                        112.0, 46.0, 70.0, 46.0, 100.0, 44.0, 86.0, 86.0, 86.0, 160.0, 48.0, 48.0,
                    ];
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
                                "network_alerts_table",
                                &labels,
                                &widths,
                                full_width,
                            ));
                            let clear_response =
                                design::danger_button(ui, lang.pick("清空", "Clear"));
                            if design::confirm_popup(
                                ui,
                                &clear_response,
                                "network_alerts_clear",
                                lang.pick(
                                    "确认清空全部网络检测告警？",
                                    "Clear all network detection alerts?",
                                ),
                                lang.pick("确认清空", "Confirm clear"),
                                lang.pick("取消", "Cancel"),
                            ) {
                                pending.push(PendingAction {
                                    command: ALERT_NETWORK_CLEAR,
                                    params: Value::Null,
                                    label: lang
                                        .pick("清空网络检测告警", "Clear network detection alerts")
                                        .to_string(),
                                });
                            }
                            if design::button(ui, lang.pick("全部已读", "Ack all")).clicked() {
                                pending.push(PendingAction {
                                    command: ALERT_NETWORK_ACK_ALL,
                                    params: Value::Null,
                                    label: lang
                                        .pick("全部网络告警标为已读", "Ack all network alerts")
                                        .to_string(),
                                });
                            }
                            let selected = self.network_selected_alert.clone();
                            let can_ack =
                                selected.as_deref().is_some_and(|id| !id.trim().is_empty());
                            if ui
                                .add_enabled(
                                    can_ack,
                                    egui::Button::new(design::label(
                                        lang.pick("标记已读", "Ack selected"),
                                    )),
                                )
                                .clicked()
                            {
                                if let Some(id) = selected {
                                    pending.push(PendingAction {
                                        command: ALERT_NETWORK_ACK,
                                        params: json!({"networkAlertId": id}),
                                        label: format!(
                                            "{} {id}",
                                            lang.pick("标记网络告警已读", "Ack network alert")
                                        ),
                                    });
                                }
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
                        ui.add(
                            egui::TextEdit::singleline(&mut self.network_search)
                                .hint_text(lang.pick(
                                    "搜索规则、协议、地址、进程或证据",
                                    "Filter by rule, protocol, address, process or evidence",
                                ))
                                .desired_width(220.0),
                        );
                        ui.label(lang.pick("置信度", "Confidence"))
                            .hover_tip(tip_text(Tip::NetworkConfidence, lang));
                        egui::ComboBox::from_id_salt("network_confidence_filter")
                            .selected_text(if self.network_confidence_filter <= 0 {
                                lang.pick("全部", "All").to_string()
                            } else {
                                format!("≥{}", self.network_confidence_filter)
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.network_confidence_filter,
                                    0,
                                    lang.pick("全部", "All"),
                                );
                                ui.selectable_value(&mut self.network_confidence_filter, 60, "≥60");
                                ui.selectable_value(&mut self.network_confidence_filter, 80, "≥80");
                            });
                        ui.label(lang.pick("分类", "Category"));
                        let category_label = if self.network_category_filter.is_empty() {
                            lang.pick("全部", "All").to_string()
                        } else if self.network_category_filter == NETWORK_UNCATEGORIZED {
                            lang.pick("未分类", "Uncategorized").to_string()
                        } else {
                            network_category_label(&self.network_category_filter, lang).to_string()
                        };
                        egui::ComboBox::from_id_salt("network_category_filter")
                            .selected_text(category_label)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.network_category_filter,
                                    String::new(),
                                    lang.pick("全部", "All"),
                                );
                                ui.selectable_value(
                                    &mut self.network_category_filter,
                                    NETWORK_UNCATEGORIZED.to_string(),
                                    lang.pick("未分类", "Uncategorized"),
                                );
                                for category in NETWORK_RULE_CATEGORIES {
                                    ui.selectable_value(
                                        &mut self.network_category_filter,
                                        category.to_string(),
                                        network_category_label(category, lang),
                                    );
                                }
                            });
                    });
                    design::panel_toolbar(ui, |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.network_block_target_input)
                                .desired_width(220.0)
                                .hint_text(lang.pick(
                                    "封禁目标（留空则从选中告警推导）",
                                    "Block target (empty = derive from alert)",
                                )),
                        );
                        egui::ComboBox::from_id_salt("network_block_kind")
                            .selected_text(network_block_kind_label(
                                &self.network_block_kind_input,
                                lang,
                            ))
                            .show_ui(ui, |ui| {
                                for kind in NETWORK_BLOCK_KINDS {
                                    ui.selectable_value(
                                        &mut self.network_block_kind_input,
                                        kind.to_string(),
                                        network_block_kind_label(kind, lang),
                                    );
                                }
                            });
                        ui.add(
                            egui::DragValue::new(&mut self.network_block_minutes_input)
                                .range(1..=1440),
                        );
                        ui.label(
                            design::muted(lang.pick("分钟", "Minutes"))
                                .color(design::pal(ui).text3),
                        );
                        let selected = self.network_selected_alert.clone();
                        let target_text = self.network_block_target_input.trim().to_string();
                        let can_block = selected.is_some() || !target_text.is_empty();
                        let p = design::pal(ui);
                        let block_button = egui::Button::new(
                            design::label(lang.pick("执行封禁", "Block")).color(p.bad),
                        )
                        .fill(p.panel)
                        .stroke(egui::Stroke::new(1.0, p.bad_border))
                        .min_size(egui::Vec2::new(0.0, 28.0))
                        .corner_radius(egui::CornerRadius::same(4));
                        if ui.add_enabled(can_block, block_button).clicked() {
                            let kind = self.network_block_kind_input.clone();
                            let target = if target_text.is_empty() {
                                selected.as_deref().and_then(|id| {
                                    view.as_ref().and_then(|view| {
                                        view.alerts
                                            .iter()
                                            .find(|alert| alert.id == id)
                                            .and_then(|alert| {
                                                network_block_target_for(alert, &kind)
                                            })
                                    })
                                })
                            } else {
                                Some(target_text.clone())
                            };
                            let request = NetworkRequest {
                                network_alert_id: selected.clone(),
                                network_block_kind: Some(kind),
                                network_block_target: target,
                                network_block_minutes: self.network_block_minutes_input,
                                ..Default::default()
                            };
                            pending.push(PendingAction {
                                command: BLOCK_NETWORK_ALERT,
                                params: serde_json::to_value(request).unwrap_or(Value::Null),
                                label: lang
                                    .pick("封禁网络检测告警", "Block network detection alert")
                                    .to_string(),
                            });
                        }
                    });
                    if let Some(view) = &view {
                        let alerts = view.alerts.clone();
                        if alerts.is_empty() {
                            design::empty(
                                ui,
                                lang.pick(
                                    "暂无网络检测告警。",
                                    "No network detection alerts yet.",
                                ),
                            );
                        } else {
                            let mut filtered: Vec<NetworkAlertDto> = filtered_network_alerts(
                                &alerts,
                                &self.network_search,
                                self.network_confidence_filter,
                                &self.network_category_filter,
                            )
                            .into_iter()
                            .cloned()
                            .collect();
                            if filtered.is_empty() {
                                design::empty(
                                    ui,
                                    lang.pick(
                                        "没有匹配当前条件的网络检测告警。",
                                        "No network detection alerts match the current filter.",
                                    ),
                                );
                            } else {
                                let selected = self.network_selected_alert.clone();
                                let mut clicked_alert: Option<String> = None;
                                let ip_ownership_enabled = self.ip_ownership_enabled;
                                let ip_ownership = &self.ip_ownership;
                                let ip_geo = &self.ip_geo;
                                let list_h = list_height(ui);
                                let Some(plan) = plan_slot else {
                                    return;
                                };
                                render_plan_table_with_selected(
                                    ui,
                                    lang,
                                    plan,
                                    &mut filtered,
                                    |alert, column| match column {
                                        0 => alert.time_unix_ms.to_string(),
                                        1 => alert.severity.clone(),
                                        2 => network_alert_category(alert).to_string(),
                                        3 => alert.confidence.to_string(),
                                        4 => alert.signature.clone(),
                                        5 => alert.protocol.clone(),
                                        6 => format_remote(Some(&alert.local_address), alert.local_port),
                                        7 => format_remote(Some(&alert.remote_address), alert.remote_port),
                                        8 => alert.process_name.clone(),
                                        9 => alert.evidence.clone(),
                                        10 => alert.status.clone(),
                                        _ => alert.block_state.clone(),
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
                                            let category = network_alert_category(alert);
                                            let text = if category.is_empty() {
                                                lang.pick("未分类", "Uncategorized")
                                            } else {
                                                category
                                            };
                                            ui.label(text);
                                        }
                                        3 => {
                                            design::num_cell(ui, alert.confidence.to_string());
                                        }
                                        4 => {
                                            design::label_with_tooltip(
                                                ui,
                                                &alert.signature,
                                                format!("{} / {}", alert.signature, alert.signature_id),
                                            );
                                        }
                                        5 => {
                                            design::label_with_tooltip(
                                                ui,
                                                &alert.protocol,
                                                alert.app_proto.as_str(),
                                            );
                                        }
                                        6 => {
                                            ui.label(design::mono(format_remote(
                                                Some(&alert.local_address),
                                                alert.local_port,
                                            )));
                                        }
                                        7 => {
                                            let remote = format_remote(
                                                Some(&alert.remote_address),
                                                alert.remote_port,
                                            );
                                            remote_ip_cell(
                                                ui,
                                                lang,
                                                &remote,
                                                &alert.remote_address,
                                                ip_ownership_enabled,
                                                ip_ownership,
                                                ip_geo,
                                                &mut open_ip_detail,
                                            );
                                        }
                                        8 => {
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
                                        9 => {
                                            design::hover_label(ui, &alert.evidence);
                                        }
                                        10 => {
                                            ui.label(&alert.status);
                                        }
                                        _ => {
                                            ui.label(&alert.block_state);
                                        }
                                    },
                                    |alert, response| {
                                        if response.clicked() {
                                            clicked_alert = Some(alert.id.clone());
                                        }
                                    },
                                    |alert| selected.as_deref() == Some(alert.id.as_str()),
                                    Some(list_h),
                                );
                                if let Some(id) = clicked_alert {
                                    if let Some(alert) = alerts.iter().find(|alert| alert.id == id)
                                    {
                                        self.network_selected_alert = Some(id);
                                        if let Some(target) = network_block_target_for(
                                            alert,
                                            &self.network_block_kind_input,
                                        ) {
                                            self.network_block_target_input = target;
                                        }
                                    }
                                }
                            }
                        }
                    }
                });
            }
            NetworkListTab::Blocks => {
                let block_count = view.as_ref().map(|v| v.blocks.len()).unwrap_or(0);
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let labels = [
                        "ID",
                        lang.pick("类型", "Kind"),
                        lang.pick("目标", "Target"),
                        lang.pick("规则", "Rule"),
                        lang.pick("告警", "Alert"),
                        lang.pick("创建", "Created"),
                        lang.pick("到期", "Expires"),
                    ];
                    let widths = [110.0, 74.0, 150.0, 130.0, 110.0, 140.0, 140.0];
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
                                "network_blocks_table",
                                &labels,
                                &widths,
                                full_width,
                            ));
                            if design::button(ui, lang.pick("解除全部封禁", "Release all blocks"))
                                .clicked()
                            {
                                pending.push(PendingAction {
                                    command: RELEASE_ALL_NETWORK_BLOCKS,
                                    params: json!({"networkBlockReleaseAll": true}),
                                    label: lang
                                        .pick("解除全部网络封禁", "Release all network blocks")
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
                    if let Some(view) = &view {
                        if view.blocks.is_empty() {
                            design::empty(ui, lang.pick("当前没有网络封禁。", "No network blocks."));
                        } else {
                            let mut blocks = view.blocks.clone();
                            let Some(plan) = plan_slot else {
                                return;
                            };
                            render_plan_table_with(
                                ui,
                                lang,
                                plan,
                                &mut blocks,
                                |block, column| match column {
                                    0 => block.id.clone(),
                                    1 => block.kind.clone(),
                                    2 => block.target.clone(),
                                    3 => block.rule_name.clone().unwrap_or_default(),
                                    4 => block.alert_id.clone().unwrap_or_default(),
                                    5 => block.created_unix_ms.to_string(),
                                    6 => block.expires_unix_ms.to_string(),
                                    _ => String::new(),
                                },
                                |ui, block, column| match column {
                                    0 => {
                                        design::label_with_tooltip(
                                            ui,
                                            design::mono(block.id.clone()),
                                            &block.id,
                                        );
                                    }
                                    1 => {
                                        design::hover_label(ui, &block.kind);
                                    }
                                    2 => {
                                        design::hover_label(ui, &block.target);
                                    }
                                    3 => {
                                        let text = block.rule_name.as_deref().unwrap_or("-");
                                        design::hover_label(ui, text);
                                    }
                                    4 => {
                                        let text = block.alert_id.as_deref().unwrap_or("-");
                                        design::hover_label(ui, design::mono(text));
                                    }
                                    5 => {
                                        ui.label(design::mono(format_local_time(
                                            block.created_unix_ms,
                                        )));
                                    }
                                    6 => {
                                        ui.label(design::mono(format_local_time(
                                            block.expires_unix_ms,
                                        )));
                                    }
                                    _ => {}
                                },
                                |block, response| {
                                    network_block_context_menu(
                                        response,
                                        &block.id,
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
            self.network_list_tab = next_tab;
        }
        self.flush_actions(pending);
    }
}
