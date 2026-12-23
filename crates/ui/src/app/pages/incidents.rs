use super::super::*;
use crate::design::ResponseTooltipExt as _;

impl WagApp {
    pub(crate) fn incidents_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let view = self.incidents_view.clone();
        let local_error = self.incidents_error.clone();
        self.notify_page_error(
            "incidents.query",
            local_error
                .clone()
                .map(|err| format!("{}: {err}", lang.pick("查询失败", "Query failed"))),
        );
        if let Some(view) = &view {
            let status = &view.status;
            let enabled = view.settings.enabled;
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("状态", "Status"),
                        incident_running_text(enabled, status.started, lang),
                        if enabled && status.started {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    )
                    .with_tooltip(tip_text(Tip::IncidentStatus, lang)),
                    design::stat_tone(
                        lang.pick("活动事件链", "Active incidents"),
                        status.active_incidents.to_string(),
                        if status.active_incidents > 0 {
                            design::Tone::Warn
                        } else {
                            design::Tone::Mute
                        },
                    )
                    .with_tooltip(tip_text(Tip::IncidentActive, lang)),
                    design::stat(lang.pick("进程数", "Processes"), status.processes.to_string())
                        .with_tooltip(tip_text(Tip::IncidentProcesses, lang)),
                    design::stat(lang.pick("待处理", "Pending"), status.pending.to_string())
                        .with_tooltip(tip_text(Tip::IncidentPending, lang)),
                    design::stat(
                        lang.pick("Story 触发", "Story fires"),
                        status.story_fires.to_string(),
                    )
                    .with_tooltip(tip_text(Tip::IncidentStoryFires, lang)),
                    design::stat(
                        lang.pick("总线发布 / 丢弃", "Bus pub/drop"),
                        format!("{} / {}", status.bus_published, status.bus_dropped),
                    )
                    .with_tooltip(tip_text(Tip::IncidentBus, lang)),
                    design::stat(
                        lang.pick("候选 / 未归属", "Candidates/unattributed"),
                        format!("{} / {}", status.candidates, status.unattributed),
                    )
                    .with_tooltip(tip_text(Tip::IncidentCandidates, lang)),
                    design::stat(
                        lang.pick("待处理丢弃 / 截断", "Pending dropped/truncated"),
                        format!("{} / {}", status.pending_dropped, status.truncated_incidents),
                    )
                    .with_tooltip(tip_text(Tip::IncidentPendingDropped, lang)),
                ],
            );
        } else if local_error.is_none() {
            ui.label(lang.pick("正在查询事件链状态…", "Loading incident status…"));
            ui.add_space(8.0);
        }

        let before_incidents = (
            self.incidents_enabled_input,
            self.incidents_script_input,
            self.incidents_lolbin_input,
            self.incidents_evasion_input,
        );
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("事件链设置", "Incident settings"), |_| {});
            design::form_grid(ui, |grid| {
                grid.item_tooltip(
                    lang.pick("启用事件链", "Enable incidents"),
                    tip_text(Tip::IncidentEnabled, lang),
                    |ui| {
                        ui.checkbox(
                            &mut self.incidents_enabled_input,
                            lang.pick("启用", "Enable"),
                        );
                    },
                );
                grid.item_tooltip(
                    lang.pick("启用的 Story", "Enabled stories"),
                    tip_text(Tip::IncidentStory, lang),
                    |ui| {
                        ui.checkbox(
                            &mut self.incidents_script_input,
                            lang.pick("脚本投递", "Script delivery"),
                        )
                        .hover_tip(tip_text(Tip::IncidentStoryScript, lang));
                        ui.checkbox(
                            &mut self.incidents_lolbin_input,
                            lang.pick("LOLBin C2", "LOLBin C2"),
                        )
                        .hover_tip(tip_text(Tip::IncidentStoryLolbin, lang));
                        ui.checkbox(
                            &mut self.incidents_evasion_input,
                            lang.pick("阻断规避", "Block evasion"),
                        )
                        .hover_tip(tip_text(Tip::IncidentStoryEvasion, lang));
                    },
                );
            });
        });
        let after_incidents = (
            self.incidents_enabled_input,
            self.incidents_script_input,
            self.incidents_lolbin_input,
            self.incidents_evasion_input,
        );
        if before_incidents != after_incidents {
            let settings = IncidentSettingsDto {
                enabled: self.incidents_enabled_input,
                script_delivery_enabled: self.incidents_script_input,
                lolbin_c2_enabled: self.incidents_lolbin_input,
                block_evasion_enabled: self.incidents_evasion_input,
            };
            let request = IncidentCommandRequest {
                incident_settings: Some(settings),
                ..Default::default()
            };
            self.schedule_auto_save(PendingAction {
                command: CONFIGURE_INCIDENTS,
                params: serde_json::to_value(request).unwrap_or(Value::Null),
                label: lang
                    .pick("应用事件链设置", "Apply incident settings")
                    .to_string(),
            });
        }
        ui.add_space(12.0);

        let incident_count = view.as_ref().map(|v| v.incidents.len()).unwrap_or(0);
        let before_status = self.incidents_status_filter.clone();
        let before_story = self.incidents_story_filter.clone();
        let before_confidence = self.incidents_min_confidence_input;
        let mut clicked_incident: Option<i64> = None;
        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                "ID",
                "Story",
                lang.pick("标题", "Title"),
                lang.pick("状态", "Status"),
                lang.pick("置信度", "Confidence"),
                lang.pick("根 PID", "Root PID"),
                lang.pick("首次", "First"),
                lang.pick("最近", "Last"),
                lang.pick("截断", "Trunc"),
            ];
            let widths = [48.0, 100.0, 220.0, 74.0, 58.0, 64.0, 140.0, 140.0, 50.0];
            let mut plan_slot = None;
            design::panel_head(ui, lang.pick("事件链列表", "Incidents"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "incidents_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                ui.label(design::muted(incident_count.to_string()).color(design::pal(ui).text3));
            });
            design::panel_toolbar(ui, |ui| {
                ui.label(lang.pick("状态", "Status"));
                egui::ComboBox::from_id_salt("incident_status_filter")
                    .selected_text(incident_status_label(&self.incidents_status_filter, lang))
                    .show_ui(ui, |ui| {
                        for option in INCIDENT_STATUS_FILTERS {
                            ui.selectable_value(
                                &mut self.incidents_status_filter,
                                option.to_string(),
                                incident_status_label(option, lang),
                            );
                        }
                    });
                ui.label(lang.pick("Story", "Story"))
                    .hover_tip(tip_text(Tip::IncidentStory, lang));
                egui::ComboBox::from_id_salt("incident_story_filter")
                    .selected_text(incident_story_label(&self.incidents_story_filter, lang))
                    .show_ui(ui, |ui| {
                        for option in INCIDENT_STORY_FILTERS {
                            ui.selectable_value(
                                &mut self.incidents_story_filter,
                                option.to_string(),
                                incident_story_label(option, lang),
                            );
                        }
                    });
                ui.label(lang.pick("最低置信度", "Min confidence"));
                egui::ComboBox::from_id_salt("incident_min_confidence")
                    .selected_text(if self.incidents_min_confidence_input <= 0 {
                        lang.pick("全部", "All").to_string()
                    } else {
                        format!("≥{}", self.incidents_min_confidence_input)
                    })
                    .show_ui(ui, |ui| {
                        for value in INCIDENT_MIN_CONFIDENCES {
                            ui.selectable_value(
                                &mut self.incidents_min_confidence_input,
                                value,
                                if value <= 0 {
                                    lang.pick("全部", "All").to_string()
                                } else {
                                    format!("≥{value}")
                                },
                            );
                        }
                    });
                ui.add(
                    egui::TextEdit::singleline(&mut self.incidents_search)
                        .hint_text(lang.pick("按标题搜索", "Search title"))
                        .desired_width(200.0),
                );
            });
            if let Some(view) = &view {
                let incidents = view.incidents.clone();
                if incidents.is_empty() {
                    design::empty(ui, lang.pick("暂无事件链。", "No incidents yet."));
                } else {
                    let mut filtered: Vec<IncidentDto> = filtered_incidents(
                        &incidents,
                        &self.incidents_search,
                        &self.incidents_status_filter,
                        &self.incidents_story_filter,
                        self.incidents_min_confidence_input,
                    )
                    .into_iter()
                    .cloned()
                    .collect();
                    if filtered.is_empty() {
                        design::empty(
                            ui,
                            lang.pick(
                                "没有匹配当前条件的事件链。",
                                "No incidents match the current filter.",
                            ),
                        );
                    } else {
                        let selected = self.incidents_selected_id;
                        let Some(plan) = plan_slot else {
                            return;
                        };
                        render_plan_table_with_selected(
                            ui,
                            lang,
                            plan,
                            &mut filtered,
                            |incident, column| match column {
                                0 => incident.id.to_string(),
                                1 => incident.story.clone(),
                                2 => incident.title.clone(),
                                3 => incident.status.clone(),
                                4 => incident.confidence.to_string(),
                                5 => incident.root_pid.to_string(),
                                6 => incident.first_unix_ms.to_string(),
                                7 => incident.last_unix_ms.to_string(),
                                _ => incident.truncated.to_string(),
                            },
                            |ui, incident, column| match column {
                                0 => {
                                    design::num_cell(ui, incident.id.to_string());
                                }
                                1 => {
                                    design::label_with_tooltip(
                                        ui,
                                        incident_story_label(&incident.story, lang),
                                        &incident.story,
                                    );
                                }
                                2 => {
                                    let title = if incident.title.trim().is_empty() {
                                        "-"
                                    } else {
                                        incident.title.as_str()
                                    };
                                    design::hover_label(ui, title);
                                }
                                3 => {
                                    ui.label(incident_status_label(&incident.status, lang));
                                }
                                4 => {
                                    if incident.confidence >= INCIDENT_ALERT_CONFIDENCE {
                                        design::chip(
                                            ui,
                                            &incident.confidence.to_string(),
                                            design::Tone::Warn,
                                        );
                                    } else {
                                        design::num_cell(ui, incident.confidence.to_string());
                                    }
                                }
                                5 => {
                                    design::num_cell(ui, incident.root_pid.to_string());
                                }
                                6 => {
                                    ui.label(design::mono(format_local_time(
                                        incident.first_unix_ms,
                                    )));
                                }
                                7 => {
                                    ui.label(design::mono(format_local_time(
                                        incident.last_unix_ms,
                                    )));
                                }
                                _ => {
                                    ui.label(if incident.truncated { "Y" } else { "-" });
                                }
                            },
                            |incident, response| {
                                if response.clicked() {
                                    clicked_incident = Some(incident.id);
                                }
                            },
                            |incident| selected == Some(incident.id),
                            None,
                        );
                    }
                }
            }
        });
        let filters_changed = self.incidents_status_filter != before_status
            || self.incidents_story_filter != before_story
            || self.incidents_min_confidence_input != before_confidence;
        if filters_changed {
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::Incidents, now) {
                self.spawn_incidents_query();
            }
        }
        if let Some(id) = clicked_incident {
            self.incidents_selected_id = Some(id);
            self.incident_detail = None;
            self.incident_detail_error = None;
            self.spawn_incident_detail_query(id);
        }
        self.notify_page_error(
            "incidents.detail",
            self.incident_detail_error.clone().map(|err| {
                format!(
                    "{}: {err}",
                    lang.pick("事件链详情查询失败", "Incident detail query failed")
                )
            }),
        );

        if let Some(id) = self.incidents_selected_id {
            ui.add_space(12.0);
            design::panel(ui, |ui| {
                design::panel_head(
                    ui,
                    &format!("{} #{id}", lang.pick("事件链详情", "Incident detail")),
                    |ui| {
                        let mut timeline = self.incident_view_timeline;
                        if ui
                            .selectable_label(!timeline, lang.pick("进程树", "Process tree"))
                            .clicked()
                        {
                            timeline = false;
                        }
                        if ui
                            .selectable_label(timeline, lang.pick("时间线", "Timeline"))
                            .clicked()
                        {
                            timeline = true;
                        }
                        self.incident_view_timeline = timeline;
                    },
                );
                design::panel_body(ui, |ui| {
                    match self.incident_detail.clone() {
                        Some(detail) => match detail.incident.clone() {
                            Some(incident) => {
                                let text = if self.incident_view_timeline {
                                    incident_timeline_text(&incident, lang)
                                } else {
                                    incident_tree_text(&incident, lang)
                                };
                                egui::ScrollArea::vertical()
                                    .id_salt("incident_detail_scroll")
                                    .max_height(260.0)
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        ui.add(
                                            egui::Label::new(design::mono(text)).wrap(),
                                        );
                                    });
                                ui.add_space(4.0);
                                let mut submit_verdict = false;
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(lang.pick("裁决", "Verdict"))
                                        .hover_tip(tip_text(Tip::IncidentVerdict, lang));
                                    egui::ComboBox::from_id_salt("incident_verdict")
                                        .selected_text(incident_verdict_label(
                                            &self.incident_verdict_input,
                                            lang,
                                        ))
                                        .show_ui(ui, |ui| {
                                            for option in INCIDENT_VERDICTS {
                                                ui.selectable_value(
                                                    &mut self.incident_verdict_input,
                                                    option.to_string(),
                                                    incident_verdict_label(option, lang),
                                                );
                                            }
                                        });
                                    ui.label(lang.pick("理由", "Reason"));
                                    ui.add(
                                        egui::TextEdit::singleline(
                                            &mut self.incident_verdict_reason_input,
                                        )
                                        .desired_width(240.0),
                                    );
                                    if design::button(ui, lang.pick("提交裁决", "Submit verdict"))
                                        .clicked()
                                    {
                                        submit_verdict = true;
                                    }
                                });
                                if submit_verdict {
                                    self.spawn_incident_verdict(incident.id);
                                }
                                let mut export_format: Option<IncidentExportFormat> = None;
                                ui.horizontal_wrapped(|ui| {
                                    if design::button(ui, lang.pick("导出 JSON", "Export JSON"))
                                        .clicked()
                                    {
                                        export_format = Some(IncidentExportFormat::Json);
                                    }
                                    if design::button(
                                        ui,
                                        lang.pick("导出 Markdown", "Export Markdown"),
                                    )
                                    .clicked()
                                    {
                                        export_format = Some(IncidentExportFormat::Markdown);
                                    }
                                    ui.label(
                                        design::hint(lang.pick(
                                            "导出到 LOCALAPPDATA\\WinAppGuard\\exports",
                                            "Exported under LOCALAPPDATA\\WinAppGuard\\exports",
                                        ))
                                        .color(design::pal(ui).text3),
                                    );
                                });
                                if let Some(format) = export_format {
                                    match export_incident_file(
                                        &incident,
                                        self.paths.local_data_dir(),
                                        format,
                                    ) {
                                        Ok(path) => {
                                            self.push_toast(
                                                true,
                                                format!(
                                                    "{}: {}",
                                                    lang.pick("已导出事件链", "Exported incident"),
                                                    path.display()
                                                ),
                                            );
                                        }
                                        Err(err) => {
                                            self.push_toast(false, err);
                                        }
                                    }
                                }
                            }
                            None => {
                                ui.label(lang.pick(
                                    "未找到该事件链（可能已清理）。",
                                    "Incident not found (may have been cleaned up).",
                                ));
                            }
                        },
                        None => {
                            if self.incident_detail_error.is_some() {
                                design::empty(
                                    ui,
                                    lang.pick(
                                        "暂无法加载事件链详情。",
                                        "Unable to load incident details.",
                                    ),
                                );
                            } else {
                                ui.label(lang.pick("正在加载事件链详情…", "Loading incident detail…"));
                            }
                        }
                    }
                });
            });
        }
    }

    pub(crate) fn incident_banner_bar(&mut self, ui: &mut egui::Ui) {
        let Some(incident) = self.incident_banner.clone() else {
            return;
        };
        let lang = self.lang;
        let mut dismiss = false;
        let mut open = false;
        ui.horizontal(|ui| {
            let text = format!(
                "{}: #{}{}{} ({} {})",
                lang.pick("新事件链提醒", "New incident alert"),
                incident.id,
                if incident.title.trim().is_empty() {
                    ""
                } else {
                    " "
                },
                incident.title,
                lang.pick("置信度", "confidence"),
                incident.confidence
            );
            ui.colored_label(TRAFFIC_WARN_COLOR, text)
                .hover_tip(lang.pick(
                    "仅应用内顶部横幅与托盘 tooltip 提示，不弹系统 Toast。",
                    "In-app top banner and tray tooltip only; no system toast.",
                ));
            if ui.small_button(lang.pick("查看", "View")).clicked() {
                open = true;
            }
            if ui.small_button("x").clicked() {
                dismiss = true;
            }
        });
        if open {
            self.page = UiPage::Incidents;
            self.incidents_selected_id = Some(incident.id);
            self.incident_detail = None;
            self.incident_detail_error = None;
            self.spawn_incident_detail_query(incident.id);
            self.incident_banner = None;
            self.update_tray_tooltip();
        } else if dismiss {
            self.incident_banner = None;
            self.update_tray_tooltip();
        }
    }
}
