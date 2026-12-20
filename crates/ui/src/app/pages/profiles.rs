use super::super::*;

impl WagApp {
    pub(crate) fn profiles_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let mut open_editor: Option<RuleEditorState> = None;

        fn permission_matches(
            program: &NetworkPermissionDto,
            state_filter: &str,
            query: &str,
        ) -> bool {
            let state_matches = match state_filter {
                "blocked" => program.state == "pending" || program.state == "blocked",
                "allowed" => program.state == "allowed",
                _ => true,
            };
            let query_matches = query.is_empty()
                || program.name.to_ascii_lowercase().contains(query)
                || program.path.to_ascii_lowercase().contains(query)
                || program
                    .domains
                    .iter()
                    .any(|domain| domain.to_ascii_lowercase().contains(query))
                || program
                    .child_names
                    .iter()
                    .any(|child| child.to_ascii_lowercase().contains(query))
                || program
                    .lolbin_rule
                    .as_deref()
                    .is_some_and(|rule| rule.to_ascii_lowercase().contains(query));
            state_matches && query_matches
        }

        let view = self.profiles_view.clone();
        let query = self.profiles_search.trim().to_ascii_lowercase();
        let state_filter = self.profiles_state_filter.clone();
        let (blocked_count, pending_count, allowed_count) = view
            .as_ref()
            .map(|view| (view.blocked_count, view.pending_count, view.allowed_count))
            .unwrap_or((0, 0, 0));
        let showing = view
            .as_ref()
            .map(|view| {
                view.programs
                    .iter()
                    .filter(|program| permission_matches(program, &state_filter, &query))
                    .count()
            })
            .unwrap_or(0);
        design::stats_strip(
            ui,
            &[
                design::stat_tone(
                    lang.pick("已禁止", "Blocked"),
                    blocked_count.to_string(),
                    design::Tone::Bad,
                ),
                design::stat(lang.pick("待审批", "Pending"), pending_count.to_string()),
                design::stat_tone(
                    lang.pick("已允许", "Allowed"),
                    allowed_count.to_string(),
                    design::Tone::Ok,
                ),
                design::stat(lang.pick("当前显示", "Showing"), showing.to_string()),
            ],
        );

        // 防火墙开关面板（逻辑与 firewall_controls 一致）。
        let fw_view = self.first_request_view.clone();
        let busy = self.first_request_busy;
        let current_enabled = fw_view.as_ref().map(|view| view.enabled).unwrap_or(true);
        let current_allow_lan = fw_view.as_ref().map(|view| view.allow_lan).unwrap_or(false);
        let mut enabled = current_enabled;
        let mut allow_lan = current_allow_lan;
        let mut update: Option<(Value, String)> = None;
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("防火墙", "Firewall"), |_| {});
            design::form_grid_with_columns(ui, 2, |grid| {
                grid.item_tooltip(
                    lang.pick("启用防火墙（白名单模式）", "Enable firewall (whitelist mode)"),
                    lang.pick(
                        "关闭后动态拦截会话撤销，已有规则仍保留。",
                        "Turning off revokes dynamic block sessions; existing rules remain.",
                    ),
                    |ui| {
                        let check_label = if enabled {
                            lang.pick("已开启", "Enabled")
                        } else {
                            lang.pick("已关闭", "Disabled")
                        };
                        if ui
                            .add_enabled(!busy, egui::Checkbox::new(&mut enabled, check_label))
                            .changed()
                        {
                            update = Some((
                                json!({"enabled": enabled}),
                                lang.pick("切换防火墙开关", "Toggle firewall").to_string(),
                            ));
                        }
                    },
                );
                grid.item_tooltip(
                    lang.pick("允许局域网流量", "Allow LAN traffic"),
                    lang.pick(
                        "放行私网/链路本地/组播与回环范围。",
                        "Allows private/link-local/multicast and loopback ranges.",
                    ),
                    |ui| {
                        let check_label = if allow_lan {
                            lang.pick("已开启", "Enabled")
                        } else {
                            lang.pick("已关闭", "Disabled")
                        };
                        if ui
                            .add_enabled(!busy, egui::Checkbox::new(&mut allow_lan, check_label))
                            .changed()
                        {
                            update = Some((
                                json!({"allowLan": allow_lan}),
                                lang.pick("更新局域网流量设置", "Update LAN traffic policy")
                                    .to_string(),
                            ));
                        }
                    },
                );
            });
            if let Some(view) = &fw_view {
                if let Some(err) = view
                    .last_error
                    .as_deref()
                    .map(str::trim)
                    .filter(|err| !err.is_empty())
                {
                    egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(14, 8))
                        .show(ui, |ui| {
                            ui.colored_label(
                                design::pal(ui).bad,
                                format!("{}: {err}", lang.pick("最近错误", "Last error")),
                            );
                        });
                }
            } else {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 8))
                    .show(ui, |ui| {
                        ui.label(design::muted(lang.pick(
                            "正在查询防火墙状态…",
                            "Loading firewall status…",
                        )));
                    });
            }
        });
        if let Some((params, label)) = update {
            if let Some(view) = self.first_request_view.as_mut() {
                if let Some(enabled) = params.get("enabled").and_then(Value::as_bool) {
                    view.enabled = enabled;
                    if !enabled {
                        view.active = false;
                    }
                }
                if let Some(allow_lan) = params.get("allowLan").and_then(Value::as_bool) {
                    view.allow_lan = allow_lan;
                }
            }
            self.spawn_first_request_op(CONFIGURE_FIRST_REQUEST_PROMPTS, params, label, None);
        }
        ui.add_space(12.0);

        if let Some(err) = &self.profiles_error {
            ui.colored_label(
                design::pal(ui).bad,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }
        let Some(view) = view else {
            if self.profiles_error.is_none() {
                ui.label(lang.pick("正在查询联网权限…", "Loading network permissions…"));
            }
            return;
        };

        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                lang.pick("状态", "State"),
                lang.pick("程序", "Program"),
                lang.pick("路径", "Path"),
                lang.pick("最近拦截", "Last attempt"),
                lang.pick("拦截次数", "Blocked"),
                lang.pick("首次发现", "First seen"),
                lang.pick("最近运行", "Last seen"),
                lang.pick("运行次数", "Runs"),
                lang.pick("分组", "Group"),
                lang.pick("子进程", "Children"),
                lang.pick("端口", "Ports"),
                lang.pick("域名 / LOLBin", "Domains / LOLBin"),
            ];
            let widths = [
                90.0, 150.0, 240.0, 150.0, 70.0, 150.0, 150.0, 60.0, 90.0, 150.0, 120.0, 260.0,
            ];
            let mut toolbar_plan = None;
            design::panel_head(
                ui,
                lang.pick("联网权限列表", "Network permission list"),
                |ui| {
                    toolbar_plan = Some(head_table_plan(
                        ui,
                        lang,
                        "network_permissions_table",
                        &labels,
                        &widths,
                        full_width,
                    ));
                },
            );
            design::panel_toolbar(ui, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.profiles_search)
                        .hint_text(lang.pick(
                            "搜索程序、路径或域名",
                            "Search program, path or domain",
                        ))
                        .desired_width(240.0),
                );
                ui.label(lang.pick("状态", "State"));
                let selected = permission_filter_label(&self.profiles_state_filter, lang);
                egui::ComboBox::from_id_salt("profiles_state_filter")
                    .selected_text(selected)
                    .show_ui(ui, |ui| {
                        for option in ["blocked", "allowed", "all"] {
                            ui.selectable_value(
                                &mut self.profiles_state_filter,
                                option.to_string(),
                                permission_filter_label(option, lang),
                            );
                        }
                    });
            });
            let mut plan = toolbar_plan.expect("network permissions table plan");
            let query = self.profiles_search.trim().to_ascii_lowercase();
            let state_filter = self.profiles_state_filter.as_str();
            let mut programs: Vec<NetworkPermissionDto> = view
                .programs
                .iter()
                .filter(|program| permission_matches(program, state_filter, &query))
                .cloned()
                .collect();
            if programs.is_empty() {
                let empty = match state_filter {
                    "allowed" => {
                        lang.pick("当前没有已允许联网的应用。", "No allowed applications.")
                    }
                    "all" => lang.pick("暂无联网权限记录。", "No network permission records yet."),
                    _ => lang.pick("当前没有被禁止联网的应用。", "No blocked applications."),
                };
                design::empty(ui, empty);
                return;
            }
            table_sorted_rows(&mut programs, &plan, |program, column| match column {
                0 => program_state_label(&program.state, lang).to_string(),
                1 => program.name.clone(),
                2 => program.path.clone(),
                3 => program.last_attempt_unix_ms.to_string(),
                4 => program.blocked_count.to_string(),
                5 => program.first_seen_unix_ms.to_string(),
                6 => program.last_seen_unix_ms.to_string(),
                7 => program.run_count.to_string(),
                8 => program.group.clone(),
                9 => program.child_names.join(", "),
                10 => program
                    .observed_ports
                    .iter()
                    .map(|port| port.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                _ => program.domains.join(", "),
            });
            let visible = plan.visible.clone();
            let mut pending_sort = None;
            table_scroll_ui(ui, "network_permissions_table", |ui| {
                let table = egui_extras::TableBuilder::new(ui)
                    .id_salt("network_permissions_table")
                    .striped(false)
                    .resizable(true)
                    .auto_shrink([false, false])
                    .sense(egui::Sense::click())
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                let table = table_add_columns(table, &plan.widths);
                table
                    .header(28.0, |header| {
                        table_sortable_header(header, lang, &plan, &mut pending_sort);
                    })
                    .body(|body| {
                        body.rows(32.0, programs.len(), |mut row| {
                            let program = &programs[row.index()];
                            for column in &visible {
                                row.col(|ui| match column {
                                    0 => {
                                        let tone = match program.state.as_str() {
                                            "allowed" => design::Tone::Ok,
                                            "pending" => design::Tone::Warn,
                                            "blocked" => design::Tone::Bad,
                                            _ => design::Tone::Mute,
                                        };
                                        design::chip(
                                            ui,
                                            program_state_label(&program.state, lang),
                                            tone,
                                        );
                                    }
                                    1 => {
                                        design::label_with_tooltip(ui, &program.name, &program.path);
                                    }
                                    2 => {
                                        design::label_with_tooltip(
                                            ui,
                                            design::mono(program.path.clone()),
                                            &program.path,
                                        );
                                    }
                                    3 => {
                                        let text = if program.last_attempt_unix_ms > 0 {
                                            format_local_time(program.last_attempt_unix_ms)
                                        } else {
                                            "-".to_string()
                                        };
                                        ui.label(design::mono(text));
                                    }
                                    4 => {
                                        design::num_cell(ui, program.blocked_count.to_string());
                                    }
                                    5 => {
                                        let text = if program.first_seen_unix_ms > 0 {
                                            format_local_time(program.first_seen_unix_ms)
                                        } else {
                                            "-".to_string()
                                        };
                                        ui.label(design::mono(text));
                                    }
                                    6 => {
                                        let text = if program.last_seen_unix_ms > 0 {
                                            format_local_time(program.last_seen_unix_ms)
                                        } else {
                                            "-".to_string()
                                        };
                                        ui.label(design::mono(text));
                                    }
                                    7 => {
                                        design::num_cell(ui, program.run_count.to_string());
                                    }
                                    8 => {
                                        ui.label(if program.group.trim().is_empty() {
                                            "-"
                                        } else {
                                            program.group.as_str()
                                        });
                                    }
                                    9 => {
                                        let children = program.child_names.join(", ");
                                        let shown = if children.is_empty() {
                                            "-"
                                        } else {
                                            children.as_str()
                                        };
                                        design::hover_label(ui, shown);
                                    }
                                    10 => {
                                        let ports: Vec<String> = program
                                            .observed_ports
                                            .iter()
                                            .map(|port| port.to_string())
                                            .collect();
                                        let text = if ports.is_empty() {
                                            "-".to_string()
                                        } else {
                                            ports.join(", ")
                                        };
                                        design::hover_label(ui, text.as_str());
                                    }
                                    _ => {
                                        let mut parts = program.domains.clone();
                                        if let Some(rule) = &program.lolbin_rule {
                                            parts.push(format!("LOLBin: {rule}"));
                                        }
                                        let text = if parts.is_empty() {
                                            "-".to_string()
                                        } else {
                                            parts.join(", ")
                                        };
                                        design::hover_label(ui, text.as_str());
                                    }
                                });
                            }
                            let response = row.response();
                            permission_row_context_menu(
                                &response,
                                program,
                                lang,
                                &mut pending,
                                &mut open_editor,
                            );
                        });
                    });
            });
            table_finish_sort(ui, &mut plan, pending_sort);
        });
        if !self.op_in_flight {
            for action in &pending {
                self.apply_optimistic_permission_action(action);
            }
        }
        if let Some(prefill) = open_editor {
            let ctx = ui.ctx().clone();
            self.open_rule_editor_from(Some(&ctx), prefill);
        }
        self.flush_actions(pending);
    }

    pub(crate) fn apply_optimistic_permission_action(&mut self, action: &PendingAction) {
        let raw_path = action
            .params
            .get("value")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if raw_path.is_empty() {
            return;
        }
        let path = raw_path.strip_prefix(r"\\?\").unwrap_or(raw_path);
        let rule_action = action
            .params
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let Some(view) = self.profiles_view.as_mut() else {
            return;
        };
        let mut changed = false;
        for program in &mut view.programs {
            let candidate = program.path.strip_prefix(r"\\?\").unwrap_or(&program.path);
            if !candidate.eq_ignore_ascii_case(path) {
                continue;
            }
            match action.command {
                RULES_ADD_PROGRAM if rule_action == "allow" => {
                    program.allowed = true;
                    program.blocked = false;
                    program.state = "allowed".to_string();
                    changed = true;
                }
                RULES_ADD_PROGRAM if rule_action == "block" => {
                    program.allowed = false;
                    program.blocked = true;
                    program.state = "blocked".to_string();
                    changed = true;
                }
                RULES_DELETE_FOR_PROGRAM if rule_action == "allow" => {
                    program.allowed = false;
                    program.state = if program.blocked || program.blocked_count > 0 {
                        "blocked"
                    } else {
                        "observed"
                    }
                    .to_string();
                    changed = true;
                }
                _ => {}
            }
            break;
        }
        if changed {
            view.pending_count = view
                .programs
                .iter()
                .filter(|p| p.state == "pending")
                .count();
            view.blocked_count = view
                .programs
                .iter()
                .filter(|p| p.state == "pending" || p.state == "blocked")
                .count();
            view.allowed_count = view
                .programs
                .iter()
                .filter(|p| p.state == "allowed")
                .count();
        }
    }
}
