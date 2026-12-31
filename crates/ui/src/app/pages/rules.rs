use super::super::*;
use crate::design::ResponseTooltipExt as _;
use crate::design;

fn program_file_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| path.to_string())
}

fn program_path_exists(path: &str) -> bool {
    let path = Path::new(path);
    path.is_file()
        && path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
}

fn collect_running_programs() -> Vec<ProcessPickerItem> {
    let now = chrono::Utc::now().timestamp_millis();
    let mut items = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if let Some(processes) = processmon::snapshot_processes(now) {
        for process in processes {
            let Some(path) = process.path else {
                continue;
            };
            let path = path.trim();
            let path = path.strip_prefix(r"\\?\").unwrap_or(path);
            if path.is_empty()
                || !Path::new(path)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
            {
                continue;
            }
            let key = path.to_ascii_lowercase();
            if !seen.insert(key) {
                continue;
            }
            let name = if process.name.trim().is_empty() {
                program_file_name(path)
            } else {
                process.name.trim().to_string()
            };
            items.push(ProcessPickerItem {
                pid: process.pid,
                name,
                path: path.to_string(),
            });
        }
    }
    items.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
            .then(left.path.to_ascii_lowercase().cmp(&right.path.to_ascii_lowercase()))
    });
    items
}

fn close_icon(ui: &mut egui::Ui, tooltip: &str) -> egui::Response {
    let color = design::pal(ui).text2;
    ui.add(
        egui::Button::new(egui::RichText::new("×").size(20.0).color(color))
            .frame(false)
            .min_size(egui::Vec2::new(28.0, 28.0)),
    )
    .hover_tip(tooltip)
}

fn render_general_tab(
    ui: &mut egui::Ui,
    editor: &mut RuleEditorState,
    existing_groups: &[String],
    lang: Lang,
) {
    design::field_group(ui, |ui| {
        design::field_inline_row(
            ui,
            lang.pick("规则名称", "Rule name"),
            lang.pick("留空时自动生成", "Generated automatically when empty"),
            72.0,
            |ui| {
                design::singleline_input_limit(
                    ui,
                    &mut editor.name,
                    lang.pick("留空自动生成", "Generated if empty"),
                    ui.available_width(),
                    80,
                );
            },
        );
        design::field_row_divider(ui);
        design::field_inline_row(
            ui,
            lang.pick("注释", "Comment"),
            "",
            72.0,
            |ui| {
                design::multiline_input(
                    ui,
                    &mut editor.comment,
                    lang.pick("可选", "Optional"),
                    ui.available_width(),
                    2,
                    Some(500),
                );
            },
        );
        design::field_row_divider(ui);
        design::field_inline_row(
            ui,
            lang.pick("分组", "Group"),
            lang.pick(
                "从已有分组中选择，或新建分组。",
                "Choose an existing group or create a new one.",
            ),
            72.0,
            |ui| {
                let mut options: Vec<String> = existing_groups.to_vec();
                let current = editor.group.trim();
                if !current.is_empty()
                    && !options
                        .iter()
                        .any(|group| group.eq_ignore_ascii_case(current))
                {
                    options.push(current.to_string());
                }
                let selected_text = if editor.custom_group {
                    lang.pick("新建分组…", "New group…")
                } else if editor.group.trim().is_empty() {
                    lang.pick("无分组", "No group")
                } else {
                    editor.group.trim()
                };
                egui::ComboBox::from_id_salt("rule_editor_group")
                    .width(200.0)
                    .selected_text(selected_text)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(
                                !editor.custom_group && editor.group.trim().is_empty(),
                                lang.pick("无分组", "No group"),
                            )
                            .clicked()
                        {
                            editor.group.clear();
                            editor.custom_group = false;
                            ui.close();
                        }
                        for group in &options {
                            let selected = !editor.custom_group
                                && editor.group.trim().eq_ignore_ascii_case(group);
                            if ui.selectable_label(selected, group).clicked() {
                                editor.group = group.clone();
                                editor.custom_group = false;
                                ui.close();
                            }
                        }
                        if ui
                            .selectable_label(editor.custom_group, lang.pick("新建分组…", "New group…"))
                            .clicked()
                        {
                            if !editor.custom_group {
                                editor.group.clear();
                            }
                            editor.custom_group = true;
                            ui.close();
                        }
                    });
                if editor.custom_group {
                    design::singleline_input_limit(
                        ui,
                        &mut editor.group,
                        lang.pick("新分组名称", "New group name"),
                        180.0,
                        40,
                    );
                }
            },
        );
    });
    ui.add_space(8.0);
    design::field_card_column(
        ui,
        lang.pick("动作", "Action"),
        lang.pick(
            "允许放行匹配流量；阻止拒绝匹配流量。",
            "Allow permits matching traffic; block denies it.",
        ),
        |ui| {
            egui::ComboBox::from_id_salt("rule_editor_action")
                .width(220.0)
                .selected_text(rule_action_label(&editor.action, lang))
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut editor.action,
                        "allow".to_string(),
                        lang.pick("允许", "Allow"),
                    );
                    ui.selectable_value(
                        &mut editor.action,
                        "block".to_string(),
                        lang.pick("阻止", "Block"),
                    );
                });
        },
    );
    ui.add_space(8.0);
    design::field_card_column(
        ui,
        lang.pick("方向", "Direction"),
        lang.pick(
            "仅出站阻止入站；仅入站阻止出站；双向不额外限制。出站匹配远端端口，入站匹配本地端口。",
            "Outbound only blocks inbound; inbound only blocks outbound; both adds no restriction. Outbound uses remote ports, inbound uses local ports.",
        ),
        |ui| {
            egui::ComboBox::from_id_salt("rule_editor_direction")
                .width(220.0)
                .selected_text(rule_direction_label(&editor.direction, lang))
                .show_ui(ui, |ui| {
                    for (value, label) in [
                        ("outbound", lang.pick("仅出站", "Outbound only")),
                        ("inbound", lang.pick("仅入站", "Inbound only")),
                        ("both", lang.pick("双向", "Both")),
                    ] {
                        ui.selectable_value(&mut editor.direction, value.to_string(), label);
                    }
                });
        },
    );
}

fn render_ip_rows(ui: &mut egui::Ui, values: &mut Vec<String>, lang: Lang) {
    if values.is_empty() {
        return;
    }
    ui.add_space(4.0);
    let mut remove_ip: Option<usize> = None;
    for (index, value) in values.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 70.0).max(120.0);
            let response = design::singleline_input_limit(
                ui,
                value,
                lang.pick("IP、CIDR 或起止范围", "IP, CIDR or range"),
                width,
                96,
            );
            if response.changed() {
                value.retain(|c| {
                    c.is_ascii_hexdigit() || c == '.' || c == ':' || c == '/' || c == '-'
                });
            }
            if design::button(ui, lang.pick("移除", "Remove")).clicked() {
                remove_ip = Some(index);
            }
        });
        if !rule_ip_row_valid(value) {
            ui.colored_label(
                design::pal(ui).bad,
                lang.pick("IP 格式无效", "Invalid IP"),
            )
            .hover_tip(lang.pick(
                "支持 IPv4/IPv6、CIDR（如 192.168.1.1/24）或起止范围；不能包含回环、组播或未指定地址",
                "Supports IPv4/IPv6, CIDR (e.g. 192.168.1.1/24) or start-end ranges; loopback, multicast and unspecified addresses are not allowed",
            ));
        }
    }
    if let Some(index) = remove_ip {
        values.remove(index);
    }
}

fn render_rules_tab(ui: &mut egui::Ui, editor: &mut RuleEditorState, lang: Lang) {
    let ip_examples = lang.pick(
        "示例：\n192.168.1.1/24\n192.168.1.10-192.168.1.20\n203.0.113.9\n2001:db8::1/64\n支持单个 IP、CIDR 网段和起止范围；留空表示不限制，不能包含回环、组播或未指定地址。",
        "Examples:\n192.168.1.1/24\n192.168.1.10-192.168.1.20\n203.0.113.9\n2001:db8::1/64\nSupports single IPs, CIDR ranges and start-end ranges; empty means any. Loopback, multicast and unspecified addresses are not allowed.",
    );
    design::field_card_column(
        ui,
        lang.pick("目标 IP", "Remote IPs"),
        ip_examples,
        |ui| {
            ui.horizontal(|ui| {
                if design::button(ui, lang.pick("添加 IP", "Add IP")).clicked() {
                    editor.remote_ips.push(String::new());
                }
                if design::button(ui, lang.pick("排除 IP", "Exclude IP")).clicked() {
                    editor.exclude_ips.push(String::new());
                }
                if editor.remote_ips.is_empty() && editor.exclude_ips.is_empty() {
                    ui.label(
                        design::muted(lang.pick("未限制", "Any"))
                            .color(design::pal(ui).text3),
                    );
                }
            });
            render_ip_rows(ui, &mut editor.remote_ips, lang);
            if !editor.exclude_ips.is_empty() {
                ui.add_space(6.0);
                ui.label(
                    design::hint(lang.pick(
                        "排除 IP：从目标 IP 范围中剔除这些地址（目标 IP 留空时表示除这些地址外的全部 IP）。",
                        "Exclude IPs: remove these addresses from the remote IP scope (empty remote IPs means all except these).",
                    ))
                    .color(design::pal(ui).text3),
                );
                render_ip_rows(ui, &mut editor.exclude_ips, lang);
            }
        },
    );
    ui.add_space(8.0);
    design::field_card_column(
        ui,
        lang.pick("协议 / 端口", "Protocol / ports"),
        lang.pick(
            "示例：TCP 443、TCP 8000-8100、UDP 53；留空表示不限制。",
            "Examples: TCP 443, TCP 8000-8100, UDP 53; empty means any.",
        ),
        |ui| {
            ui.horizontal(|ui| {
                if design::button(ui, lang.pick("添加端口", "Add port")).clicked() {
                    editor.port_rows.push(RulePortRow::default());
                }
                if editor.port_rows.is_empty() {
                    ui.label(
                        design::muted(lang.pick("未限制", "Any"))
                            .color(design::pal(ui).text3),
                    );
                }
            });
            if !editor.port_rows.is_empty() {
                ui.add_space(4.0);
                let mut remove_port: Option<usize> = None;
                for (index, row) in editor.port_rows.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        egui::ComboBox::from_id_salt(("rule_port_protocol", index))
                            .width(64.0)
                            .selected_text(if row.protocol.eq_ignore_ascii_case("udp") {
                                "UDP"
                            } else {
                                "TCP"
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut row.protocol, "tcp".to_string(), "TCP");
                                ui.selectable_value(&mut row.protocol, "udp".to_string(), "UDP");
                            });
                        let from_response = design::singleline_input_limit(
                            ui,
                            &mut row.from,
                            lang.pick("端口", "Port"),
                            80.0,
                            5,
                        );
                        if from_response.changed() {
                            row.from.retain(|c| c.is_ascii_digit());
                        }
                        ui.label("-");
                        let to_response = design::singleline_input_limit(
                            ui,
                            &mut row.to,
                            lang.pick("到", "To"),
                            80.0,
                            5,
                        );
                        if to_response.changed() {
                            row.to.retain(|c| c.is_ascii_digit());
                        }
                        if design::button(ui, lang.pick("移除", "Remove")).clicked() {
                            remove_port = Some(index);
                        }
                    });
                    if !rule_port_row_valid(row) {
                        ui.colored_label(
                            design::pal(ui).bad,
                            lang.pick("端口范围无效", "Invalid port range"),
                        )
                        .hover_tip(lang.pick(
                            "起始端口 1-65535，结束端口可留空且不能小于起始端口",
                            "Start must be 1-65535; end is optional and must not be smaller than start",
                        ));
                    }
                }
                if let Some(index) = remove_port {
                    editor.port_rows.remove(index);
                }
            }
        },
    );
}

fn render_programs_tab(
    ui: &mut egui::Ui,
    editor: &mut RuleEditorState,
    lang: Lang,
    open_picker: &mut bool,
) {
    design::field_card_column(
        ui,
        lang.pick("生效软件", "Programs"),
        lang.pick(
            "选择这条规则适用的软件，或对所有软件生效。",
            "Choose programs this rule applies to, or apply to all programs.",
        ),
        |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut editor.all_programs,
                    lang.pick("对所有软件生效", "Apply to all programs"),
                );
                if editor.all_programs {
                    editor.programs.clear();
                } else {
                    if design::button(ui, lang.pick("选择进程", "Pick process"))
                        .hover_tip(lang.pick(
                            "从运行中的进程选择",
                            "Pick from running processes",
                        ))
                        .clicked()
                    {
                        *open_picker = true;
                    }
                    if design::button(ui, lang.pick("浏览文件…", "Browse…"))
                        .hover_tip(lang.pick("选择可执行文件", "Choose executable file"))
                        .clicked()
                    {
                        if let Some(path) = crate::file_dialog::pick_executable_file() {
                            if !editor
                                .programs
                                .iter()
                                .any(|p| p.eq_ignore_ascii_case(&path))
                            {
                                editor.programs.push(path);
                            }
                        }
                    }
                    ui.label(
                        design::muted(format!(
                            "{} {}",
                            lang.pick("已选", "Selected"),
                            editor.programs.len()
                        ))
                        .color(design::pal(ui).text3),
                    );
                }
            });
            if !editor.all_programs && !editor.programs.is_empty() {
                ui.add_space(6.0);
                let mut remove_program: Option<String> = None;
                ui.horizontal_wrapped(|ui| {
                    for path in &editor.programs {
                        let label = format!("{} ×", program_file_name(path));
                        let response = design::button(ui, label).hover_tip(path.as_str());
                        if response.clicked() {
                            remove_program = Some(path.clone());
                        }
                    }
                });
                if let Some(path) = remove_program {
                    editor.programs.retain(|p| !p.eq_ignore_ascii_case(&path));
                }
            }
        },
    );
}

impl WagApp {
    pub(crate) fn rules_page(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let op_in_flight = self.op_in_flight;
        let rules = self.rules.clone();
        let conflicts = self.rules_conflicts.clone();
        let invalid_programs: std::collections::HashMap<String, Vec<String>> = rules
            .iter()
            .map(|rule| {
                (
                    rule.name.to_ascii_lowercase(),
                    contracts::rule_invalid_program_paths(rule, program_path_exists),
                )
            })
            .filter(|(_, paths)| !paths.is_empty())
            .collect();
        let invalid_total: usize = invalid_programs.values().map(Vec::len).sum();
        self.notify_page_error(
            "rules.query",
            self.rules_error
                .clone()
                .map(|err| format!("{}: {err}", lang.pick("查询失败", "Query failed"))),
        );
        let mut editor = self.rule_editor.clone();
        let mut editor_open = self.rule_editor_open;
        let mut editor_error = self.rule_editor_error.clone();
        let mut rule_search = self.rule_search.clone();
        let mut rule_action_filter = self.rule_action_filter.clone();
        let mut rule_direction_filter = self.rule_direction_filter.clone();
        let mut rule_group_filter = self.rule_group_filter.clone();
        let mut rule_status_filter = self.rule_status_filter.clone();
        let mut conflict_modal_rule = self.rule_conflict_modal.clone();
        let existing_groups = collect_rule_groups(&rules);
        let mut picker_open = self.process_picker_open;
        let mut picker_search = self.process_picker_search.clone();
        let mut picker_items = self.process_picker_items.clone();
        let mut picker_selected = self.process_picker_selected.clone();
        let mut open_picker = false;
        let mut refresh_picker = false;
        let mut pending: Vec<PendingAction> = Vec::new();
        let mut close_editor = false;

        let allow_count = rules.iter().filter(|r| r.action == "allow").count();
        let block_count = rules.iter().filter(|r| r.action == "block").count();
        let policy_count = rules.iter().filter(|r| r.kind == "policy").count();
        design::stats_strip(
            ui,
            &[
                design::stat(lang.pick("规则总数", "Total rules"), rules.len().to_string()),
                design::stat_tone(
                    lang.pick("允许", "Allowed"),
                    allow_count.to_string(),
                    design::Tone::Ok,
                ),
                design::stat_tone(
                    lang.pick("阻止", "Blocked"),
                    block_count.to_string(),
                    design::Tone::Bad,
                ),
                design::stat(
                    lang.pick("策略规则", "Policy rules"),
                    policy_count.to_string(),
                ),
                design::stat_tone(
                    lang.pick("事件", "Events"),
                    (conflicts.len() + invalid_total).to_string(),
                    if conflicts.is_empty() && invalid_total == 0 {
                        design::Tone::Mute
                    } else {
                        design::Tone::Bad
                    },
                ),
            ],
        );

        let mut edit_request: Option<RuleDto> = None;
        let mut toggle_request: Option<(String, bool)> = None;
        let mut delete_request: Option<String> = None;
        let mut open_conflict_rule: Option<String> = None;
        let mut filtered: Vec<RuleDto> = rules
            .iter()
            .filter(|rule| {
                rule_matches_filters(
                    rule,
                    &rule_search,
                    &rule_action_filter,
                    &rule_direction_filter,
                    &rule_group_filter,
                    &rule_status_filter,
                )
            })
            .cloned()
            .collect();
        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                lang.pick("名称", "Name"),
                lang.pick("类型", "Kind"),
                lang.pick("动作", "Action"),
                lang.pick("方向", "Direction"),
                lang.pick("生效软件", "Programs"),
                lang.pick("目标 IP", "IPs"),
                lang.pick("协议 / 端口", "Protocol / ports"),
                lang.pick("分组", "Group"),
                lang.pick("状态", "State"),
                lang.pick("事件", "Events"),
            ];
            let widths = [
                220.0, 64.0, 58.0, 80.0, 180.0, 140.0, 130.0, 80.0, 64.0, 220.0,
            ];
            let mut plan_slot: Option<TablePlan> = None;
            design::panel_head(ui, lang.pick("规则列表", "Rules"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "rules_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                if design::primary_button(ui, lang.pick("新建规则", "New rule")).clicked() {
                    editor = RuleEditorState::default();
                    editor_error = None;
                    editor_open = true;
                }
                let clear_response = ui
                    .add_enabled_ui(!rules.is_empty() && !op_in_flight, |ui| {
                        design::danger_button(ui, lang.pick("删除所有规则", "Delete all rules"))
                    })
                    .inner;
                if !rules.is_empty()
                    && !op_in_flight
                    && design::confirm_popup(
                        ui,
                        &clear_response,
                        "rules_clear_all",
                        lang.pick(
                            "确认删除所有规则？此操作不可恢复。",
                            "Delete all rules? This cannot be undone.",
                        ),
                        lang.pick("确认删除", "Confirm delete"),
                        lang.pick("取消", "Cancel"),
                    )
                {
                    pending.push(PendingAction {
                        command: RULES_CLEAR_ALL,
                        params: Value::Null,
                        label: lang.pick("删除所有规则", "Delete all rules").to_string(),
                    });
                }
                let delete_invalid_response = ui
                    .add_enabled_ui(invalid_total > 0 && !op_in_flight, |ui| {
                        design::danger_button(
                            ui,
                            lang.pick("删除无效进程", "Delete invalid processes"),
                        )
                    })
                    .inner;
                if invalid_total > 0
                    && !op_in_flight
                    && design::confirm_popup(
                        ui,
                        &delete_invalid_response,
                        "rules_delete_invalid",
                        lang.pick(
                            "确认删除无效进程？将移除规则中已不存在的程序路径，无有效程序的规则会被整条删除。",
                            "Delete invalid processes? Program paths that no longer exist are removed; rules with no valid programs are deleted entirely.",
                        ),
                        lang.pick("确认删除", "Confirm delete"),
                        lang.pick("取消", "Cancel"),
                    )
                {
                    pending.push(PendingAction {
                        command: RULES_DELETE_INVALID,
                        params: Value::Null,
                        label: lang.pick("删除无效进程", "Delete invalid processes").to_string(),
                    });
                }
            });
            design::panel_toolbar(ui, |ui| {
                design::singleline_input(
                    ui,
                    &mut rule_search,
                    lang.pick(
                        "搜索规则、程序、IP、端口或分组",
                        "Search rules, programs, IPs, ports or groups",
                    ),
                    220.0,
                );
                ui.label(lang.pick("动作", "Action"));
                egui::ComboBox::from_id_salt("rule_action_filter")
                    .selected_text(match rule_action_filter.as_str() {
                        "allow" => lang.pick("允许", "Allow"),
                        "block" => lang.pick("阻止", "Block"),
                        _ => lang.pick("全部动作", "All actions"),
                    })
                    .show_ui(ui, |ui| {
                        for (value, label) in [
                            ("", lang.pick("全部动作", "All actions")),
                            ("allow", lang.pick("允许", "Allow")),
                            ("block", lang.pick("阻止", "Block")),
                        ] {
                            ui.selectable_value(
                                &mut rule_action_filter,
                                value.to_string(),
                                label,
                            );
                        }
                    });
                ui.label(lang.pick("方向", "Direction"));
                egui::ComboBox::from_id_salt("rule_direction_filter")
                    .selected_text(match rule_direction_filter.as_str() {
                        "outbound" => lang.pick("仅出站", "Outbound only"),
                        "inbound" => lang.pick("仅入站", "Inbound only"),
                        "both" => lang.pick("双向", "Both"),
                        _ => lang.pick("全部方向", "All directions"),
                    })
                    .show_ui(ui, |ui| {
                        for (value, label) in [
                            ("", lang.pick("全部方向", "All directions")),
                            ("outbound", lang.pick("仅出站", "Outbound only")),
                            ("inbound", lang.pick("仅入站", "Inbound only")),
                            ("both", lang.pick("双向", "Both")),
                        ] {
                            ui.selectable_value(
                                &mut rule_direction_filter,
                                value.to_string(),
                                label,
                            );
                        }
                    });
                ui.label(lang.pick("分组", "Group"));
                let group_selected = if rule_group_filter.is_empty() {
                    lang.pick("全部分组", "All groups").to_string()
                } else if rule_group_filter == RULE_GROUP_UNGROUPED {
                    lang.pick("未分组", "Ungrouped").to_string()
                } else {
                    rule_group_filter.clone()
                };
                egui::ComboBox::from_id_salt("rule_group_filter")
                    .selected_text(group_selected)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut rule_group_filter,
                            String::new(),
                            lang.pick("全部分组", "All groups"),
                        );
                        ui.selectable_value(
                            &mut rule_group_filter,
                            RULE_GROUP_UNGROUPED.to_string(),
                            lang.pick("未分组", "Ungrouped"),
                        );
                        for group in &existing_groups {
                            ui.selectable_value(
                                &mut rule_group_filter,
                                group.clone(),
                                group,
                            );
                        }
                    });
                ui.label(lang.pick("状态", "State"));
                egui::ComboBox::from_id_salt("rule_status_filter")
                    .selected_text(match rule_status_filter.as_str() {
                        "enabled" => lang.pick("启用", "Enabled"),
                        "disabled" => lang.pick("已停用", "Disabled"),
                        _ => lang.pick("全部状态", "All states"),
                    })
                    .show_ui(ui, |ui| {
                        for (value, label) in [
                            ("", lang.pick("全部状态", "All states")),
                            ("enabled", lang.pick("启用", "Enabled")),
                            ("disabled", lang.pick("已停用", "Disabled")),
                        ] {
                            ui.selectable_value(
                                &mut rule_status_filter,
                                value.to_string(),
                                label,
                            );
                        }
                    });
            });
            if filtered.is_empty() {
                design::empty(ui, lang.pick("暂无匹配的规则。", "No matching rules yet."));
            } else if let Some(plan) = plan_slot {
                let conflict_count = |name: &str| {
                    conflicts
                        .iter()
                        .filter(|conflict| {
                            conflict.allow_rule.eq_ignore_ascii_case(name)
                                || conflict.block_rule.eq_ignore_ascii_case(name)
                        })
                        .count()
                };
                let invalid_count = |name: &str| {
                    invalid_programs
                        .get(&name.to_ascii_lowercase())
                        .map_or(0, Vec::len)
                };
                let event_names = |name: &str| {
                    rule_event_names(
                        conflict_count(name) > 0,
                        invalid_count(name) > 0,
                        lang,
                    )
                };
                render_plan_table_with(
                    ui,
                    lang,
                    plan,
                    &mut filtered,
                    |rule, column| match column {
                        0 => rule.name.clone(),
                        1 => rule_kind_label(&rule.kind, lang).to_string(),
                        2 => rule_action_label(&rule.action, lang).to_string(),
                        3 => rule_direction_label(&rule.direction, lang).to_string(),
                        4 => rule_programs_display(rule, lang),
                        5 => rule_ips_display(rule, lang),
                        6 => rule_ports_display(rule, lang),
                        7 => rule.group.clone(),
                        8 => rule.enabled.to_string(),
                        _ => event_names(&rule.name).join("、"),
                    },
                    |ui, rule, column| match column {
                        0 => {
                            let tip = if rule.comment.trim().is_empty() {
                                rule.name.clone()
                            } else {
                                format!("{}\n{}", rule.name, rule.comment)
                            };
                            design::label_with_tooltip(ui, design::mono(rule.name.clone()), tip);
                        }
                        1 => {
                            ui.label(rule_kind_label(&rule.kind, lang));
                        }
                        2 => {
                            let tone = if rule.action == "allow" {
                                design::Tone::Ok
                            } else {
                                design::Tone::Bad
                            };
                            design::chip(ui, rule_action_label(&rule.action, lang), tone);
                        }
                        3 => {
                            let direction = if rule.kind == "policy" {
                                rule.direction.as_str()
                            } else {
                                "outbound"
                            };
                            ui.label(rule_direction_label(direction, lang));
                        }
                        4 => {
                            design::label_with_tooltip(
                                ui,
                                rule_programs_display(rule, lang),
                                rule_programs_tooltip(rule, lang),
                            );
                        }
                        5 => {
                            design::hover_label(ui, rule_ips_display(rule, lang));
                        }
                        6 => {
                            design::hover_label(ui, rule_ports_display(rule, lang));
                        }
                        7 => {
                            ui.label(rule.group.clone());
                        }
                        8 => {
                            if rule.enabled {
                                design::chip(ui, lang.pick("启用", "Enabled"), design::Tone::Ok);
                            } else {
                                design::chip(
                                    ui,
                                    lang.pick("已停用", "Disabled"),
                                    design::Tone::Mute,
                                );
                            }
                        }
                        _ => {
                            let has_conflict = conflict_count(&rule.name) > 0;
                            let has_invalid = invalid_count(&rule.name) > 0;
                            if !has_conflict && !has_invalid {
                                ui.label(design::muted("—").color(design::pal(ui).text3));
                            } else {
                                ui.horizontal_wrapped(|ui| {
                                    if has_conflict {
                                        let response = design::chip_button(
                                            ui,
                                            lang.pick("规则冲突", "Rule conflict"),
                                            design::Tone::Bad,
                                        );
                                        if response.clicked() {
                                            open_conflict_rule = Some(rule.name.clone());
                                        }
                                    }
                                    if has_invalid {
                                        let response = design::chip_button(
                                            ui,
                                            lang.pick("无效进程", "Invalid process"),
                                            design::Tone::Warn,
                                        );
                                        if response.clicked() {
                                            open_conflict_rule = Some(rule.name.clone());
                                        }
                                    }
                                });
                            }
                        }
                    },
                    |rule, response| {
                        response.container_context_menu(|ui| {
                            ui.set_min_width(170.0);
                            if ui
                                .button(lang.pick("编辑规则", "Edit rule"))
                                .clicked()
                            {
                                edit_request = Some(rule.clone());
                                ui.close();
                            }
                            let toggle_label = if rule.enabled {
                                lang.pick("停用规则", "Disable rule")
                            } else {
                                lang.pick("启用规则", "Enable rule")
                            };
                            if ui.button(toggle_label).clicked() {
                                toggle_request = Some((rule.name.clone(), !rule.enabled));
                                ui.close();
                            }
                            if ui.button(lang.pick("删除规则", "Delete rule")).clicked() {
                                delete_request = Some(rule.name.clone());
                                ui.close();
                            }
                        });
                    },
                    None,
                );
            }
        });

        if let Some(name) = open_conflict_rule {
            conflict_modal_rule = Some(name);
        }
        if let Some(rule_name) = conflict_modal_rule.clone() {
            let related: Vec<RuleConflictDto> =
                conflicts_for_rule(&rule_name, &conflicts).into_iter().cloned().collect();
            let invalid_paths = invalid_programs
                .get(&rule_name.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default();
            let mut close_conflict = false;
            let mut delete_invalid_program: Option<(String, String)> = None;
            let modal = egui::Modal::new(egui::Id::unique("wag_rule_conflict_modal"))
                .backdrop_color(egui::Color32::from_black_alpha(110))
                .frame(
                    egui::Frame::new()
                        .fill(design::pal(ui).panel)
                        .stroke(egui::Stroke::new(1.0, design::pal(ui).border))
                        .inner_margin(egui::Margin::same(16))
                        .corner_radius(egui::CornerRadius::same(6)),
                )
                .show(ui.ctx(), |ui| {
                    ui.set_width(680.0);
                    ui.horizontal(|ui| {
                        ui.label(design::title(format!(
                            "{}：{}",
                            lang.pick("事件详情", "Event details"),
                            rule_name
                        )));
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                if close_icon(ui, lang.pick("关闭", "Close")).clicked() {
                                    close_conflict = true;
                                }
                            },
                        );
                    });
                    ui.add_space(8.0);
                    if related.is_empty() && invalid_paths.is_empty() {
                        design::empty(
                            ui,
                            lang.pick("该规则当前没有事件。", "This rule has no events."),
                        );
                    } else {
                        egui::ScrollArea::vertical()
                            .id_salt("rule_conflict_modal_scroll")
                            .max_height(420.0)
                            .show(ui, |ui| {
                                for path in &invalid_paths {
                                    design::field_group(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            design::chip(
                                                ui,
                                                lang.pick("无效进程", "Invalid process"),
                                                design::Tone::Warn,
                                            );
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if design::danger_button(
                                                        ui,
                                                        lang.pick("删除", "Delete"),
                                                    )
                                                    .clicked()
                                                    {
                                                        delete_invalid_program = Some((
                                                            rule_name.clone(),
                                                            path.clone(),
                                                        ));
                                                    }
                                                    design::truncated_label(
                                                        ui,
                                                        design::mono(path.clone()),
                                                    );
                                                },
                                            );
                                        });
                                    });
                                    ui.add_space(8.0);
                                }
                                for conflict in &related {
                                    design::field_group(ui, |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            design::chip(
                                                ui,
                                                lang.pick("允许规则", "Allow rule"),
                                                design::Tone::Ok,
                                            );
                                            ui.label(design::mono(conflict.allow_rule.clone()));
                                            ui.label("↔");
                                            design::chip(
                                                ui,
                                                lang.pick("阻止规则", "Block rule"),
                                                design::Tone::Bad,
                                            );
                                            ui.label(design::mono(conflict.block_rule.clone()));
                                            let direction = match conflict.direction.as_str() {
                                                "outbound" => {
                                                    lang.pick("出站", "outbound")
                                                }
                                                "inbound" => lang.pick("入站", "inbound"),
                                                _ => lang.pick("双向", "both directions"),
                                            };
                                            design::chip(ui, direction, design::Tone::Warn);
                                        });
                                        ui.add_space(8.0);
                                        design::split_columns(ui, 2, 12.0, |cols| {
                                            for (index, side_name) in [
                                                conflict.allow_rule.as_str(),
                                                conflict.block_rule.as_str(),
                                            ]
                                            .into_iter()
                                            .enumerate()
                                            {
                                                let column = &mut cols[index];
                                                match rules.iter().find(|rule| {
                                                    rule.name.eq_ignore_ascii_case(side_name)
                                                }) {
                                                    Some(rule) => {
                                                        for (row_label, value) in
                                                            conflict_rule_detail_rows(rule, lang)
                                                        {
                                                            design::kv_row(
                                                                column,
                                                                row_label,
                                                                |ui| {
                                                                    design::truncated_label(
                                                                        ui,
                                                                        design::mono(value),
                                                                    );
                                                                },
                                                            );
                                                        }
                                                    }
                                                    None => {
                                                        column.label(design::muted(format!(
                                                            "{}: {side_name}",
                                                            lang.pick(
                                                                "规则已不存在",
                                                                "Rule not found"
                                                            )
                                                        )));
                                                    }
                                                }
                                            }
                                        });
                                    });
                                    ui.add_space(8.0);
                                }
                            });
                    }
                });
            if let Some((rule_name, path)) = delete_invalid_program {
                pending.push(PendingAction {
                    command: RULES_DELETE_INVALID_PROGRAM,
                    params: json!({ "ruleName": rule_name, "path": path }),
                    label: lang.pick("删除无效进程", "Delete invalid process").to_string(),
                });
                conflict_modal_rule = None;
            } else if modal.should_close() || close_conflict {
                conflict_modal_rule = None;
            }
        }

        if let Some(rule) = edit_request {
            load_rule_editor(&mut editor, &rule);
            editor_error = None;
            editor_open = true;
        }
        if let Some((name, enabled)) = toggle_request {
            pending.push(PendingAction {
                command: RULES_SET_ENABLED,
                params: json!({ "ruleName": name, "enabled": enabled }),
                label: if enabled {
                    lang.pick("启用规则", "Enable rule").to_string()
                } else {
                    lang.pick("停用规则", "Disable rule").to_string()
                },
            });
        }
        if let Some(name) = delete_request {
            pending.push(PendingAction {
                command: RULES_DELETE,
                params: json!({ "ruleName": name }),
                label: lang.pick("删除规则", "Delete rule").to_string(),
            });
        }

        if editor_open {
            let modal = egui::Modal::new(egui::Id::unique("wag_rule_editor_modal"))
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
                    let editing = editor.replace_name.is_some();
                    ui.horizontal(|ui| {
                        ui.label(design::title(if editing {
                            lang.pick("编辑规则", "Edit rule")
                        } else {
                            lang.pick("新建规则", "New rule")
                        }));
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                if close_icon(ui, lang.pick("关闭", "Close")).clicked() {
                                    close_editor = true;
                                }
                            },
                        );
                    });
                    ui.add_space(10.0);
                    let program_count = if editor.all_programs {
                        lang.pick("全部", "All").to_string()
                    } else {
                        editor.programs.len().to_string()
                    };
                    let program_tab_label =
                        format!("{} ({})", lang.pick("程序", "Programs"), program_count);
                    let tabs = [
                        (RuleEditorTab::General, lang.pick("通用", "General")),
                        (RuleEditorTab::Rules, lang.pick("规则", "Rules")),
                        (RuleEditorTab::Programs, program_tab_label.as_str()),
                    ];
                    editor.tab = tab_switch(ui, editor.tab, &tabs);
                    ui.add_space(12.0);
                    egui::ScrollArea::vertical()
                        .id_salt("rule_editor_modal_scroll")
                        .max_height(380.0)
                        .show(ui, |ui| {
                            ui.set_min_height(140.0);
                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                            match editor.tab {
                                RuleEditorTab::General => {
                                    render_general_tab(
                                        ui,
                                        &mut editor,
                                        &existing_groups,
                                        lang,
                                    )
                                }
                                RuleEditorTab::Rules => render_rules_tab(ui, &mut editor, lang),
                                RuleEditorTab::Programs => {
                                    render_programs_tab(ui, &mut editor, lang, &mut open_picker)
                                }
                            }
                        });
                    ui.add_space(8.0);
                    if let Some(err) = &editor_error {
                        ui.colored_label(design::pal(ui).bad, err);
                        ui.add_space(4.0);
                    }
                    let footer_width = ui.available_width();
                    ui.allocate_ui_with_layout(
                        egui::vec2(footer_width, 28.0),
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                                close_editor = true;
                            }
                            if design::button(ui, lang.pick("重置", "Reset")).clicked() {
                                editor = RuleEditorState::default();
                                editor_error = None;
                            }
                            let save_response = ui
                                .add_enabled_ui(!op_in_flight, |ui| {
                                    design::primary_button(
                                        ui,
                                        lang.pick("保存规则", "Save rule"),
                                    )
                                })
                                .inner;
                        if save_response.clicked() {
                            if !editor.all_programs && editor.programs.is_empty() {
                                editor.tab = RuleEditorTab::Programs;
                                editor_error = Some(
                                    lang.pick("至少选择一个程序", "Select at least one program")
                                        .to_string(),
                                );
                            } else {
                                match rule_policy_request_from_editor(&editor) {
                                    Ok(request) => {
                                        pending.push(PendingAction {
                                            command: RULES_SAVE_POLICY,
                                            params: serde_json::to_value(request)
                                                .unwrap_or(Value::Null),
                                            label: lang
                                                .pick("保存规则", "Save rule")
                                                .to_string(),
                                        });
                                        close_editor = true;
                                    }
                                    Err(err) => {
                                        editor.tab = RuleEditorTab::Rules;
                                        editor_error = Some(err);
                                    }
                                }
                            }
                        }
                        },
                    );
                });
            if modal.should_close() || close_editor {
                editor_open = false;
                editor_error = None;
                picker_open = false;
            }
        }

        if open_picker && editor_open {
            picker_items = collect_running_programs();
            picker_selected = editor.programs.clone();
            picker_search.clear();
            picker_open = true;
        }
        let mut picker_confirm = false;
        let mut picker_cancel = false;
        if picker_open && editor_open {
            let modal = egui::Modal::new(egui::Id::unique("wag_process_picker_modal"))
                .backdrop_color(egui::Color32::from_black_alpha(110))
                .frame(
                    egui::Frame::new()
                        .fill(design::pal(ui).panel)
                        .stroke(egui::Stroke::new(1.0, design::pal(ui).border))
                        .inner_margin(egui::Margin::same(16))
                        .corner_radius(egui::CornerRadius::same(6)),
                )
                .show(ui.ctx(), |ui| {
                    ui.set_width(680.0);
                    ui.horizontal(|ui| {
                        ui.label(design::title(lang.pick(
                            "选择运行中的进程",
                            "Select running process",
                        )));
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                if close_icon(ui, lang.pick("关闭", "Close")).clicked() {
                                    picker_cancel = true;
                                }
                            },
                        );
                    });
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        design::singleline_input(
                            ui,
                            &mut picker_search,
                            lang.pick(
                                "按进程名、PID 或路径搜索",
                                "Search by name, PID or path",
                            ),
                            280.0,
                        );
                        if design::button(ui, lang.pick("刷新", "Refresh")).clicked() {
                            refresh_picker = true;
                        }
                        if design::button(ui, lang.pick("清空", "Clear")).clicked() {
                            picker_selected.clear();
                        }
                        ui.label(
                            design::muted(format!(
                                "{} {}",
                                lang.pick("已选", "Selected"),
                                picker_selected.len()
                            ))
                            .color(design::pal(ui).text3),
                        );
                    });
                    ui.add_space(8.0);
                    let query = picker_search.trim().to_ascii_lowercase();
                    let filtered: Vec<&ProcessPickerItem> = picker_items
                        .iter()
                        .filter(|item| {
                            query.is_empty()
                                || item.name.to_ascii_lowercase().contains(&query)
                                || item.path.to_ascii_lowercase().contains(&query)
                                || item.pid.to_string().contains(&query)
                        })
                        .collect();
                    if filtered.is_empty() {
                        ui.label(
                            design::muted(lang.pick(
                                "没有匹配的运行中进程。",
                                "No matching running processes.",
                            ))
                            .color(design::pal(ui).text3),
                        );
                    } else {
                        let available_width = ui.available_width();
                        let table = egui_extras::TableBuilder::new(ui)
                            .id_salt("process_picker_table")
                            .striped(false)
                            .resizable(true)
                            .auto_shrink([false, false])
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .max_scroll_height(320.0)
                            .column(
                                egui_extras::Column::initial(36.0)
                                    .at_least(36.0)
                                    .clip(true),
                            )
                            .column(
                                egui_extras::Column::initial(160.0)
                                    .at_least(80.0)
                                    .clip(true),
                            )
                            .column(
                                egui_extras::Column::initial(64.0)
                                    .at_least(50.0)
                                    .clip(true),
                            )
                            .column(
                                egui_extras::Column::initial((available_width - 280.0).max(180.0))
                                    .at_least(180.0)
                                    .clip(true),
                            );
                        table
                            .header(28.0, |mut header| {
                                header.col(|_ui| {});
                                header.col(|ui| {
                                    ui.label(
                                        design::hint(lang.pick("进程", "Process"))
                                            .color(design::pal(ui).text2),
                                    );
                                });
                                header.col(|ui| {
                                    ui.label(
                                        design::hint("PID").color(design::pal(ui).text2),
                                    );
                                });
                                header.col(|ui| {
                                    ui.label(
                                        design::hint(lang.pick("路径", "Path"))
                                            .color(design::pal(ui).text2),
                                    );
                                });
                            })
                            .body(|body| {
                                body.rows(30.0, filtered.len(), |mut row| {
                                    let item = filtered[row.index()];
                                    let selected = picker_selected.iter().any(|path| {
                                        path.eq_ignore_ascii_case(item.path.as_str())
                                    });
                                    row.col(|ui| {
                                        let mut checked = selected;
                                        if ui.checkbox(&mut checked, "").changed() {
                                            if checked {
                                                if !selected {
                                                    picker_selected.push(item.path.clone());
                                                }
                                            } else {
                                                picker_selected.retain(|path| {
                                                    !path.eq_ignore_ascii_case(item.path.as_str())
                                                });
                                            }
                                        }
                                    });
                                    row.col(|ui| {
                                        design::truncated_label(
                                            ui,
                                            design::label(item.name.clone()),
                                        );
                                    });
                                    row.col(|ui| {
                                        design::num_cell(ui, item.pid.to_string());
                                    });
                                    row.col(|ui| {
                                        design::truncated_label(
                                            ui,
                                            design::mono(item.path.clone()),
                                        );
                                    });
                                });
                            });
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if design::primary_button(
                            ui,
                            lang.pick("确定选择", "Confirm selection"),
                        )
                        .clicked()
                        {
                            picker_confirm = true;
                        }
                        if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                            picker_cancel = true;
                        }
                    });
                });
            if picker_confirm {
                editor.programs = picker_selected.clone();
                editor_error = None;
                picker_open = false;
            } else if picker_cancel || modal.should_close() {
                picker_open = false;
            }
        }
        if refresh_picker {
            picker_items = collect_running_programs();
        }

        self.rule_editor = editor;
        self.rule_editor_open = editor_open;
        self.rule_editor_error = if editor_open { editor_error } else { None };
        self.rule_search = rule_search;
        self.rule_action_filter = rule_action_filter;
        self.rule_direction_filter = rule_direction_filter;
        self.rule_group_filter = rule_group_filter;
        self.rule_status_filter = rule_status_filter;
        self.rule_conflict_modal = conflict_modal_rule;
        self.process_picker_open = picker_open && editor_open;
        self.process_picker_search = picker_search;
        self.process_picker_items = picker_items;
        self.process_picker_selected = if picker_open && editor_open {
            picker_selected
        } else {
            Vec::new()
        };
        self.flush_actions(pending);
    }

    pub(crate) fn open_rule_editor_from(
        &mut self,
        ctx: Option<&egui::Context>,
        editor: RuleEditorState,
    ) {
        self.rule_editor = editor;
        self.rule_editor_error = None;
        self.rule_editor_open = true;
        self.process_picker_open = false;
        self.rule_conflict_modal = None;
        self.switch_page(UiPage::Rules);
        if let Some(ctx) = ctx {
            self.main_window_hidden = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
    }
}
