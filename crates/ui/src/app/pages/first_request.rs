use super::super::*;
use crate::design::ResponseTooltipExt as _;

impl WagApp {
    pub(crate) fn first_request_pending_prompt(&self) -> Option<FirstRequestPromptDto> {
        let view = self.first_request_view.as_ref()?;
        view.pending
            .iter()
            .find(|prompt| !self.first_request_dismissed.contains(&prompt.id))
            .cloned()
    }

    pub(crate) fn first_request_window(&mut self, ctx: &egui::Context) {
        let Some(prompt) = self.first_request_pending_prompt() else {
            self.first_request_window_prompt_id = None;
            self.first_request_action_error = None;
            return;
        };
        let viewport_id = egui::ViewportId::from_hash_of("wag_first_request_prompt");
        if self.first_request_window_prompt_id.as_deref() != Some(prompt.id.as_str()) {
            self.first_request_window_prompt_id = Some(prompt.id.clone());
            self.first_request_action_error = None;
            ctx.send_viewport_cmd_to(viewport_id, egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd_to(viewport_id, egui::ViewportCommand::Focus);
        }
        let lang = self.lang;
        let busy = self.first_request_busy;
        let title = lang.pick(
            "WinAppGuard - 联网权限申请",
            "WinAppGuard - Network Permission Request",
        );
        let metrics = first_request_dialog_metrics();
        let errors = first_request_error_lines(
            self.first_request_error.as_deref(),
            self.first_request_action_error.as_deref(),
        );
        let inner_size = first_request_dialog_inner_size(!errors.is_empty());
        let ip_ownership_enabled = self.ip_ownership_enabled;
        let ip_ownership = &self.ip_ownership;
        let ip_geo = &self.ip_geo;
        let remote_clickable =
            first_request_remote_clickable(ip_ownership_enabled, &prompt.remote_address);
        let builder = egui::ViewportBuilder::default()
            .with_title(title)
            .with_inner_size(inner_size)
            .with_resizable(false)
            .with_always_on_top()
            .with_visible(true)
            .with_active(true);
        let mut action: Option<&'static str> = None;
        let mut dismiss = false;
        let mut open_custom_rule = false;
        let mut open_ip_detail: Option<String> = None;
        ctx.show_viewport_immediate(viewport_id, builder, |ui, _class| {
            if ui.input(|i| i.viewport().close_requested()) {
                dismiss = true;
            }
            egui::CentralPanel::default().show(ui, |ui| {
                ui.heading(lang.pick("联网权限申请", "Network permission request"));
                ui.add_space(metrics.section_gap);
                if !errors.is_empty() {
                    let palette = crate::design::pal(ui);
                    egui::Frame::new()
                        .fill(palette.bad_bg)
                        .stroke(egui::Stroke::new(1.0, palette.bad_border))
                        .corner_radius(egui::CornerRadius::same(6))
                        .inner_margin(egui::Margin::same(8))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            for error in &errors {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(error).color(palette.bad),
                                    )
                                    .wrap(),
                                );
                            }
                        });
                    ui.add_space(metrics.section_gap);
                }

                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(metrics.card_margin as i8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        for (index, row) in
                            first_request_detail_rows(&prompt, lang).iter().enumerate()
                        {
                            if index > 0 {
                                ui.add_space(metrics.item_gap);
                            }
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [metrics.label_width, 20.0],
                                    egui::Label::new(egui::RichText::new(row.label).weak()),
                                );
                                if index == 3 && remote_clickable {
                                    remote_ip_cell(
                                        ui,
                                        lang,
                                        &row.value,
                                        &prompt.remote_address,
                                        true,
                                        ip_ownership,
                                        ip_geo,
                                        &mut open_ip_detail,
                                    );
                                } else {
                                    let mut value = egui::RichText::new(&row.value);
                                    if row.monospace {
                                        value = value.monospace();
                                    }
                                    if row.strong {
                                        value = value.strong().size(16.0);
                                    }
                                    ui.add(egui::Label::new(value).wrap());
                                }
                            });
                        }
                    });
                ui.add_space(metrics.section_gap);

                let actions = first_request_action_specs(lang);
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(metrics.card_margin as i8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.add_enabled_ui(!busy, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = metrics.button_gap;
                                for spec in &actions {
                                    let clicked = ui
                                        .button(spec.label)
                                        .hover_tip(spec.hint)
                                        .clicked();
                                    if clicked {
                                        action = Some(spec.action);
                                    }
                                }
                                if ui
                                    .button(first_request_dismiss_label(lang))
                                    .hover_tip(first_request_dialog_hint(lang))
                                    .clicked()
                                {
                                    dismiss = true;
                                }
                                if ui
                                    .button(lang.pick("添加规则…", "Add rule…"))
                                    .hover_tip(lang.pick(
                                        "打开规则编辑器并预填当前程序、目标地址与端口",
                                        "Open the rule editor with this program, remote address and port prefilled",
                                    ))
                                    .clicked()
                                {
                                    open_custom_rule = true;
                                }
                            });
                            ui.add_space(metrics.item_gap);
                            ui.label(
                                egui::RichText::new(first_request_dialog_hint(lang))
                                    .small()
                                    .weak(),
                            );
                        });
                    });
            });
        });
        if let Some(action) = action {
            self.spawn_first_request_decision(&prompt, action);
        }
        if let Some(ip) = open_ip_detail {
            self.ip_detail = Some(ip);
            self.ip_detail_from_first_request = true;
            ctx.request_repaint();
        }
        if open_custom_rule {
            self.first_request_dismissed.insert(prompt.id.clone());
            let port = u16::try_from(prompt.remote_port)
                .ok()
                .filter(|port| *port > 0);
            let prefill = rule_editor_prefill(
                Some(&prompt.process_path),
                Some(&prompt.remote_address),
                port,
            );
            self.open_rule_editor_from(Some(ctx), prefill);
            ctx.request_repaint();
        } else if dismiss {
            self.first_request_dismissed.insert(prompt.id.clone());
            ctx.request_repaint();
        }
    }
}

#[cfg(test)]
pub(crate) fn first_request_prompt_matches(prompt: &FirstRequestPromptDto, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let fields: [&str; 8] = [
        &prompt.id,
        &prompt.process_name,
        &prompt.process_path,
        &prompt.remote_address,
        &prompt.protocol,
        &prompt.status,
        prompt.decision_target.as_deref().unwrap_or(""),
        "",
    ];
    fields
        .iter()
        .any(|field| field.to_ascii_lowercase().contains(&query))
        || prompt.pid.to_string().contains(&query)
        || prompt.remote_port.to_string().contains(&query)
}

pub(crate) fn prompt_display_name(prompt: &FirstRequestPromptDto) -> &str {
    if !prompt.process_name.trim().is_empty() {
        prompt.process_name.as_str()
    } else if !prompt.process_path.trim().is_empty() {
        prompt.process_path.as_str()
    } else {
        "(unknown)"
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct FirstRequestDialogMetrics {
    pub(crate) inner_size: [f32; 2],
    pub(crate) card_margin: f32,
    pub(crate) section_gap: f32,
    pub(crate) item_gap: f32,
    pub(crate) label_width: f32,
    pub(crate) button_gap: f32,
}

pub(crate) fn first_request_dialog_metrics() -> FirstRequestDialogMetrics {
    FirstRequestDialogMetrics {
        inner_size: [500.0, 420.0],
        card_margin: 10.0,
        section_gap: 10.0,
        item_gap: 5.0,
        label_width: 80.0,
        button_gap: 8.0,
    }
}

pub(crate) fn first_request_dialog_inner_size(has_error: bool) -> [f32; 2] {
    let metrics = first_request_dialog_metrics();
    [
        metrics.inner_size[0],
        metrics.inner_size[1] + if has_error { 80.0 } else { 0.0 },
    ]
}

pub(crate) fn first_request_error_lines(
    query_error: Option<&str>,
    action_error: Option<&str>,
) -> Vec<String> {
    [action_error, query_error]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

pub(crate) fn first_request_remote_clickable(enabled: bool, raw_address: &str) -> bool {
    if !enabled {
        return false;
    }
    let Some(key) = crate::ip_ownership::canonical_key(raw_address) else {
        return false;
    };
    key.parse::<std::net::IpAddr>()
        .ok()
        .is_some_and(crate::ip_ownership::is_queryable)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FirstRequestDetailRow {
    pub(crate) label: &'static str,
    pub(crate) value: String,
    pub(crate) monospace: bool,
    pub(crate) strong: bool,
}

pub(crate) fn first_request_detail_rows(
    prompt: &FirstRequestPromptDto,
    lang: Lang,
) -> Vec<FirstRequestDetailRow> {
    let path = prompt.process_path.trim();
    let protocol = prompt.protocol.trim();
    vec![
        FirstRequestDetailRow {
            label: lang.pick("程序", "Program"),
            value: prompt_display_name(prompt).to_string(),
            monospace: false,
            strong: true,
        },
        FirstRequestDetailRow {
            label: lang.pick("完整路径", "Full path"),
            value: if path.is_empty() {
                "-".to_string()
            } else {
                path.to_string()
            },
            monospace: true,
            strong: false,
        },
        FirstRequestDetailRow {
            label: lang.pick("进程 PID", "Process PID"),
            value: prompt.pid.to_string(),
            monospace: false,
            strong: false,
        },
        FirstRequestDetailRow {
            label: lang.pick("远端地址", "Remote address"),
            value: format_remote(Some(&prompt.remote_address), prompt.remote_port),
            monospace: true,
            strong: false,
        },
        FirstRequestDetailRow {
            label: lang.pick("协议", "Protocol"),
            value: if protocol.is_empty() {
                "-".to_string()
            } else {
                protocol.to_string()
            },
            monospace: false,
            strong: false,
        },
        FirstRequestDetailRow {
            label: lang.pick("时间", "Time"),
            value: format_local_time(prompt.time_unix_ms),
            monospace: true,
            strong: false,
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FirstRequestActionSpec {
    pub(crate) action: &'static str,
    pub(crate) label: &'static str,
    pub(crate) hint: &'static str,
}

pub(crate) fn first_request_action_specs(lang: Lang) -> [FirstRequestActionSpec; 3] {
    [
        FirstRequestActionSpec {
            action: "allow",
            label: lang.pick("允许联网", "Allow"),
            hint: lang.pick(
                "放行该程序访问任意远端地址",
                "Allow this program to reach any remote address",
            ),
        },
        FirstRequestActionSpec {
            action: "block",
            label: lang.pick("禁止联网", "Block"),
            hint: lang.pick(
                "移除该程序已有放行规则并继续默认拦截",
                "Remove existing allow rules and keep blocking",
            ),
        },
        FirstRequestActionSpec {
            action: "allow_target",
            label: lang.pick("仅允许该目标 IP", "Allow target IP only"),
            hint: lang.pick(
                "仅放行本次远端地址，其余连接继续拦截",
                "Allow only this remote endpoint and keep blocking other connections",
            ),
        },
    ]
}

pub(crate) fn first_request_dismiss_label(lang: Lang) -> &'static str {
    lang.pick("稍后处理", "Decide later")
}

pub(crate) fn first_request_dialog_hint(lang: Lang) -> &'static str {
    lang.pick(
        "仅允许该目标 IP：只放行本次远端地址；关闭窗口等同于稍后处理。",
        "Allow target IP only: allow just this endpoint; closing the window means decide later.",
    )
}

pub(crate) fn first_request_action_label(action: &str) -> (&'static str, &'static str) {
    match action {
        "allow" => ("允许联网", "allow"),
        "block" => ("禁止联网", "block"),
        "allow_target" => ("仅允许目标 IP", "allow_target"),
        _ => ("处理", "decide"),
    }
}

pub(crate) fn first_request_decision_params(prompt: &FirstRequestPromptDto, action: &str) -> Value {
    json!({
        "promptId": prompt.id,
        "action": action,
        "targetIp": prompt.remote_address,
    })
}
