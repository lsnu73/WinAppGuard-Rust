use super::*;

pub(crate) fn lan_events_table_plan(
    ui: &mut egui::Ui,
    lang: Lang,
    key: &str,
    show_action: bool,
    view_width: f32,
) -> TablePlan {
    let mut labels = vec![
        lang.pick("时间", "Time"),
        lang.pick("类别", "Category"),
        lang.pick("级别", "Severity"),
        lang.pick("来源", "Source"),
        lang.pick("摘要", "Summary"),
    ];
    let mut widths = vec![150.0, 64.0, 64.0, 150.0, 240.0];
    if show_action {
        labels.push(lang.pick("操作", "Actions"));
        widths.push(80.0);
    }
    head_table_plan(ui, lang, key, &labels, &widths, view_width)
}

pub(crate) fn lan_blocks_table_plan(
    ui: &mut egui::Ui,
    lang: Lang,
    key: &str,
    view_width: f32,
) -> TablePlan {
    let labels = [
        lang.pick("来源", "Source"),
        lang.pick("类别", "Category"),
        lang.pick("创建时间", "Created"),
        lang.pick("到期时间", "Expires"),
        lang.pick("摘要", "Summary"),
    ];
    let widths = [150.0, 70.0, 150.0, 150.0, 240.0];
    head_table_plan(ui, lang, key, &labels, &widths, view_width)
}

pub(crate) fn lan_events_table(
    ui: &mut egui::Ui,
    lang: Lang,
    plan: TablePlan,
    events: &[LanEventDto],
    block: Option<(&'static str, &str, u32)>,
    pending: &mut Vec<PendingAction>,
) {
    use crate::design;
    let mut rows: Vec<LanEventDto> = events.to_vec();
    render_plan_table_with(
        ui,
        lang,
        plan,
        &mut rows,
        |event, column| match column {
            0 => event.time_unix_ms.to_string(),
            1 => event.category.clone(),
            2 => event.severity.clone(),
            3 => {
                if event.source_ip.trim().is_empty() {
                    event.source_mac.clone()
                } else if event.source_mac.trim().is_empty() {
                    event.source_ip.clone()
                } else {
                    format!("{} ({})", event.source_ip, event.source_mac)
                }
            }
            4 => event.summary.clone(),
            _ => String::new(),
        },
        |ui, event, column| match column {
            0 => {
                ui.monospace(format_local_time(event.time_unix_ms));
            }
            1 => {
                design::hover_label(ui, &event.category);
            }
            2 => {
                ui.label(&event.severity);
            }
            3 => {
                let source = if event.source_ip.trim().is_empty() {
                    if event.source_mac.trim().is_empty() {
                        "-".to_string()
                    } else {
                        event.source_mac.clone()
                    }
                } else if event.source_mac.trim().is_empty() {
                    event.source_ip.clone()
                } else {
                    format!("{} ({})", event.source_ip, event.source_mac)
                };
                design::hover_label(ui, design::mono(source.as_str()));
            }
            4 => {
                design::hover_label(ui, &event.summary);
            }
            _ => {
                if let Some((command, fallback_category, minutes)) = block {
                    let source_ip = event.source_ip.trim();
                    if source_ip.is_empty() {
                        ui.label("-");
                    } else if ui.small_button(lang.pick("封禁", "Block")).clicked() {
                        let category = if event.category.trim().is_empty() {
                            fallback_category.to_string()
                        } else {
                            event.category.clone()
                        };
                        pending.push(PendingAction {
                            command,
                            params: json!({
                                "sourceIp": source_ip,
                                "category": category,
                                "minutes": minutes,
                            }),
                            label: format!("{} {source_ip}", lang.pick("临时封禁", "Block IP")),
                        });
                    }
                }
            }
        },
        |_, _| {},
        None,
    );
}

pub(crate) fn lan_blocks_table(ui: &mut egui::Ui, lang: Lang, plan: TablePlan, blocks: &[LanBlockDto]) {
    use crate::design;
    let mut rows: Vec<LanBlockDto> = blocks.to_vec();
    render_plan_table_with(
        ui,
        lang,
        plan,
        &mut rows,
        |block, column| match column {
            0 => block.source_ip.clone(),
            1 => block.category.clone(),
            2 => block.created_unix_ms.to_string(),
            3 => block.expires_unix_ms.to_string(),
            _ => block.summary.clone(),
        },
        |ui, block, column| match column {
            0 => {
                design::hover_label(ui, design::mono(block.source_ip.as_str()));
            }
            1 => {
                design::hover_label(ui, &block.category);
            }
            2 => {
                ui.monospace(format_local_time(block.created_unix_ms));
            }
            3 => {
                ui.monospace(format_local_time(block.expires_unix_ms));
            }
            _ => {
                design::hover_label(ui, &block.summary);
            }
        },
        |_, _| {},
        None,
    );
}
