use super::*;
use crate::ip_geo::IpGeoService;

/// DNS 安全事件结构化摘要：对象 / 异常 / 预期 / 实际 / 疑似。
#[derive(Debug, Default)]
pub(crate) struct DnsSummaryFields {
    pub subject: String,
    pub kind: String,
    pub expected: String,
    pub actual: String,
    pub suspicion: String,
}

/// 纯函数：把服务端 `【对象】异常：预期【…】，实际【…】，疑似【…】` 摘要拆成列。
/// 不符合该结构时整段摘要放进 `subject`，其余字段留空，避免丢信息。
pub(crate) fn dns_summary_fields(summary: &str) -> DnsSummaryFields {
    fn take_bracket(text: &str, open: &str, close: &str) -> Option<(String, String)> {
        let start = text.find(open)? + open.len();
        let rest = &text[start..];
        let end = rest.find(close)?;
        let value = rest[..end].trim().to_string();
        let remainder = rest[end + close.len()..].to_string();
        Some((value, remainder))
    }

    fn take_prefixed(text: &str, prefix: &str) -> Option<String> {
        let index = text.find(prefix)? + prefix.len();
        take_bracket(text[index..].trim_start(), "【", "】").map(|(value, _)| value)
    }

    let summary = summary.trim();
    let empty = DnsSummaryFields {
        subject: summary.to_string(),
        ..DnsSummaryFields::default()
    };
    let Some((subject, rest)) = take_bracket(summary, "【", "】") else {
        return empty;
    };
    let Some((kind, rest)) = rest.split_once('：').or_else(|| rest.split_once(':')) else {
        return empty;
    };
    let (Some(expected), Some(actual), Some(suspicion)) = (
        take_prefixed(rest, "预期"),
        take_prefixed(rest, "实际"),
        take_prefixed(rest, "疑似"),
    ) else {
        return empty;
    };
    if subject.is_empty() || kind.trim().is_empty() || suspicion.is_empty() {
        return empty;
    }
    DnsSummaryFields {
        subject,
        kind: kind.trim().to_string(),
        expected,
        actual,
        suspicion,
    }
}

pub(crate) fn lan_events_table_plan(
    ui: &mut egui::Ui,
    lang: Lang,
    key: &str,
    view_width: f32,
) -> TablePlan {
    let labels = [
        lang.pick("时间", "Time"),
        lang.pick("类别", "Category"),
        lang.pick("级别", "Severity"),
        lang.pick("来源", "Source"),
        lang.pick("摘要", "Summary"),
    ];
    let widths = [150.0, 64.0, 64.0, 150.0, 240.0];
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

/// DNS 安全事件表：结构化摘要拆成对象/异常/预期/实际/疑似多列，类别列显示疑似结论。
pub(crate) fn dns_events_table_plan(
    ui: &mut egui::Ui,
    lang: Lang,
    key: &str,
    view_width: f32,
) -> TablePlan {
    let labels = [
        lang.pick("时间", "Time"),
        lang.pick("类别", "Category"),
        lang.pick("级别", "Severity"),
        lang.pick("对象", "Object"),
        lang.pick("异常", "Anomaly"),
        lang.pick("预期", "Expected"),
        lang.pick("实际", "Actual"),
        lang.pick("来源", "Source"),
    ];
    let widths = [
        150.0, 92.0, 64.0, 170.0, 110.0, 160.0, 160.0, 140.0,
    ];
    head_table_plan(ui, lang, key, &labels, &widths, view_width)
}

pub(crate) fn dns_source_text(event: &LanEventDto) -> String {
    if event.source_ip.trim().is_empty() {
        if event.source_mac.trim().is_empty() {
            "-".to_string()
        } else {
            event.source_mac.clone()
        }
    } else if event.source_mac.trim().is_empty() {
        event.source_ip.clone()
    } else {
        format!("{} ({})", event.source_ip, event.source_mac)
    }
}

pub(crate) fn dns_field(event: &LanEventDto, pick: fn(&DnsSummaryFields) -> &str) -> String {
    let parsed = dns_summary_fields(&event.summary);
    pick(&parsed).to_string()
}

/// 纯函数：把 DNS 摘要里的地址列表按逗号拆成可单独展示的一段段文本。
pub(crate) fn dns_ip_tokens(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn dns_ip_list_cell(
    ui: &mut egui::Ui,
    lang: Lang,
    value: &str,
    ip_ownership_enabled: bool,
    ownership: &IpOwnershipService,
    geo: &IpGeoService,
    open_detail: &mut Option<String>,
) {
    use crate::design;
    let tokens = dns_ip_tokens(value);
    if tokens.is_empty() {
        ui.label(design::mono(value));
        return;
    }
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (index, token) in tokens.iter().enumerate() {
            if index > 0 {
                ui.label(design::mono(","));
            }
            if ip_ownership_enabled && token.parse::<std::net::IpAddr>().is_ok() {
                remote_ip_cell(ui, lang, token, token, true, ownership, geo, open_detail);
            } else {
                design::hover_label(ui, design::mono(token.clone()));
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn dns_events_table(
    ui: &mut egui::Ui,
    lang: Lang,
    plan: TablePlan,
    events: &[LanEventDto],
    ip_ownership_enabled: bool,
    ownership: &IpOwnershipService,
    geo: &IpGeoService,
    open_detail: &mut Option<String>,
) {
    use crate::design;
    let mut rows: Vec<LanEventDto> = events.to_vec();
    let list_h = (ui.available_height() - 4.0).max(120.0);
    render_plan_table_with(
        ui,
        lang,
        plan,
        &mut rows,
        |event, column| match column {
            0 => event.time_unix_ms.to_string(),
            1 => dns_field(event, |f| f.suspicion.as_str()),
            2 => event.severity.clone(),
            3 => dns_field(event, |f| f.subject.as_str()),
            4 => dns_field(event, |f| f.kind.as_str()),
            5 => dns_field(event, |f| f.expected.as_str()),
            6 => dns_field(event, |f| f.actual.as_str()),
            _ => dns_source_text(event),
        },
        |ui, event, column| {
            let parsed = dns_summary_fields(&event.summary);
            match column {
                0 => {
                    ui.monospace(format_local_time(event.time_unix_ms));
                }
                1 => {
                    design::hover_label(ui, parsed.suspicion.as_str());
                }
                2 => {
                    ui.label(&event.severity);
                }
                3 => {
                    design::hover_label(ui, parsed.subject.as_str());
                }
                4 => {
                    design::hover_label(ui, parsed.kind.as_str());
                }
                5 => {
                    dns_ip_list_cell(
                        ui,
                        lang,
                        parsed.expected.as_str(),
                        ip_ownership_enabled,
                        ownership,
                        geo,
                        open_detail,
                    );
                }
                6 => {
                    dns_ip_list_cell(
                        ui,
                        lang,
                        parsed.actual.as_str(),
                        ip_ownership_enabled,
                        ownership,
                        geo,
                        open_detail,
                    );
                }
                _ => {
                    design::hover_label(ui, design::mono(dns_source_text(event).as_str()));
                }
            }
        },
        |_, _| {},
        Some(list_h),
    )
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
    let list_h = (ui.available_height() - 4.0).max(120.0);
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
            _ => {}
        },
        |event, response| {
            if let Some((command, fallback_category, minutes)) = block {
                lan_event_context_menu(
                    response,
                    &event.source_ip,
                    &event.category,
                    fallback_category,
                    minutes,
                    command,
                    lang,
                    pending,
                );
            }
        },
        Some(list_h),
    );
}

pub(crate) fn lan_blocks_table(ui: &mut egui::Ui, lang: Lang, plan: TablePlan, blocks: &[LanBlockDto]) {
    use crate::design;
    let mut rows: Vec<LanBlockDto> = blocks.to_vec();
    let list_h = (ui.available_height() - 4.0).max(120.0);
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
        Some(list_h),
    );
}

#[cfg(test)]
mod tests {
    use super::{dns_ip_tokens, dns_summary_fields};

    #[test]
    fn dns_summary_splits_untrusted_server() {
        let fields = dns_summary_fields(
            "【DNS 服务器 192.168.1.1】非信任应答：预期【基线 192.168.1.1】，实际【10.0.0.9 应答】，疑似【DNS 劫持】",
        );
        assert_eq!(fields.subject, "DNS 服务器 192.168.1.1");
        assert_eq!(fields.kind, "非信任应答");
        assert_eq!(fields.expected, "基线 192.168.1.1");
        assert_eq!(fields.actual, "10.0.0.9 应答");
        assert_eq!(fields.suspicion, "DNS 劫持");
    }

    #[test]
    fn dns_summary_splits_answer_change() {
        let fields =
            dns_summary_fields("【域名 example.com】解析结果变化：预期【1.1.1.1,2.2.2.2】，实际【6.6.6.6】，疑似【DNS 劫持】");
        assert_eq!(fields.subject, "域名 example.com");
        assert_eq!(fields.kind, "解析结果变化");
        assert_eq!(fields.expected, "1.1.1.1,2.2.2.2");
        assert_eq!(fields.actual, "6.6.6.6");
        assert_eq!(fields.suspicion, "DNS 劫持");
    }

    #[test]
    fn dns_summary_without_baseline_keeps_placeholder() {
        let fields = dns_summary_fields(
            "【DNS 服务器 10.1.1.1】非信任应答：预期【无基线】，实际【10.1.1.1 应答】，疑似【DNS 劫持】",
        );
        assert_eq!(fields.expected, "无基线");
        assert_eq!(fields.subject, "DNS 服务器 10.1.1.1");
    }

    #[test]
    fn dns_summary_falls_back_to_raw_text() {
        for summary in ["", "  ", "普通摘要", "【只有对象】"] {
            let fields = dns_summary_fields(summary);
            assert_eq!(fields.subject, summary.trim().to_string());
            assert!(fields.kind.is_empty());
            assert!(fields.expected.is_empty());
            assert!(fields.actual.is_empty());
            assert!(fields.suspicion.is_empty());
        }
    }

    #[test]
    fn dns_summary_requires_all_three_parts() {
        let fields = dns_summary_fields("【域名 a.com】解析结果变化：预期【1.1.1.1】，实际【2.2.2.2】");
        assert_eq!(fields.subject, "【域名 a.com】解析结果变化：预期【1.1.1.1】，实际【2.2.2.2】");
        assert!(fields.suspicion.is_empty());
    }

    #[test]
    fn dns_ip_tokens_split_comma_separated_addresses() {
        assert_eq!(
            dns_ip_tokens("4.150.223.109"),
            vec!["4.150.223.109".to_string()]
        );
        assert_eq!(
            dns_ip_tokens("2.19.108.41,2.19.108.48"),
            vec!["2.19.108.41".to_string(), "2.19.108.48".to_string()]
        );
        assert_eq!(
            dns_ip_tokens(" 1.1.1.1 , 2.2.2.2 ,"),
            vec!["1.1.1.1".to_string(), "2.2.2.2".to_string()]
        );
        assert!(dns_ip_tokens("").is_empty());
        assert!(dns_ip_tokens("  ,  ").is_empty());
        assert_eq!(dns_ip_tokens("无基线"), vec!["无基线".to_string()]);
        assert_eq!(
            dns_ip_tokens("10.0.0.9 应答"),
            vec!["10.0.0.9 应答".to_string()]
        );
    }

    #[test]
    fn dns_summary_fields_feed_clickable_ip_lists() {
        let fields = dns_summary_fields(
            "【域名 settings-win.data.microsoft.com】解析结果变化：预期【57.154.63.210】，实际【172.215.188.232,48.211.4.16】，疑似【DNS 劫持】",
        );
        assert_eq!(dns_ip_tokens(&fields.expected), vec!["57.154.63.210"]);
        assert_eq!(
            dns_ip_tokens(&fields.actual),
            vec!["172.215.188.232".to_string(), "48.211.4.16".to_string()]
        );
    }
}
