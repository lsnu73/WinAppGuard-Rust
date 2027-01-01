use super::*;

pub(crate) fn permission_row_context_menu(
    response: &egui::Response,
    program: &NetworkPermissionDto,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
    open_editor: &mut Option<RuleEditorState>,
) {
    let path = program.path.trim();
    if path.is_empty() {
        return;
    }
    let group = auto_rule_group(path);
    response.container_context_menu(|ui| {
        ui.set_min_width(190.0);
        if program.allowed {
            let label = lang.pick("移出白名单", "Remove from whitelist");
            if ui.button(label).clicked() {
                pending.push(PendingAction {
                    command: RULES_DELETE_FOR_PROGRAM,
                    params: json!({"value": path, "action": "allow"}),
                    label: format!("{label} {path}"),
                });
                ui.close();
            }
        } else {
            let label = lang.pick("添加到白名单并允许联网", "Add to whitelist");
            if ui.button(label).clicked() {
                pending.push(PendingAction {
                    command: RULES_ADD_PROGRAM,
                    params: json!({"value": path, "action": "allow", "group": group.as_str()}),
                    label: format!("{label} {path}"),
                });
                ui.close();
            }
        }
        if ui.button(lang.pick("添加规则…", "Add rule…")).clicked() {
            *open_editor = Some(rule_editor_prefill(Some(path), None, None));
            ui.close();
        }
    });
}

pub(crate) fn connection_row_context_menu(
    response: &egui::Response,
    path: &str,
    target_ip: Option<&str>,
    target_port: Option<u16>,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
    open_editor: &mut Option<RuleEditorState>,
) {
    let path = path.trim();
    let group = auto_rule_group(path);
    response.container_context_menu(|ui| {
        ui.set_min_width(180.0);
        let block_app_label = lang.pick("取消联网权限", "Revoke network permission");
        let can_block_app = !path.is_empty();
        if ui
            .add_enabled(can_block_app, egui::Button::new(block_app_label))
            .clicked()
            && can_block_app
        {
            pending.push(PendingAction {
                command: RULES_ADD_PROGRAM,
                params: json!({"value": path, "action": "block", "group": group.as_str()}),
                label: format!("{block_app_label} {path}"),
            });
            ui.close();
        }
        let block_ip_label = lang.pick("禁止联网到该IP", "Block this IP");
        let can_block_ip = can_block_app && target_ip.is_some();
        if ui
            .add_enabled(can_block_ip, egui::Button::new(block_ip_label))
            .clicked()
        {
            if let Some(ip) = target_ip {
                pending.push(PendingAction {
                    command: RULES_ADD_PROGRAM,
                    params: json!({"value": path, "action": "block", "remoteIp": ip, "group": group.as_str()}),
                    label: format!("{block_ip_label} {ip}"),
                });
                ui.close();
            }
        }
        if ui.button(lang.pick("添加规则…", "Add rule…")).clicked() {
            *open_editor = Some(rule_editor_prefill(
                if path.is_empty() { None } else { Some(path) },
                target_ip,
                target_port,
            ));
            ui.close();
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn antiscan_event_context_menu(
    response: &egui::Response,
    source_ip: &str,
    settings: &AntiScanSettingsDto,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
    allow_list_input: &mut String,
) {
    response.container_context_menu(|ui| {
        ui.set_min_width(200.0);
        let label = lang.pick("添加到允许名单", "Add to allow list");
        let params = antiscan_allow_list_params(settings, source_ip);
        if ui
            .add_enabled(params.is_some(), egui::Button::new(label))
            .on_disabled_hover_text(lang.pick(
                "该来源已在允许名单中",
                "Already in the allow list",
            ))
            .clicked()
        {
            if let Some(params) = params {
                let entries = parse_allow_list(allow_list_input);
                if let Some(updated) = allow_list_added(&entries, source_ip) {
                    *allow_list_input = allow_list_join(&updated);
                }
                pending.push(PendingAction {
                    command: CONFIGURE_ANTISCAN,
                    params,
                    label: format!(
                        "{} {source_ip}",
                        lang.pick("加入反扫描允许名单", "Allow for anti-scan")
                    ),
                });
            }
            ui.close();
        }
    });
}

pub(crate) fn antiscan_block_context_menu(
    response: &egui::Response,
    source_ip: &str,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
) {
    response.container_context_menu(|ui| {
        ui.set_min_width(160.0);
        let label = lang.pick("解除封禁", "Release block");
        if ui.button(label).clicked() {
            pending.push(PendingAction {
                command: RELEASE_ANTISCAN_BLOCK,
                params: json!({"value": source_ip}),
                label: format!("{} {source_ip}", lang.pick("解除封禁", "Release block")),
            });
            ui.close();
        }
    });
}

pub(crate) fn ids_alert_context_menu(
    response: &egui::Response,
    alert_id: &str,
    minutes: u32,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
) {
    response.container_context_menu(|ui| {
        ui.set_min_width(190.0);
        let ack_label = lang.pick("标记已读", "Ack");
        if ui.button(ack_label).clicked() {
            pending.push(PendingAction {
                command: ALERT_IDS_ACK,
                params: json!({"idsAlertId": alert_id}),
                label: format!("{} {alert_id}", lang.pick("标记 IDS 告警已读", "Ack IDS alert")),
            });
            ui.close();
        }
        let block_label = lang.pick("临时封禁", "Temporary block");
        if ui.button(block_label).clicked() {
            pending.push(PendingAction {
                command: BLOCK_IDS_ALERT,
                params: json!({
                    "idsAlertId": alert_id,
                    "idsBlockMinutes": minutes,
                }),
                label: format!("{} {alert_id}", lang.pick("封禁 IDS 告警", "Block IDS alert")),
            });
            ui.close();
        }
    });
}

pub(crate) fn ids_suppression_context_menu(
    response: &egui::Response,
    suppression_id: &str,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
) {
    response.container_context_menu(|ui| {
        ui.set_min_width(180.0);
        let label = lang.pick("删除抑制规则", "Delete suppression");
        if ui.button(label).clicked() {
            let request = IdsCommandRequest {
                ids_remove_suppression: true,
                ids_remove_suppression_ids: Some(vec![suppression_id.to_string()]),
                ..Default::default()
            };
            pending.push(PendingAction {
                command: ALERT_IDS_SUPPRESS,
                params: serde_json::to_value(request).unwrap_or(Value::Null),
                label: format!("{label} {suppression_id}"),
            });
            ui.close();
        }
    });
}

pub(crate) fn network_block_context_menu(
    response: &egui::Response,
    block_id: &str,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
) {
    response.container_context_menu(|ui| {
        ui.set_min_width(160.0);
        let label = lang.pick("解除封禁", "Release block");
        if ui.button(label).clicked() {
            pending.push(PendingAction {
                command: RELEASE_NETWORK_BLOCK,
                params: json!({"networkBlockId": block_id}),
                label: format!(
                    "{} {block_id}",
                    lang.pick("解除网络封禁", "Release network block")
                ),
            });
            ui.close();
        }
    });
}

pub(crate) fn lan_trust_context_menu(
    response: &egui::Response,
    token: &str,
    trusted: bool,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
) {
    let token = token.trim();
    if token.is_empty() {
        return;
    }
    response.container_context_menu(|ui| {
        ui.set_min_width(170.0);
        let label = if trusted {
            lang.pick("取消信任", "Untrust")
        } else {
            lang.pick("信任", "Trust")
        };
        if ui.button(label).clicked() {
            pending.push(PendingAction {
                command: if trusted { UNTRUST_LAN } else { TRUST_LAN },
                params: json!({"value": token}),
                label: format!(
                    "{} {token}",
                    if trusted {
                        lang.pick("移除信任", "Untrust device")
                    } else {
                        lang.pick("信任设备", "Trust device")
                    }
                ),
            });
            ui.close();
        }
    });
}

pub(crate) fn lan_event_context_menu(
    response: &egui::Response,
    source_ip: &str,
    category: &str,
    fallback_category: &str,
    minutes: u32,
    command: &'static str,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
) {
    let source_ip = source_ip.trim();
    if source_ip.is_empty() {
        return;
    }
    response.container_context_menu(|ui| {
        ui.set_min_width(160.0);
        let label = lang.pick("临时封禁", "Block IP");
        if ui.button(label).clicked() {
            let category = if category.trim().is_empty() {
                fallback_category.to_string()
            } else {
                category.to_string()
            };
            pending.push(PendingAction {
                command,
                params: json!({
                    "sourceIp": source_ip,
                    "category": category,
                    "minutes": minutes,
                }),
                label: format!("{label} {source_ip}"),
            });
            ui.close();
        }
    });
}
