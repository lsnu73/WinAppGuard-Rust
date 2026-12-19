use super::*;

pub(crate) fn permission_row_context_menu(
    response: &egui::Response,
    program: &NetworkPermissionDto,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
) {
    let path = program.path.trim();
    if path.is_empty() {
        return;
    }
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
                    params: json!({"value": path, "action": "allow"}),
                    label: format!("{label} {path}"),
                });
                ui.close();
            }
        }
    });
}

pub(crate) fn connection_row_context_menu(
    response: &egui::Response,
    path: &str,
    target_ip: Option<&str>,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
) {
    let path = path.trim();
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
                params: json!({"value": path, "action": "block"}),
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
                    params: json!({"value": path, "action": "block", "remoteIp": ip}),
                    label: format!("{block_ip_label} {ip}"),
                });
                ui.close();
            }
        }
    });
}
