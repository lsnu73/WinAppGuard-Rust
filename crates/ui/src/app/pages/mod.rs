
pub(super) mod connections;
pub(super) mod health;
pub(super) mod profiles;
pub(super) mod protection;
pub(super) mod lan_devices;
pub(super) mod lan_security;
pub(super) mod logs;
pub(super) mod dns;
pub(super) mod traffic;
pub(super) mod ids;
pub(super) mod network_detection;
pub(super) mod incidents;
pub(super) mod first_request;
pub(super) mod ip_detail;
pub(super) mod rules;
pub(super) mod settings;

/// 页面内列表切换标签条；返回点击后的选中项。
pub(crate) fn tab_switch<T: Copy + PartialEq>(
    ui: &mut eframe::egui::Ui,
    current: T,
    tabs: &[(T, &str)],
) -> T {
    let mut selected = current;
    crate::design::segmented_frame(ui, |ui| {
        let count = tabs.len();
        for (index, (value, label)) in tabs.iter().enumerate() {
            let first = index == 0;
            let last = index + 1 == count;
            if crate::design::seg_item(ui, label, selected == *value, first, last).clicked() {
                selected = *value;
            }
        }
    });
    selected
}

/// 列表区域剩余可用高度，用于让表格在页面内纵向滚动。
pub(crate) fn list_height(ui: &eframe::egui::Ui) -> f32 {
    (ui.available_height() - 4.0).max(140.0)
}
