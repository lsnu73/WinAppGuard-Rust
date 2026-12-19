use super::*;

    /// 表单行必须保持紧凑高度（回归：控件块曾用 allocate_ui_with_layout 把行高撑到 69+）。
    #[test]
    fn form_row_keeps_compact_height() {
        let ctx = egui::Context::default();
        install(&ctx, false);
        let mut plain = 0.0f32;
        let mut hinted = 0.0f32;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                Vec2::new(1000.0, 600.0),
            )),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui_root| {
            egui::CentralPanel::default()
                .frame(egui::Frame::new().inner_margin(Margin::symmetric(20, 16)))
                .show(ui_root, |ui| {
                    panel(ui, |ui| {
                        panel_body(ui, |ui| {
                            let mut a = false;
                            let mut b = true;
                            let before = ui.cursor().min.y;
                            form_grid(ui, |grid| {
                                grid.item("启用网络检测", None, |ui| {
                                    ui.checkbox(&mut a, "启用");
                                    ui.checkbox(&mut b, "弹窗通知");
                                });
                            });
                            plain = ui.cursor().min.y - before;
                            let before = ui.cursor().min.y;
                            form_grid(ui, |grid| {
                                grid.item(
                                    "启用防火墙",
                                    Some("关闭后撤销动态会话，已有规则保留。"),
                                    |ui| {
                                        ui.checkbox(&mut a, "已开启");
                                    },
                                );
                            });
                            hinted = ui.cursor().min.y - before;
                        });
                    });
                });
        });
        output.textures_delta.clear();
        assert!(
            plain >= 20.0 && plain <= 44.0,
            "无提示设置项高度应约 24–40，实际 {plain}"
        );
        assert!(
            hinted >= 30.0 && hinted <= 70.0,
            "带提示设置项高度应随提示增长但不异常，实际 {hinted}"
        );
    }
