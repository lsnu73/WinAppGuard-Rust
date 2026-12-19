use super::*;

    #[test]
    fn stat_row_sizes_fill_last_row() {
        assert_eq!(stat_row_sizes(0, 7), Vec::<usize>::new());
        assert_eq!(stat_row_sizes(3, 7), vec![3]);
        assert_eq!(stat_row_sizes(7, 7), vec![7]);
        assert_eq!(stat_row_sizes(10, 7), vec![7, 3]);
        assert_eq!(stat_row_sizes(14, 7), vec![7, 7]);
        assert_eq!(stat_row_sizes(8, 7), vec![7, 1]);
        assert_eq!(stat_row_sizes(5, 0), vec![5]);
        assert_eq!(stat_row_height(14.0, 18.0), 48.0);
        assert_eq!(stat_row_height(30.0, 36.0), 81.0);
    }

    #[test]
    fn stats_row_wrap_width_uses_actual_row_cells() {
        assert_eq!(stats_row_wrap_width(1000.0, 2), 472.0);
        assert_eq!(stats_row_wrap_width(1000.0, 8), 97.0);
        assert_eq!(stats_row_wrap_width(40.0, 1), 24.0);
    }

    #[test]
    fn cell_clip_rect_never_escapes_parent_scroll_viewport() {
        let parent = Rect::from_min_max(egui::pos2(0.0, 60.0), egui::pos2(800.0, 500.0));
        let cell = Rect::from_min_max(egui::pos2(10.0, 10.0), egui::pos2(200.0, 40.0));
        let empty = cell_clip_rect(parent, cell);
        assert!(empty.height() <= 0.0 || empty.width() <= 0.0);
        let cell = Rect::from_min_max(egui::pos2(10.0, 30.0), egui::pos2(200.0, 100.0));
        let clipped = cell_clip_rect(parent, cell);
        assert_eq!(clipped.top(), 60.0);
        assert_eq!(clipped.bottom(), 100.0);
        assert_eq!(clipped.left(), 10.0);
    }

    #[test]
    fn flow_rows_wraps_by_declared_widths_and_isolates_full_rows() {
        assert_eq!(flow_rows(&[], 1000.0, 0.0), Vec::<Vec<usize>>::new());
        assert_eq!(flow_rows(&[300.0, 300.0], 1000.0, 0.0), vec![vec![0, 1]]);
        assert_eq!(flow_rows(&[600.0, 500.0], 1000.0, 0.0), vec![vec![0], vec![1]]);
        assert_eq!(
            flow_rows(&[300.0, 300.0, f32::INFINITY, 300.0, 300.0], 1000.0, 0.0),
            vec![vec![0, 1], vec![2], vec![3, 4]]
        );
        assert_eq!(
            flow_rows(&[600.0, 500.0, 200.0], 1000.0, 0.0),
            vec![vec![0], vec![1, 2]]
        );
        assert_eq!(flow_rows(&[500.0, 500.0], 400.0, 0.0), vec![vec![0], vec![1]]);
        assert_eq!(flow_rows(&[200.0, 200.0, 200.0], 500.0, 20.0), vec![vec![0, 1], vec![2]]);
    }

    #[test]
    fn form_grid_columns_fill_rows_before_wrapping() {
        assert_eq!(form_grid_columns(0.0), 1);
        assert_eq!(form_grid_columns(399.0), 1);
        assert_eq!(form_grid_columns(400.0), 1);
        assert_eq!(form_grid_columns(799.0), 1);
        assert_eq!(form_grid_columns(800.0), 2);
        assert_eq!(form_grid_columns(1199.0), 2);
        assert_eq!(form_grid_columns(1200.0), 3);
        assert_eq!(form_grid_row_sizes(0, 3), Vec::<usize>::new());
        assert_eq!(form_grid_row_sizes(1, 3), vec![1]);
        assert_eq!(form_grid_row_sizes(3, 3), vec![3]);
        assert_eq!(form_grid_row_sizes(5, 2), vec![2, 2, 1]);
        assert_eq!(form_grid_row_sizes(8, 3), vec![3, 3, 2]);
        assert_eq!(form_grid_row_sizes(4, 0), vec![4]);
        assert!(form_item_label_width(200.0) >= 110.0);
        assert_eq!(form_item_label_width(1000.0), 220.0);
        assert!(form_item_label_width(400.0) > form_item_label_width(300.0));
    }

    #[test]
    fn form_item_vertical_padding_is_halved() {
        assert_eq!(FORM_ITEM_CONTROL_PAD_TOP, 4.0);
        assert_eq!(FORM_ITEM_CONTROL_PAD_BOTTOM, 3.0);
    }

    #[test]
    fn menu_bar_fill_is_fully_opaque() {
        assert_eq!(menu_bar_fill(false).a(), 255);
        assert_eq!(menu_bar_fill(true).a(), 255);
        assert_eq!(menu_bar_fill(false), LIGHT.panel);
        assert_eq!(menu_bar_fill(true), DARK.panel);
    }

    #[test]
    fn palettes_differ_and_keep_contrast_roles() {
        assert_ne!(LIGHT.panel, DARK.panel);
        assert_ne!(LIGHT.text, LIGHT.panel);
        assert_ne!(DARK.text, DARK.panel);
        assert_ne!(LIGHT.accent, LIGHT.ok);
        assert_ne!(LIGHT.bad, LIGHT.warn);
        assert_eq!(palette(false), LIGHT);
        assert_eq!(palette(true), DARK);
    }

    #[test]
    fn tone_colors_pair_fg_with_bg() {
        for tone in [Tone::Ok, Tone::Warn, Tone::Bad, Tone::Info, Tone::Mute] {
            assert_ne!(tone.fg(&LIGHT), tone.bg(&LIGHT));
            assert_ne!(tone.fg(&DARK), tone.bg(&DARK));
        }
    }

    #[test]
    fn install_sets_flat_table_and_no_shadow() {
        let ctx = egui::Context::default();
        install(&ctx, false);
        let visuals = ctx.style_of(egui::Theme::Light).visuals.clone();
        assert!(!visuals.table.striped);
        assert_eq!(visuals.table.header_fill, LIGHT.thead);
        assert_eq!(visuals.table.row_stroke, Stroke::new(1.0, LIGHT.rowline));
        assert_eq!(visuals.window_shadow.color, Color32::TRANSPARENT);
        assert_eq!(visuals.popup_shadow.color, Color32::TRANSPARENT);
        assert_eq!(visuals.panel_fill, LIGHT.canvas);
        // strong 文本取 active 前景色，必须保持主文本色，否则标题与强文本变蓝。
        assert_eq!(visuals.widgets.active.fg_stroke.color, LIGHT.text);
        install(&ctx, true);
        let dark = ctx.style_of(egui::Theme::Dark).visuals.clone();
        assert_eq!(dark.panel_fill, DARK.canvas);
        assert_eq!(dark.widgets.inactive.corner_radius, CornerRadius::same(4));
    }
