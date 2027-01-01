//! 设计令牌与通用组件，对照 `design/ui-redesign.html` 的「设计规范」附页。
//! 工具属性：无阴影、无动画，仅以 1px 边框与留白分区。
use eframe::egui::{
    self, Align, Color32, CornerRadius, Direction, Layout, Margin, Rect, Response, RichText, Sense,
    Stroke, Ui, UiBuilder, Vec2,
};

/// 浅/深两套色板，取值与原型 CSS 变量一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub canvas: Color32,
    pub panel: Color32,
    pub thead: Color32,
    pub hover: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub rowline: Color32,
    pub text: Color32,
    pub text2: Color32,
    pub text3: Color32,
    pub accent: Color32,
    pub accent_strong: Color32,
    pub accent_bg: Color32,
    pub ok: Color32,
    pub ok_bg: Color32,
    pub ok_border: Color32,
    pub warn: Color32,
    pub warn_bg: Color32,
    pub warn_border: Color32,
    pub bad: Color32,
    pub bad_bg: Color32,
    pub bad_border: Color32,
    pub mute_bg: Color32,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

pub const LIGHT: Palette = Palette {
    canvas: rgb(0xF5, 0xF7, 0xF8),
    panel: rgb(0xFF, 0xFF, 0xFF),
    thead: rgb(0xF0, 0xF3, 0xF5),
    hover: rgb(0xF2, 0xF6, 0xF8),
    border: rgb(0xD8, 0xDF, 0xE5),
    border_strong: rgb(0xB9, 0xC4, 0xCD),
    rowline: rgb(0xE7, 0xEC, 0xF0),
    text: rgb(0x20, 0x2A, 0x32),
    text2: rgb(0x54, 0x63, 0x71),
    text3: rgb(0x8A, 0x97, 0xA3),
    accent: rgb(0x1F, 0x6F, 0xEB),
    accent_strong: rgb(0x18, 0x5F, 0xCB),
    accent_bg: rgb(0xE8, 0xF0, 0xFE),
    ok: rgb(0x1A, 0x7F, 0x37),
    ok_bg: rgb(0xE6, 0xF4, 0xEA),
    ok_border: rgb(0xBF, 0xE3, 0xC8),
    warn: rgb(0x9A, 0x67, 0x00),
    warn_bg: rgb(0xFF, 0xF6, 0xE0),
    warn_border: rgb(0xEB, 0xD9, 0xA8),
    bad: rgb(0xC6, 0x28, 0x28),
    bad_bg: rgb(0xFD, 0xEC, 0xEC),
    bad_border: rgb(0xF0, 0xC4, 0xC4),
    mute_bg: rgb(0xEE, 0xF1, 0xF4),
};

pub const DARK: Palette = Palette {
    canvas: rgb(0x15, 0x18, 0x1C),
    panel: rgb(0x1E, 0x22, 0x27),
    thead: rgb(0x24, 0x29, 0x30),
    hover: rgb(0x26, 0x2C, 0x33),
    border: rgb(0x34, 0x3B, 0x44),
    border_strong: rgb(0x4A, 0x52, 0x5C),
    rowline: rgb(0x2B, 0x31, 0x38),
    text: rgb(0xE6, 0xE9, 0xEC),
    text2: rgb(0xA6, 0xB0, 0xBB),
    text3: rgb(0x78, 0x82, 0x8D),
    accent: rgb(0x6E, 0xA8, 0xFF),
    accent_strong: rgb(0x8F, 0xBC, 0xFF),
    accent_bg: rgb(0x20, 0x30, 0x4A),
    ok: rgb(0x4C, 0xC3, 0x8A),
    ok_bg: rgb(0x1D, 0x32, 0x29),
    ok_border: rgb(0x2C, 0x52, 0x43),
    warn: rgb(0xE5, 0xB5, 0x67),
    warn_bg: rgb(0x33, 0x2B, 0x1B),
    warn_border: rgb(0x57, 0x49, 0x2C),
    bad: rgb(0xF2, 0x77, 0x7A),
    bad_bg: rgb(0x3A, 0x24, 0x26),
    bad_border: rgb(0x5C, 0x34, 0x37),
    mute_bg: rgb(0x2A, 0x30, 0x37),
};

pub fn palette(dark: bool) -> Palette {
    if dark {
        DARK
    } else {
        LIGHT
    }
}

pub fn pal(ui: &Ui) -> Palette {
    palette(ui.visuals().dark_mode)
}

/// 状态语义色：颜色 + 文字双重编码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Ok,
    Warn,
    Bad,
    #[allow(dead_code)]
    Info,
    Mute,
}

impl Tone {
    pub fn fg(self, p: &Palette) -> Color32 {
        match self {
            Tone::Ok => p.ok,
            Tone::Warn => p.warn,
            Tone::Bad => p.bad,
            Tone::Info => p.accent,
            Tone::Mute => p.text2,
        }
    }

    pub fn bg(self, p: &Palette) -> Color32 {
        match self {
            Tone::Ok => p.ok_bg,
            Tone::Warn => p.warn_bg,
            Tone::Bad => p.bad_bg,
            Tone::Info => p.accent_bg,
            Tone::Mute => p.mute_bg,
        }
    }
}

/// 把令牌写入 egui 视觉与间距：无阴影、控件 28px、表格 32px 行 + 1px 行分隔。
pub fn install(ctx: &egui::Context, dark: bool) {
    let p = palette(dark);
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.dark_mode = dark;
    visuals.panel_fill = p.canvas;
    visuals.window_fill = p.panel;
    visuals.faint_bg_color = p.thead;
    visuals.extreme_bg_color = p.thead;
    visuals.text_edit_bg_color = Some(p.panel);
    visuals.warn_fg_color = p.warn;
    visuals.error_fg_color = p.bad;
    visuals.window_shadow = egui::Shadow {
        offset: [0, 0],
        blur: 0,
        spread: 0,
        color: Color32::TRANSPARENT,
    };
    visuals.popup_shadow = visuals.window_shadow;
    visuals.window_stroke = Stroke::new(1.0, p.border);
    visuals.window_corner_radius = CornerRadius::same(6);
    visuals.menu_corner_radius = CornerRadius::same(6);
    visuals.selection.bg_fill = p.accent_bg;
    visuals.selection.stroke = Stroke::new(1.0, p.accent);
    visuals.hyperlink_color = p.accent;
    visuals.table.striped = false;
    visuals.table.header_fill = p.thead;
    visuals.table.header_stroke = Stroke::new(1.0, p.border);
    visuals.table.row_stroke = Stroke::new(1.0, p.rowline);
    visuals.table.column_stroke = Stroke::NONE;
    visuals.table.outer_stroke = Stroke::NONE;
    visuals.table.cell_margin = Margin::symmetric(12, 5);
    visuals.table.hovered_row_fill = Some(p.hover);
    visuals.table.selected_row_fill = Some(p.accent_bg);

    let widget = |bg: Color32, stroke: Color32, fg: Color32| egui::style::WidgetVisuals {
        bg_fill: bg,
        weak_bg_fill: bg,
        bg_stroke: Stroke::new(1.0, stroke),
        fg_stroke: Stroke::new(1.0, fg),
        corner_radius: CornerRadius::same(4),
        expansion: 0.0,
    };
    visuals.widgets.noninteractive = widget(p.panel, p.border, p.text2);
    visuals.widgets.inactive = widget(p.panel, p.border_strong, p.text);
    visuals.widgets.hovered = widget(p.hover, p.border_strong, p.text);
    // strong 文本取 active 前景色，必须保持主文本色而非强调色。
    visuals.widgets.active = widget(p.accent_bg, p.accent, p.text);
    visuals.widgets.open = widget(p.hover, p.border_strong, p.text);

    let theme = if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    ctx.set_visuals_of(theme, visuals);
    ctx.style_mut_of(theme, |style| {
        style.spacing.item_spacing = Vec2::new(8.0, 8.0);
        style.spacing.button_padding = Vec2::new(12.0, 4.0);
        style.spacing.interact_size = Vec2::new(40.0, 28.0);
        style.spacing.menu_margin = Margin::same(6);
        style.spacing.window_margin = Margin::same(12);
        style.spacing.scroll.bar_width = 8.0;
        style.spacing.scroll.floating = false;
        // 滚动条手柄取控件前景色（正文色），默认取背景色时会与面板同色而看不见。
        style.spacing.scroll.foreground_color = true;
        style.scroll_animation = egui::style::ScrollAnimation::none();
        style.spacing.indent = 16.0;
    });
}

/* ============ 文本角色 ============ */

pub fn title(text: impl Into<String>) -> RichText {
    RichText::new(text)
        .size(13.0)
        .strong()
        .family(crate::theme::bold_family())
}

pub fn label(text: impl Into<String>) -> RichText {
    RichText::new(text).size(12.5)
}

pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text).size(12.0)
}

pub fn hint(text: impl Into<String>) -> RichText {
    RichText::new(text).size(11.5)
}

pub fn mono(text: impl Into<String>) -> RichText {
    RichText::new(text).monospace().size(12.0)
}

pub fn value(text: impl Into<String>) -> RichText {
    RichText::new(text).size(14.0).strong()
}

/// 可交互悬浮提示的统一入口：正文可选中/复制，指针移入提示框时保持打开。
///
/// egui 的 tooltip 只有包含可交互控件时才不会被指针离开源控件时关闭；
/// 提示正文全部设为可选中标签即可满足该条件，同时方便复制 IP、路径等信息。
pub trait ResponseTooltipExt {
    fn hover_tip(self, text: impl Into<egui::WidgetText>) -> Self;
}

impl ResponseTooltipExt for Response {
    fn hover_tip(self, text: impl Into<egui::WidgetText>) -> Self {
        let text = text.into();
        self.on_hover_ui(|ui| {
            interactive_tooltip(ui, text);
        })
    }
}

/// 在 `on_hover_ui` 闭包内渲染可交互提示正文。
pub fn interactive_tooltip(ui: &mut Ui, text: impl Into<egui::WidgetText>) {
    ui.style_mut().interaction.selectable_labels = true;
    ui.add(egui::Label::new(text).wrap());
}

/// 文本标签 + 自定义悬浮提示；关闭 Label 自带的截断提示，避免同一内容提示两次。
pub fn label_with_tooltip(
    ui: &mut Ui,
    text: impl Into<egui::WidgetText>,
    tooltip: impl Into<String>,
) -> Response {
    ui.add(egui::Label::new(text).show_tooltip_when_elided(false))
        .hover_tip(tooltip.into())
}

/// 与显示内容相同的悬浮提示；同样关闭 Label 自带的截断提示。
pub fn hover_label(ui: &mut Ui, text: impl Into<egui::WidgetText>) -> Response {
    let text = text.into();
    let full = text.text().to_string();
    label_with_tooltip(ui, text, full)
}

/// 单行截断文本 + 一次完整内容悬浮提示。
pub fn truncated_label(ui: &mut Ui, text: impl Into<egui::WidgetText>) -> Response {
    let text = text.into();
    let full = text.text().to_string();
    ui.add(
        egui::Label::new(text)
            .truncate()
            .show_tooltip_when_elided(false),
    )
    .hover_tip(full)
}

/* ============ 按钮 ============ */

pub fn button(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.add(
        egui::Button::new(label(text))
            .min_size(Vec2::new(0.0, 28.0))
            .corner_radius(CornerRadius::same(4)),
    )
}

pub fn primary_button(ui: &mut Ui, text: impl Into<String>) -> Response {
    let p = pal(ui);
    ui.add(
        egui::Button::new(label(text).color(Color32::WHITE))
            .fill(p.accent)
            .stroke(Stroke::new(1.0, p.accent))
            .min_size(Vec2::new(0.0, 28.0))
            .corner_radius(CornerRadius::same(4)),
    )
}

pub fn danger_button(ui: &mut Ui, text: impl Into<String>) -> Response {
    let p = pal(ui);
    ui.add(
        egui::Button::new(label(text).color(p.bad))
            .fill(p.panel)
            .stroke(Stroke::new(1.0, p.bad_border))
            .min_size(Vec2::new(0.0, 28.0))
            .corner_radius(CornerRadius::same(4)),
    )
}

/// 单行输入框：右侧在非空时内嵌清空按钮。
pub fn singleline_input(ui: &mut Ui, value: &mut String, hint: &'static str, width: f32) -> Response {
    text_input_inner(ui, value, hint, width, None, None)
}

/// 带字符上限的单行输入框。
pub fn singleline_input_limit(
    ui: &mut Ui,
    value: &mut String,
    hint: &'static str,
    width: f32,
    char_limit: usize,
) -> Response {
    text_input_inner(ui, value, hint, width, None, Some(char_limit))
}

/// 多行输入框：右侧在非空时内嵌清空按钮。
pub fn multiline_input(
    ui: &mut Ui,
    value: &mut String,
    hint: &'static str,
    width: f32,
    rows: usize,
    char_limit: Option<usize>,
) -> Response {
    text_input_inner(ui, value, hint, width, Some(rows), char_limit)
}

fn text_input_inner(
    ui: &mut Ui,
    value: &mut String,
    hint: &'static str,
    width: f32,
    rows: Option<usize>,
    char_limit: Option<usize>,
) -> Response {
    let p = pal(ui);
    let has_text = !value.is_empty();
    let margin = Margin {
        left: 12,
        right: if has_text { 28 } else { 12 },
        top: 4,
        bottom: 4,
    };
    let mut edit = match rows {
        Some(rows) => egui::TextEdit::multiline(value).desired_rows(rows),
        None => egui::TextEdit::singleline(value),
    };
    edit = edit.hint_text(hint).margin(margin).desired_width(width);
    if let Some(limit) = char_limit {
        edit = edit.char_limit(limit);
    }
    let mut response = ui.add(edit);
    if has_text {
        let center = if rows.is_some() {
            egui::pos2(response.rect.right() - 13.0, response.rect.top() + 14.0)
        } else {
            egui::pos2(response.rect.right() - 13.0, response.rect.center().y)
        };
        let btn_rect = Rect::from_center_size(center, Vec2::splat(18.0));
        let clear = ui.interact(btn_rect, response.id.with("clear"), Sense::click());
        let clear = clear.on_hover_cursor(egui::CursorIcon::PointingHand);
        let hovered = clear.hovered();
        let fg = if hovered { p.text } else { p.text2 };
        let border = if hovered { p.text2 } else { p.border_strong };
        let painter = ui.painter();
        if hovered {
            painter.circle_filled(center, 8.0, p.hover);
        }
        painter.circle_stroke(center, 8.0, Stroke::new(1.0, border));
        painter.text(
            center,
            egui::Align2::CENTER_CENTER,
            "×",
            egui::FontId::proportional(12.0),
            fg,
        );
        if clear.clicked() {
            value.clear();
            response.mark_changed();
            response.request_focus();
        }
    }
    response
}

/// 危险操作气泡确认：点击触发按钮后在按钮下方弹出，返回 true 表示用户确认。
pub fn confirm_popup(
    ui: &mut Ui,
    anchor_response: &Response,
    id_salt: &str,
    message: &str,
    confirm_label: &str,
    cancel_label: &str,
) -> bool {
    confirm_popup_state(ui, anchor_response, id_salt, message, confirm_label, cancel_label).0
}

/// 同 `confirm_popup`，额外返回气泡当前是否仍处于打开状态。
pub fn confirm_popup_state(
    ui: &mut Ui,
    anchor_response: &Response,
    id_salt: &str,
    message: &str,
    confirm_label: &str,
    cancel_label: &str,
) -> (bool, bool) {
    let popup_id = ui.make_persistent_id(("wag_confirm_popup", id_salt));
    let mut confirmed = false;
    let mut dismiss = false;
    let _ = egui::Popup::from_toggle_button_response(anchor_response)
        .id(popup_id)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .align(egui::RectAlign::BOTTOM_END)
        .gap(6.0)
        .show(|ui| {
            ui.set_max_width(320.0);
            ui.label(label(message));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if danger_button(ui, confirm_label).clicked() {
                    confirmed = true;
                    dismiss = true;
                }
                if button(ui, cancel_label).clicked() {
                    dismiss = true;
                }
            });
        });
    if dismiss {
        egui::Popup::close_id(ui.ctx(), popup_id);
    }
    let open = egui::Popup::is_id_open(ui.ctx(), popup_id);
    (confirmed, open)
}

/// 由外部布尔状态控制开合的气泡确认，返回 true 表示用户确认。
///
/// 适合复选框/单选框点击后先弹出确认、确认前不落盘的状态。
pub fn confirm_popup_open(
    ui: &mut Ui,
    anchor_response: &Response,
    id_salt: &str,
    open: &mut bool,
    message: &str,
    confirm_label: &str,
    cancel_label: &str,
) -> bool {
    let popup_id = ui.make_persistent_id(("wag_confirm_popup_open", id_salt));
    let mut confirmed = false;
    let mut cancelled = false;
    let _ = egui::Popup::from_response(anchor_response)
        .id(popup_id)
        .open_bool(open)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .align(egui::RectAlign::BOTTOM_END)
        .gap(6.0)
        .show(|ui| {
            ui.set_max_width(360.0);
            ui.add(egui::Label::new(label(message)).wrap());
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if primary_button(ui, confirm_label).clicked() {
                    confirmed = true;
                }
                if button(ui, cancel_label).clicked() {
                    cancelled = true;
                }
            });
        });
    if confirmed || cancelled {
        *open = false;
    }
    confirmed
}

/* ============ 导航 / 子页签 / 分段 ============ */

pub const MENU_BAR_HEIGHT: f32 = 44.0;

pub fn nav_tab(ui: &mut Ui, text: &str, selected: bool) -> Response {
    let p = pal(ui);
    let mut rich = RichText::new(text).size(13.0).color(if selected {
        p.accent
    } else {
        p.text2
    });
    if selected {
        rich = rich.strong();
    }
    let frame = egui::Frame::new()
        .inner_margin(Margin::symmetric(12, 0))
        .show(ui, |ui| {
            ui.add(
                egui::Button::new(rich)
                    .frame(false)
                    .min_size(Vec2::new(0.0, MENU_BAR_HEIGHT)),
            )
        });
    if selected {
        ui.painter().hline(
            frame.response.rect.x_range(),
            frame.response.rect.bottom() - 1.0,
            Stroke::new(2.0, p.accent),
        );
    }
    frame.inner
}

pub fn sub_tab(ui: &mut Ui, text: &str, selected: bool) -> Response {
    let p = pal(ui);
    let mut rich = RichText::new(text).size(12.5).color(if selected {
        p.accent
    } else {
        p.text2
    });
    if selected {
        rich = rich.strong();
    }
    let frame = egui::Frame::new()
        .inner_margin(Margin::symmetric(12, 0))
        .show(ui, |ui| {
            ui.add(
                egui::Button::new(rich)
                    .frame(false)
                    .min_size(Vec2::new(0.0, 32.0)),
            )
        });
    if selected {
        ui.painter().hline(
            frame.response.rect.x_range(),
            frame.response.rect.bottom() - 1.0,
            Stroke::new(2.0, p.accent),
        );
    }
    frame.inner
}

/// 分段控件单项：选中强调底，其余面板底；外框由 `segmented_frame` 提供。
/// 首尾项使用与外框匹配的内圆角，避免方形填充遮住外框圆角导致边框断开。
pub fn seg_item(ui: &mut Ui, text: &str, selected: bool, first: bool, last: bool) -> Response {
    let p = pal(ui);
    let radius = CornerRadius {
        nw: if first { 3 } else { 0 },
        ne: if last { 3 } else { 0 },
        sw: if first { 3 } else { 0 },
        se: if last { 3 } else { 0 },
    };
    let response = ui.add(
        egui::Button::new(
            RichText::new(text)
                .size(12.0)
                .color(if selected { p.accent } else { p.text2 })
                .strong(),
        )
        .fill(if selected { p.accent_bg } else { p.panel })
        .stroke(Stroke::NONE)
        .corner_radius(radius)
        .min_size(Vec2::new(0.0, 26.0)),
    );
    if !first {
        let rect = response.rect;
        ui.painter().vline(
            rect.left(),
            egui::Rangef::new(rect.top() + 1.0, rect.bottom() - 1.0),
            Stroke::new(1.0, p.border_strong),
        );
    }
    response
}

pub fn segmented_frame(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) -> Response {
    let p = pal(ui);
    egui::Frame::new()
        .stroke(Stroke::new(1.0, p.border_strong))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::ZERO)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                add_contents(ui);
            });
        })
        .response
}

/* ============ 面板 / 分区 ============ */

pub fn panel_frame() -> egui::Frame {
    egui::Frame::new()
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::ZERO)
}

pub fn panel(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) -> egui::InnerResponse<()> {
    let p = pal(ui);
    panel_frame()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .show(ui, add_contents)
}

/// 分区标题行：左标题、右操作；底部 1px 分隔线。
pub fn panel_head(ui: &mut Ui, text: &str, add_right: impl FnOnce(&mut Ui)) {
    panel_head_with_left(
        ui,
        |ui| {
            ui.label(title(text));
        },
        add_right,
    );
}

/// 分区标题行：左侧用页签等内容替代标题文字，右操作；底部 1px 分隔线。
pub fn panel_head_tabs(
    ui: &mut Ui,
    add_left: impl FnOnce(&mut Ui),
    add_right: impl FnOnce(&mut Ui),
) {
    panel_head_with_left(ui, add_left, add_right);
}

fn panel_head_with_left(
    ui: &mut Ui,
    add_left: impl FnOnce(&mut Ui),
    add_right: impl FnOnce(&mut Ui),
) {
    let p = pal(ui);
    let response = ui.horizontal(|ui| {
        ui.set_min_height(36.0);
        ui.add_space(14.0);
        add_left(ui);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add_space(14.0);
            add_right(ui);
        });
    });
    ui.painter().hline(
        ui.max_rect().x_range(),
        response.response.rect.bottom(),
        Stroke::new(1.0, p.border),
    );
    // 抵消 horizontal 自动追加的 item_spacing，使后续内容从标题下边框开始。
    ui.add_space(-ui.spacing().item_spacing.y);
}

/// 分区内容留白（12/14）。
pub fn panel_body(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, add_contents);
}

/// 面板顶部操作行：搜索/筛选/勾选等控件，底部 1px 分隔线。
pub fn panel_toolbar(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    let p = pal(ui);
    let response = egui::Frame::new()
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(12.0, 8.0);
                add_contents(ui);
            });
        })
        .response;
    ui.painter().hline(
        ui.max_rect().x_range(),
        response.rect.bottom(),
        Stroke::new(1.0, p.border),
    );
}

/// 顶栏/底栏：面板底 + 单侧边框。
pub fn bar_frame(ui: &mut Ui, top_border: bool, add_contents: impl FnOnce(&mut Ui)) {
    let p = pal(ui);
    let response = egui::Frame::new()
        .fill(p.panel)
        .inner_margin(Margin::symmetric(16, 0))
        .show(ui, add_contents)
        .response;
    let y = if top_border {
        response.rect.top()
    } else {
        response.rect.bottom()
    };
    ui.painter()
        .hline(response.rect.x_range(), y, Stroke::new(1.0, p.border));
}

/// 顶部菜单栏底色：透明度固定为 0（全不透明）。
pub fn menu_bar_fill(dark: bool) -> Color32 {
    palette(dark).panel
}

mod layout;
pub use self::layout::*;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod layout_tests;

/// 徽标：手动测量并绘制圆点与文本，避免在右对齐布局中被拉伸或反序。
pub fn chip(ui: &mut Ui, text: &str, tone: Tone) -> Response {
    let p = pal(ui);
    let galley = ui.painter().layout_no_wrap(
        text.to_string(),
        egui::FontId::proportional(11.0),
        tone.fg(&p),
    );
    let width = 8.0 + 6.0 + 5.0 + galley.size().x + 8.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 20.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(3), tone.bg(&p));
    painter.circle_filled(
        egui::pos2(rect.left() + 8.0 + 3.0, rect.center().y),
        3.0,
        tone.fg(&p),
    );
    painter.galley(
        egui::pos2(
            rect.left() + 8.0 + 6.0 + 5.0,
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        tone.fg(&p),
    );
    response
}

/// 可点击标签：外观与 `chip` 一致的标签，点击事件由返回的 Response 提供。
pub fn chip_button(ui: &mut Ui, text: &str, tone: Tone) -> Response {
    let p = pal(ui);
    let galley = ui.painter().layout_no_wrap(
        text.to_string(),
        egui::FontId::proportional(11.0),
        tone.fg(&p),
    );
    let width = 8.0 + 6.0 + 5.0 + galley.size().x + 8.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 20.0), Sense::click());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(3), tone.bg(&p));
    if response.hovered() {
        painter.rect_stroke(
            rect,
            CornerRadius::same(3),
            Stroke::new(1.0, tone.fg(&p)),
            egui::StrokeKind::Inside,
        );
    }
    painter.circle_filled(
        egui::pos2(rect.left() + 8.0 + 3.0, rect.center().y),
        3.0,
        tone.fg(&p),
    );
    painter.galley(
        egui::pos2(
            rect.left() + 8.0 + 6.0 + 5.0,
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        tone.fg(&p),
    );
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn empty(ui: &mut Ui, text: &str) {
    let p = pal(ui);
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), 92.0),
        Layout::centered_and_justified(Direction::TopDown),
        |ui| {
            ui.label(muted(text).color(p.text3));
        },
    );
}

/// 数值单元格：右对齐等宽数字。
pub fn num_cell(ui: &mut Ui, text: impl Into<String>) {
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        ui.label(mono(text));
    });
}
