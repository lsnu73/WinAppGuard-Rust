//! 设计令牌与通用组件，对照 `design/ui-redesign.html` 的「设计规范」附页。
//! 工具属性：无阴影、无动画，仅以 1px 边框与留白分区。
use eframe::egui::{
    self, Align, Color32, CornerRadius, Direction, Layout, Margin, Response, RichText, Sense,
    Stroke, Ui, Vec2,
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
        style.spacing.scroll.foreground_color = false;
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

/* ============ 导航 / 子页签 / 分段 ============ */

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
                    .min_size(Vec2::new(0.0, 40.0)),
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
pub fn seg_item(ui: &mut Ui, text: &str, selected: bool, first: bool) -> Response {
    let p = pal(ui);
    if !first {
        let rect = ui.available_rect_before_wrap();
        ui.painter().vline(
            rect.left(),
            rect.y_range(),
            Stroke::new(1.0, p.border_strong),
        );
    }
    ui.add(
        egui::Button::new(
            RichText::new(text)
                .size(12.0)
                .color(if selected { p.accent } else { p.text2 })
                .strong(),
        )
        .fill(if selected { p.accent_bg } else { p.panel })
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::ZERO)
        .min_size(Vec2::new(0.0, 26.0)),
    )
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
    let p = pal(ui);
    let response = ui.horizontal(|ui| {
        ui.set_min_height(36.0);
        ui.add_space(14.0);
        ui.label(title(text));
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

/* ============ 状态条 ============ */

pub struct StatCell {
    pub label: String,
    pub value: String,
    pub tone: Option<Tone>,
}

pub fn stat(label: impl Into<String>, value: impl Into<String>) -> StatCell {
    StatCell {
        label: label.into(),
        value: value.into(),
        tone: None,
    }
}

pub fn stat_tone(label: impl Into<String>, value: impl Into<String>, tone: Tone) -> StatCell {
    StatCell {
        label: label.into(),
        value: value.into(),
        tone: Some(tone),
    }
}

/// 纯函数：把 n 个单元格分配到行，前几行铺满 cols，末行拉伸铺满整行。
pub fn stat_row_sizes(n: usize, cols: usize) -> Vec<usize> {
    if n == 0 {
        return Vec::new();
    }
    let cols = if cols == 0 { n } else { cols };
    let rows = n.div_ceil(cols);
    let mut sizes = vec![cols; rows - 1];
    sizes.push(n - cols * (rows - 1));
    sizes
}

/// 等宽状态条：标签在上、值在下；1px 间隙作分隔线，换行仍铺满。
/// 用整块分配 + 子 Ui 定位，避免 Frame 收缩导致单元格塌缩。
pub fn stats_strip(ui: &mut Ui, cells: &[StatCell]) {
    if cells.is_empty() {
        return;
    }
    let p = pal(ui);
    let width = ui.available_width();
    let cols = ((width / 150.0).floor() as usize).max(1);
    let sizes = stat_row_sizes(cells.len(), cols);
    let row_h = 44.0;
    let height = row_h * sizes.len() as f32 + (sizes.len() - 1) as f32;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(6), p.panel);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(6),
        Stroke::new(1.0, p.border),
        egui::StrokeKind::Inside,
    );
    let mut y = rect.top();
    let mut offset = 0;
    for (row_index, count) in sizes.iter().enumerate() {
        let cell_w = width / *count as f32;
        let mut x = rect.left();
        for cell in &cells[offset..offset + count] {
            let inner = egui::Rect::from_min_max(
                egui::pos2(x + 14.0, y + 7.0),
                egui::pos2(x + cell_w - 14.0, y + row_h - 7.0),
            );
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(inner)
                    .layout(Layout::top_down(Align::LEFT)),
            );
            child.set_clip_rect(inner);
            child.spacing_mut().item_spacing.y = 1.0;
            child.label(hint(cell.label.clone()).color(p.text3));
            let mut rich = value(cell.value.clone());
            if let Some(tone) = cell.tone {
                rich = rich.color(tone.fg(&p));
            }
            child.label(rich);
            x += cell_w;
            if x < rect.right() - 0.5 {
                ui.painter().vline(
                    x,
                    egui::Rangef::new(y, y + row_h),
                    Stroke::new(1.0, p.border),
                );
            }
        }
        if row_index + 1 < sizes.len() {
            ui.painter().hline(
                rect.x_range(),
                y + row_h,
                Stroke::new(1.0, p.border),
            );
        }
        y += row_h + 1.0;
        offset += count;
    }
    ui.add_space(12.0);
}

/* ============ 表单行 / 键值行 ============ */

/// 设置/功能开关行：左标签 220px（可含提示），右控件；底部 1px 行分隔。
pub fn form_row(
    ui: &mut Ui,
    text: &str,
    hint_text: Option<&str>,
    add_control: impl FnOnce(&mut Ui),
) {
    form_row_width(ui, 220.0, text, hint_text, add_control);
}

pub fn form_row_width(
    ui: &mut Ui,
    label_width: f32,
    text: &str,
    hint_text: Option<&str>,
    add_control: impl FnOnce(&mut Ui),
) {
    let p = pal(ui);
    let sep_x = ui.max_rect().x_range();
    let response = ui.horizontal(|ui| {
        ui.set_min_height(40.0);
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.add_space(14.0);
        ui.vertical(|ui| {
            ui.set_width(label_width);
            ui.add_space(10.0);
            ui.label(label(text).strong());
            if let Some(hint_text) = hint_text {
                ui.add_space(2.0);
                ui.label(hint(hint_text).color(p.text3));
            }
            ui.add_space(6.0);
        });
        ui.add_space(16.0);
        let control_width = (ui.available_width() - 14.0).max(0.0);
        ui.vertical(|ui| {
            ui.set_width(control_width);
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(12.0, 8.0);
                add_control(ui);
            });
            ui.add_space(6.0);
        });
        ui.add_space(14.0);
    });
    ui.painter().hline(
        sep_x,
        response.response.rect.bottom(),
        Stroke::new(1.0, p.rowline),
    );
}

/// 键值行：左弱标签、右值（徽标/等宽文本），用于健康度与受保护模式等只读分区。
pub fn kv_row(ui: &mut Ui, text: &str, add_value: impl FnOnce(&mut Ui)) {
    let p = pal(ui);
    let sep_x = ui.max_rect().x_range();
    let response = ui.horizontal(|ui| {
        ui.set_min_height(36.0);
        ui.add_space(14.0);
        ui.label(label(text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add_space(14.0);
            add_value(ui);
        });
    });
    ui.painter().hline(
        sep_x,
        response.response.rect.bottom(),
        Stroke::new(1.0, p.rowline),
    );
}

/* ============ 徽标 / 空状态 ============ */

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

#[cfg(test)]
mod tests {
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
}
#[cfg(test)]
mod layout_tests {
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
                            form_row(ui, "启用网络检测", None, |ui| {
                                ui.checkbox(&mut a, "启用");
                                ui.checkbox(&mut b, "弹窗通知");
                            });
                            plain = ui.cursor().min.y - before;
                            let before = ui.cursor().min.y;
                            form_row(ui, "启用防火墙", Some("关闭后撤销动态会话，已有规则保留。"), |ui| {
                                ui.checkbox(&mut a, "已开启");
                            });
                            hinted = ui.cursor().min.y - before;
                        });
                    });
                });
        });
        output.textures_delta.clear();
        assert!(
            plain >= 36.0 && plain <= 52.0,
            "无提示表单行高度应约 40–48，实际 {plain}"
        );
        assert!(
            hinted >= 36.0 && hinted <= 80.0,
            "带提示表单行高度应随提示增长但不异常，实际 {hinted}"
        );
    }
}
