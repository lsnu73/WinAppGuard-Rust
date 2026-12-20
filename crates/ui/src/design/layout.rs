use super::*;

/* ============ 状态条 ============ */

pub struct StatCell {
    pub label: String,
    pub value: String,
    pub tone: Option<Tone>,
    pub tooltip: Option<String>,
}

pub fn stat(label: impl Into<String>, value: impl Into<String>) -> StatCell {
    StatCell {
        label: label.into(),
        value: value.into(),
        tone: None,
        tooltip: None,
    }
}

pub fn stat_tone(label: impl Into<String>, value: impl Into<String>, tone: Tone) -> StatCell {
    StatCell {
        label: label.into(),
        value: value.into(),
        tone: Some(tone),
        tooltip: None,
    }
}

impl StatCell {
    pub fn with_tooltip(mut self, tooltip: impl Into<String>) -> Self {
        self.tooltip = Some(tooltip.into());
        self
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

/// 纯函数：按文本内容高度计算状态条行高，保证标签与值完整展示。
pub fn stat_row_height(label_height: f32, value_height: f32) -> f32 {
    (label_height + 1.0 + value_height + 14.0).ceil().max(48.0)
}

/// 纯函数：状态条末行单元格被拉伸时，按该行实际单元格宽度测量换行高度。
pub fn stats_row_wrap_width(width: f32, count: usize) -> f32 {
    let count = count.max(1);
    ((width / count as f32) - 28.0).max(24.0)
}

/// 纯函数：状态条单元格裁剪区必须同时受父级裁剪（滚动视口）与单元格边界约束，
/// 否则滚动时文字会绘制到视口外（例如压在顶部菜单栏上）。
pub fn cell_clip_rect(parent_clip: Rect, cell_rect: Rect) -> Rect {
    parent_clip.intersect(cell_rect)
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
    let label_font = egui::FontId::proportional(11.5);
    let value_font = egui::FontId::proportional(14.0);
    let mut row_heights = Vec::with_capacity(sizes.len());
    let mut offset = 0;
    for count in sizes.iter() {
        let wrap_width = stats_row_wrap_width(width, *count);
        let mut label_h = 0.0f32;
        let mut value_h = 0.0f32;
        for cell in &cells[offset..offset + count] {
            label_h = label_h.max(
                ui.painter()
                    .layout(
                        cell.label.clone(),
                        label_font.clone(),
                        p.text3,
                        wrap_width,
                    )
                    .size()
                    .y,
            );
            value_h = value_h.max(
                ui.painter()
                    .layout(cell.value.clone(), value_font.clone(), p.text, wrap_width)
                    .size()
                    .y,
            );
        }
        row_heights.push(stat_row_height(label_h, value_h));
        offset += count;
    }
    let height = row_heights.iter().sum::<f32>() + (row_heights.len() - 1) as f32;
    let parent_clip = ui.clip_rect();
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
        let row_h = row_heights[row_index];
        let cell_w = width / *count as f32;
        let mut x = rect.left();
        for cell in &cells[offset..offset + count] {
            let inner = egui::Rect::from_min_max(
                egui::pos2(x + 14.0, y + 6.0),
                egui::pos2(x + cell_w - 14.0, y + row_h - 6.0),
            );
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(inner)
                    .layout(Layout::top_down(Align::LEFT)),
            );
            let cell_rect = egui::Rect::from_min_max(
                egui::pos2(x + 14.0, y),
                egui::pos2(x + cell_w - 14.0, y + row_h),
            );
            child.set_clip_rect(cell_clip_rect(parent_clip, cell_rect));
            child.spacing_mut().item_spacing.y = 1.0;
            let label_response = child.label(hint(cell.label.clone()).color(p.text3));
            if let Some(tooltip) = &cell.tooltip {
                label_response.on_hover_text(tooltip.as_str());
            }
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

/// 设置项网格单个单元格最小宽度；可用宽度能放下几个就每行排几个。
pub const FORM_GRID_MIN_CELL_WIDTH: f32 = 400.0;
/// 设置项控件上下内边距为原表单行的一半。
pub const FORM_ITEM_CONTROL_PAD_TOP: f32 = 4.0;
pub const FORM_ITEM_CONTROL_PAD_BOTTOM: f32 = 3.0;
pub const FORM_ITEM_PAD_X: f32 = 14.0;
pub const FORM_ITEM_GAP: f32 = 16.0;

/// 纯函数：按可用宽度计算每行设置项个数。
pub fn form_grid_columns(width: f32) -> usize {
    if !(width > 0.0) {
        return 1;
    }
    ((width / FORM_GRID_MIN_CELL_WIDTH).floor() as usize).max(1)
}

#[cfg(test)]
/// 纯函数：把 count 个设置项按每行 columns 个分块，末行保留实际个数。
pub fn form_grid_row_sizes(count: usize, columns: usize) -> Vec<usize> {
    if count == 0 {
        return Vec::new();
    }
    let columns = if columns == 0 { count } else { columns };
    let full_rows = count / columns;
    let remainder = count % columns;
    let mut sizes = vec![columns; full_rows];
    if remainder > 0 {
        sizes.push(remainder);
    }
    sizes
}

/// 纯函数：单元格内标签列宽随单元格宽度自适应。
pub fn form_item_label_width(cell_width: f32) -> f32 {
    (cell_width * 0.4).clamp(110.0, 220.0)
}

pub const FORM_ITEM_LINE_HEIGHT: f32 = 28.0;

struct FormRow {
    top: f32,
    bottom: f32,
    count: usize,
}

pub struct FormGrid<'a> {
    ui: &'a mut Ui,
    origin: egui::Pos2,
    width: f32,
    columns: usize,
    cell_width: f32,
    label_width: f32,
    item_count: usize,
    row_top: f32,
    row_height: f32,
    row_cells: usize,
    rows: &'a mut Vec<FormRow>,
}

impl FormGrid<'_> {
    /// 设置项：标签 + 控件；提示文本显示在标签下方。
    pub fn item(&mut self, text: &str, hint_text: Option<&str>, add_control: impl FnOnce(&mut Ui)) {
        self.item_inner(text, hint_text, false, add_control);
    }

    /// 设置项：提示文本不直接显示，鼠标悬浮标签时以 Tooltip 展示。
    pub fn item_tooltip(
        &mut self,
        text: &str,
        hint_text: &str,
        add_control: impl FnOnce(&mut Ui),
    ) {
        self.item_inner(text, Some(hint_text), true, add_control);
    }

    /// 独占整行的设置项：前后换行，不与其他设置项共用一行。
    pub fn item_full_row(
        &mut self,
        text: &str,
        hint_text: Option<&str>,
        add_control: impl FnOnce(&mut Ui),
    ) {
        self.item_full_row_inner(text, hint_text, false, add_control);
    }

    /// 独占整行且提示以 Tooltip 展示。
    pub fn item_full_row_tooltip(
        &mut self,
        text: &str,
        hint_text: &str,
        add_control: impl FnOnce(&mut Ui),
    ) {
        self.item_full_row_inner(text, Some(hint_text), true, add_control);
    }

    fn item_full_row_inner(
        &mut self,
        text: &str,
        hint_text: Option<&str>,
        hint_as_tooltip: bool,
        add_control: impl FnOnce(&mut Ui),
    ) {
        self.flush_row();
        let y = self.row_top;
        let max_rect = Rect::from_min_size(
            egui::pos2(self.origin.x, y),
            Vec2::new(self.width, 10000.0),
        );
        let mut child = self.ui.new_child(
            egui::UiBuilder::new()
                .id_salt(("form_grid_item", self.item_count))
                .max_rect(max_rect)
                .layout(Layout::top_down(Align::Min)),
        );
        form_item_content(
            &mut child,
            self.width,
            form_item_label_width(self.width),
            text,
            hint_text,
            hint_as_tooltip,
            None,
            add_control,
        );
        let height = (child.min_rect().bottom() - y).max(1.0);
        let bottom = y + height;
        self.rows.push(FormRow {
            top: y,
            bottom,
            count: 1,
        });
        self.row_top = bottom + 1.0;
        self.row_height = 0.0;
        self.row_cells = 0;
        self.item_count += 1;
    }

    fn flush_row(&mut self) {
        if self.row_cells == 0 {
            return;
        }
        let bottom = self.row_top + self.row_height;
        self.rows.push(FormRow {
            top: self.row_top,
            bottom,
            count: self.row_cells,
        });
        self.row_top = bottom + 1.0;
        self.row_height = 0.0;
        self.row_cells = 0;
    }

    fn item_inner(
        &mut self,
        text: &str,
        hint_text: Option<&str>,
        hint_as_tooltip: bool,
        add_control: impl FnOnce(&mut Ui),
    ) {
        if self.row_cells >= self.columns {
            self.flush_row();
        }
        let col = self.row_cells;
        let x = self.origin.x + col as f32 * self.cell_width;
        let y = self.row_top;
        let max_rect = Rect::from_min_size(
            egui::pos2(x, y),
            Vec2::new(self.cell_width, 10000.0),
        );
        let mut child = self.ui.new_child(
            egui::UiBuilder::new()
                .id_salt(("form_grid_item", self.item_count))
                .max_rect(max_rect)
                .layout(Layout::top_down(Align::Min)),
        );
        form_item_content(
            &mut child,
            self.cell_width,
            self.label_width,
            text,
            hint_text,
            hint_as_tooltip,
            None,
            add_control,
        );
        let height = (child.min_rect().bottom() - y).max(1.0);
        self.row_height = self.row_height.max(height);
        self.row_cells += 1;
        self.item_count += 1;
    }

    fn finish(&mut self, total_height: &mut f32) {
        if self.item_count == 0 {
            return;
        }
        if self.row_cells > 0 {
            let bottom = self.row_top + self.row_height;
            self.rows.push(FormRow {
                top: self.row_top,
                bottom,
                count: self.row_cells,
            });
            *total_height = bottom - self.origin.y;
        } else if let Some(last) = self.rows.last() {
            *total_height = last.bottom - self.origin.y;
        }
    }
}

/// 设置项网格：排满一行后换行；同一行设置项之间画竖向通栏分隔线，
/// 每一行下方画通栏横线，最后一行不画下划线。
pub fn form_grid(ui: &mut Ui, add_items: impl FnOnce(&mut FormGrid<'_>)) {
    let columns = form_grid_columns(ui.available_width());
    form_grid_with_columns(ui, columns, add_items);
}

pub fn form_grid_with_columns(
    ui: &mut Ui,
    columns: usize,
    add_items: impl FnOnce(&mut FormGrid<'_>),
) {
    let width = ui.available_width().max(1.0);
    let columns = columns.min(form_grid_columns(width)).max(1);
    let cell_width = width / columns as f32;
    let label_width = form_item_label_width(cell_width);
    let origin = ui.cursor().min;
    let mut rows: Vec<FormRow> = Vec::new();
    let mut total_height = 0.0f32;
    {
        let mut grid = FormGrid {
            ui,
            origin,
            width,
            columns,
            cell_width,
            label_width,
            item_count: 0,
            row_top: origin.y,
            row_height: 0.0,
            row_cells: 0,
            rows: &mut rows,
        };
        add_items(&mut grid);
        grid.finish(&mut total_height);
    }
    if total_height <= 0.0 {
        return;
    }
    let p = pal(ui);
    let row_count = rows.len();
    for (row_index, row) in rows.iter().enumerate() {
        if row_index + 1 < row_count {
            ui.painter().hline(
                egui::Rangef::new(origin.x, origin.x + width),
                row.bottom,
                Stroke::new(1.0, p.rowline),
            );
        }
        for column in 1..row.count {
            let x = origin.x + cell_width * column as f32;
            ui.painter().vline(
                x,
                egui::Rangef::new(row.top, row.bottom),
                Stroke::new(1.0, p.rowline),
            );
        }
    }
    ui.allocate_space(Vec2::new(width, total_height));
}

fn form_item_content(
    ui: &mut Ui,
    cell_width: f32,
    label_width: f32,
    text: &str,
    hint_text: Option<&str>,
    hint_as_tooltip: bool,
    tooltip: Option<&str>,
    add_control: impl FnOnce(&mut Ui),
) -> Response {
    let p = pal(ui);
    let label_width = label_width.min(
        (cell_width - FORM_ITEM_PAD_X * 2.0 - FORM_ITEM_GAP - 48.0).max(24.0),
    );
    let hover_hint = hint_text.filter(|_| !hint_as_tooltip).map(str::to_string);
    let hover_tooltip = tooltip
        .map(str::to_string)
        .or_else(|| hint_text.filter(|_| hint_as_tooltip).map(str::to_string));
    ui.vertical(|ui| {
        ui.set_width(cell_width);
        ui.add_space(FORM_ITEM_CONTROL_PAD_TOP);
        let label_response = ui
            .horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.add_space(FORM_ITEM_PAD_X);
                let label_area = ui.allocate_ui_with_layout(
                    Vec2::new(label_width, FORM_ITEM_LINE_HEIGHT),
                    Layout::left_to_right(Align::Center),
                    |ui| ui.add(egui::Label::new(label(text).strong()).wrap()),
                );
                ui.add_space(FORM_ITEM_GAP);
                let control_width =
                    (cell_width - FORM_ITEM_PAD_X * 2.0 - label_width - FORM_ITEM_GAP).max(0.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(control_width, FORM_ITEM_LINE_HEIGHT),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.set_width(control_width);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(12.0, 8.0);
                            add_control(ui);
                        });
                    },
                );
                ui.add_space(FORM_ITEM_PAD_X);
                label_area.inner
            })
            .inner;
        if let Some(hint_text) = &hover_hint {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.add_space(FORM_ITEM_PAD_X);
                ui.allocate_ui_with_layout(
                    Vec2::new(label_width, 16.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.add(egui::Label::new(hint(hint_text.as_str()).color(p.text3)).wrap());
                    },
                );
            });
        }
        if let Some(tooltip) = &hover_tooltip {
            label_response.on_hover_text(tooltip.as_str());
        }
        ui.add_space(FORM_ITEM_CONTROL_PAD_BOTTOM);
    })
    .response
}

/// 独立表单行（如设置页 About 长文本行）：底部可选通栏分隔线。
pub fn form_row_width_with_separator(
    ui: &mut Ui,
    label_width: f32,
    text: &str,
    hint_text: Option<&str>,
    show_separator: bool,
    add_control: impl FnOnce(&mut Ui),
) {
    let p = pal(ui);
    let sep_x = ui.max_rect().x_range();
    let cell_width = ui.available_width().max(1.0);
    let response = form_item_content(
        ui,
        cell_width,
        label_width,
        text,
        hint_text,
        false,
        None,
        add_control,
    );
    if show_separator {
        ui.painter().hline(
            sep_x,
            response.rect.bottom(),
            Stroke::new(1.0, p.rowline),
        );
    }
}

/// 纯函数：弹性表单项按期望宽度贪心分行；宽度非有限或不少于可用宽度时独占一行。
pub fn flow_rows(widths: &[f32], available: f32, gap: f32) -> Vec<Vec<usize>> {
    let available = available.max(1.0);
    let gap = gap.max(0.0);
    let mut rows: Vec<Vec<usize>> = Vec::new();
    let mut current: Vec<usize> = Vec::new();
    let mut used = 0.0f32;
    for (index, raw) in widths.iter().enumerate() {
        let raw = if raw.is_nan() { available } else { *raw };
        let full = !raw.is_finite() || raw >= available;
        if full {
            if !current.is_empty() {
                rows.push(std::mem::take(&mut current));
            }
            rows.push(vec![index]);
            used = 0.0;
            continue;
        }
        let width = raw.clamp(1.0, available);
        if current.is_empty() {
            used = width;
            current.push(index);
        } else if used + gap + width <= available + 0.01 {
            used += gap + width;
            current.push(index);
        } else {
            rows.push(std::mem::take(&mut current));
            used = width;
            current.push(index);
        }
    }
    if !current.is_empty() {
        rows.push(current);
    }
    rows
}

struct FlowItem<'a> {
    width: f32,
    text: String,
    hint_text: Option<String>,
    hint_as_tooltip: bool,
    tooltip: Option<String>,
    add_control: Box<dyn FnOnce(&mut Ui) + 'a>,
}

/// 弹性换行表单：按每项期望宽度自然流式排列，放不下时换行；
/// `item_full_row` 独占整行。行间与行内分隔线样式与 `form_grid` 一致。
pub struct FormFlow<'a> {
    items: Vec<FlowItem<'a>>,
}

impl<'a> FormFlow<'a> {
    pub fn item(
        &mut self,
        width: f32,
        text: &str,
        hint_text: Option<&str>,
        add_control: impl FnOnce(&mut Ui) + 'a,
    ) {
        self.items.push(FlowItem {
            width: width.max(1.0),
            text: text.to_string(),
            hint_text: hint_text.map(str::to_string),
            hint_as_tooltip: false,
            tooltip: None,
            add_control: Box::new(add_control),
        });
    }

    pub fn item_tooltip(
        &mut self,
        width: f32,
        text: &str,
        tooltip: &str,
        add_control: impl FnOnce(&mut Ui) + 'a,
    ) {
        self.items.push(FlowItem {
            width: width.max(1.0),
            text: text.to_string(),
            hint_text: None,
            hint_as_tooltip: true,
            tooltip: Some(tooltip.to_string()),
            add_control: Box::new(add_control),
        });
    }

    pub fn item_with_tooltip(
        &mut self,
        width: f32,
        text: &str,
        hint_text: Option<&str>,
        tooltip: &str,
        add_control: impl FnOnce(&mut Ui) + 'a,
    ) {
        self.items.push(FlowItem {
            width: width.max(1.0),
            text: text.to_string(),
            hint_text: hint_text.map(str::to_string),
            hint_as_tooltip: false,
            tooltip: Some(tooltip.to_string()),
            add_control: Box::new(add_control),
        });
    }

    pub fn item_full_row_tooltip(
        &mut self,
        text: &str,
        tooltip: &str,
        add_control: impl FnOnce(&mut Ui) + 'a,
    ) {
        self.items.push(FlowItem {
            width: f32::INFINITY,
            text: text.to_string(),
            hint_text: None,
            hint_as_tooltip: true,
            tooltip: Some(tooltip.to_string()),
            add_control: Box::new(add_control),
        });
    }
}

pub fn form_flow<'a>(ui: &mut Ui, add_items: impl FnOnce(&mut FormFlow<'a>)) {
    let mut flow = FormFlow { items: Vec::new() };
    add_items(&mut flow);
    if flow.items.is_empty() {
        return;
    }
    let width = ui.available_width().max(1.0);
    let origin = ui.cursor().min;
    let widths: Vec<f32> = flow.items.iter().map(|item| item.width).collect();
    let rows = flow_rows(&widths, width, 0.0);
    let mut slots: Vec<Option<FlowItem<'a>>> = flow.items.into_iter().map(Some).collect();
    let mut row_rects: Vec<(f32, f32, Vec<f32>)> = Vec::new();
    let mut y = origin.y;
    for row in &rows {
        let mut x = origin.x;
        let mut row_height = 0.0f32;
        let mut edges: Vec<f32> = Vec::new();
        for &index in row {
            let Some(item) = slots[index].take() else {
                continue;
            };
            let full = !item.width.is_finite() || item.width >= width;
            let cell_width = if full { width } else { item.width.min(width) };
            let max_rect = Rect::from_min_size(egui::pos2(x, y), Vec2::new(cell_width, 10000.0));
            let mut child = ui.new_child(
                UiBuilder::new()
                    .id_salt(("form_flow_item", index))
                    .max_rect(max_rect)
                    .layout(Layout::top_down(Align::Min)),
            );
            form_item_content(
                &mut child,
                cell_width,
                form_item_label_width(cell_width),
                &item.text,
                item.hint_text.as_deref(),
                item.hint_as_tooltip,
                item.tooltip.as_deref(),
                item.add_control,
            );
            let height = (child.min_rect().bottom() - y).max(1.0);
            row_height = row_height.max(height);
            x += cell_width;
            edges.push(x);
        }
        let bottom = y + row_height;
        row_rects.push((y, bottom, edges));
        y = bottom + 1.0;
    }
    let total_height = row_rects
        .last()
        .map(|(_, bottom, _)| (*bottom - origin.y).max(0.0))
        .unwrap_or(0.0);
    let p = pal(ui);
    let row_count = row_rects.len();
    for (row_index, (top, bottom, edges)) in row_rects.iter().enumerate() {
        if row_index + 1 < row_count {
            ui.painter().hline(
                egui::Rangef::new(origin.x, origin.x + width),
                *bottom,
                Stroke::new(1.0, p.rowline),
            );
        }
        if edges.len() > 1 {
            for edge in edges.iter().take(edges.len() - 1) {
                ui.painter().vline(
                    *edge,
                    egui::Rangef::new(*top, *bottom),
                    Stroke::new(1.0, p.rowline),
                );
            }
        }
    }
    ui.allocate_space(Vec2::new(width, total_height));
}

/// 受列宽约束的多列布局：每列严格限制在自己的宽度内绘制，内容不会越界覆盖相邻列。
pub fn split_columns<R>(
    ui: &mut Ui,
    columns: usize,
    gap: f32,
    add_contents: impl FnOnce(&mut [Ui]) -> R,
) -> R {
    let columns = columns.max(1);
    let width = ui.available_width().max(1.0);
    let total_gap = gap * columns.saturating_sub(1) as f32;
    let col_width = ((width - total_gap) / columns as f32).max(1.0);
    let origin = ui.cursor().min;
    let bottom = ui.max_rect().bottom().max(origin.y + 1.0);
    let clip = ui.clip_rect();
    let mut cols: Vec<Ui> = (0..columns)
        .map(|index| {
            let x = origin.x + index as f32 * (col_width + gap);
            let rect = Rect::from_min_max(egui::pos2(x, origin.y), egui::pos2(x + col_width, bottom));
            let mut col_ui = ui.new_child(
                egui::UiBuilder::new()
                    .id_salt(("split_column", index))
                    .max_rect(rect)
                    .layout(Layout::top_down(Align::Min)),
            );
            col_ui.set_width(col_width);
            col_ui.set_clip_rect(Rect::from_min_max(
                egui::pos2(x, clip.top()),
                egui::pos2(x + col_width, clip.bottom()),
            ));
            col_ui
        })
        .collect();
    let result = add_contents(&mut cols);
    let height = cols
        .iter()
        .map(|col| (col.min_rect().bottom() - origin.y).max(0.0))
        .fold(0.0f32, f32::max);
    ui.advance_cursor_after_rect(Rect::from_min_size(origin, Vec2::new(width, height)));
    result
}

/// 键值行：左弱标签、右值（徽标/等宽文本），用于健康度与受保护模式等只读分区。
pub fn kv_row(ui: &mut Ui, text: &str, add_value: impl FnOnce(&mut Ui)) {
    kv_row_inner(ui, text, None, add_value);
}

/// 键值行：标签悬浮显示说明。
pub fn kv_row_tooltip(ui: &mut Ui, text: &str, tooltip: &str, add_value: impl FnOnce(&mut Ui)) {
    kv_row_inner(ui, text, Some(tooltip), add_value);
}

fn kv_row_inner(
    ui: &mut Ui,
    text: &str,
    tooltip: Option<&str>,
    add_value: impl FnOnce(&mut Ui),
) {
    let p = pal(ui);
    let sep_x = ui.max_rect().x_range();
    let response = ui.horizontal(|ui| {
        ui.set_min_height(36.0);
        ui.add_space(14.0);
        let label_response = ui.label(label(text));
        if let Some(tooltip) = tooltip {
            label_response.on_hover_text(tooltip);
        }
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

fn field_card_shell(ui: &mut Ui, add_content: impl FnOnce(&mut Ui)) {
    let p = pal(ui);
    let width = ui.available_width();
    egui::Frame::new()
        .fill(p.canvas)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width((width - 20.0).max(0.0));
            add_content(ui);
        });
}

/// 左右排列的表单卡片：左侧加粗名称，右侧控件区。
pub fn field_card_column(
    ui: &mut Ui,
    label_text: &str,
    tooltip: &str,
    add_content: impl FnOnce(&mut Ui),
) {
    let p = pal(ui);
    field_card_shell(ui, |ui| {
        ui.horizontal_top(|ui| {
            let response = ui.add_sized(
                [88.0, 28.0],
                egui::Label::new(title(label_text).color(p.text)),
            );
            if !tooltip.is_empty() {
                response.on_hover_text(tooltip);
            }
            ui.vertical(|ui| {
                add_content(ui);
            });
        });
    });
}

/// 无标题表单分组容器，用于多个左右排列表单共用一个块。
pub fn field_group(ui: &mut Ui, add_content: impl FnOnce(&mut Ui)) {
    field_card_shell(ui, add_content);
}

/// 分组内左右排列的单行表单。
pub fn field_inline_row(
    ui: &mut Ui,
    label_text: &str,
    tooltip: &str,
    label_width: f32,
    add_control: impl FnOnce(&mut Ui),
) {
    let p = pal(ui);
    ui.horizontal_top(|ui| {
        let response = ui.add_sized(
            [label_width, 28.0],
            egui::Label::new(title(label_text).color(p.text)),
        );
        if !tooltip.is_empty() {
            response.on_hover_text(tooltip);
        }
        add_control(ui);
    });
}

/// 分组内表单行之间的 1px 分隔线。
pub fn field_row_divider(ui: &mut Ui) {
    let p = pal(ui);
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 9.0), Sense::hover());
    ui.painter().hline(
        rect.x_range(),
        rect.center().y,
        Stroke::new(1.0, p.rowline),
    );
}
