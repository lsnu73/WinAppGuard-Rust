use super::*;
use crate::design::ResponseTooltipExt as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ConnectionColumn {
    Process,
    Pid,
    Local,
    Connections,
    Remote,
    State,
    Sign,
    Path,
}

#[derive(Debug, Clone)]
pub(crate) struct TableViewState {
    pub(crate) visible: Vec<bool>,
    pub(crate) sort_col: Option<usize>,
    pub(crate) sort_asc: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct TablePlan {
    pub(crate) key: String,
    pub(crate) labels: Vec<String>,
    pub(crate) visible: Vec<usize>,
    pub(crate) widths: Vec<f32>,
    pub(crate) state: TableViewState,
}

impl ConnectionColumn {
    pub(crate) const RAW: [ConnectionColumn; 7] = [
        ConnectionColumn::Process,
        ConnectionColumn::Pid,
        ConnectionColumn::Local,
        ConnectionColumn::Remote,
        ConnectionColumn::State,
        ConnectionColumn::Sign,
        ConnectionColumn::Path,
    ];
    pub(crate) const SUMMARY: [ConnectionColumn; 7] = [
        ConnectionColumn::Process,
        ConnectionColumn::Pid,
        ConnectionColumn::Connections,
        ConnectionColumn::Remote,
        ConnectionColumn::State,
        ConnectionColumn::Sign,
        ConnectionColumn::Path,
    ];

    pub(crate) fn label(self, lang: Lang) -> &'static str {
        match self {
            ConnectionColumn::Process => lang.text(Text::ColumnProcess),
            ConnectionColumn::Pid => lang.text(Text::ColumnPid),
            ConnectionColumn::Local => lang.text(Text::ColumnLocal),
            ConnectionColumn::Connections => lang.text(Text::ConnectionsCount),
            ConnectionColumn::Remote => lang.text(Text::ColumnRemote),
            ConnectionColumn::State => lang.text(Text::ColumnState),
            ConnectionColumn::Sign => lang.pick("签名", "Sign"),
            ConnectionColumn::Path => lang.text(Text::ColumnPath),
        }
    }

    pub(crate) fn default_width(self) -> f32 {
        match self {
            ConnectionColumn::Process => 120.0,
            ConnectionColumn::Pid => 50.0,
            ConnectionColumn::Local => 150.0,
            ConnectionColumn::Connections => 80.0,
            ConnectionColumn::Remote => 180.0,
            ConnectionColumn::State => 90.0,
            ConnectionColumn::Sign => 70.0,
            ConnectionColumn::Path => 420.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectionColumns {
    pub(crate) process: bool,
    pub(crate) pid: bool,
    pub(crate) local: bool,
    pub(crate) connections: bool,
    pub(crate) remote: bool,
    pub(crate) state: bool,
    pub(crate) sign: bool,
    pub(crate) path: bool,
}

impl Default for ConnectionColumns {
    fn default() -> Self {
        Self {
            process: true,
            pid: true,
            local: true,
            connections: true,
            remote: true,
            state: true,
            sign: true,
            path: true,
        }
    }
}

impl ConnectionColumns {
    pub(crate) fn visible(self, column: ConnectionColumn) -> bool {
        match column {
            ConnectionColumn::Process => self.process,
            ConnectionColumn::Pid => self.pid,
            ConnectionColumn::Local => self.local,
            ConnectionColumn::Connections => self.connections,
            ConnectionColumn::Remote => self.remote,
            ConnectionColumn::State => self.state,
            ConnectionColumn::Sign => self.sign,
            ConnectionColumn::Path => self.path,
        }
    }

    pub(crate) fn set(&mut self, column: ConnectionColumn, visible: bool) {
        match column {
            ConnectionColumn::Process => self.process = visible,
            ConnectionColumn::Pid => self.pid = visible,
            ConnectionColumn::Local => self.local = visible,
            ConnectionColumn::Connections => self.connections = visible,
            ConnectionColumn::Remote => self.remote = visible,
            ConnectionColumn::State => self.state = visible,
            ConnectionColumn::Sign => self.sign = visible,
            ConnectionColumn::Path => self.path = visible,
        }
    }
}

pub(crate) fn active_connection_columns(summary: bool, columns: ConnectionColumns) -> Vec<ConnectionColumn> {
    let candidates = if summary {
        ConnectionColumn::SUMMARY
    } else {
        ConnectionColumn::RAW
    };
    let mut active: Vec<ConnectionColumn> = candidates
        .into_iter()
        .filter(|column| columns.visible(*column))
        .collect();
    if active.is_empty() {
        active.push(ConnectionColumn::Path);
    }
    active
}

pub(crate) fn connection_column_widths(
    columns: &[ConnectionColumn],
    view_width: f32,
    cell_margin_x: f32,
) -> Vec<(ConnectionColumn, f32)> {
    let count = columns.len().max(1) as f32;
    let spacing = cell_margin_x * count + count;
    let mut widths: Vec<(ConnectionColumn, f32)> = columns
        .iter()
        .map(|column| (*column, column.default_width()))
        .collect();
    let total: f32 = widths.iter().map(|(_, width)| *width).sum::<f32>() + spacing;
    if let Some((_, last_width)) = widths.last_mut() {
        if total < view_width {
            *last_width += view_width - total;
        }
    }
    widths
}

pub(crate) fn connection_columns_menu(
    ui: &mut egui::Ui,
    lang: Lang,
    summary: bool,
    columns: &mut ConnectionColumns,
) {
    ui.menu_button(lang.pick("列显示", "Columns"), |ui| {
        let candidates = if summary {
            ConnectionColumn::SUMMARY
        } else {
            ConnectionColumn::RAW
        };
        for column in candidates {
            let mut visible = columns.visible(column);
            if ui.checkbox(&mut visible, column.label(lang)).changed() {
                columns.set(column, visible);
            }
        }
        if candidates
            .into_iter()
            .all(|column| !columns.visible(column))
        {
            columns.path = true;
        }
    });
}

impl Default for TableViewState {
    fn default() -> Self {
        Self {
            visible: Vec::new(),
            sort_col: None,
            sort_asc: true,
        }
    }
}

pub(crate) fn load_table_state(ctx: &egui::Context, key: &str, columns: usize) -> TableViewState {
    let id = egui::Id::unique(("wag_table_state", key));
    ctx.data_mut(|data| {
        let state = data.get_temp_mut_or_default::<TableViewState>(id);
        if state.visible.len() != columns {
            state.visible = vec![true; columns];
            if state.sort_col.is_some_and(|column| column >= columns) {
                state.sort_col = None;
            }
        }
        state.clone()
    })
}

pub(crate) fn store_table_state(ctx: &egui::Context, key: &str, state: &TableViewState) {
    let id = egui::Id::unique(("wag_table_state", key));
    ctx.data_mut(|data| {
        data.insert_temp(id, state.clone());
    });
}

pub(crate) fn table_sorted_rows<T, F>(rows: &mut [T], plan: &TablePlan, key: F)
where
    F: Fn(&T, usize) -> String,
{
    let Some(column) = plan.state.sort_col else {
        return;
    };
    if column >= plan.labels.len() {
        return;
    }
    rows.sort_by(|left, right| {
        let ord = key(left, column)
            .to_lowercase()
            .cmp(&key(right, column).to_lowercase());
        if plan.state.sort_asc {
            ord
        } else {
            ord.reverse()
        }
    });
}

pub(crate) fn table_sortable_header(
    mut header: egui_extras::TableRow<'_, '_>,
    lang: Lang,
    plan: &TablePlan,
    pending: &mut Option<(usize, bool)>,
) {
    for column in &plan.visible {
        let label = plan.labels.get(*column).map(String::as_str).unwrap_or("");
        header.col(|ui| {
            sortable_header(
                ui,
                label,
                lang,
                *column,
                plan.state.sort_col,
                plan.state.sort_asc,
                pending,
            );
        });
    }
}

pub(crate) fn table_finish_sort(ui: &egui::Ui, plan: &mut TablePlan, pending: Option<(usize, bool)>) {
    if let Some((column, ascending)) = pending {
        plan.state.sort_col = Some(column);
        plan.state.sort_asc = ascending;
        store_table_state(ui.ctx(), &plan.key, &plan.state);
        ui.ctx().request_repaint();
    }
}

pub(crate) fn table_scroll_ui<R>(
    ui: &mut egui::Ui,
    key: &str,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    egui::ScrollArea::horizontal()
        .id_salt((key, "scroll"))
        .auto_shrink([false, false])
        .show(ui, add_contents)
        .inner
}

pub(crate) fn table_add_columns<'a>(
    mut table: egui_extras::TableBuilder<'a>,
    widths: &[f32],
) -> egui_extras::TableBuilder<'a> {
    for width in widths {
        table = table.column(
            egui_extras::Column::initial(*width)
                .at_least(*width)
                .clip(true),
        );
    }
    table
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_plan_table_with<T, K, C, R>(
    ui: &mut egui::Ui,
    lang: Lang,
    plan: TablePlan,
    rows: &mut [T],
    sort_key: K,
    cell: C,
    on_row: R,
    max_scroll_height: Option<f32>,
) where
    K: Fn(&T, usize) -> String,
    C: FnMut(&mut egui::Ui, &T, usize),
    R: FnMut(&T, &egui::Response),
{
    render_plan_table_with_selected(
        ui,
        lang,
        plan,
        rows,
        sort_key,
        cell,
        on_row,
        |_| false,
        max_scroll_height,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_plan_table_with_selected<T, K, C, R, S>(
    ui: &mut egui::Ui,
    lang: Lang,
    mut plan: TablePlan,
    rows: &mut [T],
    sort_key: K,
    mut cell: C,
    mut on_row: R,
    selected: S,
    max_scroll_height: Option<f32>,
) where
    K: Fn(&T, usize) -> String,
    C: FnMut(&mut egui::Ui, &T, usize),
    R: FnMut(&T, &egui::Response),
    S: Fn(&T) -> bool,
{
    table_sorted_rows(rows, &plan, sort_key);
    let visible = plan.visible.clone();
    let mut pending_sort = None;
    let key = plan.key.clone();
    table_scroll_ui(ui, &key, |ui| {
        let mut table = egui_extras::TableBuilder::new(ui)
            .id_salt(key.as_str())
            .striped(false)
            .resizable(true)
            .auto_shrink([false, false])
            .sense(egui::Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
        if let Some(height) = max_scroll_height {
            table = table
                .min_scrolled_height(0.0)
                .max_scroll_height(height.max(40.0));
        }
        let table = table_add_columns(table, &plan.widths);
        table
            .header(28.0, |header| {
                table_sortable_header(header, lang, &plan, &mut pending_sort);
            })
            .body(|body| {
                body.rows(32.0, rows.len(), |mut row| {
                    let item = &rows[row.index()];
                    row.set_selected(selected(item));
                    for column in &visible {
                        row.col(|ui| cell(ui, item, *column));
                    }
                    let response = row.response();
                    on_row(item, &response);
                });
            });
    });
    table_finish_sort(ui, &mut plan, pending_sort);
}

/// 纯函数：表格分列可用宽度。表格自带纵向滚动条会占宽度，规划列宽时必须先扣掉，
/// 否则列宽总和略超出可用宽度，横向滚动条出现并把纵向滚动条推到视口外。
pub(crate) fn table_fit_width(view_width: f32, scroll_bar_width: f32) -> f32 {
    (view_width - scroll_bar_width - 2.0).max(0.0)
}

/// 纯函数：让表格列宽适配可用宽度；不足时按比例收缩，已到最小列宽仍放不下时保留滚动。
pub(crate) fn fit_table_widths(default_widths: &[f32], spacing: f32, view_width: f32) -> Vec<f32> {
    let mut widths = default_widths.to_vec();
    if widths.is_empty() {
        return widths;
    }
    let sum: f32 = widths.iter().sum();
    if !(view_width > 0.0) || !(sum > 0.0) {
        return widths;
    }
    let total = sum + spacing;
    if total <= view_width {
        if let Some(last) = widths.last_mut() {
            *last += view_width - total;
        }
        return widths;
    }
    let available = (view_width - spacing).max(0.0);
    let min_total = TABLE_MIN_COL_WIDTH * widths.len() as f32;
    if available <= min_total {
        return vec![TABLE_MIN_COL_WIDTH; widths.len()];
    }
    let mut result = vec![0.0f32; widths.len()];
    let mut fixed = vec![false; widths.len()];
    let mut remaining_width = available;
    let mut remaining_sum = sum;
    loop {
        let scale = if remaining_sum > 0.0 {
            remaining_width / remaining_sum
        } else {
            1.0
        };
        let mut newly_fixed = false;
        for index in 0..widths.len() {
            if fixed[index] {
                continue;
            }
            if widths[index] * scale < TABLE_MIN_COL_WIDTH {
                fixed[index] = true;
                result[index] = TABLE_MIN_COL_WIDTH;
                remaining_width -= TABLE_MIN_COL_WIDTH;
                remaining_sum -= widths[index];
                newly_fixed = true;
            }
        }
        if !newly_fixed {
            let scale = if remaining_sum > 0.0 {
                remaining_width / remaining_sum
            } else {
                1.0
            };
            for index in 0..widths.len() {
                if !fixed[index] {
                    result[index] = (widths[index] * scale).max(TABLE_MIN_COL_WIDTH);
                }
            }
            break;
        }
        if remaining_sum <= 0.0 || remaining_width <= 0.0 {
            for index in 0..widths.len() {
                if !fixed[index] {
                    result[index] = TABLE_MIN_COL_WIDTH;
                }
            }
            break;
        }
    }
    result
}

/// 面板标题行/操作行内使用的列显示菜单 + 表格宽度规划（不单独占一行）。
pub(crate) fn head_table_plan<S: AsRef<str>>(
    ui: &mut egui::Ui,
    lang: Lang,
    key: &str,
    labels: &[S],
    default_widths: &[f32],
    view_width: f32,
) -> TablePlan {
    let labels: Vec<String> = labels
        .iter()
        .map(|label| label.as_ref().to_string())
        .collect();
    let count = labels.len();
    let mut state = load_table_state(ui.ctx(), key, count);
    ui.menu_button(lang.pick("列显示", "Columns"), |ui| {
        for (index, label) in labels.iter().enumerate() {
            let mut visible = state.visible.get(index).copied().unwrap_or(true);
            if ui.checkbox(&mut visible, label).changed() && index < state.visible.len() {
                state.visible[index] = visible;
            }
        }
        if !state.visible.is_empty() && !state.visible.iter().any(|visible| *visible) {
            state.visible[0] = true;
        }
    });
    let mut visible: Vec<usize> = (0..count)
        .filter(|index| state.visible.get(*index).copied().unwrap_or(true))
        .collect();
    if visible.is_empty() && count > 0 {
        visible.push(0);
    }
    let cell_margin_x = ui.visuals().table.cell_margin.sum().x;
    let spacing = cell_margin_x * visible.len() as f32 + visible.len() as f32;
    let defaults: Vec<f32> = visible
        .iter()
        .map(|index| default_widths.get(*index).copied().unwrap_or(100.0))
        .collect();
    let widths = fit_table_widths(
        &defaults,
        spacing,
        table_fit_width(view_width, ui.spacing().scroll.allocated_width()),
    );
    store_table_state(ui.ctx(), key, &state);
    TablePlan {
        key: key.to_string(),
        labels: labels.to_vec(),
        visible,
        widths,
        state,
    }
}

pub(crate) fn summary_sign_sort_key(
    summary: &crate::p1::ProgramSummary,
    signatures: &HashMap<String, SignatureStatus>,
    lang: Lang,
) -> String {
    signature_cell_text(signatures, &summary.path, lang).to_string()
}

pub(crate) fn sortable_header<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    label: &str,
    lang: Lang,
    column: T,
    current: Option<T>,
    ascending: bool,
    pending: &mut Option<(T, bool)>,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        let p = crate::design::pal(ui);
        ui.label(
            egui::RichText::new(label)
                .size(11.5)
                .strong()
                .family(crate::theme::bold_family())
                .color(p.text2),
        );
        let active = current == Some(column);
        let inactive = p.text3;
        let active_color = p.accent;
        let asc_color = if active && ascending {
            active_color
        } else {
            inactive
        };
        let desc_color = if active && !ascending {
            active_color
        } else {
            inactive
        };
        if ui
            .add(egui::Button::new(egui::RichText::new("▲").small().color(asc_color)).frame(false))
            .hover_tip(lang.pick("升序", "Ascending"))
            .clicked()
        {
            *pending = Some((column, true));
        }
        if ui
            .add(egui::Button::new(egui::RichText::new("▼").small().color(desc_color)).frame(false))
            .hover_tip(lang.pick("降序", "Descending"))
            .clicked()
        {
            *pending = Some((column, false));
        }
    });
}
