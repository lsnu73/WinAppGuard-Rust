use crate::autostart;
use crate::elevation;
use crate::i18n::{Lang, Text};
use crate::ip_ownership::IpOwnershipService;
use crate::p1::{
    filtered_connections, sort_summaries, summarize_connections, ConnectionFilter, SortColumn,
    SummarySortColumn,
};
use crate::refresh::{RefreshTask, UiRefreshScheduler};
use crate::theme::{self, ThemeMode};
use crate::tray::{TrayAction, TrayHandle};
use crate::ProtectedBootInfo;
use chrono::{Local, TimeZone};
use contracts::commands::{
    ALERT_IDS_ACK, ALERT_IDS_ACK_ALL, ALERT_IDS_CLEAR, ALERT_IDS_SUPPRESS, ALERT_NETWORK_ACK,
    ALERT_NETWORK_ACK_ALL, ALERT_NETWORK_CLEAR, AUDIT_CLEAR, AUDIT_CONFIGURE, BLOCK_IDS_ALERT,
    BLOCK_IPV6, BLOCK_LAN_DHCP, BLOCK_NETWORK_ALERT, CLEANUP_TEST_DATA, CLEAR_ANTISCAN,
    CLEAR_CONFIG_INTEGRITY, CLEAR_DNS, CLEAR_DNS_SECURITY, CLEAR_IPV6_SECURITY, CLEAR_LAN,
    CLEAR_NAME_RESOLUTION, CLEAR_TRAFFIC, CONFIGURE_ANTISCAN, CONFIGURE_DNS_MONITOR,
    CONFIGURE_FIRST_REQUEST_PROMPTS, CONFIGURE_IDS, CONFIGURE_INCIDENTS, CONFIGURE_LAN,
    CONFIGURE_NETWORK_DETECTION, CONFIGURE_TRAFFIC, DECIDE_FIRST_REQUEST_PROMPT, INCIDENT_VERDICT,
    QUERY_ANTISCAN, QUERY_AUDIT, QUERY_CONFIG_INTEGRITY, QUERY_DNS, QUERY_DNS_MONITOR,
    QUERY_DNS_SECURITY, QUERY_FIRST_REQUEST_PROMPTS, QUERY_IDS_ALERTS, QUERY_INCIDENT,
    QUERY_INCIDENTS, QUERY_IPV6_SECURITY, QUERY_LAN, QUERY_NAME_RESOLUTION,
    QUERY_NETWORK_DETECTION, QUERY_NETWORK_PERMISSIONS, QUERY_TRAFFIC,
    REBASELINE_CONFIG_INTEGRITY, RELEASE_ALL_NETWORK_BLOCKS, RELEASE_ANTISCAN_BLOCK,
    RELEASE_NETWORK_BLOCK, RESET_IPV6_BASELINE, RESET_LAN_BASELINE, RULES_ADD_PROGRAM,
    RULES_DELETE_FOR_PROGRAM, RULES_LIST, SCAN_LAN, STOP_LAN_SCAN, TRUST_IPV6, TRUST_LAN,
    UNTRUST_LAN,
};
use contracts::{
    AntiScanBlockDto, AntiScanView, AuditQueryResult, ConfigIntegrityView, DnsMonitorView,
    DnsQueryResult, FirstRequestPromptDto, FirstRequestPromptView, IdsAlertDto, IdsCommandRequest,
    IdsSettingsDto, IdsSuppressionDto, IdsView, IncidentCommandRequest, IncidentDetailView,
    IncidentDto, IncidentQueryRequest, IncidentSettingsDto, IncidentsView, LanBlockDto,
    LanEventDto, LanView, ModuleState, NetworkAlertDto, NetworkDetectionSettingsDto,
    NetworkDetectionView, NetworkPermissionDto, NetworkPermissionsView, NetworkRequest, PipeClient,
    RulesView, SecurityView, ServiceRequest, StatusPayload,
    TrafficProgramDto, TrafficSeriesDto, TrafficView, NETWORK_RULE_CATEGORIES, PROTOCOL_VERSION,
};
#[cfg(test)]
use contracts::RuleDto;
use corelib::{
    verify_authenticode, AppPaths, JsonStateFile, ProcessPathCache, SignatureStatus, TcpConnection,
    TcpState,
};
use eframe::egui;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

const SETTINGS_SCHEMA: u32 = 1;
#[cfg(test)]
const EXPIRY_VALUES: [&str; 4] = ["permanent", "30m", "2h", "next-boot"];
#[cfg(test)]
const GROUP_ALL: &str = "";
#[cfg(test)]
const GROUP_UNGROUPED: &str = "__ungrouped__";
const AUDIT_PAGE_SIZE: u32 = 100;
const DNS_PAGE_SIZE: u32 = 500;
const RETENTION_VALUES: [i64; 5] = [0, 1, 3, 7, 30];
const AUDIT_KINDS: [&str; 3] = ["", "connect", "blocked"];
const ANTISCAN_TTL_OPTIONS: [u32; 4] = [5, 10, 30, 60];
const ANTISCAN_SENSITIVITIES: [&str; 2] = ["standard", "conservative"];
const LAN_RETENTION_DAYS: [u32; 4] = [1, 3, 7, 30];
const LAN_BLOCK_CATEGORIES: [&str; 5] = ["dhcp", "arp", "ipv6", "dns", "name"];
const TRAFFIC_IN_COLOR: egui::Color32 = egui::Color32::from_rgb(0x3b, 0x82, 0xf6);
const TRAFFIC_OUT_COLOR: egui::Color32 = egui::Color32::from_rgb(0xe0, 0x3c, 0x3c);
const TRAFFIC_WARN_COLOR: egui::Color32 = egui::Color32::from_rgb(0xd9, 0x3c, 0x3c);
const TRAFFIC_CAUTION_COLOR: egui::Color32 = egui::Color32::from_rgb(0xc9, 0x8b, 0x1f);
const IDS_SENSITIVITIES: [&str; 2] = ["standard", "conservative"];
const IDS_RETENTION_DAYS: [u32; 4] = [1, 3, 7, 30];
const IDS_IOC_MIN_CONFIDENCE: [i32; 4] = [50, 75, 90, 100];
const NETWORK_PROFILES: [&str; 3] = ["curated", "standard", "full"];
const NETWORK_RETENTION_DAYS: [u32; 4] = [1, 3, 7, 30];
const NETWORK_BLOCK_KINDS: [&str; 3] = ["ip-port", "ip", "connection"];
const NETWORK_UNCATEGORIZED: &str = "__uncategorized__";
const INCIDENT_STATUS_FILTERS: [&str; 4] = ["all", "active", "resolved", "dismissed"];
const INCIDENT_STORY_FILTERS: [&str; 4] = ["all", "script_delivery", "lolbin_c2", "block_evasion"];
const INCIDENT_MIN_CONFIDENCES: [i32; 3] = [0, 60, 80];
const INCIDENT_VERDICTS: [&str; 4] = ["false_positive", "resolved", "allowed", "blocked"];
const INCIDENT_ALERT_CONFIDENCE: i32 = 80;
const TRAFFIC_OK_COLOR: egui::Color32 = egui::Color32::from_rgb(0x2e, 0xa0, 0x43);

static UI_CONTEXT: std::sync::OnceLock<egui::Context> = std::sync::OnceLock::new();

fn request_ui_repaint() {
    if let Some(ctx) = UI_CONTEXT.get() {
        ctx.request_repaint();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum UiPage {
    Connections,
    Traffic,
    Health,
    Profiles,
    Protection,
    Logs,
    Dns,
    Ids,
    NetworkDetection,
    Incidents,
    Settings,
}

impl UiPage {
    const ALL: [UiPage; 11] = [
        UiPage::Connections,
        UiPage::Traffic,
        UiPage::Health,
        UiPage::Profiles,
        UiPage::Protection,
        UiPage::Logs,
        UiPage::Dns,
        UiPage::Ids,
        UiPage::NetworkDetection,
        UiPage::Incidents,
        UiPage::Settings,
    ];

    fn title(self, lang: Lang) -> &'static str {
        lang.text(match self {
            UiPage::Connections => Text::NavConnections,
            UiPage::Traffic => Text::NavTraffic,
            UiPage::Health => Text::NavHealth,
            UiPage::Profiles => Text::NavProfiles,
            UiPage::Protection => Text::NavProtection,
            UiPage::Logs => Text::NavLogs,
            UiPage::Dns => Text::NavDns,
            UiPage::Ids => Text::NavIds,
            UiPage::NetworkDetection => Text::NavNetworkDetection,
            UiPage::Incidents => Text::NavIncidents,
            UiPage::Settings => Text::NavSettings,
        })
    }
}

fn nav_menu_items(lang: Lang) -> Vec<(&'static str, UiPage)> {
    UiPage::ALL
        .iter()
        .map(|&page| (page.title(lang), page))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
enum ProtectionTab {
    #[default]
    ConfigIntegrity,
    AntiScan,
    Lan,
}

impl ProtectionTab {
    const ALL: [ProtectionTab; 3] = [
        ProtectionTab::ConfigIntegrity,
        ProtectionTab::AntiScan,
        ProtectionTab::Lan,
    ];

    fn label(self, lang: Lang) -> &'static str {
        match self {
            ProtectionTab::ConfigIntegrity => lang.pick("本机配置完整性", "Config integrity"),
            ProtectionTab::AntiScan => lang.pick("反扫描", "Anti-scan"),
            ProtectionTab::Lan => lang.pick("局域网与安全", "LAN & security"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
enum LanSubTab {
    #[default]
    Devices,
    Ipv6,
    DnsSecurity,
    NameResolution,
}

impl LanSubTab {
    const ALL: [LanSubTab; 4] = [
        LanSubTab::Devices,
        LanSubTab::Ipv6,
        LanSubTab::DnsSecurity,
        LanSubTab::NameResolution,
    ];

    fn label(self, lang: Lang) -> &'static str {
        match self {
            LanSubTab::Devices => lang.pick("设备发现（ARP/DHCP）", "Devices (ARP/DHCP)"),
            LanSubTab::Ipv6 => lang.pick("IPv6 安全", "IPv6 security"),
            LanSubTab::DnsSecurity => lang.pick("DNS 安全", "DNS security"),
            LanSubTab::NameResolution => lang.pick("名称解析", "Name resolution"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct UiSettings {
    language: String,
    #[serde(rename = "themeMode")]
    theme_mode: ThemeMode,
    new_program_mode_enabled: bool,
    new_program_auto_block: bool,
    #[serde(default)]
    ip_ownership_enabled: bool,
    #[serde(default)]
    ip_ownership_notice_shown: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            language: Lang::Zh.code().to_string(),
            theme_mode: ThemeMode::Auto,
            new_program_mode_enabled: false,
            new_program_auto_block: false,
            ip_ownership_enabled: false,
            ip_ownership_notice_shown: false,
        }
    }
}

impl<'de> Deserialize<'de> for UiSettings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Debug, Default, Deserialize)]
        #[serde(default)]
        struct RawSettings {
            language: Option<String>,
            #[serde(rename = "themeMode")]
            theme_mode: Option<ThemeMode>,
            dark: Option<bool>,
            new_program_mode_enabled: bool,
            new_program_auto_block: bool,
            ip_ownership_enabled: bool,
            ip_ownership_notice_shown: bool,
        }

        let raw = RawSettings::deserialize(deserializer)?;
        let theme_mode = raw.theme_mode.unwrap_or(match raw.dark {
            Some(true) => ThemeMode::Dark,
            Some(false) => ThemeMode::Light,
            None => ThemeMode::Auto,
        });
        Ok(Self {
            language: raw.language.unwrap_or_else(|| Lang::Zh.code().to_string()),
            theme_mode,
            new_program_mode_enabled: raw.new_program_mode_enabled,
            new_program_auto_block: raw.new_program_auto_block,
            ip_ownership_enabled: raw.ip_ownership_enabled,
            ip_ownership_notice_shown: raw.ip_ownership_notice_shown,
        })
    }
}

enum ServiceState {
    Connecting,
    Online(Box<StatusPayload>),
    Offline(String),
}

struct StatusMsg {
    result: Result<StatusPayload, String>,
}

struct ConnMsg {
    result: Result<Vec<TcpConnection>, String>,
    cache: ProcessPathCache,
    signatures: HashMap<String, SignatureStatus>,
    companies: HashMap<String, Option<String>>,
    elapsed_ms: u64,
}

struct RulesMsg {
    result: Result<RulesView, String>,
}

struct AuditMsg {
    result: Result<AuditQueryResult, String>,
}

struct DnsMsg {
    result: Result<DnsQueryResult, String>,
}

struct ConfigMsg {
    result: Result<ConfigIntegrityView, String>,
}

struct TrafficMsg {
    result: Result<TrafficView, String>,
}

struct AntiScanMsg {
    result: Result<AntiScanView, String>,
}

struct LanMsg {
    result: Result<LanView, String>,
}

struct Ipv6SecurityMsg {
    result: Result<SecurityView, String>,
}

struct DnsSecurityMsg {
    result: Result<SecurityView, String>,
}

struct NameResolutionMsg {
    result: Result<SecurityView, String>,
}

struct IdsMsg {
    result: Result<IdsView, String>,
}

struct NetworkMsg {
    result: Result<NetworkDetectionView, String>,
}

struct IncidentsMsg {
    result: Result<IncidentsView, String>,
}

struct IncidentDetailMsg {
    result: Result<IncidentDetailView, String>,
    verdict_label: Option<String>,
}

struct FirstRequestMsg {
    result: Result<FirstRequestPromptView, String>,
}

struct ProfilesMsg {
    result: Result<NetworkPermissionsView, String>,
}

struct DnsMonitorMsg {
    result: Result<DnsMonitorView, String>,
}

struct FirstRequestOpMsg {
    result: Result<FirstRequestPromptView, String>,
    label: String,
    decided_prompt_id: Option<String>,
}

struct OpMsg {
    success: bool,
    message: String,
}

#[derive(Debug, Clone)]
struct Toast {
    success: bool,
    message: String,
    created_ms: u64,
}

const TOAST_WIDTH: f32 = 360.0;
const TOAST_BOTTOM_OFFSET: f32 = 44.0;
const TOAST_MAX_COUNT: usize = 12;
const TOAST_DURATION_MS: u64 = 5_000;
const LOCAL_DATA_SETTINGS_FILE: &str = "settings.json";

fn toast_expired(created_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(created_ms) >= TOAST_DURATION_MS
}

fn should_preserve_local_data_file(name: &str) -> bool {
    name.eq_ignore_ascii_case(LOCAL_DATA_SETTINGS_FILE)
}

#[derive(Debug, Clone)]
struct PendingAction {
    command: &'static str,
    params: Value,
    label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ConnectionColumn {
    Process,
    Pid,
    Local,
    Connections,
    Remote,
    State,
    Sign,
    Path,
}

impl ConnectionColumn {
    const RAW: [ConnectionColumn; 7] = [
        ConnectionColumn::Process,
        ConnectionColumn::Pid,
        ConnectionColumn::Local,
        ConnectionColumn::Remote,
        ConnectionColumn::State,
        ConnectionColumn::Sign,
        ConnectionColumn::Path,
    ];
    const SUMMARY: [ConnectionColumn; 7] = [
        ConnectionColumn::Process,
        ConnectionColumn::Pid,
        ConnectionColumn::Connections,
        ConnectionColumn::Remote,
        ConnectionColumn::State,
        ConnectionColumn::Sign,
        ConnectionColumn::Path,
    ];

    fn label(self, lang: Lang) -> &'static str {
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

    fn default_width(self) -> f32 {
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
struct ConnectionColumns {
    process: bool,
    pid: bool,
    local: bool,
    connections: bool,
    remote: bool,
    state: bool,
    sign: bool,
    path: bool,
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
    fn visible(self, column: ConnectionColumn) -> bool {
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

    fn set(&mut self, column: ConnectionColumn, visible: bool) {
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

fn active_connection_columns(summary: bool, columns: ConnectionColumns) -> Vec<ConnectionColumn> {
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

fn connection_column_widths(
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

fn connection_columns_menu(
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

#[derive(Debug, Clone)]
struct TableViewState {
    visible: Vec<bool>,
    sort_col: Option<usize>,
    sort_asc: bool,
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

#[derive(Debug, Clone)]
struct TablePlan {
    key: String,
    labels: Vec<String>,
    visible: Vec<usize>,
    widths: Vec<f32>,
    state: TableViewState,
}

fn load_table_state(ctx: &egui::Context, key: &str, columns: usize) -> TableViewState {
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

fn store_table_state(ctx: &egui::Context, key: &str, state: &TableViewState) {
    let id = egui::Id::unique(("wag_table_state", key));
    ctx.data_mut(|data| {
        data.insert_temp(id, state.clone());
    });
}

fn table_sorted_rows<T, F>(rows: &mut [T], plan: &TablePlan, key: F)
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

fn table_sortable_header(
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

fn table_finish_sort(ui: &egui::Ui, plan: &mut TablePlan, pending: Option<(usize, bool)>) {
    if let Some((column, ascending)) = pending {
        plan.state.sort_col = Some(column);
        plan.state.sort_asc = ascending;
        store_table_state(ui.ctx(), &plan.key, &plan.state);
        ui.ctx().request_repaint();
    }
}

fn table_scroll_ui<R>(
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

fn table_add_columns<'a>(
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
fn render_plan_table_with<T, K, C, R>(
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
fn render_plan_table_with_selected<T, K, C, R, S>(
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

const TABLE_MIN_COL_WIDTH: f32 = 36.0;

/// 纯函数：让表格列宽适配可用宽度；不足时按比例收缩，已到最小列宽仍放不下时保留滚动。
fn fit_table_widths(default_widths: &[f32], spacing: f32, view_width: f32) -> Vec<f32> {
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
fn head_table_plan<S: AsRef<str>>(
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
    let widths = fit_table_widths(&defaults, spacing, view_width);
    store_table_state(ui.ctx(), key, &state);
    TablePlan {
        key: key.to_string(),
        labels: labels.to_vec(),
        visible,
        widths,
        state,
    }
}

fn module_chinese_name(name: &str) -> &'static str {
    match name {
        "storage" => "存储与数据目录",
        "wfp" => "WFP 过滤引擎",
        "process" => "进程监控",
        "rules" => "规则管理",
        "audit" => "审计记录",
        "dns" => "DNS 记录",
        "dns-monitor" => "独立 DNS 监控",
        "config-integrity" => "配置完整性",
        "traffic" => "流量统计",
        "new-program-guard" => "新程序隔离",
        "antiscan" => "反扫描",
        "lan" => "局域网安全",
        "network-block" => "网络封禁",
        "first-request-guard" => "白名单防火墙",
        "ids" => "IDS 入侵检测",
        "network" => "网络检测",
        "incidents" => "事件链",
        "control-plane" => "控制面",
        _ => "未知模块",
    }
}

fn module_detail_text(detail: &str) -> String {
    let mut text = detail.to_string();
    for flag in [
        "（enabled=true）",
        "（enabled=false）",
        "（paused=true）",
        "（paused=false）",
        " persistent=true",
        " persistent=false",
    ] {
        text = text.replace(flag, "");
    }
    text
}

fn module_state_text(state: ModuleState, lang: Lang) -> &'static str {
    match state {
        ModuleState::Running => lang.pick("运行中", "Running"),
        ModuleState::Failed => lang.pick("启动失败", "Failed"),
        ModuleState::Degraded => lang.pick("运行异常", "Degraded"),
        ModuleState::Starting => lang.pick("启动中", "Starting"),
        ModuleState::Stopped => lang.pick("已停止", "Stopped"),
        ModuleState::Disabled => lang.pick("已关闭", "Disabled"),
        ModuleState::Idle => lang.pick("未采集", "Idle"),
    }
}

fn fetch_rules() -> Result<RulesView, String> {
    let request = ServiceRequest::new(RULES_LIST, Value::Null);
    let response = PipeClient::new()
        .request(&request, Duration::from_secs(2))
        .map_err(|err| err.to_string())?;
    if !response.ok {
        return Err(response
            .message
            .or(response.error_code)
            .unwrap_or_else(|| "规则查询失败".to_string()));
    }
    serde_json::from_value(response.data).map_err(|err| err.to_string())
}

fn fetch_query<T: DeserializeOwned>(command: &str, params: Value) -> Result<T, String> {
    let request = ServiceRequest::new(command, params);
    let response = PipeClient::new()
        .request(&request, Duration::from_secs(3))
        .map_err(|err| err.to_string())?;
    if !response.ok {
        return Err(response
            .message
            .or(response.error_code)
            .unwrap_or_else(|| "查询失败".to_string()));
    }
    serde_json::from_value(response.data).map_err(|err| err.to_string())
}

fn audit_query_params(kind: &str, search: &str, page: u32) -> Value {
    let mut params = serde_json::Map::new();
    let kind = kind.trim();
    if !kind.is_empty() {
        params.insert("kind".to_string(), Value::String(kind.to_string()));
    }
    let search = search.trim();
    if !search.is_empty() {
        params.insert("search".to_string(), Value::String(search.to_string()));
    }
    params.insert("page".to_string(), json!(page.max(1)));
    params.insert("size".to_string(), json!(AUDIT_PAGE_SIZE));
    Value::Object(params)
}

fn dns_query_params(search: &str, offset: u32) -> Value {
    let mut params = serde_json::Map::new();
    let search = search.trim();
    if !search.is_empty() {
        params.insert("search".to_string(), Value::String(search.to_string()));
    }
    params.insert("limit".to_string(), json!(DNS_PAGE_SIZE));
    params.insert("offset".to_string(), json!(offset));
    Value::Object(params)
}

pub struct WagApp {
    paths: AppPaths,
    lang: Lang,
    theme_mode: ThemeMode,
    last_system_dark: bool,
    last_theme_check_ms: u64,
    protected_info: ProtectedBootInfo,
    page: UiPage,
    settings_store: JsonStateFile<UiSettings>,
    scheduler: UiRefreshScheduler,
    started: Instant,
    service: ServiceState,
    status_tx: Sender<StatusMsg>,
    status_rx: Receiver<StatusMsg>,
    conn_tx: Sender<ConnMsg>,
    conn_rx: Receiver<ConnMsg>,
    rules_tx: Sender<RulesMsg>,
    rules_rx: Receiver<RulesMsg>,
    op_tx: Sender<OpMsg>,
    op_rx: Receiver<OpMsg>,
    path_cache: ProcessPathCache,
    signature_cache: HashMap<String, SignatureStatus>,
    company_cache: HashMap<String, Option<String>>,
    connections: Vec<TcpConnection>,
    connections_error: Option<String>,
    connection_search: String,
    last_scan_duration_ms: Option<u64>,
    hide_loopback: bool,
    hide_listening: bool,
    hide_closed: bool,
    summary_by_program: bool,
    connection_columns: ConnectionColumns,
    sort_column: Option<SortColumn>,
    sort_ascending: bool,
    summary_sort_column: Option<SummarySortColumn>,
    summary_sort_ascending: bool,
    rules_revision: u64,
    rules_error: Option<String>,
    audit_tx: Sender<AuditMsg>,
    audit_rx: Receiver<AuditMsg>,
    dns_tx: Sender<DnsMsg>,
    dns_rx: Receiver<DnsMsg>,
    config_tx: Sender<ConfigMsg>,
    config_rx: Receiver<ConfigMsg>,
    traffic_tx: Sender<TrafficMsg>,
    traffic_rx: Receiver<TrafficMsg>,
    antiscan_tx: Sender<AntiScanMsg>,
    antiscan_rx: Receiver<AntiScanMsg>,
    lan_tx: Sender<LanMsg>,
    lan_rx: Receiver<LanMsg>,
    ipv6_tx: Sender<Ipv6SecurityMsg>,
    ipv6_rx: Receiver<Ipv6SecurityMsg>,
    dns_sec_tx: Sender<DnsSecurityMsg>,
    dns_sec_rx: Receiver<DnsSecurityMsg>,
    name_res_tx: Sender<NameResolutionMsg>,
    name_res_rx: Receiver<NameResolutionMsg>,
    audit_view: Option<AuditQueryResult>,
    audit_error: Option<String>,
    audit_kind: String,
    audit_search: String,
    audit_search_input: String,
    audit_page: u32,
    audit_enabled_input: bool,
    audit_domain_lookup_input: bool,
    audit_retention_input: usize,
    audit_input_synced: bool,
    audit_requery_pending: bool,
    dns_view: Option<DnsQueryResult>,
    dns_error: Option<String>,
    dns_search: String,
    dns_search_input: String,
    dns_offset: u32,
    dns_retention_input: usize,
    dns_input_synced: bool,
    dns_requery_pending: bool,
    config_view: Option<ConfigIntegrityView>,
    config_error: Option<String>,
    traffic_view: Option<TrafficView>,
    traffic_error: Option<String>,
    traffic_search: String,
    traffic_confirm_clear: bool,
    protection_tab: ProtectionTab,
    lan_sub_tab: LanSubTab,
    antiscan_view: Option<AntiScanView>,
    antiscan_error: Option<String>,
    antiscan_enabled_input: bool,
    antiscan_sensitivity_input: String,
    antiscan_auto_block_input: bool,
    antiscan_ttl_input: u32,
    antiscan_allow_list_input: String,
    antiscan_detect_udp_input: bool,
    antiscan_detect_icmp_input: bool,
    antiscan_input_synced: bool,
    lan_view: Option<LanView>,
    lan_error: Option<String>,
    lan_enabled_input: bool,
    lan_auto_block_dhcp_input: bool,
    lan_retention_days_input: u32,
    lan_input_synced: bool,
    lan_trust_input: String,
    lan_block_ip_input: String,
    lan_block_category_input: String,
    lan_block_minutes_input: u32,
    ipv6_view: Option<SecurityView>,
    ipv6_error: Option<String>,
    ipv6_trust_input: String,
    ipv6_block_ip_input: String,
    ipv6_block_minutes_input: u32,
    dns_security_view: Option<SecurityView>,
    dns_security_error: Option<String>,
    name_res_view: Option<SecurityView>,
    name_res_error: Option<String>,
    nt_confirm_clear: Option<&'static str>,
    ids_tx: Sender<IdsMsg>,
    ids_rx: Receiver<IdsMsg>,
    network_tx: Sender<NetworkMsg>,
    network_rx: Receiver<NetworkMsg>,
    incidents_tx: Sender<IncidentsMsg>,
    incidents_rx: Receiver<IncidentsMsg>,
    incident_detail_tx: Sender<IncidentDetailMsg>,
    incident_detail_rx: Receiver<IncidentDetailMsg>,
    first_request_tx: Sender<FirstRequestMsg>,
    first_request_rx: Receiver<FirstRequestMsg>,
    first_request_op_tx: Sender<FirstRequestOpMsg>,
    first_request_op_rx: Receiver<FirstRequestOpMsg>,
    ids_view: Option<IdsView>,
    ids_error: Option<String>,
    ids_enabled_input: bool,
    ids_sensitivity_input: String,
    ids_retention_input: u32,
    ids_beaconing_input: bool,
    ids_scan_input: bool,
    ids_lateral_input: bool,
    ids_dns_input: bool,
    ids_ioc_input: bool,
    ids_ioc_min_confidence_input: i32,
    ids_input_synced: bool,
    ids_search: String,
    ids_only_unread: bool,
    ids_block_minutes_input: u32,
    ids_confirm_clear: bool,
    ids_selected_alert: Option<String>,
    ids_supp_rule_input: String,
    ids_supp_process_input: String,
    ids_supp_target_input: String,
    ids_supp_duration_input: usize,
    network_view: Option<NetworkDetectionView>,
    network_error: Option<String>,
    network_enabled_input: bool,
    network_profile_input: String,
    network_notify_input: bool,
    network_retention_input: u32,
    network_categories_input: [bool; 8],
    network_device_input: String,
    network_input_synced: bool,
    network_search: String,
    network_confidence_filter: i32,
    network_category_filter: String,
    network_block_kind_input: String,
    network_block_target_input: String,
    network_block_minutes_input: u32,
    network_confirm_clear: bool,
    network_selected_alert: Option<String>,
    incidents_view: Option<IncidentsView>,
    incidents_error: Option<String>,
    incidents_settings_synced: bool,
    incidents_script_input: bool,
    incidents_lolbin_input: bool,
    incidents_evasion_input: bool,
    incidents_status_filter: String,
    incidents_story_filter: String,
    incidents_min_confidence_input: i32,
    incidents_search: String,
    incidents_selected_id: Option<i64>,
    incident_detail: Option<IncidentDetailView>,
    incident_detail_error: Option<String>,
    incident_view_timeline: bool,
    incident_verdict_input: String,
    incident_verdict_reason_input: String,
    seen_active_incidents: HashSet<i64>,
    incident_banner: Option<IncidentDto>,
    first_request_view: Option<FirstRequestPromptView>,
    first_request_error: Option<String>,
    first_request_dismissed: HashSet<String>,
    first_request_busy: bool,
    first_request_window_prompt_id: Option<String>,
    profiles_tx: Sender<ProfilesMsg>,
    profiles_rx: Receiver<ProfilesMsg>,
    profiles_view: Option<NetworkPermissionsView>,
    profiles_error: Option<String>,
    profiles_search: String,
    profiles_state_filter: String,
    dns_monitor_tx: Sender<DnsMonitorMsg>,
    dns_monitor_rx: Receiver<DnsMonitorMsg>,
    dns_monitor_view: Option<DnsMonitorView>,
    dns_monitor_error: Option<String>,
    dns_monitor_confirm_enable: bool,
    ip_ownership: IpOwnershipService,
    ip_ownership_enabled: bool,
    ip_ownership_notice_shown: bool,
    ip_ownership_confirm: bool,
    op_in_flight: bool,
    toasts: Vec<Toast>,
    toast_stack_rect: egui::Rect,
    auto_save_pending: Option<PendingAction>,
    settings_confirm_cleanup: bool,
    autostart_enabled: bool,
    autostart_error: Option<String>,
    tray: Option<TrayHandle>,
    allow_quit: bool,
    hide_on_first_frame: bool,
    main_window_hidden: bool,
}

fn toast_card(ui: &mut egui::Ui, toast: &Toast, p: &crate::design::Palette) -> bool {
    let (fill, stroke, fg) = if toast.success {
        (p.ok_bg, p.ok_border, p.ok)
    } else {
        (p.bad_bg, p.bad_border, p.bad)
    };
    let mut dismissed = false;
    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, stroke))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(egui::RichText::new("×").color(fg))
                                .frame(false)
                                .min_size(egui::Vec2::new(20.0, 20.0)),
                        )
                        .clicked()
                    {
                        dismissed = true;
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                crate::design::muted(toast.message.clone()).color(fg),
                            )
                            .wrap(),
                        );
                    });
                });
            });
        });
    dismissed
}

impl WagApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        start_hidden: bool,
        protected_info: ProtectedBootInfo,
    ) -> Self {
        let paths = AppPaths::from_env();
        let _ = paths.ensure_local_dirs();

        let settings_store = JsonStateFile::new(paths.ui_settings_file(), SETTINGS_SCHEMA);
        let loaded: UiSettings = settings_store
            .load()
            .ok()
            .flatten()
            .map(|outcome| outcome.value)
            .unwrap_or_default();
        let lang = Lang::from_code(&loaded.language);
        let theme_mode = loaded.theme_mode;
        let last_system_dark = theme::system_prefers_dark();
        let ip_ownership_enabled = loaded.ip_ownership_enabled;
        let ip_ownership_notice_shown = loaded.ip_ownership_notice_shown;

        theme::install_fonts(&cc.egui_ctx);
        theme::apply_resolved(
            &cc.egui_ctx,
            theme::resolve_dark(theme_mode, last_system_dark),
        );

        let (status_tx, status_rx) = mpsc::channel();
        let (conn_tx, conn_rx) = mpsc::channel();
        let (rules_tx, rules_rx) = mpsc::channel();
        let (op_tx, op_rx) = mpsc::channel();
        let (audit_tx, audit_rx) = mpsc::channel();
        let (dns_tx, dns_rx) = mpsc::channel();
        let (config_tx, config_rx) = mpsc::channel();
        let (traffic_tx, traffic_rx) = mpsc::channel();
        let (antiscan_tx, antiscan_rx) = mpsc::channel();
        let (lan_tx, lan_rx) = mpsc::channel();
        let (ipv6_tx, ipv6_rx) = mpsc::channel();
        let (dns_sec_tx, dns_sec_rx) = mpsc::channel();
        let (name_res_tx, name_res_rx) = mpsc::channel();
        let (ids_tx, ids_rx) = mpsc::channel();
        let (network_tx, network_rx) = mpsc::channel();
        let (incidents_tx, incidents_rx) = mpsc::channel();
        let (incident_detail_tx, incident_detail_rx) = mpsc::channel();
        let (first_request_tx, first_request_rx) = mpsc::channel();
        let (first_request_op_tx, first_request_op_rx) = mpsc::channel();
        let (profiles_tx, profiles_rx) = mpsc::channel();
        let (dns_monitor_tx, dns_monitor_rx) = mpsc::channel();

        Self {
            paths,
            lang,
            theme_mode,
            last_system_dark,
            last_theme_check_ms: 0,
            protected_info,
            page: UiPage::Connections,
            settings_store,
            scheduler: UiRefreshScheduler::new(true),
            started: Instant::now(),
            service: ServiceState::Connecting,
            status_tx,
            status_rx,
            conn_tx,
            conn_rx,
            rules_tx,
            rules_rx,
            op_tx,
            op_rx,
            path_cache: ProcessPathCache::new(),
            signature_cache: HashMap::new(),
            company_cache: HashMap::new(),
            connections: Vec::new(),
            connections_error: None,
            connection_search: String::new(),
            last_scan_duration_ms: None,
            hide_loopback: true,
            hide_listening: true,
            hide_closed: true,
            summary_by_program: false,
            connection_columns: ConnectionColumns::default(),
            sort_column: None,
            sort_ascending: true,
            summary_sort_column: None,
            summary_sort_ascending: true,
            rules_revision: 0,
            rules_error: None,
            audit_tx,
            audit_rx,
            dns_tx,
            dns_rx,
            config_tx,
            config_rx,
            traffic_tx,
            traffic_rx,
            antiscan_tx,
            antiscan_rx,
            lan_tx,
            lan_rx,
            ipv6_tx,
            ipv6_rx,
            dns_sec_tx,
            dns_sec_rx,
            name_res_tx,
            name_res_rx,
            audit_view: None,
            audit_error: None,
            audit_kind: String::new(),
            audit_search: String::new(),
            audit_search_input: String::new(),
            audit_page: 1,
            audit_enabled_input: true,
            audit_domain_lookup_input: true,
            audit_retention_input: 3,
            audit_input_synced: false,
            audit_requery_pending: false,
            dns_view: None,
            dns_error: None,
            dns_search: String::new(),
            dns_search_input: String::new(),
            dns_offset: 0,
            dns_retention_input: 3,
            dns_input_synced: false,
            dns_requery_pending: false,
            config_view: None,
            config_error: None,
            traffic_view: None,
            traffic_error: None,
            traffic_search: String::new(),
            traffic_confirm_clear: false,
            protection_tab: ProtectionTab::ConfigIntegrity,
            lan_sub_tab: LanSubTab::Devices,
            antiscan_view: None,
            antiscan_error: None,
            antiscan_enabled_input: false,
            antiscan_sensitivity_input: "standard".to_string(),
            antiscan_auto_block_input: false,
            antiscan_ttl_input: 10,
            antiscan_allow_list_input: String::new(),
            antiscan_detect_udp_input: true,
            antiscan_detect_icmp_input: true,
            antiscan_input_synced: false,
            lan_view: None,
            lan_error: None,
            lan_enabled_input: false,
            lan_auto_block_dhcp_input: false,
            lan_retention_days_input: 7,
            lan_input_synced: false,
            lan_trust_input: String::new(),
            lan_block_ip_input: String::new(),
            lan_block_category_input: "dhcp".to_string(),
            lan_block_minutes_input: 10,
            ipv6_view: None,
            ipv6_error: None,
            ipv6_trust_input: String::new(),
            ipv6_block_ip_input: String::new(),
            ipv6_block_minutes_input: 10,
            dns_security_view: None,
            dns_security_error: None,
            name_res_view: None,
            name_res_error: None,
            nt_confirm_clear: None,
            ids_tx,
            ids_rx,
            network_tx,
            network_rx,
            incidents_tx,
            incidents_rx,
            incident_detail_tx,
            incident_detail_rx,
            first_request_tx,
            first_request_rx,
            first_request_op_tx,
            first_request_op_rx,
            ids_view: None,
            ids_error: None,
            ids_enabled_input: true,
            ids_sensitivity_input: "standard".to_string(),
            ids_retention_input: 30,
            ids_beaconing_input: true,
            ids_scan_input: true,
            ids_lateral_input: true,
            ids_dns_input: true,
            ids_ioc_input: true,
            ids_ioc_min_confidence_input: 75,
            ids_input_synced: false,
            ids_search: String::new(),
            ids_only_unread: false,
            ids_block_minutes_input: 10,
            ids_confirm_clear: false,
            ids_selected_alert: None,
            ids_supp_rule_input: "*".to_string(),
            ids_supp_process_input: String::new(),
            ids_supp_target_input: String::new(),
            ids_supp_duration_input: 0,
            network_view: None,
            network_error: None,
            network_enabled_input: false,
            network_profile_input: "curated".to_string(),
            network_notify_input: true,
            network_retention_input: 30,
            network_categories_input: [true, true, true, true, true, false, true, true],
            network_device_input: String::new(),
            network_input_synced: false,
            network_search: String::new(),
            network_confidence_filter: 0,
            network_category_filter: String::new(),
            network_block_kind_input: "ip-port".to_string(),
            network_block_target_input: String::new(),
            network_block_minutes_input: 10,
            network_confirm_clear: false,
            network_selected_alert: None,
            incidents_view: None,
            incidents_error: None,
            incidents_settings_synced: false,
            incidents_script_input: true,
            incidents_lolbin_input: true,
            incidents_evasion_input: true,
            incidents_status_filter: "all".to_string(),
            incidents_story_filter: "all".to_string(),
            incidents_min_confidence_input: 0,
            incidents_search: String::new(),
            incidents_selected_id: None,
            incident_detail: None,
            incident_detail_error: None,
            incident_view_timeline: true,
            incident_verdict_input: "resolved".to_string(),
            incident_verdict_reason_input: String::new(),
            seen_active_incidents: HashSet::new(),
            incident_banner: None,
            first_request_view: None,
            first_request_error: None,
            first_request_dismissed: HashSet::new(),
            first_request_busy: false,
            first_request_window_prompt_id: None,
            profiles_tx,
            profiles_rx,
            profiles_view: None,
            profiles_error: None,
            profiles_search: String::new(),
            profiles_state_filter: "blocked".to_string(),
            dns_monitor_tx,
            dns_monitor_rx,
            dns_monitor_view: None,
            dns_monitor_error: None,
            dns_monitor_confirm_enable: false,
            ip_ownership: IpOwnershipService::new(),
            ip_ownership_enabled,
            ip_ownership_notice_shown,
            ip_ownership_confirm: false,
            op_in_flight: false,
            toasts: Vec::new(),
            toast_stack_rect: egui::Rect::NOTHING,
            auto_save_pending: None,
            settings_confirm_cleanup: false,
            autostart_enabled: autostart::is_enabled(),
            autostart_error: None,
            tray: TrayHandle::try_build(lang),
            allow_quit: false,
            hide_on_first_frame: start_hidden,
            main_window_hidden: false,
        }
    }

    fn t(&self, key: Text) -> &'static str {
        self.lang.text(key)
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn save_settings(&self) {
        let value = UiSettings {
            language: self.lang.code().to_string(),
            theme_mode: self.theme_mode,
            new_program_mode_enabled: false,
            new_program_auto_block: false,
            ip_ownership_enabled: self.ip_ownership_enabled,
            ip_ownership_notice_shown: self.ip_ownership_notice_shown,
        };
        let _ = self.settings_store.save(&value);
    }

    fn poll_background(&mut self) {
        while let Ok(msg) = self.status_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::ServiceStatus);
            self.service = match msg.result {
                Ok(payload) => ServiceState::Online(Box::new(payload)),
                Err(err) => ServiceState::Offline(err),
            };
        }
        while let Ok(msg) = self.conn_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Connections);
            self.path_cache = msg.cache;
            self.signature_cache = msg.signatures;
            self.company_cache = msg.companies;
            self.last_scan_duration_ms = Some(msg.elapsed_ms);
            match msg.result {
                Ok(connections) => {
                    self.connections = connections;
                    self.connections_error = None;
                }
                Err(err) => self.connections_error = Some(err),
            }
        }
        while let Ok(msg) = self.rules_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Rules);
            match msg.result {
                Ok(view) => {
                    self.rules_revision = view.revision;
                    self.rules_error = None;
                }
                Err(err) => self.rules_error = Some(err),
            }
        }
        while let Ok(msg) = self.audit_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Audit);
            match msg.result {
                Ok(view) => {
                    if !self.audit_input_synced {
                        self.audit_enabled_input = view.settings.enabled;
                        self.audit_domain_lookup_input = view.settings.domain_lookup;
                        self.audit_retention_input = retention_index(view.settings.retention_days);
                        self.audit_input_synced = true;
                    }
                    self.audit_view = Some(view);
                    self.audit_error = None;
                }
                Err(err) => self.audit_error = Some(err),
            }
        }
        while let Ok(msg) = self.dns_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Dns);
            match msg.result {
                Ok(view) => {
                    if !self.dns_input_synced {
                        self.dns_retention_input = retention_index(view.retention_days);
                        self.dns_input_synced = true;
                    }
                    self.dns_view = Some(view);
                    self.dns_error = None;
                }
                Err(err) => self.dns_error = Some(err),
            }
        }
        while let Ok(msg) = self.config_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::ConfigIntegrity);
            match msg.result {
                Ok(view) => {
                    self.config_view = Some(view);
                    self.config_error = None;
                }
                Err(err) => self.config_error = Some(err),
            }
        }
        while let Ok(msg) = self.traffic_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Traffic);
            match msg.result {
                Ok(view) => {
                    self.traffic_view = Some(view);
                    self.traffic_error = None;
                }
                Err(err) => self.traffic_error = Some(err),
            }
        }
        while let Ok(msg) = self.antiscan_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::AntiScan);
            match msg.result {
                Ok(view) => {
                    if !self.antiscan_input_synced {
                        self.antiscan_enabled_input = view.settings.enabled;
                        self.antiscan_sensitivity_input =
                            if view.settings.sensitivity == "conservative" {
                                "conservative".to_string()
                            } else {
                                "standard".to_string()
                            };
                        self.antiscan_auto_block_input = view.settings.auto_block;
                        self.antiscan_ttl_input = view.settings.block_ttl_minutes;
                        self.antiscan_allow_list_input = view.settings.allow_list.join("\n");
                        self.antiscan_detect_udp_input = view.settings.detect_udp;
                        self.antiscan_detect_icmp_input = view.settings.detect_icmp;
                        self.antiscan_input_synced = true;
                    }
                    self.antiscan_view = Some(view);
                    self.antiscan_error = None;
                }
                Err(err) => self.antiscan_error = Some(err),
            }
        }
        while let Ok(msg) = self.lan_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Lan);
            match msg.result {
                Ok(view) => {
                    if !self.lan_input_synced {
                        self.lan_enabled_input = view.settings.enabled;
                        self.lan_auto_block_dhcp_input = view.settings.auto_block_dhcp;
                        self.lan_retention_days_input = view.settings.retention_days;
                        self.lan_input_synced = true;
                    }
                    self.lan_view = Some(view);
                    self.lan_error = None;
                }
                Err(err) => self.lan_error = Some(err),
            }
        }
        while let Ok(msg) = self.ipv6_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Lan);
            match msg.result {
                Ok(view) => {
                    self.ipv6_view = Some(view);
                    self.ipv6_error = None;
                }
                Err(err) => self.ipv6_error = Some(err),
            }
        }
        while let Ok(msg) = self.dns_sec_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Lan);
            match msg.result {
                Ok(view) => {
                    self.dns_security_view = Some(view);
                    self.dns_security_error = None;
                }
                Err(err) => self.dns_security_error = Some(err),
            }
        }
        while let Ok(msg) = self.name_res_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Lan);
            match msg.result {
                Ok(view) => {
                    self.name_res_view = Some(view);
                    self.name_res_error = None;
                }
                Err(err) => self.name_res_error = Some(err),
            }
        }
        while let Ok(msg) = self.ids_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Ids);
            match msg.result {
                Ok(view) => {
                    if !self.ids_input_synced {
                        self.sync_ids_inputs(&view.settings);
                        self.ids_input_synced = true;
                    }
                    self.ids_view = Some(view);
                    self.ids_error = None;
                }
                Err(err) => self.ids_error = Some(err),
            }
        }
        while let Ok(msg) = self.network_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::NetworkDetection);
            match msg.result {
                Ok(view) => {
                    if !self.network_input_synced {
                        self.sync_network_inputs(&view.settings);
                        self.network_input_synced = true;
                    }
                    self.network_view = Some(view);
                    self.network_error = None;
                }
                Err(err) => self.network_error = Some(err),
            }
        }
        let mut incidents_refresh_needed = false;
        while let Ok(msg) = self.incidents_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Incidents);
            match msg.result {
                Ok(view) => {
                    if !self.incidents_settings_synced {
                        self.sync_incident_inputs(&view.settings);
                        self.incidents_settings_synced = true;
                    }
                    if let Some(incident) = detect_new_active_incidents(
                        &view.incidents,
                        &mut self.seen_active_incidents,
                    ) {
                        self.incident_banner = Some(incident);
                        self.update_tray_tooltip();
                    }
                    self.incidents_view = Some(view);
                    self.incidents_error = None;
                }
                Err(err) => self.incidents_error = Some(err),
            }
        }
        while let Ok(msg) = self.incident_detail_rx.try_recv() {
            match msg.result {
                Ok(detail) => {
                    self.incident_detail = Some(detail);
                    self.incident_detail_error = None;
                    if let Some(label) = msg.verdict_label {
                        self.push_toast(true, format!("{label}: OK"));
                        incidents_refresh_needed = true;
                    }
                }
                Err(err) => {
                    if let Some(label) = msg.verdict_label {
                        self.push_toast(false, format!("{label}: {err}"));
                    } else {
                        self.incident_detail_error = Some(err);
                    }
                }
            }
        }
        if incidents_refresh_needed {
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::Incidents, now) {
                self.spawn_incidents_query();
            }
        }
        while let Ok(msg) = self.first_request_rx.try_recv() {
            self.scheduler
                .mark_finished(RefreshTask::FirstRequestPrompt);
            match msg.result {
                Ok(view) => {
                    self.apply_first_request_view(view);
                    self.first_request_error = None;
                }
                Err(err) => self.first_request_error = Some(err),
            }
        }
        while let Ok(msg) = self.first_request_op_rx.try_recv() {
            self.first_request_busy = false;
            match msg.result {
                Ok(view) => {
                    self.apply_first_request_view(view);
                    if let Some(id) = &msg.decided_prompt_id {
                        self.first_request_dismissed.remove(id);
                    }
                    self.push_toast(true, format!("{}: OK", msg.label));
                }
                Err(err) => {
                    self.push_toast(false, format!("{}: {err}", msg.label));
                    if self
                        .scheduler
                        .force_start(RefreshTask::FirstRequestPrompt, self.now_ms())
                    {
                        self.spawn_first_request_query();
                    }
                }
            }
        }
        while let Ok(msg) = self.profiles_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Profiles);
            match msg.result {
                Ok(view) => {
                    self.profiles_view = Some(view);
                    self.profiles_error = None;
                }
                Err(err) => self.profiles_error = Some(err),
            }
        }
        while let Ok(msg) = self.dns_monitor_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::DnsMonitor);
            match msg.result {
                Ok(view) => {
                    if view.settings.enabled {
                        self.dns_monitor_confirm_enable = false;
                    }
                    self.dns_monitor_view = Some(view);
                    self.dns_monitor_error = None;
                }
                Err(err) => self.dns_monitor_error = Some(err),
            }
        }
        let mut op_finished = false;
        while let Ok(msg) = self.op_rx.try_recv() {
            self.op_in_flight = false;
            self.push_toast(msg.success, msg.message);
            op_finished = true;
        }
        if op_finished {
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::ServiceStatus, now) {
                self.spawn_status_request();
            }
            if self.scheduler.force_start(RefreshTask::Rules, now) {
                self.spawn_rules_request();
            }
            if self.connections_refresh_needed()
                && self.scheduler.force_start(RefreshTask::Connections, now)
            {
                self.spawn_connections_scan();
            }
            if self.page == UiPage::Logs && self.scheduler.force_start(RefreshTask::Audit, now) {
                self.spawn_audit_query();
            }
            if self.page == UiPage::Dns && self.scheduler.force_start(RefreshTask::Dns, now) {
                self.spawn_dns_query();
            }
            self.refresh_protection_visible(now, true);
            self.refresh_aux_visible(now, true);
            if self.page == UiPage::Traffic && self.scheduler.force_start(RefreshTask::Traffic, now)
            {
                self.spawn_traffic_query();
            }
            if self.page == UiPage::Ids && self.scheduler.force_start(RefreshTask::Ids, now) {
                self.spawn_ids_query();
            }
            if self.page == UiPage::NetworkDetection
                && self
                    .scheduler
                    .force_start(RefreshTask::NetworkDetection, now)
            {
                self.spawn_network_query();
            }
            if self.page == UiPage::Incidents
                && self.scheduler.force_start(RefreshTask::Incidents, now)
            {
                self.spawn_incidents_query();
            }
            if self
                .scheduler
                .force_start(RefreshTask::FirstRequestPrompt, now)
            {
                self.spawn_first_request_query();
            }
        }
    }

    fn connections_refresh_needed(&self) -> bool {
        self.page == UiPage::Connections
    }

    /// 启动健康度/程序画像/DNS 监控等辅助可见页查询。
    fn refresh_aux_visible(&mut self, now_ms: u64, force: bool) {
        let start = |scheduler: &mut UiRefreshScheduler, task: RefreshTask| {
            if force {
                scheduler.force_start(task, now_ms)
            } else {
                scheduler.try_start(task, now_ms)
            }
        };
        let dns_monitor_visible = self.page == UiPage::Health
            || (self.page == UiPage::Protection
                && self.protection_tab == ProtectionTab::Lan
                && self.lan_sub_tab == LanSubTab::DnsSecurity);
        if dns_monitor_visible && start(&mut self.scheduler, RefreshTask::DnsMonitor) {
            self.spawn_dns_monitor_query();
        }
        if self.page == UiPage::Profiles && start(&mut self.scheduler, RefreshTask::Profiles) {
            self.spawn_profiles_query();
        }
    }

    /// 启动当前可见防护子页对应的查询；`force == false` 时走自动刷新节流。
    fn refresh_protection_visible(&mut self, now_ms: u64, force: bool) {
        if self.page != UiPage::Protection {
            return;
        }
        let start = |scheduler: &mut UiRefreshScheduler, task: RefreshTask| {
            if force {
                scheduler.force_start(task, now_ms)
            } else {
                scheduler.try_start(task, now_ms)
            }
        };
        match self.protection_tab {
            ProtectionTab::ConfigIntegrity => {
                if start(&mut self.scheduler, RefreshTask::ConfigIntegrity) {
                    self.spawn_config_query();
                }
            }
            ProtectionTab::AntiScan => {
                if start(&mut self.scheduler, RefreshTask::AntiScan) {
                    self.spawn_antiscan_query();
                }
            }
            ProtectionTab::Lan => {
                if start(&mut self.scheduler, RefreshTask::Lan) {
                    self.spawn_lan_tab_query();
                }
            }
        }
    }

    fn force_refresh_protection(&mut self, now_ms: u64) {
        self.refresh_protection_visible(now_ms, true);
    }

    fn maybe_start_refresh(&mut self, now_ms: u64) {
        if self.scheduler.try_start(RefreshTask::ServiceStatus, now_ms) {
            self.spawn_status_request();
        }
        if self.scheduler.try_start(RefreshTask::Rules, now_ms) {
            self.spawn_rules_request();
        }
        if self.connections_refresh_needed()
            && self.scheduler.try_start(RefreshTask::Connections, now_ms)
        {
            self.spawn_connections_scan();
        }
        if self.page == UiPage::Logs && self.scheduler.try_start(RefreshTask::Audit, now_ms) {
            self.spawn_audit_query();
        }
        if self.page == UiPage::Dns && self.scheduler.try_start(RefreshTask::Dns, now_ms) {
            self.spawn_dns_query();
        }
        self.refresh_protection_visible(now_ms, false);
        self.refresh_aux_visible(now_ms, false);
        if self.page == UiPage::Traffic && self.scheduler.try_start(RefreshTask::Traffic, now_ms) {
            self.spawn_traffic_query();
        }
        if self.page == UiPage::Ids && self.scheduler.try_start(RefreshTask::Ids, now_ms) {
            self.spawn_ids_query();
        }
        if self.page == UiPage::NetworkDetection
            && self
                .scheduler
                .try_start(RefreshTask::NetworkDetection, now_ms)
        {
            self.spawn_network_query();
        }
        if self.page == UiPage::Incidents
            && self.scheduler.try_start(RefreshTask::Incidents, now_ms)
        {
            self.spawn_incidents_query();
        }
        if self
            .scheduler
            .try_start_always(RefreshTask::FirstRequestPrompt, now_ms)
        {
            self.spawn_first_request_query();
        }
    }

    fn request_manual_refresh(&mut self, now_ms: u64) {
        if self
            .scheduler
            .force_start(RefreshTask::ServiceStatus, now_ms)
        {
            self.spawn_status_request();
        }
        if self.scheduler.force_start(RefreshTask::Rules, now_ms) {
            self.spawn_rules_request();
        }
        if self.connections_refresh_needed()
            && self.scheduler.force_start(RefreshTask::Connections, now_ms)
        {
            self.spawn_connections_scan();
        }
        if self.page == UiPage::Logs && self.scheduler.force_start(RefreshTask::Audit, now_ms) {
            self.spawn_audit_query();
        }
        if self.page == UiPage::Dns && self.scheduler.force_start(RefreshTask::Dns, now_ms) {
            self.spawn_dns_query();
        }
        self.refresh_protection_visible(now_ms, true);
        self.refresh_aux_visible(now_ms, true);
        if self.page == UiPage::Traffic && self.scheduler.force_start(RefreshTask::Traffic, now_ms)
        {
            self.spawn_traffic_query();
        }
        if self.page == UiPage::Ids && self.scheduler.force_start(RefreshTask::Ids, now_ms) {
            self.spawn_ids_query();
        }
        if self.page == UiPage::NetworkDetection
            && self
                .scheduler
                .force_start(RefreshTask::NetworkDetection, now_ms)
        {
            self.spawn_network_query();
        }
        if self.page == UiPage::Incidents
            && self.scheduler.force_start(RefreshTask::Incidents, now_ms)
        {
            self.spawn_incidents_query();
        }
        if self
            .scheduler
            .force_start(RefreshTask::FirstRequestPrompt, now_ms)
        {
            self.spawn_first_request_query();
        }
    }

    fn spawn_status_request(&mut self) {
        let tx = self.status_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-status".to_string())
            .spawn(move || {
                let timeout = Duration::from_millis(800);
                let result = PipeClient::new()
                    .status(timeout)
                    .map_err(|err| err.to_string());
                let _ = tx.send(StatusMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::ServiceStatus);
            self.service = ServiceState::Offline("无法创建状态查询线程".to_string());
        }
    }

    fn spawn_rules_request(&mut self) {
        let tx = self.rules_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-rules".to_string())
            .spawn(move || {
                let result = fetch_rules();
                let _ = tx.send(RulesMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Rules);
            self.rules_error = Some("无法创建规则查询线程".to_string());
        }
    }

    fn spawn_connections_scan(&mut self) {
        let tx = self.conn_tx.clone();
        let mut cache = std::mem::take(&mut self.path_cache);
        let mut signatures = self.signature_cache.clone();
        let mut companies = self.company_cache.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-conn-scan".to_string())
            .spawn(move || {
                let started = Instant::now();
                let result = corelib::scan_tcp_connections_with_cache(&mut cache)
                    .map_err(|err| err.to_string());
                if let Ok(connections) = &result {
                    for conn in connections {
                        let path = conn.process.path.as_str();
                        if path.is_empty() {
                            continue;
                        }
                        if !signatures.contains_key(path) {
                            signatures.insert(path.to_string(), verify_authenticode(path));
                        }
                        if !companies.contains_key(path) {
                            companies.insert(path.to_string(), corelib::file_company_name(path));
                        }
                    }
                }
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let _ = tx.send(ConnMsg {
                    result,
                    cache,
                    signatures,
                    companies,
                    elapsed_ms,
                });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Connections);
            self.connections_error = Some("无法创建连接扫描线程".to_string());
        }
    }

    fn spawn_audit_query(&mut self) {
        self.audit_requery_pending = false;
        let tx = self.audit_tx.clone();
        let params = audit_query_params(&self.audit_kind, &self.audit_search, self.audit_page);
        let spawned = std::thread::Builder::new()
            .name("ui-audit".to_string())
            .spawn(move || {
                let result = fetch_query::<AuditQueryResult>(QUERY_AUDIT, params);
                let _ = tx.send(AuditMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Audit);
            self.audit_view = None;
            self.audit_error = Some("无法创建审计查询线程".to_string());
        }
    }

    fn spawn_dns_query(&mut self) {
        self.dns_requery_pending = false;
        let tx = self.dns_tx.clone();
        let params = dns_query_params(&self.dns_search, self.dns_offset);
        let spawned = std::thread::Builder::new()
            .name("ui-dns".to_string())
            .spawn(move || {
                let result = fetch_query::<DnsQueryResult>(QUERY_DNS, params);
                let _ = tx.send(DnsMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Dns);
            self.dns_view = None;
            self.dns_error = Some("无法创建 DNS 查询线程".to_string());
        }
    }

    fn spawn_config_query(&mut self) {
        let tx = self.config_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-config".to_string())
            .spawn(move || {
                let result =
                    fetch_query::<ConfigIntegrityView>(QUERY_CONFIG_INTEGRITY, Value::Null);
                let _ = tx.send(ConfigMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::ConfigIntegrity);
            self.config_view = None;
            self.config_error = Some("无法创建配置完整性查询线程".to_string());
        }
    }

    fn spawn_traffic_query(&mut self) {
        let tx = self.traffic_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-traffic".to_string())
            .spawn(move || {
                let request = ServiceRequest::new(QUERY_TRAFFIC, Value::Null);
                let result = PipeClient::new()
                    .request(&request, Duration::from_secs(3))
                    .map_err(|err| err.to_string())
                    .and_then(|response| {
                        if !response.ok {
                            return Err(response
                                .message
                                .or(response.error_code)
                                .unwrap_or_else(|| "流量查询失败".to_string()));
                        }
                        serde_json::from_value::<TrafficView>(response.data)
                            .map_err(|err| err.to_string())
                    });
                let _ = tx.send(TrafficMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Traffic);
            self.traffic_view = None;
            self.traffic_error = Some("无法创建流量查询线程".to_string());
        }
    }

    fn spawn_antiscan_query(&mut self) {
        let tx = self.antiscan_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-antiscan".to_string())
            .spawn(move || {
                let result = fetch_query::<AntiScanView>(QUERY_ANTISCAN, Value::Null);
                let _ = tx.send(AntiScanMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::AntiScan);
            self.antiscan_view = None;
            self.antiscan_error = Some("无法创建反扫描查询线程".to_string());
        }
    }

    fn spawn_lan_tab_query(&mut self) {
        match self.lan_sub_tab {
            LanSubTab::Devices => self.spawn_lan_query(),
            LanSubTab::Ipv6 => self.spawn_ipv6_query(),
            LanSubTab::DnsSecurity => self.spawn_dns_security_query(),
            LanSubTab::NameResolution => self.spawn_name_resolution_query(),
        }
    }

    fn spawn_lan_query(&mut self) {
        let tx = self.lan_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-lan".to_string())
            .spawn(move || {
                let result = fetch_query::<LanView>(QUERY_LAN, Value::Null);
                let _ = tx.send(LanMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Lan);
            self.lan_view = None;
            self.lan_error = Some("无法创建局域网查询线程".to_string());
        }
    }

    fn spawn_ipv6_query(&mut self) {
        let tx = self.ipv6_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-ipv6".to_string())
            .spawn(move || {
                let result = fetch_query::<SecurityView>(QUERY_IPV6_SECURITY, Value::Null);
                let _ = tx.send(Ipv6SecurityMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Lan);
            self.ipv6_view = None;
            self.ipv6_error = Some("无法创建 IPv6 安全查询线程".to_string());
        }
    }

    fn spawn_dns_security_query(&mut self) {
        let tx = self.dns_sec_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-dns-sec".to_string())
            .spawn(move || {
                let result = fetch_query::<SecurityView>(QUERY_DNS_SECURITY, Value::Null);
                let _ = tx.send(DnsSecurityMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Lan);
            self.dns_security_view = None;
            self.dns_security_error = Some("无法创建 DNS 安全查询线程".to_string());
        }
    }

    fn spawn_name_resolution_query(&mut self) {
        let tx = self.name_res_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-name-res".to_string())
            .spawn(move || {
                let result = fetch_query::<SecurityView>(QUERY_NAME_RESOLUTION, Value::Null);
                let _ = tx.send(NameResolutionMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Lan);
            self.name_res_view = None;
            self.name_res_error = Some("无法创建名称解析查询线程".to_string());
        }
    }

    fn spawn_ids_query(&mut self) {
        let tx = self.ids_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-ids".to_string())
            .spawn(move || {
                let result = fetch_query::<IdsView>(QUERY_IDS_ALERTS, Value::Null);
                let _ = tx.send(IdsMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Ids);
            self.ids_error = Some("无法创建 IDS 查询线程".to_string());
        }
    }

    fn spawn_network_query(&mut self) {
        let tx = self.network_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-network".to_string())
            .spawn(move || {
                let result =
                    fetch_query::<NetworkDetectionView>(QUERY_NETWORK_DETECTION, Value::Null);
                let _ = tx.send(NetworkMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::NetworkDetection);
            self.network_error = Some("无法创建网络检测查询线程".to_string());
        }
    }

    fn spawn_incidents_query(&mut self) {
        let tx = self.incidents_tx.clone();
        let params = incidents_query_params(
            &self.incidents_status_filter,
            &self.incidents_story_filter,
            self.incidents_min_confidence_input,
        );
        let spawned = std::thread::Builder::new()
            .name("ui-incidents".to_string())
            .spawn(move || {
                let result = fetch_query::<IncidentsView>(QUERY_INCIDENTS, params);
                let _ = tx.send(IncidentsMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Incidents);
            self.incidents_error = Some("无法创建事件链查询线程".to_string());
        }
    }

    fn spawn_incident_detail_query(&mut self, incident_id: i64) {
        let tx = self.incident_detail_tx.clone();
        let params = serde_json::to_value(IncidentQueryRequest { incident_id })
            .unwrap_or_else(|_| json!({ "incidentId": incident_id }));
        let spawned = std::thread::Builder::new()
            .name("ui-incident-detail".to_string())
            .spawn(move || {
                let result = fetch_query::<IncidentDetailView>(QUERY_INCIDENT, params);
                let _ = tx.send(IncidentDetailMsg {
                    result,
                    verdict_label: None,
                });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.incident_detail_error = Some("无法创建事件链详情查询线程".to_string());
        }
    }

    fn spawn_incident_verdict(&mut self, incident_id: i64) {
        let tx = self.incident_detail_tx.clone();
        let label = format!(
            "{} {incident_id}",
            self.lang.pick("提交事件链裁决", "Submit incident verdict")
        );
        let reason = self.incident_verdict_reason_input.trim().to_string();
        let request = IncidentCommandRequest {
            incident_id,
            incident_verdict: Some(self.incident_verdict_input.clone()),
            incident_verdict_reason: if reason.is_empty() {
                None
            } else {
                Some(reason)
            },
            incident_settings: None,
        };
        let params =
            serde_json::to_value(request).unwrap_or_else(|_| json!({ "incidentId": incident_id }));
        let spawned = std::thread::Builder::new()
            .name("ui-incident-verdict".to_string())
            .spawn(move || {
                let result = elevation::send_command(INCIDENT_VERDICT, params).and_then(|resp| {
                    if resp.ok {
                        serde_json::from_value::<IncidentDetailView>(resp.data)
                            .map_err(|err| err.to_string())
                    } else {
                        Err(resp
                            .message
                            .or(resp.error_code)
                            .unwrap_or_else(|| "未知错误".to_string()))
                    }
                });
                let _ = tx.send(IncidentDetailMsg {
                    result,
                    verdict_label: Some(label),
                });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.push_toast(false, "无法创建裁决提交线程".to_string());
        }
    }

    fn spawn_profiles_query(&mut self) {
        let tx = self.profiles_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-profiles".to_string())
            .spawn(move || {
                let result =
                    fetch_query::<NetworkPermissionsView>(QUERY_NETWORK_PERMISSIONS, Value::Null);
                let _ = tx.send(ProfilesMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Profiles);
            self.profiles_error = Some("无法创建联网权限查询线程".to_string());
        }
    }

    fn spawn_dns_monitor_query(&mut self) {
        let tx = self.dns_monitor_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-dns-monitor".to_string())
            .spawn(move || {
                let result = fetch_query::<DnsMonitorView>(QUERY_DNS_MONITOR, Value::Null);
                let _ = tx.send(DnsMonitorMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::DnsMonitor);
            self.dns_monitor_error = Some("无法创建 DNS 监控查询线程".to_string());
        }
    }

    fn spawn_first_request_query(&mut self) {
        let tx = self.first_request_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-first-request".to_string())
            .spawn(move || {
                let result =
                    fetch_query::<FirstRequestPromptView>(QUERY_FIRST_REQUEST_PROMPTS, Value::Null);
                let _ = tx.send(FirstRequestMsg { result });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.scheduler
                .mark_finished(RefreshTask::FirstRequestPrompt);
            self.first_request_error = Some("无法创建首次联网请求查询线程".to_string());
        }
    }

    fn spawn_first_request_op(
        &mut self,
        command: &'static str,
        params: Value,
        label: String,
        decided_prompt_id: Option<String>,
    ) {
        if self.first_request_busy {
            return;
        }
        self.first_request_busy = true;
        let tx = self.first_request_op_tx.clone();
        let thread_label = label.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-first-request-op".to_string())
            .spawn(move || {
                let result = elevation::send_command(command, params).and_then(|resp| {
                    if resp.ok {
                        serde_json::from_value::<FirstRequestPromptView>(resp.data)
                            .map_err(|err| err.to_string())
                    } else {
                        Err(resp
                            .message
                            .or(resp.error_code)
                            .unwrap_or_else(|| "未知错误".to_string()))
                    }
                });
                let _ = tx.send(FirstRequestOpMsg {
                    result,
                    label: thread_label,
                    decided_prompt_id,
                });
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.first_request_busy = false;
            self.push_toast(false, format!("{label}: 无法创建操作线程"));
        }
    }

    fn spawn_first_request_decision(
        &mut self,
        prompt: &FirstRequestPromptDto,
        action: &'static str,
    ) {
        let (action_label_zh, action_label_en) = first_request_action_label(action);
        let name = if prompt.process_name.trim().is_empty() {
            prompt.process_path.as_str()
        } else {
            prompt.process_name.as_str()
        };
        let label = format!(
            "{} {name} ({action_label_zh}/{action_label_en})",
            self.lang.pick("首次联网请求", "First network request")
        );
        let params = first_request_decision_params(prompt, action);
        self.spawn_first_request_op(
            DECIDE_FIRST_REQUEST_PROMPT,
            params,
            label,
            Some(prompt.id.clone()),
        );
    }

    fn apply_first_request_view(&mut self, view: FirstRequestPromptView) {
        let pending_ids: HashSet<String> = view.pending.iter().map(|p| p.id.clone()).collect();
        self.first_request_dismissed
            .retain(|id| pending_ids.contains(id));
        self.first_request_view = Some(view);
    }

    fn sync_ids_inputs(&mut self, settings: &IdsSettingsDto) {
        self.ids_enabled_input = settings.enabled;
        self.ids_sensitivity_input = if settings.sensitivity == "conservative" {
            "conservative".to_string()
        } else {
            "standard".to_string()
        };
        self.ids_retention_input = IDS_RETENTION_DAYS
            .iter()
            .copied()
            .find(|days| *days == settings.retention_days)
            .unwrap_or(30);
        self.ids_beaconing_input = settings.beaconing_rule;
        self.ids_scan_input = settings.scan_rule;
        self.ids_lateral_input = settings.lateral_rule;
        self.ids_dns_input = settings.dns_rule;
        self.ids_ioc_input = settings.ioc_rule;
        self.ids_ioc_min_confidence_input =
            if IDS_IOC_MIN_CONFIDENCE.contains(&settings.ioc_min_confidence) {
                settings.ioc_min_confidence
            } else {
                75
            };
    }

    fn sync_network_inputs(&mut self, settings: &NetworkDetectionSettingsDto) {
        self.network_enabled_input = settings.enabled;
        self.network_profile_input = if NETWORK_PROFILES.contains(&settings.rule_profile.as_str()) {
            settings.rule_profile.clone()
        } else {
            "curated".to_string()
        };
        self.network_notify_input = settings.notify;
        self.network_retention_input = NETWORK_RETENTION_DAYS
            .iter()
            .copied()
            .find(|days| *days == settings.retention_days)
            .unwrap_or(30);
        for (index, category) in NETWORK_RULE_CATEGORIES.iter().enumerate() {
            self.network_categories_input[index] = settings
                .enabled_rule_categories
                .iter()
                .any(|enabled| enabled.eq_ignore_ascii_case(category));
        }
        self.network_device_input = settings.capture_device_id.clone();
    }

    fn sync_incident_inputs(&mut self, settings: &IncidentSettingsDto) {
        self.incidents_script_input = settings.script_delivery_enabled;
        self.incidents_lolbin_input = settings.lolbin_c2_enabled;
        self.incidents_evasion_input = settings.block_evasion_enabled;
    }

    fn update_tray_tooltip(&self) {
        if let Some(tray) = &self.tray {
            tray.set_tooltip(lang_tray_tooltip(
                self.lang,
                false,
                self.incident_banner.is_some(),
            ));
        }
    }

    fn maybe_update_system_theme(&mut self, ctx: &egui::Context, now_ms: u64) {
        if self.theme_mode != ThemeMode::Auto {
            return;
        }
        if now_ms.saturating_sub(self.last_theme_check_ms) < 3000 {
            return;
        }
        self.last_theme_check_ms = now_ms;
        let system_dark = theme::system_prefers_dark();
        if system_dark != self.last_system_dark {
            self.last_system_dark = system_dark;
            theme::apply_resolved(ctx, theme::resolve_dark(self.theme_mode, system_dark));
        }
    }

    fn spawn_op<F>(&mut self, work: F)
    where
        F: FnOnce() -> OpMsg + Send + 'static,
    {
        if self.op_in_flight {
            self.push_toast(
                false,
                self.lang
                    .pick("请等待当前操作完成", "Another operation is still running")
                    .to_string(),
            );
            return;
        }
        self.op_in_flight = true;
        let tx = self.op_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-op".to_string())
            .spawn(move || {
                let msg = work();
                let _ = tx.send(msg);
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.op_in_flight = false;
            self.push_toast(
                false,
                self.lang
                    .pick("无法创建操作线程", "Failed to spawn operation thread")
                    .to_string(),
            );
        }
    }

    fn schedule_auto_save(&mut self, action: PendingAction) {
        self.auto_save_pending = Some(action);
    }

    fn flush_auto_save(&mut self) {
        if self.op_in_flight {
            return;
        }
        if let Some(action) = self.auto_save_pending.take() {
            self.flush_actions(vec![action]);
        }
    }

    fn flush_actions(&mut self, mut actions: Vec<PendingAction>) {
        if actions.is_empty() {
            return;
        }
        let action = actions.remove(0);
        self.spawn_op(move || {
            let message = match elevation::send_command(action.command, action.params) {
                Ok(resp) if resp.ok => format!("{}: OK", action.label),
                Ok(resp) => {
                    let detail = resp
                        .message
                        .or(resp.error_code)
                        .unwrap_or_else(|| "未知错误".to_string());
                    format!("{}: {detail}", action.label)
                }
                Err(err) => format!("{}: {err}", action.label),
            };
            let success = message.ends_with(": OK");
            OpMsg { success, message }
        });
    }

    fn spawn_cleanup_test_data(&mut self) {
        let lang = self.lang;
        let label = lang
            .pick("删除软件产生的数据", "Delete generated data")
            .to_string();
        let local_dir = self.paths.local_data_dir().to_path_buf();
        self.settings_confirm_cleanup = false;
        self.spawn_op(move || {
            let mut notes = Vec::new();
            let mut success = true;

            match elevation::send_command(CLEANUP_TEST_DATA, Value::Null) {
                Ok(resp) if resp.ok => {
                    if let Some(values) = resp.data.get("notes").and_then(Value::as_array) {
                        notes.extend(
                            values
                                .iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string),
                        );
                    }
                }
                Ok(resp) => {
                    success = false;
                    let detail = resp
                        .message
                        .or(resp.error_code)
                        .unwrap_or_else(|| "服务清理失败".to_string());
                    notes.push(detail);
                }
                Err(err) => {
                    success = false;
                    notes.push(format!("服务清理请求失败: {err}"));
                }
            }

            let mut local_deleted = 0usize;
            let mut local_failed = 0usize;
            match std::fs::read_dir(&local_dir) {
                Ok(entries) => {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_lowercase();
                        if should_preserve_local_data_file(&name) {
                            continue;
                        }
                        let path = entry.path();
                        let result = if path.is_dir() {
                            std::fs::remove_dir_all(&path)
                        } else {
                            std::fs::remove_file(&path)
                        };
                        match result {
                            Ok(()) => local_deleted += 1,
                            Err(err) => {
                                local_failed += 1;
                                notes.push(format!("删除 {} 失败: {err}", path.display()));
                            }
                        }
                    }
                    notes.push(format!(
                        "本地数据:删除{local_deleted}项，失败{local_failed}项，保留设置文件"
                    ));
                    success &= local_failed == 0;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    notes.push(format!("本地数据目录不存在: {}", local_dir.display()));
                }
                Err(err) => {
                    success = false;
                    notes.push(format!(
                        "读取本地数据目录失败: {} ({err})",
                        local_dir.display()
                    ));
                }
            }

            OpMsg {
                success,
                message: format!("{label}: {}", notes.join("；")),
            }
        });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        crate::design::bar_frame(ui, true, |ui| {
            ui.horizontal(|ui| {
                ui.set_min_height(32.0);
                ui.spacing_mut().item_spacing.x = 12.0;
                match &self.service {
                    ServiceState::Online(payload) => {
                        crate::design::chip(ui, self.t(Text::StatusOnline), crate::design::Tone::Ok);
                        ui.separator();
                        ui.label(crate::design::muted(status_uptime_text(
                            payload.uptime_ms,
                            lang,
                        )));
                        ui.separator();
                        ui.label(crate::design::muted(status_rule_counts_text(
                            payload.allow_rule_count,
                            lang,
                        )));
                        if payload.strict_mode_active {
                            ui.separator();
                            let text = if payload.strict_mode_lockdown_active {
                                format!(
                                    "{}({})",
                                    lang.pick("严格模式·锁网", "Strict·Lockdown"),
                                    format_seconds(payload.strict_mode_lockdown_remaining_seconds)
                                )
                            } else {
                                lang.pick("严格模式", "Strict mode").to_string()
                            };
                            crate::design::chip(ui, &text, crate::design::Tone::Warn);
                        }
                        let total = payload.modules.len();
                        let running = payload
                            .modules
                            .iter()
                            .filter(|m| m.state == ModuleState::Running)
                            .count();
                        let failed = payload
                            .modules
                            .iter()
                            .filter(|m| m.state == ModuleState::Failed)
                            .count();
                        let summary = status_modules_text(running, total, failed, lang);
                        let hover = payload
                            .modules
                            .iter()
                            .map(|m| {
                                format!(
                                    "{}: {} - {}",
                                    m.name,
                                    module_state_text(m.state, lang),
                                    m.detail
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n");
                        ui.separator();
                        ui.label(crate::design::muted(summary)).on_hover_text(hover);
                    }
                    ServiceState::Offline(err) => {
                        crate::design::chip(ui, self.t(Text::StatusOffline), crate::design::Tone::Bad)
                            .on_hover_text(err.clone());
                    }
                    ServiceState::Connecting => {
                        crate::design::chip(ui, self.t(Text::StatusConnecting), crate::design::Tone::Warn);
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let refresh_label = self.t(Text::Refresh);
                    let auto_label = self.t(Text::AutoRefresh);
                    if crate::design::button(ui, refresh_label).clicked() {
                        let now = self.now_ms();
                        self.request_manual_refresh(now);
                    }
                    let mut auto = self.scheduler.auto_refresh();
                    if ui.checkbox(&mut auto, auto_label).changed() {
                        self.scheduler.set_auto_refresh(auto);
                    }
                });
            });
        });
    }

    fn push_toast(&mut self, success: bool, message: String) {
        if message.trim().is_empty() {
            return;
        }
        if self.toasts.len() >= TOAST_MAX_COUNT {
            self.toasts.remove(0);
        }
        let created_ms = self.now_ms();
        self.toasts.push(Toast {
            success,
            message,
            created_ms,
        });
    }

    fn toast_overlay(&mut self, ui: &mut egui::Ui) {
        let now_ms = self.now_ms();
        self.toasts
            .retain(|toast| !toast_expired(toast.created_ms, now_ms));
        if self.toasts.is_empty() {
            self.toast_stack_rect = egui::Rect::NOTHING;
            return;
        }
        let ctx = ui.ctx().clone();
        let p = crate::design::pal(ui);
        let hover_pos = ctx.pointer_hover_pos();
        let expanded = self.toasts.len() > 1
            && hover_pos.is_some_and(|pos| self.toast_stack_rect.expand(4.0).contains(pos));
        let mut toasts = std::mem::take(&mut self.toasts);
        let mut dismiss: Option<usize> = None;
        let response = egui::Area::new(egui::Id::unique("wag_toast_overlay"))
            .order(egui::Order::Foreground)
            .anchor(
                egui::Align2::RIGHT_BOTTOM,
                egui::Vec2::new(-16.0, -TOAST_BOTTOM_OFFSET),
            )
            .interactable(true)
            .show(&ctx, |ui| {
                ui.set_width(TOAST_WIDTH);
                ui.spacing_mut().item_spacing = egui::Vec2::new(0.0, if expanded { 8.0 } else { 0.0 });
                let count = toasts.len();
                for (index, toast) in toasts.iter().enumerate() {
                    let is_newest = index + 1 == count;
                    if !expanded && !is_newest {
                        let depth = count - 1 - index;
                        let inset = (depth as f32 * 6.0).min(30.0);
                        let (rect, _) = ui.allocate_exact_size(
                            egui::Vec2::new(ui.available_width(), 6.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().rect_filled(
                            rect.shrink2(egui::Vec2::new(inset, 0.0)),
                            egui::CornerRadius::same(6),
                            p.panel,
                        );
                        ui.painter().rect_stroke(
                            rect.shrink2(egui::Vec2::new(inset, 0.0)),
                            egui::CornerRadius::same(6),
                            egui::Stroke::new(1.0, p.border),
                            egui::StrokeKind::Inside,
                        );
                        continue;
                    }
                    if toast_card(ui, toast, &p) {
                        dismiss = Some(index);
                    }
                }
            });
        if let Some(index) = dismiss {
            if index < toasts.len() {
                toasts.remove(index);
            }
        }
        self.toasts = toasts;
        self.toast_stack_rect = response.response.rect;
    }

    fn nav_menu(&mut self, ui: &mut egui::Ui) {
        let items = nav_menu_items(self.lang);
        crate::design::bar_frame(ui, false, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                egui::ScrollArea::horizontal()
                    .id_salt("wag_nav_menu_scroll")
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 2.0;
                            for (title, page) in items {
                                if crate::design::nav_tab(ui, title, self.page == page).clicked()
                                {
                                    self.switch_page(page);
                                }
                            }
                        });
                    });
            });
        });
    }

    fn switch_page(&mut self, page: UiPage) {
        if self.page == page {
            return;
        }
        self.page = page;
        self.nt_confirm_clear = None;
        self.ids_confirm_clear = false;
        self.network_confirm_clear = false;
        self.settings_confirm_cleanup = false;
        self.request_manual_refresh(self.now_ms());
    }

    fn central_panel(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .id_salt(("wag_page_scroll", self.page))
            .auto_shrink([false, false])
            .show(ui, |ui| match self.page {
                UiPage::Connections => self.connections_page(ui),
                UiPage::Logs => self.logs_page(ui),
                UiPage::Dns => self.dns_page(ui),
                UiPage::Traffic => self.traffic_page(ui),
                UiPage::Health => self.health_page(ui),
                UiPage::Profiles => self.profiles_page(ui),
                UiPage::Protection => self.protection_page(ui),
                UiPage::Settings => self.settings_page(ui),
                UiPage::Ids => self.ids_page(ui),
                UiPage::NetworkDetection => self.network_detection_page(ui),
                UiPage::Incidents => self.incidents_page(ui),
            });
    }

    fn connections_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let signatures = self.signature_cache.clone();
        let companies = self.company_cache.clone();
        let ip_ownership_enabled = self.ip_ownership_enabled;
        let ip_ownership = &self.ip_ownership;
        let view_width = ui.available_width();
        let cell_margin_x = ui.visuals().table.cell_margin.sum().x;

        let scan_text = self
            .last_scan_duration_ms
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "-".to_string());
        design::stats_strip(
            ui,
            &[
                design::stat(
                    lang.pick("连接数", "Connections"),
                    self.connections.len().to_string(),
                ),
                design::stat(lang.text(Text::LastScan), scan_text),
            ],
        );

        fn sign_tone(text: &str, lang: Lang) -> design::Tone {
            if text == lang.pick("已签名", "Signed") {
                design::Tone::Ok
            } else if text == lang.pick("未签名", "Unsigned") {
                design::Tone::Warn
            } else if text == lang.pick("签名无效", "Invalid") {
                design::Tone::Bad
            } else {
                design::Tone::Mute
            }
        }
        fn state_tone(state: TcpState) -> design::Tone {
            match state {
                TcpState::Established => design::Tone::Ok,
                TcpState::CloseWait | TcpState::Closing => design::Tone::Warn,
                _ => design::Tone::Mute,
            }
        }

        let mut pending_raw_sort: Option<(SortColumn, bool)> = None;
        let mut pending_summary_sort: Option<(SummarySortColumn, bool)> = None;

        design::panel(ui, |ui| {
        design::panel_toolbar(ui, |ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.connection_search)
                    .hint_text(lang.text(Text::SearchHint))
                    .desired_width(280.0),
            );
            ui.checkbox(
                &mut self.hide_loopback,
                lang.pick("隐藏回环", "Hide loopback"),
            );
            ui.checkbox(
                &mut self.hide_listening,
                lang.pick("隐藏监听", "Hide listening"),
            );
            ui.checkbox(
                &mut self.hide_closed,
                lang.pick("隐藏已结束", "Hide closed"),
            );
            ui.checkbox(
                &mut self.summary_by_program,
                lang.pick("按程序汇总", "Group by program"),
            );
            let mut columns = self.connection_columns;
            connection_columns_menu(ui, lang, self.summary_by_program, &mut columns);
            self.connection_columns = columns;
            if self.rules_error.is_some() {
                ui.separator();
                ui.colored_label(
                    design::pal(ui).bad,
                    lang.pick("规则状态离线", "Rules offline"),
                );
            }
        });

        if let Some(err) = &self.connections_error {
            design::empty(ui, &format!("TCP 连接扫描失败: {err}"));
            return;
        }
        if self.connections.is_empty() {
            design::empty(ui, lang.text(Text::ConnectionsEmpty));
            return;
        }

        let filter = ConnectionFilter {
            search: self.connection_search.clone(),
            hide_loopback: self.hide_loopback,
            hide_listening: self.hide_listening,
            hide_closed: self.hide_closed,
            sort: self.sort_column,
            ascending: self.sort_ascending,
        };
        let mut filtered = filtered_connections(&self.connections, &filter);
        if self.sort_column == Some(SortColumn::Sign) {
            filtered.sort_by(|a, b| {
                let left = signature_cell_text(&signatures, &a.process.path, lang);
                let right = signature_cell_text(&signatures, &b.process.path, lang);
                let ord = left.cmp(right);
                if self.sort_ascending {
                    ord
                } else {
                    ord.reverse()
                }
            });
        }
        if filtered.is_empty() {
            design::empty(ui, lang.text(Text::ConnectionsNoMatch));
            return;
        }

        let raw_sort_column = self.sort_column;
        let raw_sort_ascending = self.sort_ascending;
        let summary_sort_column = self.summary_sort_column;
        let summary_sort_ascending = self.summary_sort_ascending;

        let summary_mode = self.summary_by_program;
        let active_columns = active_connection_columns(summary_mode, self.connection_columns);
        let column_widths = connection_column_widths(&active_columns, view_width, cell_margin_x);

        if summary_mode {
            let mut summaries = summarize_connections(&filtered);
            sort_summaries(
                &mut summaries,
                summary_sort_column,
                summary_sort_ascending,
                |summary| summary_sign_sort_key(summary, &signatures, lang),
            );
            egui::ScrollArea::horizontal()
                .id_salt("connections_summary_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let mut table = egui_extras::TableBuilder::new(ui)
                        .id_salt("connections_summary_table")
                        .striped(false)
                        .resizable(true)
                        .auto_shrink([false, false])
                        .sense(egui::Sense::click())
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                    for (_, width) in &column_widths {
                        table = table.column(
                            egui_extras::Column::initial(*width)
                                .at_least(*width)
                                .clip(true),
                        );
                    }
                    table
                        .header(28.0, |mut header| {
                            for (column, _) in &column_widths {
                                header.col(|ui| match column {
                                    ConnectionColumn::Process => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnProcess),
                                        lang,
                                        SummarySortColumn::Process,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Pid => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnPid),
                                        lang,
                                        SummarySortColumn::Pid,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Connections => sortable_header(
                                        ui,
                                        lang.text(Text::ConnectionsCount),
                                        lang,
                                        SummarySortColumn::Connections,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Remote => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnRemote),
                                        lang,
                                        SummarySortColumn::Remote,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::State => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnState),
                                        lang,
                                        SummarySortColumn::State,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Sign => sortable_header(
                                        ui,
                                        lang.pick("签名", "Sign"),
                                        lang,
                                        SummarySortColumn::Sign,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Path => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnPath),
                                        lang,
                                        SummarySortColumn::Path,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Local => {}
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(32.0, summaries.len(), |mut row| {
                                let summary = &summaries[row.index()];
                                for (column, _) in &column_widths {
                                    match column {
                                        ConnectionColumn::Process => row.col(|ui| {
                                            let response = ui.label(&summary.process_name);
                                            if let Some(company) =
                                                company_tooltip(&summary.path, &companies)
                                            {
                                                response.on_hover_text(company);
                                            }
                                        }),
                                        ConnectionColumn::Pid => row.col(|ui| {
                                            ui.label(design::mono(summary.pid_text()));
                                        }),
                                        ConnectionColumn::Connections => row.col(|ui| {
                                            ui.label(design::mono(
                                                summary.connection_count.to_string(),
                                            ));
                                        }),
                                        ConnectionColumn::Remote => row.col(|ui| {
                                            let text = summary.remote_endpoints.join(", ");
                                            ui.label(design::mono(if text.is_empty() {
                                                "—"
                                            } else {
                                                text.as_str()
                                            }));
                                        }),
                                        ConnectionColumn::State => row.col(|ui| {
                                            let tone = if summary.established_count > 0 {
                                                design::Tone::Ok
                                            } else {
                                                design::Tone::Mute
                                            };
                                            design::chip(ui, &summary.state_text(), tone);
                                        }),
                                        ConnectionColumn::Sign => row.col(|ui| {
                                            let text = signature_cell_text(
                                                &signatures,
                                                &summary.path,
                                                lang,
                                            );
                                            design::chip(ui, text, sign_tone(text, lang));
                                        }),
                                        ConnectionColumn::Path => row.col(|ui| {
                                            let path = if summary.path.is_empty() {
                                                "—"
                                            } else {
                                                summary.path.as_str()
                                            };
                                            ui.label(design::mono(path)).on_hover_text(path);
                                        }),
                                        ConnectionColumn::Local => row.col(|_ui| {}),
                                    };
                                }
                                let response = row.response();
                                connection_row_context_menu(
                                    &response,
                                    &summary.path,
                                    summary_context_target_ip(summary).as_deref(),
                                    lang,
                                    &mut pending,
                                );
                            });
                        });
                });
        } else {
            egui::ScrollArea::horizontal()
                .id_salt("connections_raw_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let mut table = egui_extras::TableBuilder::new(ui)
                        .id_salt("connections_raw_table")
                        .striped(false)
                        .resizable(true)
                        .auto_shrink([false, false])
                        .sense(egui::Sense::click())
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                    for (_, width) in &column_widths {
                        table = table.column(
                            egui_extras::Column::initial(*width)
                                .at_least(*width)
                                .clip(true),
                        );
                    }
                    table
                        .header(28.0, |mut header| {
                            for (column, _) in &column_widths {
                                header.col(|ui| match column {
                                    ConnectionColumn::Process => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnProcess),
                                        lang,
                                        SortColumn::Process,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Pid => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnPid),
                                        lang,
                                        SortColumn::Pid,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Local => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnLocal),
                                        lang,
                                        SortColumn::Local,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Remote => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnRemote),
                                        lang,
                                        SortColumn::Remote,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::State => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnState),
                                        lang,
                                        SortColumn::State,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Sign => sortable_header(
                                        ui,
                                        lang.pick("签名", "Sign"),
                                        lang,
                                        SortColumn::Sign,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Path => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnPath),
                                        lang,
                                        SortColumn::Path,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Connections => {}
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(32.0, filtered.len(), |mut row| {
                                let conn = filtered[row.index()];
                                for (column, _) in &column_widths {
                                    match column {
                                        ConnectionColumn::Process => row.col(|ui| {
                                            let process_name =
                                                if conn.process.process_name.is_empty() {
                                                    lang.text(Text::UnknownProcess)
                                                } else {
                                                    conn.process.process_name.as_str()
                                                };
                                            let response = ui.label(process_name);
                                            if let Some(company) =
                                                company_tooltip(&conn.process.path, &companies)
                                            {
                                                response.on_hover_text(company);
                                            }
                                        }),
                                        ConnectionColumn::Pid => row.col(|ui| {
                                            ui.label(design::mono(conn.pid.to_string()));
                                        }),
                                        ConnectionColumn::Local => row.col(|ui| {
                                            ui.label(design::mono(conn.local.to_string()));
                                        }),
                                        ConnectionColumn::Remote => row.col(|ui| {
                                            let remote = conn.remote.to_string();
                                            let response = ui.label(design::mono(remote));
                                            if let Some(tip) = ownership_tooltip(
                                                lang,
                                                ip_ownership_enabled,
                                                ip_ownership,
                                                &conn.remote.ip().to_string(),
                                            ) {
                                                response.on_hover_text(tip);
                                            }
                                        }),
                                        ConnectionColumn::State => row.col(|ui| {
                                            design::chip(
                                                ui,
                                                tcp_state_label(conn.state, lang),
                                                state_tone(conn.state),
                                            );
                                        }),
                                        ConnectionColumn::Sign => row.col(|ui| {
                                            let text = signature_cell_text(
                                                &signatures,
                                                &conn.process.path,
                                                lang,
                                            );
                                            design::chip(ui, text, sign_tone(text, lang));
                                        }),
                                        ConnectionColumn::Path => row.col(|ui| {
                                            let path = if conn.process.path.is_empty() {
                                                "-"
                                            } else {
                                                conn.process.path.as_str()
                                            };
                                            ui.label(design::mono(path)).on_hover_text(path);
                                        }),
                                        ConnectionColumn::Connections => row.col(|_ui| {}),
                                    };
                                }
                                let response = row.response();
                                connection_row_context_menu(
                                    &response,
                                    &conn.process.path,
                                    blockable_target_ip(conn.remote.ip()).as_deref(),
                                    lang,
                                    &mut pending,
                                );
                            });
                        });
                });
        }
        });
        if let Some((column, ascending)) = pending_summary_sort {
            self.summary_sort_column = Some(column);
            self.summary_sort_ascending = ascending;
            ui.ctx().request_repaint();
        }
        if let Some((column, ascending)) = pending_raw_sort {
            self.sort_column = Some(column);
            self.sort_ascending = ascending;
            ui.ctx().request_repaint();
        }
        self.flush_actions(pending);
    }

    fn health_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        match &self.service {
            ServiceState::Online(payload) => {
                let running = payload.process_monitor_running;
                let table_entries = payload.process_table_entries;
                let events_seen = payload.process_events_seen;
                let events_lost = payload.process_events_lost;
                let lolbin_matches = payload.process_lolbin_matches;
                let bypass_count = payload.dns_bypass_count;
                let bypass_last_remote = payload.dns_bypass_last_remote.clone();
                let bypass_last_unix_ms = payload.dns_bypass_last_unix_ms;
                let ttl_domains = payload.dns_ttl_domains;
                let ttl_short = payload.dns_ttl_short_domains;
                let ttl_suspicious = payload.dns_ttl_suspicious_domains;
                let dns_enabled = payload.dns_monitor_enabled;
                let dns_collecting = payload.dns_monitor_collecting;
                let mut modules = payload.modules.clone();
                let ids_alerts_new = payload.ids_alerts_new;
                let network_alerts_new = payload.network_alerts_new;
                let incidents_active = payload.incidents_active;
                let uptime_ms = payload.uptime_ms;
                let bypass_target = bypass_last_remote
                    .as_deref()
                    .filter(|v| !v.trim().is_empty())
                    .map(|remote| {
                        format!(
                            "{}{}",
                            remote,
                            bypass_last_unix_ms
                                .map(|ts| format!("  {}", format_local_time(ts)))
                                .unwrap_or_default()
                        )
                    });
                // 等高面板：按最大行数对齐（kv 行高 36px）。
                let body_height = (5 + usize::from(bypass_target.is_some())) as f32 * 36.0;

                let render_process = |ui: &mut egui::Ui| {
                    design::panel(ui, |ui| {
                        design::panel_head(
                            ui,
                            lang.pick("进程监控", "Process monitoring"),
                            |_| {},
                        );
                        ui.vertical(|ui| {
                            ui.set_min_height(body_height);
                            design::kv_row(ui, lang.pick("运行状态", "Running"), |ui| {
                                if running {
                                    design::chip(
                                        ui,
                                        lang.pick("运行中", "Running"),
                                        design::Tone::Ok,
                                    );
                                } else {
                                    design::chip(
                                        ui,
                                        lang.pick("已停止", "Stopped"),
                                        design::Tone::Warn,
                                    );
                                }
                            });
                            design::kv_row(ui, lang.pick("进程表条目", "Table entries"), |ui| {
                                ui.label(design::mono(table_entries.to_string()));
                            });
                            design::kv_row(ui, lang.pick("事件数", "Events seen"), |ui| {
                                ui.label(design::mono(events_seen.to_string()));
                            });
                            design::kv_row(ui, lang.pick("丢失数", "Events lost"), |ui| {
                                ui.label(design::mono(events_lost.to_string()));
                            });
                            design::kv_row(ui, lang.pick("LOLBin 命中", "LOLBin matches"), |ui| {
                                ui.label(design::mono(lolbin_matches.to_string()));
                            });
                        });
                    });
                };
                let render_dns = |ui: &mut egui::Ui| {
                    design::panel(ui, |ui| {
                        design::panel_head(
                            ui,
                            lang.pick("DNS 绕过与 TTL", "DNS bypass & TTL"),
                            |_| {},
                        );
                        ui.vertical(|ui| {
                            ui.set_min_height(body_height);
                            design::kv_row(ui, lang.pick("独立监控", "Monitor"), |ui| {
                                if dns_enabled {
                                    design::chip(
                                        ui,
                                        lang.pick("已启用", "Enabled"),
                                        design::Tone::Ok,
                                    );
                                } else {
                                    design::chip(
                                        ui,
                                        lang.pick("未启用", "Disabled"),
                                        design::Tone::Warn,
                                    );
                                }
                            });
                            design::kv_row(ui, lang.pick("采集", "Collecting"), |ui| {
                                ui.label(if dns_collecting {
                                    lang.pick("是", "yes")
                                } else {
                                    lang.pick("否", "no")
                                });
                            });
                            design::kv_row(ui, lang.pick("绕过次数", "Bypass count"), |ui| {
                                ui.label(design::mono(bypass_count.to_string()));
                            });
                            design::kv_row(ui, lang.pick("TTL 域名", "TTL domains"), |ui| {
                                ui.label(design::mono(ttl_domains.to_string()));
                            });
                            design::kv_row(ui, lang.pick("短/可疑 TTL", "Short/suspicious"), |ui| {
                                ui.label(design::mono(format!("{ttl_short}/{ttl_suspicious}")));
                            });
                            if let Some(target) = &bypass_target {
                                design::kv_row(
                                    ui,
                                    lang.pick("最近绕过目标", "Last bypass target"),
                                    |ui| {
                                        ui.add(
                                            egui::Label::new(design::mono(target.clone()))
                                                .truncate(),
                                        )
                                        .on_hover_text(target);
                                    },
                                );
                            }
                        });
                    });
                };
                let render_detection = |ui: &mut egui::Ui| {
                    design::panel(ui, |ui| {
                        design::panel_head(
                            ui,
                            lang.pick("检测摘要", "Detection summary"),
                            |_| {},
                        );
                        ui.vertical(|ui| {
                            ui.set_min_height(body_height);
                            design::kv_row(ui, lang.pick("IDS 新告警", "IDS new alerts"), |ui| {
                                ui.label(design::mono(ids_alerts_new.to_string()));
                            });
                            design::kv_row(ui, lang.pick("网络告警", "Network alerts"), |ui| {
                                ui.label(design::mono(network_alerts_new.to_string()));
                            });
                            design::kv_row(ui, lang.pick("活动事件链", "Active incidents"), |ui| {
                                ui.label(design::mono(incidents_active.to_string()));
                            });
                            design::kv_row(ui, lang.pick("运行时间", "Uptime"), |ui| {
                                ui.label(design::mono(format_uptime(uptime_ms)));
                            });
                            design::kv_row(ui, "", |_| {});
                        });
                    });
                };
                if ui.available_width() >= 720.0 {
                    design::split_columns(ui, 3, 12.0, |columns| {
                        render_process(&mut columns[0]);
                        render_dns(&mut columns[1]);
                        render_detection(&mut columns[2]);
                    });
                } else {
                    render_process(ui);
                    ui.add_space(12.0);
                    render_dns(ui);
                    ui.add_space(12.0);
                    render_detection(ui);
                }
                ui.add_space(12.0);
                let running_count = modules
                    .iter()
                    .filter(|module| module.state == ModuleState::Running)
                    .count();
                let total_count = modules.len();
                design::panel(ui, |ui| {
                    let p = design::pal(ui);
                    let view_width = ui.available_width();
                    let labels = [
                        lang.pick("模块", "Module"),
                        lang.pick("中文名称", "Chinese name"),
                        lang.pick("状态", "State"),
                        lang.pick("重启", "Restarts"),
                        lang.pick("详情", "Detail"),
                    ];
                    let widths = [150.0, 150.0, 90.0, 70.0, 320.0];
                    let mut plan_slot: Option<TablePlan> = None;
                    design::panel_head(ui, lang.pick("模块健康", "Module health"), |ui| {
                        if !modules.is_empty() {
                            plan_slot = Some(head_table_plan(
                                ui,
                                lang,
                                "health_modules_table",
                                &labels,
                                &widths,
                                view_width,
                            ));
                        }
                        ui.label(
                            design::muted(format!(
                                "{}/{} {}",
                                running_count,
                                total_count,
                                lang.pick("运行中", "running")
                            ))
                            .color(p.text3),
                        );
                    });
                    if modules.is_empty() {
                        design::empty(ui, lang.pick("暂无模块状态。", "No module status yet."));
                    } else if let Some(plan) = plan_slot {
                        let table_height = (ui.available_height() - 60.0).max(40.0);
                        render_plan_table_with(
                            ui,
                            lang,
                            plan,
                            &mut modules,
                            |module, column| match column {
                                0 => module.name.clone(),
                                1 => module_chinese_name(&module.name).to_string(),
                                2 => module_state_text(module.state, lang).to_string(),
                                3 => module.restarts.to_string(),
                                _ => module_detail_text(&module.detail),
                            },
                            |ui, module, column| match column {
                                0 => {
                                    ui.label(design::mono(module.name.clone()));
                                }
                                1 => {
                                    ui.label(module_chinese_name(&module.name));
                                }
                                2 => {
                                    let tone = match module.state {
                                        ModuleState::Running => design::Tone::Ok,
                                        ModuleState::Failed => design::Tone::Bad,
                                        _ => design::Tone::Mute,
                                    };
                                    design::chip(ui, module_state_text(module.state, lang), tone);
                                }
                                3 => {
                                    design::num_cell(ui, module.restarts.to_string());
                                }
                                _ => {
                                    let detail = module_detail_text(&module.detail);
                                    ui.label(&detail).on_hover_text(&detail);
                                }
                            },
                            |_, _| {},
                            Some(table_height),
                        );
                    }
                });
            }
            ServiceState::Offline(err) => {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    format!("{}: {err}", lang.pick("服务离线", "Service offline")),
                );
            }
            ServiceState::Connecting => {
                ui.label(lang.pick("正在连接服务…", "Connecting to service…"));
            }
        }
    }

    fn profiles_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();

        fn permission_matches(
            program: &NetworkPermissionDto,
            state_filter: &str,
            query: &str,
        ) -> bool {
            let state_matches = match state_filter {
                "blocked" => program.state == "pending" || program.state == "blocked",
                "allowed" => program.state == "allowed",
                _ => true,
            };
            let query_matches = query.is_empty()
                || program.name.to_ascii_lowercase().contains(query)
                || program.path.to_ascii_lowercase().contains(query)
                || program
                    .domains
                    .iter()
                    .any(|domain| domain.to_ascii_lowercase().contains(query))
                || program
                    .child_names
                    .iter()
                    .any(|child| child.to_ascii_lowercase().contains(query))
                || program
                    .lolbin_rule
                    .as_deref()
                    .is_some_and(|rule| rule.to_ascii_lowercase().contains(query));
            state_matches && query_matches
        }

        let view = self.profiles_view.clone();
        let query = self.profiles_search.trim().to_ascii_lowercase();
        let state_filter = self.profiles_state_filter.clone();
        let (blocked_count, pending_count, allowed_count) = view
            .as_ref()
            .map(|view| (view.blocked_count, view.pending_count, view.allowed_count))
            .unwrap_or((0, 0, 0));
        let showing = view
            .as_ref()
            .map(|view| {
                view.programs
                    .iter()
                    .filter(|program| permission_matches(program, &state_filter, &query))
                    .count()
            })
            .unwrap_or(0);
        design::stats_strip(
            ui,
            &[
                design::stat_tone(
                    lang.pick("已禁止", "Blocked"),
                    blocked_count.to_string(),
                    design::Tone::Bad,
                ),
                design::stat(lang.pick("待审批", "Pending"), pending_count.to_string()),
                design::stat_tone(
                    lang.pick("已允许", "Allowed"),
                    allowed_count.to_string(),
                    design::Tone::Ok,
                ),
                design::stat(lang.pick("当前显示", "Showing"), showing.to_string()),
            ],
        );

        // 防火墙开关面板（逻辑与 firewall_controls 一致）。
        let fw_view = self.first_request_view.clone();
        let busy = self.first_request_busy;
        let current_enabled = fw_view.as_ref().map(|view| view.enabled).unwrap_or(true);
        let current_allow_lan = fw_view.as_ref().map(|view| view.allow_lan).unwrap_or(false);
        let mut enabled = current_enabled;
        let mut allow_lan = current_allow_lan;
        let mut update: Option<(Value, String)> = None;
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("防火墙", "Firewall"), |_| {});
            design::form_grid_with_columns(ui, 2, |grid| {
                grid.item_tooltip(
                    lang.pick("启用防火墙（白名单模式）", "Enable firewall (whitelist mode)"),
                    lang.pick(
                        "关闭后动态拦截会话撤销，已有规则仍保留。",
                        "Turning off revokes dynamic block sessions; existing rules remain.",
                    ),
                    |ui| {
                        let check_label = if enabled {
                            lang.pick("已开启", "Enabled")
                        } else {
                            lang.pick("已关闭", "Disabled")
                        };
                        if ui
                            .add_enabled(!busy, egui::Checkbox::new(&mut enabled, check_label))
                            .changed()
                        {
                            update = Some((
                                json!({"enabled": enabled}),
                                lang.pick("切换防火墙开关", "Toggle firewall").to_string(),
                            ));
                        }
                    },
                );
                grid.item_tooltip(
                    lang.pick("允许局域网流量", "Allow LAN traffic"),
                    lang.pick(
                        "放行私网/链路本地/组播范围，不含回环地址。",
                        "Allows private/link-local/multicast ranges; loopback excluded.",
                    ),
                    |ui| {
                        let check_label = if allow_lan {
                            lang.pick("已开启", "Enabled")
                        } else {
                            lang.pick("已关闭", "Disabled")
                        };
                        if ui
                            .add_enabled(!busy, egui::Checkbox::new(&mut allow_lan, check_label))
                            .changed()
                        {
                            update = Some((
                                json!({"allowLan": allow_lan}),
                                lang.pick("更新局域网流量设置", "Update LAN traffic policy")
                                    .to_string(),
                            ));
                        }
                    },
                );
            });
            if let Some(view) = &fw_view {
                if let Some(err) = view
                    .last_error
                    .as_deref()
                    .map(str::trim)
                    .filter(|err| !err.is_empty())
                {
                    egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(14, 8))
                        .show(ui, |ui| {
                            ui.colored_label(
                                design::pal(ui).bad,
                                format!("{}: {err}", lang.pick("最近错误", "Last error")),
                            );
                        });
                }
            } else {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 8))
                    .show(ui, |ui| {
                        ui.label(design::muted(lang.pick(
                            "正在查询防火墙状态…",
                            "Loading firewall status…",
                        )));
                    });
            }
        });
        if let Some((params, label)) = update {
            if let Some(view) = self.first_request_view.as_mut() {
                if let Some(enabled) = params.get("enabled").and_then(Value::as_bool) {
                    view.enabled = enabled;
                    if !enabled {
                        view.active = false;
                    }
                }
                if let Some(allow_lan) = params.get("allowLan").and_then(Value::as_bool) {
                    view.allow_lan = allow_lan;
                }
            }
            self.spawn_first_request_op(CONFIGURE_FIRST_REQUEST_PROMPTS, params, label, None);
        }
        ui.add_space(12.0);

        if let Some(err) = &self.profiles_error {
            ui.colored_label(
                design::pal(ui).bad,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }
        let Some(view) = view else {
            if self.profiles_error.is_none() {
                ui.label(lang.pick("正在查询联网权限…", "Loading network permissions…"));
            }
            return;
        };

        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                lang.pick("状态", "State"),
                lang.pick("程序", "Program"),
                lang.pick("路径", "Path"),
                lang.pick("最近拦截", "Last attempt"),
                lang.pick("拦截次数", "Blocked"),
                lang.pick("首次发现", "First seen"),
                lang.pick("最近运行", "Last seen"),
                lang.pick("运行次数", "Runs"),
                lang.pick("分组", "Group"),
                lang.pick("子进程", "Children"),
                lang.pick("端口", "Ports"),
                lang.pick("域名 / LOLBin", "Domains / LOLBin"),
            ];
            let widths = [
                90.0, 150.0, 240.0, 150.0, 70.0, 150.0, 150.0, 60.0, 90.0, 150.0, 120.0, 260.0,
            ];
            let mut toolbar_plan = None;
            design::panel_toolbar(ui, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.profiles_search)
                        .hint_text(lang.pick(
                            "搜索程序、路径或域名",
                            "Search program, path or domain",
                        ))
                        .desired_width(240.0),
                );
                ui.label(lang.pick("状态", "State"));
                let selected = permission_filter_label(&self.profiles_state_filter, lang);
                egui::ComboBox::from_id_salt("profiles_state_filter")
                    .selected_text(selected)
                    .show_ui(ui, |ui| {
                        for option in ["blocked", "allowed", "all"] {
                            ui.selectable_value(
                                &mut self.profiles_state_filter,
                                option.to_string(),
                                permission_filter_label(option, lang),
                            );
                        }
                    });
                toolbar_plan = Some(head_table_plan(
                    ui,
                    lang,
                    "network_permissions_table",
                    &labels,
                    &widths,
                    full_width,
                ));
            });
            let mut plan = toolbar_plan.expect("network permissions table plan");
            let query = self.profiles_search.trim().to_ascii_lowercase();
            let state_filter = self.profiles_state_filter.as_str();
            let mut programs: Vec<NetworkPermissionDto> = view
                .programs
                .iter()
                .filter(|program| permission_matches(program, state_filter, &query))
                .cloned()
                .collect();
            if programs.is_empty() {
                let empty = match state_filter {
                    "allowed" => {
                        lang.pick("当前没有已允许联网的应用。", "No allowed applications.")
                    }
                    "all" => lang.pick("暂无联网权限记录。", "No network permission records yet."),
                    _ => lang.pick("当前没有被禁止联网的应用。", "No blocked applications."),
                };
                design::empty(ui, empty);
                return;
            }
            table_sorted_rows(&mut programs, &plan, |program, column| match column {
                0 => program_state_label(&program.state, lang).to_string(),
                1 => program.name.clone(),
                2 => program.path.clone(),
                3 => program.last_attempt_unix_ms.to_string(),
                4 => program.blocked_count.to_string(),
                5 => program.first_seen_unix_ms.to_string(),
                6 => program.last_seen_unix_ms.to_string(),
                7 => program.run_count.to_string(),
                8 => program.group.clone(),
                9 => program.child_names.join(", "),
                10 => program
                    .observed_ports
                    .iter()
                    .map(|port| port.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                _ => program.domains.join(", "),
            });
            let visible = plan.visible.clone();
            let mut pending_sort = None;
            table_scroll_ui(ui, "network_permissions_table", |ui| {
                let table = egui_extras::TableBuilder::new(ui)
                    .id_salt("network_permissions_table")
                    .striped(false)
                    .resizable(true)
                    .auto_shrink([false, false])
                    .sense(egui::Sense::click())
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                let table = table_add_columns(table, &plan.widths);
                table
                    .header(28.0, |header| {
                        table_sortable_header(header, lang, &plan, &mut pending_sort);
                    })
                    .body(|body| {
                        body.rows(32.0, programs.len(), |mut row| {
                            let program = &programs[row.index()];
                            for column in &visible {
                                row.col(|ui| match column {
                                    0 => {
                                        let tone = match program.state.as_str() {
                                            "allowed" => design::Tone::Ok,
                                            "pending" => design::Tone::Warn,
                                            "blocked" => design::Tone::Bad,
                                            _ => design::Tone::Mute,
                                        };
                                        design::chip(
                                            ui,
                                            program_state_label(&program.state, lang),
                                            tone,
                                        );
                                    }
                                    1 => {
                                        ui.label(&program.name).on_hover_text(&program.path);
                                    }
                                    2 => {
                                        ui.label(design::mono(program.path.clone()))
                                            .on_hover_text(&program.path);
                                    }
                                    3 => {
                                        let text = if program.last_attempt_unix_ms > 0 {
                                            format_local_time(program.last_attempt_unix_ms)
                                        } else {
                                            "-".to_string()
                                        };
                                        ui.label(design::mono(text));
                                    }
                                    4 => {
                                        design::num_cell(ui, program.blocked_count.to_string());
                                    }
                                    5 => {
                                        let text = if program.first_seen_unix_ms > 0 {
                                            format_local_time(program.first_seen_unix_ms)
                                        } else {
                                            "-".to_string()
                                        };
                                        ui.label(design::mono(text));
                                    }
                                    6 => {
                                        let text = if program.last_seen_unix_ms > 0 {
                                            format_local_time(program.last_seen_unix_ms)
                                        } else {
                                            "-".to_string()
                                        };
                                        ui.label(design::mono(text));
                                    }
                                    7 => {
                                        design::num_cell(ui, program.run_count.to_string());
                                    }
                                    8 => {
                                        ui.label(if program.group.trim().is_empty() {
                                            "-"
                                        } else {
                                            program.group.as_str()
                                        });
                                    }
                                    9 => {
                                        let children = program.child_names.join(", ");
                                        let shown = if children.is_empty() {
                                            "-"
                                        } else {
                                            children.as_str()
                                        };
                                        ui.label(shown).on_hover_text(shown);
                                    }
                                    10 => {
                                        let ports: Vec<String> = program
                                            .observed_ports
                                            .iter()
                                            .map(|port| port.to_string())
                                            .collect();
                                        let text = if ports.is_empty() {
                                            "-".to_string()
                                        } else {
                                            ports.join(", ")
                                        };
                                        ui.label(&text).on_hover_text(&text);
                                    }
                                    _ => {
                                        let mut parts = program.domains.clone();
                                        if let Some(rule) = &program.lolbin_rule {
                                            parts.push(format!("LOLBin: {rule}"));
                                        }
                                        let text = if parts.is_empty() {
                                            "-".to_string()
                                        } else {
                                            parts.join(", ")
                                        };
                                        ui.label(&text).on_hover_text(&text);
                                    }
                                });
                            }
                            let response = row.response();
                            permission_row_context_menu(&response, program, lang, &mut pending);
                        });
                    });
            });
            table_finish_sort(ui, &mut plan, pending_sort);
        });
        if !self.op_in_flight {
            for action in &pending {
                self.apply_optimistic_permission_action(action);
            }
        }
        self.flush_actions(pending);
    }

    fn apply_optimistic_permission_action(&mut self, action: &PendingAction) {
        let raw_path = action
            .params
            .get("value")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if raw_path.is_empty() {
            return;
        }
        let path = raw_path.strip_prefix(r"\\?\").unwrap_or(raw_path);
        let rule_action = action
            .params
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let Some(view) = self.profiles_view.as_mut() else {
            return;
        };
        let mut changed = false;
        for program in &mut view.programs {
            let candidate = program.path.strip_prefix(r"\\?\").unwrap_or(&program.path);
            if !candidate.eq_ignore_ascii_case(path) {
                continue;
            }
            match action.command {
                RULES_ADD_PROGRAM if rule_action == "allow" => {
                    program.allowed = true;
                    program.blocked = false;
                    program.state = "allowed".to_string();
                    changed = true;
                }
                RULES_ADD_PROGRAM if rule_action == "block" => {
                    program.allowed = false;
                    program.blocked = true;
                    program.state = "blocked".to_string();
                    changed = true;
                }
                RULES_DELETE_FOR_PROGRAM if rule_action == "allow" => {
                    program.allowed = false;
                    program.state = if program.blocked || program.blocked_count > 0 {
                        "blocked"
                    } else {
                        "observed"
                    }
                    .to_string();
                    changed = true;
                }
                _ => {}
            }
            break;
        }
        if changed {
            view.pending_count = view
                .programs
                .iter()
                .filter(|p| p.state == "pending")
                .count();
            view.blocked_count = view
                .programs
                .iter()
                .filter(|p| p.state == "pending" || p.state == "blocked")
                .count();
            view.allowed_count = view
                .programs
                .iter()
                .filter(|p| p.state == "allowed")
                .count();
        }
    }

    fn protection_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut switch_tab: Option<ProtectionTab> = None;
        let p = design::pal(ui);
        let full_width = ui.available_width();
        let x_left = ui.cursor().min.x;
        let tabs = ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for tab in ProtectionTab::ALL {
                if design::sub_tab(ui, tab.label(lang), self.protection_tab == tab).clicked()
                    && self.protection_tab != tab
                {
                    switch_tab = Some(tab);
                }
            }
        });
        ui.painter().hline(
            egui::Rangef::new(x_left, x_left + full_width),
            tabs.response.rect.bottom(),
            egui::Stroke::new(1.0, p.border),
        );
        if let Some(tab) = switch_tab {
            self.protection_tab = tab;
            self.nt_confirm_clear = None;
            let now = self.now_ms();
            self.force_refresh_protection(now);
        }
        ui.add_space(12.0);
        match self.protection_tab {
            ProtectionTab::ConfigIntegrity => self.config_integrity_section(ui),
            ProtectionTab::AntiScan => self.antiscan_section(ui),
            ProtectionTab::Lan => self.lan_section(ui),
        }
    }

    fn config_integrity_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.config_view.clone();
        let local_error = self.config_error.clone();

        if let Some(view) = &view {
            let status = &view.status;
            let baseline_time = status
                .baseline_unix_ms
                .map(format_local_time)
                .unwrap_or_else(|| "—".to_string());
            let mut cells = vec![
                design::stat_tone(
                    lang.pick("基线", "Baseline"),
                    if status.baseline_ready {
                        lang.pick("基线就绪", "Baseline ready")
                    } else {
                        lang.pick("基线未就绪", "Baseline not ready")
                    },
                    if status.baseline_ready {
                        design::Tone::Ok
                    } else {
                        design::Tone::Warn
                    },
                ),
                design::stat(lang.pick("基线时间", "Baseline time"), baseline_time),
                design::stat(lang.pick("项数", "Items"), status.item_count.to_string()),
            ];
            if status.changed_count > 0 {
                cells.push(design::stat_tone(
                    lang.pick("变化项", "Changed"),
                    status.changed_count.to_string(),
                    design::Tone::Warn,
                ));
            } else {
                cells.push(design::stat(
                    lang.pick("变化项", "Changed"),
                    status.changed_count.to_string(),
                ));
            }
            cells.push(design::stat(
                lang.pick("事件数", "Events"),
                status.event_count.to_string(),
            ));
            design::stats_strip(ui, &cells);
        }
        let last_error = view
            .as_ref()
            .and_then(|v| v.status.last_error.clone())
            .or(local_error);
        if let Some(err) = &last_error {
            ui.colored_label(
                design::pal(ui).bad,
                format!("{}: {err}", lang.pick("最近错误", "Last error")),
            );
            ui.add_space(8.0);
        }

        let labels = [
            lang.pick("类型", "Kind"),
            lang.pick("范围", "Scope"),
            lang.pick("状态变化", "Change"),
            lang.pick("当前值", "Current"),
            lang.pick("基线值", "Baseline"),
        ];
        let widths = [110.0, 160.0, 80.0, 240.0, 240.0];
        let mut items_plan = None;
        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            design::panel_head(ui, lang.pick("配置项", "Config items"), |ui| {
                items_plan = Some(head_table_plan(
                    ui,
                    lang,
                    "config_items_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                if design::button(ui, lang.pick("清空事件", "Clear events")).clicked() {
                    self.nt_confirm_clear = Some("config");
                }
                if design::primary_button(ui, lang.pick("重新采基线", "Rebaseline")).clicked() {
                    pending.push(PendingAction {
                        command: REBASELINE_CONFIG_INTEGRITY,
                        params: Value::Null,
                        label: lang.pick("重新采基线", "Rebaseline").to_string(),
                    });
                }
            });
            if self.nt_confirm_clear == Some("config") {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 8))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(
                                design::pal(ui).bad,
                                lang.pick(
                                    "确认清空本机配置完整性事件记录？",
                                    "Clear all local config integrity events?",
                                ),
                            );
                            if design::button(ui, lang.pick("确认清空", "Confirm clear")).clicked()
                            {
                                pending.push(PendingAction {
                                    command: CLEAR_CONFIG_INTEGRITY,
                                    params: Value::Null,
                                    label: lang
                                        .pick("清空配置完整性事件", "Clear config events")
                                        .to_string(),
                                });
                                self.nt_confirm_clear = None;
                            }
                            if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                                self.nt_confirm_clear = None;
                            }
                        });
                    });
            }
            let Some(view) = &view else {
                design::empty(
                    ui,
                    lang.pick("暂无本机配置完整性数据。", "No local config integrity data yet."),
                );
                return;
            };
            if view.items.is_empty() {
                design::empty(ui, lang.pick("暂无配置项数据。", "No config items yet."));
                return;
            }
            let mut plan = items_plan.expect("config items table plan");
            let mut items = view.items.clone();
            table_sorted_rows(&mut items, &plan, |item, column| match column {
                0 => item.kind.clone(),
                1 => item.scope.clone(),
                2 => item.changed.to_string(),
                3 => item.current.clone(),
                _ => item.baseline.clone(),
            });
            let visible = plan.visible.clone();
            let mut pending_sort = None;
            table_scroll_ui(ui, "config_items_table", |ui| {
                let table = egui_extras::TableBuilder::new(ui)
                    .id_salt("config_items_table")
                    .striped(false)
                    .resizable(true)
                    .auto_shrink([false, false])
                    .sense(egui::Sense::click())
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                let table = table_add_columns(table, &plan.widths);
                table
                    .header(28.0, |header| {
                        table_sortable_header(header, lang, &plan, &mut pending_sort);
                    })
                    .body(|body| {
                        body.rows(32.0, items.len(), |mut row| {
                            let item = &items[row.index()];
                            for column in &visible {
                                row.col(|ui| match column {
                                    0 => {
                                        ui.label(design::mono(item.kind.clone()))
                                            .on_hover_text(&item.kind);
                                    }
                                    1 => {
                                        ui.label(design::mono(item.scope.clone()))
                                            .on_hover_text(&item.scope);
                                    }
                                    2 => {
                                        let text = if item.changed {
                                            lang.pick("已变化", "Changed")
                                        } else {
                                            lang.pick("未变化", "Unchanged")
                                        };
                                        let tone = if item.changed {
                                            design::Tone::Warn
                                        } else {
                                            design::Tone::Mute
                                        };
                                        let response = design::chip(ui, text, tone);
                                        if !item.severity.trim().is_empty() {
                                            response.on_hover_text(&item.severity);
                                        }
                                    }
                                    3 => {
                                        let text = if item.current.is_empty() {
                                            "—"
                                        } else {
                                            item.current.as_str()
                                        };
                                        ui.label(design::mono(text))
                                            .on_hover_text(item.current.as_str());
                                    }
                                    _ => {
                                        let text =
                                            if !item.baseline_exists || item.baseline.is_empty() {
                                                "—"
                                            } else {
                                                item.baseline.as_str()
                                            };
                                        ui.label(design::mono(text))
                                            .on_hover_text(item.baseline.as_str());
                                    }
                                });
                            }
                        });
                    });
            });
            table_finish_sort(ui, &mut plan, pending_sort);
        });
        ui.add_space(12.0);

        if let Some(view) = &view {
            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let labels = [
                    lang.pick("本地时间", "Local time"),
                    lang.pick("类型", "Kind"),
                    lang.pick("范围", "Scope"),
                    lang.pick("摘要", "Summary"),
                    lang.pick("旧值", "Old"),
                    lang.pick("新值", "New"),
                ];
                let widths = [150.0, 100.0, 140.0, 240.0, 120.0, 120.0];
                let mut plan_slot = None;
                design::panel_head(ui, lang.pick("变更事件", "Change events"), |ui| {
                    plan_slot = Some(head_table_plan(
                        ui,
                        lang,
                        "config_events_table",
                        &labels,
                        &widths,
                        full_width,
                    ));
                    ui.label(
                        design::muted(view.events.len().to_string())
                            .color(design::pal(ui).text3),
                    );
                });
                if view.events.is_empty() {
                    design::empty(
                        ui,
                        lang.pick("暂无配置变更事件。", "No config change events yet."),
                    );
                    return;
                }
                let mut events = view.events.clone();
                let Some(plan) = plan_slot else {
                    return;
                };
                render_plan_table_with(
                    ui,
                    lang,
                    plan,
                    &mut events,
                    |event, column| match column {
                        0 => event.time_unix_ms.to_string(),
                        1 => event.kind.clone(),
                        2 => event.scope.clone(),
                        3 => event.summary.clone(),
                        4 => event.old_value.clone(),
                        _ => event.new_value.clone(),
                    },
                    |ui, event, column| match column {
                        0 => {
                            ui.label(design::mono(format_local_time(event.time_unix_ms)));
                        }
                        1 => {
                            ui.label(design::mono(event.kind.clone()))
                                .on_hover_text(&event.kind);
                        }
                        2 => {
                            ui.label(design::mono(event.scope.clone()))
                                .on_hover_text(&event.scope);
                        }
                        3 => {
                            ui.label(&event.summary).on_hover_text(&event.summary);
                        }
                        4 => {
                            let text = if event.old_value.is_empty() {
                                "—"
                            } else {
                                event.old_value.as_str()
                            };
                            ui.label(design::mono(text))
                                .on_hover_text(event.old_value.as_str());
                        }
                        _ => {
                            let text = if event.new_value.is_empty() {
                                "—"
                            } else {
                                event.new_value.as_str()
                            };
                            ui.label(design::mono(text))
                                .on_hover_text(event.new_value.as_str());
                        }
                    },
                    |_, _| {},
                    None,
                );
            });
        }
        self.flush_actions(pending);
    }

    fn antiscan_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.antiscan_view.clone();
        let local_error = self.antiscan_error.clone();

        if let Some(view) = &view {
            let status = &view.status;
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("状态", "Status"),
                        if status.enabled {
                            lang.pick("已启用", "Enabled")
                        } else {
                            lang.pick("未启用", "Disabled")
                        },
                        if status.enabled {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat_tone(
                        lang.pick("采集", "Collecting"),
                        if status.collecting {
                            lang.pick("采集中", "Collecting")
                        } else {
                            lang.pick("未采集", "Not collecting")
                        },
                        if status.collecting {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat_tone(
                        "Npcap",
                        if status.npcap_available {
                            lang.pick("可用", "available")
                        } else {
                            lang.pick("不可用", "unavailable")
                        },
                        if status.npcap_available {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat(
                        lang.pick("封禁数", "Blocked"),
                        status.blocked_count.to_string(),
                    ),
                    design::stat(lang.pick("事件数", "Events"), status.event_count.to_string()),
                    design::stat(
                        lang.pick("UDP 检测", "UDP detect"),
                        if status.detect_udp {
                            lang.pick("开", "on")
                        } else {
                            lang.pick("关", "off")
                        },
                    ),
                    design::stat(
                        lang.pick("ICMP 检测", "ICMP detect"),
                        if status.detect_icmp {
                            lang.pick("开", "on")
                        } else {
                            lang.pick("关", "off")
                        },
                    ),
                ],
            );
            if status.udp_paused {
                ui.colored_label(
                    design::pal(ui).warn,
                    lang.pick(
                        "UDP 检测已暂停（丢包率过高）",
                        "UDP detection paused (high drops)",
                    ),
                );
            }
            if let Some(err) = status
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|err| !err.is_empty())
            {
                ui.colored_label(
                    design::pal(ui).warn,
                    format!("{}: {err}", lang.pick("最近错误", "Last error")),
                );
            }
        } else if local_error.is_none() {
            ui.label(design::muted(lang.pick(
                "正在查询反扫描状态…",
                "Loading anti-scan status…",
            )));
        }
        if let Some(err) = &local_error {
            ui.colored_label(
                design::pal(ui).warn,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }

        let before_antiscan = (
            self.antiscan_enabled_input,
            self.antiscan_sensitivity_input.clone(),
            self.antiscan_detect_udp_input,
            self.antiscan_detect_icmp_input,
            self.antiscan_auto_block_input,
            self.antiscan_ttl_input,
            self.antiscan_allow_list_input.clone(),
        );
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("检测设置", "Detection settings"), |_| {});
            design::form_grid(ui, |grid| {
                grid.item(lang.pick("启用反扫描", "Enable anti-scan"), None, |ui| {
                    ui.checkbox(
                        &mut self.antiscan_enabled_input,
                        lang.pick("启用", "Enable"),
                    );
                });
                grid.item(lang.pick("敏感度", "Sensitivity"), None, |ui| {
                    let current = if self.antiscan_sensitivity_input == "conservative" {
                        "conservative"
                    } else {
                        "standard"
                    };
                    egui::ComboBox::from_id_salt("antiscan_sensitivity")
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            for option in ANTISCAN_SENSITIVITIES {
                                ui.selectable_value(
                                    &mut self.antiscan_sensitivity_input,
                                    option.to_string(),
                                    option,
                                );
                            }
                        });
                });
                grid.item_full_row(lang.pick("检测与响应", "Detect & respond"), None, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(
                            &mut self.antiscan_detect_udp_input,
                            lang.pick("检测 UDP 扫描", "Detect UDP scans"),
                        );
                        ui.checkbox(
                            &mut self.antiscan_detect_icmp_input,
                            lang.pick("检测 ICMP 扫描", "Detect ICMP scans"),
                        );
                        ui.checkbox(
                            &mut self.antiscan_auto_block_input,
                            lang.pick("自动封禁扫描源", "Auto-block scanners"),
                        );
                    });
                });
                grid.item(lang.pick("封禁时长", "Block TTL"), None, |ui| {
                    let ttl_unit = lang.pick("分钟", "min");
                    egui::ComboBox::from_id_salt("antiscan_ttl")
                        .selected_text(format!("{} {ttl_unit}", self.antiscan_ttl_input))
                        .show_ui(ui, |ui| {
                            for option in ANTISCAN_TTL_OPTIONS {
                                ui.selectable_value(
                                    &mut self.antiscan_ttl_input,
                                    option,
                                    format!("{option} {ttl_unit}"),
                                );
                            }
                        });
                });
                grid.item(
                    lang.pick("允许名单", "Allow list"),
                    Some(lang.pick(
                        "每行或逗号分隔一个 IP",
                        "One IP per line or comma-separated",
                    )),
                    |ui| {
                        ui.vertical(|ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut self.antiscan_allow_list_input)
                                    .desired_rows(3)
                                    .desired_width(f32::INFINITY),
                            );
                            if let Some(view) = &view {
                                ui.label(
                                    design::muted(format!(
                                        "{} {}",
                                        lang.pick("允许名单条数", "Allow list entries"),
                                        view.settings.allow_list.len()
                                    ))
                                    .color(design::pal(ui).text3),
                                );
                            }
                        });
                    },
                );
            });
        });
        let after_antiscan = (
            self.antiscan_enabled_input,
            self.antiscan_sensitivity_input.clone(),
            self.antiscan_detect_udp_input,
            self.antiscan_detect_icmp_input,
            self.antiscan_auto_block_input,
            self.antiscan_ttl_input,
            self.antiscan_allow_list_input.clone(),
        );
        if before_antiscan != after_antiscan {
            let allow_list = parse_allow_list(&self.antiscan_allow_list_input);
            let sensitivity = if self.antiscan_sensitivity_input == "conservative" {
                "conservative"
            } else {
                "standard"
            };
            self.schedule_auto_save(PendingAction {
                command: CONFIGURE_ANTISCAN,
                params: json!({
                    "enabled": self.antiscan_enabled_input,
                    "sensitivity": sensitivity,
                    "detectUdp": self.antiscan_detect_udp_input,
                    "detectIcmp": self.antiscan_detect_icmp_input,
                    "autoBlock": self.antiscan_auto_block_input,
                    "blockTtlMinutes": self.antiscan_ttl_input,
                    "allowList": allow_list,
                }),
                label: lang
                    .pick("应用反扫描设置", "Apply anti-scan settings")
                    .to_string(),
            });
        }
        ui.add_space(12.0);

        let event_count = view.as_ref().map(|v| v.events.len()).unwrap_or(0);
        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                lang.pick("时间", "Time"),
                lang.pick("来源 IP", "Source IP"),
                lang.pick("协议", "Proto"),
                lang.pick("级别", "Severity"),
                lang.pick("探测数", "Probes"),
                lang.pick("端口数", "Ports"),
                lang.pick("本机 IP 数", "Local IPs"),
                lang.pick("摘要", "Summary"),
            ];
            let widths = [150.0, 130.0, 60.0, 70.0, 70.0, 70.0, 80.0, 240.0];
            let mut plan_slot = None;
            design::panel_head(ui, lang.pick("扫描事件", "Scan events"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "antiscan_events_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                ui.label(
                    design::muted(event_count.to_string()).color(design::pal(ui).text3),
                );
            });
            let Some(view) = &view else {
                design::empty(ui, lang.pick("暂无扫描事件。", "No scan events yet."));
                return;
            };
            if view.events.is_empty() {
                design::empty(ui, lang.pick("暂无扫描事件。", "No scan events yet."));
                return;
            }
            let mut events = view.events.clone();
            let Some(plan) = plan_slot else {
                return;
            };
            render_plan_table_with(
                ui,
                lang,
                plan,
                &mut events,
                |event, column| match column {
                    0 => event.time_unix_ms.to_string(),
                    1 => event.source_ip.clone(),
                    2 => event.protocol.clone(),
                    3 => event.severity.clone(),
                    4 => event.probe_count.to_string(),
                    5 => event.unique_ports.to_string(),
                    6 => event.unique_local_ips.to_string(),
                    _ => event.summary.clone(),
                },
                |ui, event, column| match column {
                    0 => {
                        ui.label(design::mono(format_local_time(event.time_unix_ms)));
                    }
                    1 => {
                        ui.label(design::mono(event.source_ip.clone()))
                            .on_hover_text(&event.source_ip);
                    }
                    2 => {
                        ui.label(event.protocol.to_ascii_uppercase());
                    }
                    3 => {
                        let tone = match event.severity.to_ascii_lowercase().as_str() {
                            "high" => design::Tone::Bad,
                            "medium" => design::Tone::Warn,
                            _ => design::Tone::Mute,
                        };
                        design::chip(ui, &event.severity, tone);
                    }
                    4 => {
                        design::num_cell(ui, event.probe_count.to_string());
                    }
                    5 => {
                        design::num_cell(ui, event.unique_ports.to_string());
                    }
                    6 => {
                        design::num_cell(ui, event.unique_local_ips.to_string());
                    }
                    _ => {
                        ui.label(&event.summary).on_hover_text(&event.summary);
                    }
                },
                |_, _| {},
                None,
            );
        });
        ui.add_space(12.0);

        let block_count = view.as_ref().map(|v| v.blocks.len()).unwrap_or(0);
        let mut clear_antiscan_clicked = false;
        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                lang.pick("来源 IP", "Source IP"),
                lang.pick("创建时间", "Created"),
                lang.pick("到期时间", "Expires"),
                lang.pick("摘要", "Summary"),
                lang.pick("操作", "Actions"),
            ];
            let widths = [130.0, 150.0, 150.0, 220.0, 80.0];
            let mut plan_slot = None;
            design::panel_head(ui, lang.pick("当前封禁", "Active blocks"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "antiscan_blocks_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                if design::button(ui, lang.pick("清空事件", "Clear events")).clicked() {
                    clear_antiscan_clicked = true;
                }
                if design::button(ui, lang.pick("解除全部封禁", "Release all blocks")).clicked() {
                    pending.push(PendingAction {
                        command: RELEASE_ANTISCAN_BLOCK,
                        params: json!({ "value": "" }),
                        label: lang
                            .pick("解除全部反扫描封禁", "Release all anti-scan blocks")
                            .to_string(),
                    });
                }
                ui.label(
                    design::muted(block_count.to_string()).color(design::pal(ui).text3),
                );
            });
            if self.nt_confirm_clear == Some("antiscan") {
                let mut confirmed = false;
                let mut cancelled = false;
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 8))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(
                                design::pal(ui).warn,
                                lang.pick(
                                    "确认清空全部反扫描事件？",
                                    "Clear all anti-scan events?",
                                ),
                            );
                            if design::button(ui, lang.pick("确认清空", "Confirm clear")).clicked()
                            {
                                confirmed = true;
                            }
                            if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                                cancelled = true;
                            }
                        });
                    });
                if confirmed {
                    pending.push(PendingAction {
                        command: CLEAR_ANTISCAN,
                        params: Value::Null,
                        label: lang
                            .pick("清空反扫描事件", "Clear anti-scan events")
                            .to_string(),
                    });
                    self.nt_confirm_clear = None;
                }
                if cancelled {
                    self.nt_confirm_clear = None;
                }
            }
            let Some(view) = &view else {
                design::empty(ui, lang.pick("当前没有封禁来源。", "No blocked sources."));
                return;
            };
            if view.blocks.is_empty() {
                design::empty(ui, lang.pick("当前没有封禁来源。", "No blocked sources."));
                return;
            }
            let mut blocks: Vec<AntiScanBlockDto> = view.blocks.clone();
            let Some(plan) = plan_slot else {
                return;
            };
            render_plan_table_with(
                ui,
                lang,
                plan,
                &mut blocks,
                |block, column| match column {
                    0 => block.source_ip.clone(),
                    1 => block.created_unix_ms.to_string(),
                    2 => block.expires_unix_ms.to_string(),
                    3 => block.summary.clone(),
                    _ => String::new(),
                },
                |ui, block, column| match column {
                    0 => {
                        ui.label(design::mono(block.source_ip.clone()))
                            .on_hover_text(&block.source_ip);
                    }
                    1 => {
                        ui.label(design::mono(format_local_time(block.created_unix_ms)));
                    }
                    2 => {
                        ui.label(design::mono(format_local_time(block.expires_unix_ms)));
                    }
                    3 => {
                        ui.label(&block.summary).on_hover_text(&block.summary);
                    }
                    _ => {
                        if ui.small_button(lang.pick("解除", "Release")).clicked() {
                            pending.push(PendingAction {
                                command: RELEASE_ANTISCAN_BLOCK,
                                params: json!({ "value": block.source_ip.clone() }),
                                label: format!(
                                    "{} {}",
                                    lang.pick("解除封禁", "Release block"),
                                    block.source_ip
                                ),
                            });
                        }
                    }
                },
                |_, _| {},
                None,
            );
        });
        if clear_antiscan_clicked {
            self.nt_confirm_clear = Some("antiscan");
        }
        self.flush_actions(pending);
    }

    fn lan_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut switch_sub: Option<LanSubTab> = None;
        design::segmented_frame(ui, |ui| {
            for (index, sub) in LanSubTab::ALL.iter().enumerate() {
                if design::seg_item(ui, sub.label(lang), self.lan_sub_tab == *sub, index == 0)
                    .clicked()
                    && self.lan_sub_tab != *sub
                {
                    switch_sub = Some(*sub);
                }
            }
        });
        if let Some(sub) = switch_sub {
            self.lan_sub_tab = sub;
            self.nt_confirm_clear = None;
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::Lan, now) {
                self.spawn_lan_tab_query();
            }
        }
        ui.add_space(12.0);
        match self.lan_sub_tab {
            LanSubTab::Devices => self.lan_devices_section(ui),
            LanSubTab::Ipv6 => self.ipv6_security_section(ui),
            LanSubTab::DnsSecurity => self.dns_security_section(ui),
            LanSubTab::NameResolution => self.name_resolution_section(ui),
        }
    }

    fn lan_devices_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.lan_view.clone();
        let local_error = self.lan_error.clone();
        let scanning = view.as_ref().map(|v| v.scanning).unwrap_or(false);

        if let Some(view) = &view {
            let status = &view.status;
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("状态", "Status"),
                        if status.enabled {
                            lang.pick("已启用", "Enabled")
                        } else {
                            lang.pick("未启用", "Disabled")
                        },
                        if status.enabled {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat_tone(
                        lang.pick("采集", "Collecting"),
                        if status.collecting {
                            lang.pick("采集中", "Collecting")
                        } else {
                            lang.pick("未采集", "Not collecting")
                        },
                        if status.collecting {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat_tone(
                        "Npcap",
                        if status.npcap_available {
                            lang.pick("可用", "available")
                        } else {
                            lang.pick("不可用", "unavailable")
                        },
                        if status.npcap_available {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat(
                        lang.pick("设备数", "Devices"),
                        status.device_count.to_string(),
                    ),
                    design::stat(lang.pick("事件数", "Events"), status.event_count.to_string()),
                    design::stat(
                        lang.pick("信任数", "Trusted"),
                        status.trusted_count.to_string(),
                    ),
                    design::stat(
                        lang.pick("封禁数", "Blocked"),
                        status.blocked_count.to_string(),
                    ),
                ],
            );
            if view.scanning {
                ui.colored_label(
                    design::pal(ui).warn,
                    lang.pick("主动扫描中…", "Scanning…"),
                );
            }
            if let Some(err) = status
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|err| !err.is_empty())
            {
                ui.colored_label(
                    design::pal(ui).warn,
                    format!("{}: {err}", lang.pick("最近错误", "Last error")),
                );
            }
        } else if local_error.is_none() {
            ui.label(design::muted(lang.pick(
                "正在查询局域网状态…",
                "Loading LAN status…",
            )));
        }
        if let Some(err) = &local_error {
            ui.colored_label(
                design::pal(ui).warn,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }

        // 左栏：防护设置 + 扫描与基线。
        fn lan_left(
            ui: &mut egui::Ui,
            app: &mut WagApp,
            pending: &mut Vec<PendingAction>,
            scanning: bool,
            lang: Lang,
        ) {
            let before_lan = (
                app.lan_enabled_input,
                app.lan_auto_block_dhcp_input,
                app.lan_retention_days_input,
            );
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("防护设置", "Protection settings"), |_| {});
                design::form_grid(ui, |grid| {
                    grid.item(
                        lang.pick("启用局域网防护", "Enable LAN protection"),
                        None,
                        |ui| {
                            ui.checkbox(&mut app.lan_enabled_input, lang.pick("启用", "Enable"));
                        },
                    );
                    grid.item(
                        lang.pick("自动封禁非法 DHCP", "Auto-block rogue DHCP"),
                        None,
                        |ui| {
                            ui.checkbox(
                                &mut app.lan_auto_block_dhcp_input,
                                lang.pick("启用", "Enable"),
                            );
                        },
                    );
                    grid.item(lang.pick("保留天数", "Retention"), None, |ui| {
                        let unit = lang.pick("天", "days");
                        egui::ComboBox::from_id_salt("lan_retention")
                            .selected_text(format!("{} {unit}", app.lan_retention_days_input))
                            .show_ui(ui, |ui| {
                                for days in LAN_RETENTION_DAYS {
                                    ui.selectable_value(
                                        &mut app.lan_retention_days_input,
                                        days,
                                        format!("{days} {unit}"),
                                    );
                                }
                            });
                    });
                });
            });
            let after_lan = (
                app.lan_enabled_input,
                app.lan_auto_block_dhcp_input,
                app.lan_retention_days_input,
            );
            if before_lan != after_lan {
                app.schedule_auto_save(PendingAction {
                    command: CONFIGURE_LAN,
                    params: json!({
                        "enabled": app.lan_enabled_input,
                        "autoBlockDhcp": app.lan_auto_block_dhcp_input,
                        "retentionDays": app.lan_retention_days_input,
                    }),
                    label: lang
                        .pick("应用局域网设置", "Apply LAN settings")
                        .to_string(),
                });
            }
            ui.add_space(12.0);
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("扫描与基线", "Scan & baseline"), |_| {});
                design::panel_body(ui, |ui| {
                    let p = design::pal(ui);
                    ui.horizontal_wrapped(|ui| {
                        let scan_button = egui::Button::new(
                            design::label(lang.pick("主动扫描", "Scan now"))
                                .color(egui::Color32::WHITE),
                        )
                        .fill(p.accent)
                        .stroke(egui::Stroke::new(1.0, p.accent))
                        .min_size(egui::Vec2::new(0.0, 28.0))
                        .corner_radius(egui::CornerRadius::same(4));
                        if ui.add_enabled(!scanning, scan_button).clicked() {
                            pending.push(PendingAction {
                                command: SCAN_LAN,
                                params: Value::Null,
                                label: lang.pick("主动扫描局域网", "Scan LAN").to_string(),
                            });
                        }
                        if ui
                            .add_enabled(
                                scanning,
                                egui::Button::new(design::label(lang.pick(
                                    "停止扫描",
                                    "Stop scan",
                                )))
                                .min_size(egui::Vec2::new(0.0, 28.0)),
                            )
                            .clicked()
                        {
                            pending.push(PendingAction {
                                command: STOP_LAN_SCAN,
                                params: Value::Null,
                                label: lang.pick("停止局域网扫描", "Stop LAN scan").to_string(),
                            });
                        }
                        if design::button(ui, lang.pick("重置基线", "Reset baseline")).clicked()
                        {
                            app.nt_confirm_clear = Some("lan_baseline");
                        }
                        if design::button(ui, lang.pick("清空事件", "Clear events")).clicked() {
                            app.nt_confirm_clear = Some("lan_clear");
                        }
                    });
                    if app.nt_confirm_clear == Some("lan_baseline") {
                        let mut confirmed = false;
                        let mut cancelled = false;
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(
                                design::pal(ui).warn,
                                lang.pick(
                                    "确认重置局域网设备基线？",
                                    "Reset LAN device baseline?",
                                ),
                            );
                            if design::button(ui, lang.pick("确认重置", "Confirm reset")).clicked()
                            {
                                confirmed = true;
                            }
                            if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                                cancelled = true;
                            }
                        });
                        if confirmed {
                            pending.push(PendingAction {
                                command: RESET_LAN_BASELINE,
                                params: Value::Null,
                                label: lang
                                    .pick("重置局域网基线", "Reset LAN baseline")
                                    .to_string(),
                            });
                            app.nt_confirm_clear = None;
                        }
                        if cancelled {
                            app.nt_confirm_clear = None;
                        }
                    }
                    if app.nt_confirm_clear == Some("lan_clear") {
                        let mut confirmed = false;
                        let mut cancelled = false;
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(
                                design::pal(ui).warn,
                                lang.pick("确认清空全部局域网事件？", "Clear all LAN events?"),
                            );
                            if design::button(ui, lang.pick("确认清空", "Confirm clear")).clicked()
                            {
                                confirmed = true;
                            }
                            if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                                cancelled = true;
                            }
                        });
                        if confirmed {
                            pending.push(PendingAction {
                                command: CLEAR_LAN,
                                params: Value::Null,
                                label: lang.pick("清空局域网事件", "Clear LAN events").to_string(),
                            });
                            app.nt_confirm_clear = None;
                        }
                        if cancelled {
                            app.nt_confirm_clear = None;
                        }
                    }
                });
            });
        }

        // 右栏：信任设备 + 临时封禁。
        fn lan_right(
            ui: &mut egui::Ui,
            app: &mut WagApp,
            pending: &mut Vec<PendingAction>,
            lang: Lang,
        ) {
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("信任设备", "Trusted devices"), |ui| {
                    ui.label(
                        design::muted(lang.pick("MAC/IP", "MAC/IP"))
                            .color(design::pal(ui).text3),
                    );
                });
                design::panel_body(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut app.lan_trust_input)
                                .hint_text(lang.pick("MAC 或 IP", "MAC or IP"))
                                .desired_width(200.0),
                        );
                        let value = app.lan_trust_input.trim().to_string();
                        if design::button(ui, lang.pick("添加信任", "Trust")).clicked()
                            && !value.is_empty()
                        {
                            pending.push(PendingAction {
                                command: TRUST_LAN,
                                params: json!({ "value": value.clone() }),
                                label: format!(
                                    "{} {value}",
                                    lang.pick("信任设备", "Trust device")
                                ),
                            });
                        }
                        if design::button(ui, lang.pick("移除信任", "Untrust")).clicked()
                            && !value.is_empty()
                        {
                            pending.push(PendingAction {
                                command: UNTRUST_LAN,
                                params: json!({ "value": value.clone() }),
                                label: format!(
                                    "{} {value}",
                                    lang.pick("移除信任", "Untrust device")
                                ),
                            });
                        }
                    });
                });
            });
            ui.add_space(12.0);
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("临时封禁", "Temporary block"), |_| {});
                design::panel_body(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut app.lan_block_ip_input)
                                .hint_text(lang.pick("来源 IP", "Source IP"))
                                .desired_width(160.0),
                        );
                        let current_category = app.lan_block_category_input.clone();
                        egui::ComboBox::from_id_salt("lan_block_category")
                            .selected_text(current_category)
                            .show_ui(ui, |ui| {
                                for category in LAN_BLOCK_CATEGORIES {
                                    ui.selectable_value(
                                        &mut app.lan_block_category_input,
                                        category.to_string(),
                                        category,
                                    );
                                }
                            });
                        ui.add(
                            egui::DragValue::new(&mut app.lan_block_minutes_input)
                                .range(1..=1440),
                        );
                        ui.label(
                            design::muted(lang.pick("分钟", "Minutes"))
                                .color(design::pal(ui).text3),
                        );
                        let ip = app.lan_block_ip_input.trim().to_string();
                        if design::danger_button(ui, lang.pick("封禁", "Block")).clicked()
                            && !ip.is_empty()
                        {
                            pending.push(PendingAction {
                                command: BLOCK_LAN_DHCP,
                                params: json!({
                                    "sourceIp": ip.clone(),
                                    "category": app.lan_block_category_input.clone(),
                                    "minutes": app.lan_block_minutes_input,
                                }),
                                label: format!("{} {ip}", lang.pick("临时封禁", "Block IP")),
                            });
                        }
                    });
                });
            });
        }

        if ui.available_width() >= 960.0 {
            design::split_columns(ui, 2, 12.0, |cols| {
                cols[0].spacing_mut().item_spacing.y = 0.0;
                cols[1].spacing_mut().item_spacing.y = 0.0;
                lan_left(&mut cols[0], self, &mut pending, scanning, lang);
                lan_right(&mut cols[1], self, &mut pending, lang);
            });
        } else {
            lan_left(ui, self, &mut pending, scanning, lang);
            ui.add_space(12.0);
            lan_right(ui, self, &mut pending, lang);
        }
        ui.add_space(12.0);

        let device_count = view.as_ref().map(|v| v.devices.len()).unwrap_or(0);
        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                "MAC",
                lang.pick("IP", "IP"),
                lang.pick("主机名", "Hostname"),
                lang.pick("厂商", "Vendor"),
                lang.pick("首次发现", "First seen"),
                lang.pick("最近发现", "Last seen"),
                lang.pick("信任", "Trusted"),
                lang.pick("操作", "Actions"),
            ];
            let widths = [130.0, 120.0, 130.0, 130.0, 145.0, 145.0, 70.0, 90.0];
            let mut plan_slot = None;
            design::panel_head(ui, lang.pick("设备列表", "Devices"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "lan_devices_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                ui.label(
                    design::muted(device_count.to_string()).color(design::pal(ui).text3),
                );
            });
            let Some(view) = &view else {
                design::empty(ui, lang.pick("暂无设备记录。", "No devices yet."));
                return;
            };
            if !view.trusted.is_empty() {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 8))
                    .show(ui, |ui| {
                        ui.label(
                            design::muted(format!(
                                "{}: {}",
                                lang.pick("已信任", "Trusted"),
                                view.trusted.join(", ")
                            ))
                            .color(design::pal(ui).text2),
                        );
                    });
            }
            if view.devices.is_empty() {
                design::empty(ui, lang.pick("暂无设备记录。", "No devices yet."));
                return;
            }
            let mut devices = view.devices.clone();
            let trusted = view.trusted.clone();
            let Some(plan) = plan_slot else {
                return;
            };
            render_plan_table_with(
                ui,
                lang,
                plan,
                &mut devices,
                |device, column| match column {
                    0 => device.mac.clone(),
                    1 => device.ip.clone(),
                    2 => device.hostname.clone(),
                    3 => device.vendor.clone(),
                    4 => device.first_seen_unix_ms.to_string(),
                    5 => device.last_seen_unix_ms.to_string(),
                    6 => device.trusted.to_string(),
                    _ => String::new(),
                },
                |ui, device, column| {
                    let trusted_by_mac = trusted.iter().any(|entry| {
                        !entry.trim().is_empty()
                            && entry.trim().eq_ignore_ascii_case(device.mac.trim())
                    });
                    let trusted_by_ip = !device.ip.trim().is_empty()
                        && trusted
                            .iter()
                            .any(|entry| entry.trim().eq_ignore_ascii_case(device.ip.trim()));
                    let is_trusted = device.trusted || trusted_by_mac || trusted_by_ip;
                    let trust_token = if trusted_by_ip && !trusted_by_mac {
                        device.ip.clone()
                    } else if !device.mac.trim().is_empty() {
                        device.mac.clone()
                    } else {
                        device.ip.clone()
                    };
                    match column {
                        0 => {
                            ui.label(design::mono(device.mac.clone()))
                                .on_hover_text(&device.mac);
                        }
                        1 => {
                            let ip = if device.ip.is_empty() {
                                "-"
                            } else {
                                device.ip.as_str()
                            };
                            ui.label(design::mono(ip)).on_hover_text(ip);
                        }
                        2 => {
                            let host = if device.hostname.is_empty() {
                                "-"
                            } else {
                                device.hostname.as_str()
                            };
                            ui.label(host).on_hover_text(host);
                        }
                        3 => {
                            ui.label(&device.vendor).on_hover_text(&device.vendor);
                        }
                        4 => {
                            ui.label(design::mono(format_local_time(
                                device.first_seen_unix_ms,
                            )));
                        }
                        5 => {
                            ui.label(design::mono(format_local_time(device.last_seen_unix_ms)));
                        }
                        6 => {
                            if is_trusted {
                                design::chip(ui, lang.pick("已信任", "Trusted"), design::Tone::Ok);
                            } else {
                                ui.label("-");
                            }
                        }
                        _ => {
                            if !trust_token.trim().is_empty() {
                                if is_trusted {
                                    if ui
                                        .small_button(lang.pick("取消信任", "Untrust"))
                                        .clicked()
                                    {
                                        pending.push(PendingAction {
                                            command: UNTRUST_LAN,
                                            params: json!({ "value": trust_token.clone() }),
                                            label: format!(
                                                "{} {}",
                                                lang.pick("移除信任", "Untrust device"),
                                                trust_token
                                            ),
                                        });
                                    }
                                } else if ui.small_button(lang.pick("信任", "Trust")).clicked() {
                                    pending.push(PendingAction {
                                        command: TRUST_LAN,
                                        params: json!({ "value": trust_token.clone() }),
                                        label: format!(
                                            "{} {}",
                                            lang.pick("信任设备", "Trust device"),
                                            trust_token
                                        ),
                                    });
                                }
                            }
                        }
                    }
                },
                |_, _| {},
                None,
            );
        });
        ui.add_space(12.0);

        if let Some(view) = &view {
            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let labels = [
                    lang.pick("网关 IP", "Gateway IP"),
                    "MAC",
                    lang.pick("网卡", "Adapter"),
                    lang.pick("信任", "Trusted"),
                    lang.pick("操作", "Actions"),
                ];
                let widths = [140.0, 140.0, 220.0, 70.0, 90.0];
                let mut plan_slot = None;
                design::panel_head(ui, lang.pick("网关", "Gateways"), |ui| {
                    plan_slot = Some(head_table_plan(
                        ui,
                        lang,
                        "lan_gateways_table",
                        &labels,
                        &widths,
                        full_width,
                    ));
                });
                if view.gateways.is_empty() {
                    design::empty(
                        ui,
                        lang.pick("暂无网关信息。", "No gateway information yet."),
                    );
                    return;
                }
                let mut gateways = view.gateways.clone();
                let Some(plan) = plan_slot else {
                    return;
                };
                render_plan_table_with(
                    ui,
                    lang,
                    plan,
                    &mut gateways,
                    |gateway, column| match column {
                        0 => gateway.ip.clone(),
                        1 => gateway.mac.clone(),
                        2 => gateway.adapter.clone(),
                        3 => gateway.trusted.to_string(),
                        _ => String::new(),
                    },
                    |ui, gateway, column| {
                        let token = if !gateway.ip.trim().is_empty() {
                            gateway.ip.clone()
                        } else {
                            gateway.mac.clone()
                        };
                        match column {
                            0 => {
                                ui.label(design::mono(gateway.ip.clone()))
                                    .on_hover_text(&gateway.ip);
                            }
                            1 => {
                                ui.label(design::mono(gateway.mac.clone()))
                                    .on_hover_text(&gateway.mac);
                            }
                            2 => {
                                ui.label(&gateway.adapter).on_hover_text(&gateway.adapter);
                            }
                            3 => {
                                if gateway.trusted {
                                    design::chip(
                                        ui,
                                        lang.pick("已信任", "Trusted"),
                                        design::Tone::Ok,
                                    );
                                } else {
                                    ui.label("-");
                                }
                            }
                            _ => {
                                if !token.trim().is_empty() {
                                    let label = if gateway.trusted {
                                        lang.pick("取消信任", "Untrust")
                                    } else {
                                        lang.pick("信任", "Trust")
                                    };
                                    if ui.small_button(label).clicked() {
                                        pending.push(PendingAction {
                                            command: if gateway.trusted {
                                                UNTRUST_LAN
                                            } else {
                                                TRUST_LAN
                                            },
                                            params: json!({ "value": token.clone() }),
                                            label: format!("{label} {token}"),
                                        });
                                    }
                                }
                            }
                        }
                    },
                    |_, _| {},
                    None,
                );
            });
            ui.add_space(12.0);

            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let labels = [
                    lang.pick("服务器 IP", "Server IP"),
                    "MAC",
                    lang.pick("网关", "Gateway"),
                    "DNS",
                    lang.pick("租期(秒)", "Lease(s)"),
                    lang.pick("信任", "Trusted"),
                    lang.pick("操作", "Actions"),
                ];
                let widths = [140.0, 140.0, 120.0, 160.0, 70.0, 70.0, 90.0];
                let mut plan_slot = None;
                design::panel_head(ui, lang.pick("DHCP 服务器", "DHCP servers"), |ui| {
                    plan_slot = Some(head_table_plan(
                        ui,
                        lang,
                        "lan_dhcp_table",
                        &labels,
                        &widths,
                        full_width,
                    ));
                });
                if view.dhcp_servers.is_empty() {
                    design::empty(
                        ui,
                        lang.pick("暂无 DHCP 服务器信息。", "No DHCP server information yet."),
                    );
                    return;
                }
                let mut dhcp_servers = view.dhcp_servers.clone();
                let Some(plan) = plan_slot else {
                    return;
                };
                render_plan_table_with(
                    ui,
                    lang,
                    plan,
                    &mut dhcp_servers,
                    |server, column| match column {
                        0 => server.server_ip.clone(),
                        1 => server.mac.clone(),
                        2 => server.gateway.clone(),
                        3 => server.dns.clone(),
                        4 => server.lease_seconds.to_string(),
                        5 => server.trusted.to_string(),
                        _ => String::new(),
                    },
                    |ui, server, column| {
                        let token = if !server.server_ip.trim().is_empty() {
                            server.server_ip.clone()
                        } else {
                            server.mac.clone()
                        };
                        match column {
                            0 => {
                                ui.label(design::mono(server.server_ip.clone()))
                                    .on_hover_text(&server.server_ip);
                            }
                            1 => {
                                ui.label(design::mono(server.mac.clone()))
                                    .on_hover_text(&server.mac);
                            }
                            2 => {
                                ui.label(design::mono(server.gateway.clone()))
                                    .on_hover_text(&server.gateway);
                            }
                            3 => {
                                ui.label(design::mono(server.dns.clone()))
                                    .on_hover_text(&server.dns);
                            }
                            4 => {
                                design::num_cell(ui, server.lease_seconds.to_string());
                            }
                            5 => {
                                if server.trusted {
                                    design::chip(
                                        ui,
                                        lang.pick("已信任", "Trusted"),
                                        design::Tone::Ok,
                                    );
                                } else {
                                    ui.label("-");
                                }
                            }
                            _ => {
                                if !token.trim().is_empty() {
                                    let label = if server.trusted {
                                        lang.pick("取消信任", "Untrust")
                                    } else {
                                        lang.pick("信任", "Trust")
                                    };
                                    if ui.small_button(label).clicked() {
                                        pending.push(PendingAction {
                                            command: if server.trusted {
                                                UNTRUST_LAN
                                            } else {
                                                TRUST_LAN
                                            },
                                            params: json!({ "value": token.clone() }),
                                            label: format!("{label} {token}"),
                                        });
                                    }
                                }
                            }
                        }
                    },
                    |_, _| {},
                    None,
                );
            });
            ui.add_space(12.0);

            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let mut plan_slot = None;
                design::panel_head(ui, lang.pick("事件", "Events"), |ui| {
                    plan_slot = Some(lan_events_table_plan(
                        ui,
                        lang,
                        "lan_events_table",
                        true,
                        full_width,
                    ));
                    ui.label(
                        design::muted(view.events.len().to_string())
                            .color(design::pal(ui).text3),
                    );
                });
                if view.events.is_empty() {
                    design::empty(ui, lang.pick("暂无局域网事件。", "No LAN events yet."));
                    return;
                }
                let events = view.events.clone();
                let category = self.lan_block_category_input.clone();
                let minutes = self.lan_block_minutes_input;
                let Some(plan) = plan_slot else {
                    return;
                };
                lan_events_table(
                    ui,
                    lang,
                    plan,
                    &events,
                    Some((BLOCK_LAN_DHCP, category.as_str(), minutes)),
                    &mut pending,
                );
            });
        }
        self.flush_actions(pending);
    }

    fn ipv6_security_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.ipv6_view.clone();
        let local_error = self.ipv6_error.clone();

        if let Some(view) = &view {
            let status = &view.status;
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("状态", "Status"),
                        if status.enabled {
                            lang.pick("已启用", "Enabled")
                        } else {
                            lang.pick("未启用", "Disabled")
                        },
                        if status.enabled {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat(lang.pick("事件数", "Events"), status.event_count.to_string()),
                    design::stat(
                        lang.pick("封禁数", "Blocked"),
                        status.blocked_count.to_string(),
                    ),
                ],
            );
            if let Some(err) = status
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|err| !err.is_empty())
            {
                ui.colored_label(
                    design::pal(ui).warn,
                    format!("{}: {err}", lang.pick("最近错误", "Last error")),
                );
            }
        } else if local_error.is_none() {
            ui.label(design::muted(lang.pick(
                "正在查询 IPv6 安全状态…",
                "Loading IPv6 security status…",
            )));
        }
        if let Some(err) = &local_error {
            ui.colored_label(
                design::pal(ui).warn,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }

        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("IPv6 防护操作", "IPv6 actions"), |ui| {
                if design::button(ui, lang.pick("清空事件", "Clear events")).clicked() {
                    self.nt_confirm_clear = Some("ipv6_clear");
                }
                if design::button(ui, lang.pick("重置基线", "Reset baseline")).clicked() {
                    pending.push(PendingAction {
                        command: RESET_IPV6_BASELINE,
                        params: Value::Null,
                        label: lang
                            .pick("重置 IPv6 基线", "Reset IPv6 baseline")
                            .to_string(),
                    });
                }
            });
            design::panel_body(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(design::label(lang.pick("信任 IPv6 地址", "Trust IPv6 address")));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ipv6_trust_input)
                            .desired_width(220.0),
                    );
                    let value = self.ipv6_trust_input.trim().to_string();
                    if design::button(ui, lang.pick("添加信任", "Trust")).clicked()
                        && !value.is_empty()
                    {
                        pending.push(PendingAction {
                            command: TRUST_IPV6,
                            params: json!({ "value": value.clone() }),
                            label: format!("{} {value}", lang.pick("信任 IPv6", "Trust IPv6")),
                        });
                    }
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(design::label(lang.pick("封禁 IPv6 来源", "Block IPv6 source")));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ipv6_block_ip_input)
                            .desired_width(220.0),
                    );
                    ui.label(design::muted(lang.pick("分钟", "Minutes")));
                    ui.add(
                        egui::DragValue::new(&mut self.ipv6_block_minutes_input).range(1..=1440),
                    );
                    let ip = self.ipv6_block_ip_input.trim().to_string();
                    if design::danger_button(ui, lang.pick("封禁", "Block")).clicked()
                        && !ip.is_empty()
                    {
                        pending.push(PendingAction {
                            command: BLOCK_IPV6,
                            params: json!({
                                "sourceIp": ip.clone(),
                                "category": "ipv6",
                                "minutes": self.ipv6_block_minutes_input,
                            }),
                            label: format!("{} {ip}", lang.pick("封禁 IPv6", "Block IPv6")),
                        });
                    }
                });
                if self.nt_confirm_clear == Some("ipv6_clear") {
                    let mut confirmed = false;
                    let mut cancelled = false;
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            design::pal(ui).warn,
                            lang.pick(
                                "确认清空全部 IPv6 安全事件？",
                                "Clear all IPv6 security events?",
                            ),
                        );
                        if design::button(ui, lang.pick("确认清空", "Confirm clear")).clicked() {
                            confirmed = true;
                        }
                        if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                            cancelled = true;
                        }
                    });
                    if confirmed {
                        pending.push(PendingAction {
                            command: CLEAR_IPV6_SECURITY,
                            params: Value::Null,
                            label: lang
                                .pick("清空 IPv6 安全事件", "Clear IPv6 security events")
                                .to_string(),
                        });
                        self.nt_confirm_clear = None;
                    }
                    if cancelled {
                        self.nt_confirm_clear = None;
                    }
                }
            });
        });
        ui.add_space(12.0);

        if let Some(view) = &view {
            if !view.trusted.is_empty() {
                ui.label(
                    design::muted(format!(
                        "{}: {}",
                        lang.pick("已信任", "Trusted"),
                        view.trusted.join(", ")
                    ))
                    .color(design::pal(ui).text2),
                );
                ui.add_space(8.0);
            }
            let ipv6_events: Vec<LanEventDto> = view
                .events
                .iter()
                .filter(|event| event.category.eq_ignore_ascii_case("ipv6"))
                .cloned()
                .collect();
            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let mut plan_slot = None;
                design::panel_head(ui, lang.pick("IPv6 安全事件", "IPv6 security events"), |ui| {
                    plan_slot = Some(lan_events_table_plan(
                        ui,
                        lang,
                        "lan_events_table",
                        false,
                        full_width,
                    ));
                    ui.label(
                        design::muted(ipv6_events.len().to_string())
                            .color(design::pal(ui).text3),
                    );
                });
                if ipv6_events.is_empty() {
                    design::empty(ui, lang.pick("暂无 IPv6 事件。", "No IPv6 events yet."));
                } else if let Some(plan) = plan_slot {
                    lan_events_table(ui, lang, plan, &ipv6_events, None, &mut pending);
                }
            });
            ui.add_space(12.0);
            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let mut plan_slot = None;
                design::panel_head(ui, lang.pick("IPv6 封禁", "IPv6 blocks"), |ui| {
                    plan_slot = Some(lan_blocks_table_plan(
                        ui,
                        lang,
                        "lan_blocks_table",
                        full_width,
                    ));
                    ui.label(
                        design::muted(view.blocks.len().to_string())
                            .color(design::pal(ui).text3),
                    );
                });
                if view.blocks.is_empty() {
                    design::empty(ui, lang.pick("当前没有 IPv6 封禁。", "No IPv6 blocks."));
                } else if let Some(plan) = plan_slot {
                    lan_blocks_table(ui, lang, plan, &view.blocks);
                }
            });
        }
        self.flush_actions(pending);
    }

    fn dns_security_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.dns_security_view.clone();
        let local_error = self.dns_security_error.clone();

        if let Some(view) = &view {
            let status = &view.status;
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("状态", "Status"),
                        if status.enabled {
                            lang.pick("已启用", "Enabled")
                        } else {
                            lang.pick("未启用", "Disabled")
                        },
                        if status.enabled {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat(lang.pick("事件数", "Events"), status.event_count.to_string()),
                    design::stat(
                        lang.pick("封禁数", "Blocked"),
                        status.blocked_count.to_string(),
                    ),
                ],
            );
            if let Some(err) = status
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|err| !err.is_empty())
            {
                ui.colored_label(
                    design::pal(ui).warn,
                    format!("{}: {err}", lang.pick("最近错误", "Last error")),
                );
            }
        } else if local_error.is_none() {
            ui.label(design::muted(lang.pick(
                "正在查询 DNS 安全状态…",
                "Loading DNS security status…",
            )));
        }
        if let Some(err) = &local_error {
            ui.colored_label(
                design::pal(ui).warn,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }

        design::panel(ui, |ui| {
            design::panel_head(
                ui,
                lang.pick(
                    "独立 DNS 监控（DNS 绕过计数 + TTL 追踪，默认关闭）",
                    "Independent DNS monitor (bypass count + TTL tracking, off by default)",
                ),
                |_| {},
            );
            design::panel_body(ui, |ui| {
                if let Some(err) = &self.dns_monitor_error {
                    ui.colored_label(
                        design::pal(ui).warn,
                        format!(
                            "{}: {err}",
                            lang.pick("DNS 监控查询失败", "DNS monitor query failed")
                        ),
                    );
                }
                let monitor = self.dns_monitor_view.clone();
                if let Some(monitor) = monitor {
                    let status = &monitor.status;
                    design::kv_row(ui, lang.pick("监控", "Monitor"), |ui| {
                        ui.label(if status.enabled {
                            lang.pick("已启用", "Enabled")
                        } else {
                            lang.pick("未启用", "Disabled")
                        });
                    });
                    design::kv_row(ui, lang.pick("采集", "Collecting"), |ui| {
                        ui.label(if status.collecting {
                            lang.pick("是", "yes")
                        } else {
                            lang.pick("否", "no")
                        });
                    });
                    design::kv_row(ui, "Npcap", |ui| {
                        ui.label(if status.npcap_available {
                            lang.pick("可用", "available")
                        } else {
                            lang.pick("不可用", "unavailable")
                        });
                    });
                    design::kv_row(ui, lang.pick("DNS 绕过", "DNS bypass"), |ui| {
                        ui.label(design::mono(status.bypass_count.to_string()));
                    });
                    design::kv_row(
                        ui,
                        lang.pick(
                            "TTL 域名(总/短/可疑)",
                            "TTL domains (total/short/suspicious)",
                        ),
                        |ui| {
                            ui.label(design::mono(format!(
                                "{}/{}/{}",
                                status.ttl_domains,
                                status.ttl_short_domains,
                                status.ttl_suspicious_domains
                            )));
                        },
                    );
                    if let Some(remote) = status
                        .bypass_last_remote
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                    {
                        ui.label(
                            design::muted(format!(
                                "{}: {} {}",
                                lang.pick("最近 DNS 绕过目标", "Last DNS bypass target"),
                                remote,
                                status
                                    .bypass_last_unix_ms
                                    .map(format_local_time)
                                    .unwrap_or_default()
                            ))
                            .color(design::pal(ui).text2),
                        );
                    }
                    if let Some(err) = status
                        .last_error
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                    {
                        ui.colored_label(
                            design::pal(ui).warn,
                            format!("{}: {err}", lang.pick("最近错误", "Last error")),
                        );
                    }
                    let mut desired = monitor.settings.enabled;
                    design::form_grid(ui, |grid| {
                        grid.item(
                            lang.pick("启用独立 DNS 监控", "Enable independent DNS monitor"),
                            Some(lang.pick(
                                "使用独立 Npcap 会话，仅解析 UDP/53 DNS 响应提取域名与 TTL，不保存原始报文",
                                "Separate Npcap session; parses UDP/53 responses for domains/TTL only, no raw packets stored",
                            )),
                            |ui| {
                                if ui
                                    .checkbox(&mut desired, lang.pick("启用", "Enable"))
                                    .changed()
                                {
                                    if desired && !monitor.settings.enabled {
                                        self.dns_monitor_confirm_enable = true;
                                    } else if !desired && monitor.settings.enabled {
                                        pending.push(PendingAction {
                                            command: CONFIGURE_DNS_MONITOR,
                                            params: json!({ "enabled": false }),
                                            label: lang
                                                .pick(
                                                    "关闭独立 DNS 监控",
                                                    "Disable independent DNS monitor",
                                                )
                                                .to_string(),
                                        });
                                        if let Some(view) = self.dns_monitor_view.as_mut() {
                                            view.settings.enabled = false;
                                            view.status.enabled = false;
                                            view.status.collecting = false;
                                        }
                                    }
                                }
                            },
                        );
                    });
                    if self.dns_monitor_confirm_enable {
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(
                                design::pal(ui).warn,
                                lang.pick(
                                    "开启后将启动独立 Npcap 抓包，仅解析 DNS 元数据（域名/TTL/绕过目标），不保存原始报文、不改变流量统计口径；启用后需重新确认隐私边界。",
                                    "Enabling starts a separate Npcap capture for DNS metadata only (domains/TTL/bypass target); raw packets are not stored and traffic statistics are unchanged.",
                                ),
                            );
                            if design::button(ui, lang.pick("确认开启", "Confirm enable")).clicked()
                            {
                                pending.push(PendingAction {
                                    command: CONFIGURE_DNS_MONITOR,
                                    params: json!({ "enabled": true }),
                                    label: lang
                                        .pick("开启独立 DNS 监控", "Enable independent DNS monitor")
                                        .to_string(),
                                });
                                self.dns_monitor_confirm_enable = false;
                                if let Some(view) = self.dns_monitor_view.as_mut() {
                                    view.settings.enabled = true;
                                    view.status.enabled = true;
                                }
                            }
                            if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                                self.dns_monitor_confirm_enable = false;
                            }
                        });
                    }
                } else if self.dns_monitor_error.is_none() {
                    ui.label(design::muted(lang.pick(
                        "正在查询独立 DNS 监控状态…",
                        "Loading DNS monitor status…",
                    )));
                }
            });
        });
        ui.add_space(12.0);

        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("DNS 安全事件操作", "DNS security actions"), |ui| {
                if design::button(ui, lang.pick("清空事件", "Clear events")).clicked() {
                    self.nt_confirm_clear = Some("dns_security");
                }
            });
            if self.nt_confirm_clear == Some("dns_security") {
                let mut confirmed = false;
                let mut cancelled = false;
                design::panel_body(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            design::pal(ui).warn,
                            lang.pick(
                                "确认清空全部 DNS 安全事件？",
                                "Clear all DNS security events?",
                            ),
                        );
                        if design::button(ui, lang.pick("确认清空", "Confirm clear")).clicked() {
                            confirmed = true;
                        }
                        if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                            cancelled = true;
                        }
                    });
                });
                if confirmed {
                    pending.push(PendingAction {
                        command: CLEAR_DNS_SECURITY,
                        params: Value::Null,
                        label: lang
                            .pick("清空 DNS 安全事件", "Clear DNS security events")
                            .to_string(),
                    });
                    self.nt_confirm_clear = None;
                }
                if cancelled {
                    self.nt_confirm_clear = None;
                }
            }
        });
        ui.add_space(12.0);

        if let Some(view) = &view {
            design::panel(ui, |ui| {
                design::panel_head(
                    ui,
                    lang.pick("已信任 / 学习到的域名", "Trusted / learned domains"),
                    |_| {},
                );
                design::panel_body(ui, |ui| {
                    if view.trusted.is_empty() {
                        ui.label(
                            design::muted(lang.pick(
                                "暂无信任或学习记录。",
                                "No trusted or learned entries yet.",
                            ))
                            .color(design::pal(ui).text3),
                        );
                    } else {
                        ui.label(view.trusted.join(", "));
                    }
                });
            });
            ui.add_space(12.0);
            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let mut plan_slot = None;
                design::panel_head(ui, lang.pick("DNS 安全事件", "DNS security events"), |ui| {
                    plan_slot = Some(lan_events_table_plan(
                        ui,
                        lang,
                        "lan_events_table",
                        false,
                        full_width,
                    ));
                    ui.label(
                        design::muted(view.events.len().to_string())
                            .color(design::pal(ui).text3),
                    );
                });
                if view.events.is_empty() {
                    design::empty(
                        ui,
                        lang.pick("暂无 DNS 安全事件。", "No DNS security events yet."),
                    );
                } else if let Some(plan) = plan_slot {
                    lan_events_table(ui, lang, plan, &view.events, None, &mut pending);
                }
            });
            if !view.blocks.is_empty() {
                ui.add_space(12.0);
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let mut plan_slot = None;
                    design::panel_head(ui, lang.pick("DNS 封禁", "DNS blocks"), |ui| {
                        plan_slot = Some(lan_blocks_table_plan(
                            ui,
                            lang,
                            "lan_blocks_table",
                            full_width,
                        ));
                        ui.label(
                            design::muted(view.blocks.len().to_string())
                                .color(design::pal(ui).text3),
                        );
                    });
                    if let Some(plan) = plan_slot {
                        lan_blocks_table(ui, lang, plan, &view.blocks);
                    }
                });
            }
        }
        self.flush_actions(pending);
    }

    fn name_resolution_section(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.name_res_view.clone();
        let local_error = self.name_res_error.clone();

        if let Some(view) = &view {
            let status = &view.status;
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("状态", "Status"),
                        if status.enabled {
                            lang.pick("已启用", "Enabled")
                        } else {
                            lang.pick("未启用", "Disabled")
                        },
                        if status.enabled {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat(lang.pick("事件数", "Events"), status.event_count.to_string()),
                    design::stat(
                        lang.pick("封禁数", "Blocked"),
                        status.blocked_count.to_string(),
                    ),
                ],
            );
            if let Some(err) = status
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|err| !err.is_empty())
            {
                ui.colored_label(
                    design::pal(ui).warn,
                    format!("{}: {err}", lang.pick("最近错误", "Last error")),
                );
            }
        } else if local_error.is_none() {
            ui.label(design::muted(lang.pick(
                "正在查询名称解析安全状态…",
                "Loading name resolution security status…",
            )));
        }
        if let Some(err) = &local_error {
            ui.colored_label(
                design::pal(ui).warn,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }

        design::panel(ui, |ui| {
            design::panel_head(
                ui,
                lang.pick("名称解析事件操作", "Name resolution actions"),
                |ui| {
                    if design::button(ui, lang.pick("清空事件", "Clear events")).clicked() {
                        self.nt_confirm_clear = Some("name_resolution");
                    }
                },
            );
            if self.nt_confirm_clear == Some("name_resolution") {
                let mut confirmed = false;
                let mut cancelled = false;
                design::panel_body(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            design::pal(ui).warn,
                            lang.pick(
                                "确认清空全部名称解析安全事件？",
                                "Clear all name resolution security events?",
                            ),
                        );
                        if design::button(ui, lang.pick("确认清空", "Confirm clear")).clicked() {
                            confirmed = true;
                        }
                        if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                            cancelled = true;
                        }
                    });
                });
                if confirmed {
                    pending.push(PendingAction {
                        command: CLEAR_NAME_RESOLUTION,
                        params: Value::Null,
                        label: lang
                            .pick("清空名称解析安全事件", "Clear name resolution events")
                            .to_string(),
                    });
                    self.nt_confirm_clear = None;
                }
                if cancelled {
                    self.nt_confirm_clear = None;
                }
            }
        });
        ui.add_space(12.0);

        if let Some(view) = &view {
            design::panel(ui, |ui| {
                design::panel_head(
                    ui,
                    lang.pick("已信任 / 学习到的名称", "Trusted / learned names"),
                    |_| {},
                );
                design::panel_body(ui, |ui| {
                    if view.trusted.is_empty() {
                        ui.label(
                            design::muted(lang.pick(
                                "暂无信任或学习记录。",
                                "No trusted or learned entries yet.",
                            ))
                            .color(design::pal(ui).text3),
                        );
                    } else {
                        ui.label(view.trusted.join(", "));
                    }
                });
            });
            ui.add_space(12.0);
            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let mut plan_slot = None;
                design::panel_head(
                    ui,
                    lang.pick("名称解析事件", "Name resolution events"),
                    |ui| {
                        plan_slot = Some(lan_events_table_plan(
                            ui,
                            lang,
                            "lan_events_table",
                            false,
                            full_width,
                        ));
                        ui.label(
                            design::muted(view.events.len().to_string())
                                .color(design::pal(ui).text3),
                        );
                    },
                );
                if view.events.is_empty() {
                    design::empty(
                        ui,
                        lang.pick("暂无名称解析安全事件。", "No name resolution events yet."),
                    );
                } else if let Some(plan) = plan_slot {
                    lan_events_table(ui, lang, plan, &view.events, None, &mut pending);
                }
            });
            if !view.blocks.is_empty() {
                ui.add_space(12.0);
                design::panel(ui, |ui| {
                    let full_width = ui.available_width();
                    let mut plan_slot = None;
                    design::panel_head(
                        ui,
                        lang.pick("名称解析封禁", "Name resolution blocks"),
                        |ui| {
                            plan_slot = Some(lan_blocks_table_plan(
                                ui,
                                lang,
                                "lan_blocks_table",
                                full_width,
                            ));
                            ui.label(
                                design::muted(view.blocks.len().to_string())
                                    .color(design::pal(ui).text3),
                            );
                        },
                    );
                    if let Some(plan) = plan_slot {
                        lan_blocks_table(ui, lang, plan, &view.blocks);
                    }
                });
            }
        }
        self.flush_actions(pending);
    }

    fn logs_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.audit_view.clone();
        let local_error = self.audit_error.clone();
        let mut requery = false;

        let total = view.as_ref().map_or(0, |v| v.total);
        let collecting_cell = match view.as_ref().map(|v| v.collecting) {
            Some(true) => design::stat_tone(
                lang.pick("采集", "Collecting"),
                lang.pick("采集中", "Collecting"),
                design::Tone::Ok,
            ),
            Some(false) => design::stat_tone(
                lang.pick("采集", "Collecting"),
                lang.pick("未采集", "Not collecting"),
                design::Tone::Warn,
            ),
            None => design::stat_tone(lang.pick("采集", "Collecting"), "-", design::Tone::Mute),
        };
        design::stats_strip(
            ui,
            &[
                design::stat(lang.pick("总条数", "Total"), total.to_string()),
                collecting_cell,
            ],
        );
        let last_error = view
            .as_ref()
            .and_then(|v| v.last_error.clone())
            .or(local_error);
        if let Some(err) = &last_error {
            ui.colored_label(
                design::pal(ui).bad,
                format!("{}: {err}", lang.pick("最近错误", "Last error")),
            );
            ui.add_space(8.0);
        }

        let dns_retention = view.as_ref().map_or(7, |v| v.settings.dns_retention_days);
        let before_audit = (
            self.audit_enabled_input,
            self.audit_domain_lookup_input,
            self.audit_retention_input,
        );
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("审计设置", "Audit settings"), |_| {});
            design::form_grid_with_columns(ui, 2, |grid| {
                grid.item(lang.pick("采集选项", "Collection options"), None, |ui| {
                    ui.checkbox(
                        &mut self.audit_enabled_input,
                        lang.pick("启用审计", "Enable audit"),
                    );
                    ui.checkbox(
                        &mut self.audit_domain_lookup_input,
                        lang.pick("域名推测", "Domain lookup"),
                    );
                });
                grid.item(lang.pick("审计保留期", "Audit retention"), None, |ui| {
                    let selected = retention_label(self.audit_retention_input, lang);
                    egui::ComboBox::from_id_salt("audit_retention")
                        .selected_text(selected)
                        .show_ui(ui, |ui| {
                            for index in 0..RETENTION_VALUES.len() {
                                let label = retention_label(index, lang);
                                ui.selectable_value(&mut self.audit_retention_input, index, label);
                            }
                        });
                });
            });
        });
        let after_audit = (
            self.audit_enabled_input,
            self.audit_domain_lookup_input,
            self.audit_retention_input,
        );
        if before_audit != after_audit {
            self.schedule_auto_save(PendingAction {
                command: AUDIT_CONFIGURE,
                params: json!({
                    "auditEnabled": self.audit_enabled_input,
                    "auditDomainLookup": self.audit_domain_lookup_input,
                    "auditRetentionDays": retention_value(self.audit_retention_input),
                    "dnsRetentionDays": dns_retention,
                }),
                label: lang
                    .pick("应用审计设置", "Apply audit settings")
                    .to_string(),
            });
        }
        ui.add_space(12.0);

        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                lang.pick("本地时间", "Local time"),
                lang.pick("类型", "Kind"),
                lang.pick("进程", "Process"),
                lang.pick("远端", "Remote"),
                lang.pick("域名", "Domain"),
            ];
            let widths = [150.0, 64.0, 160.0, 160.0, 240.0];
            let mut plan_slot = None;
            design::panel_toolbar(ui, |ui| {
                ui.label(lang.pick("类型", "Kind"));
                let before_kind = self.audit_kind.clone();
                egui::ComboBox::from_id_salt("audit_kind_filter")
                    .selected_text(audit_filter_label(&before_kind, lang))
                    .show_ui(ui, |ui| {
                        for kind in AUDIT_KINDS {
                            ui.selectable_value(
                                &mut self.audit_kind,
                                kind.to_string(),
                                audit_filter_label(kind, lang),
                            );
                        }
                    });
                if self.audit_kind != before_kind {
                    self.audit_page = 1;
                    requery = true;
                }
                let response = ui.add(
                    egui::TextEdit::singleline(&mut self.audit_search_input)
                        .hint_text(
                            lang.pick("搜索进程、地址或域名", "Search process, address or domain"),
                        )
                        .desired_width(240.0),
                );
                let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if design::button(ui, lang.pick("查询", "Search")).clicked() || enter {
                    self.audit_search = self.audit_search_input.trim().to_string();
                    self.audit_page = 1;
                    requery = true;
                }
                if design::danger_button(ui, lang.pick("清空记录", "Clear records")).clicked() {
                    self.nt_confirm_clear = Some("audit");
                }
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "audit_table",
                    &labels,
                    &widths,
                    full_width,
                ));
            });
            if self.nt_confirm_clear == Some("audit") {
                design::panel_toolbar(ui, |ui| {
                    ui.colored_label(
                        design::pal(ui).bad,
                        lang.pick("确认清空全部审计记录？", "Clear all audit records?"),
                    );
                    if design::danger_button(ui, lang.pick("确认清空", "Confirm clear")).clicked() {
                        pending.push(PendingAction {
                            command: AUDIT_CLEAR,
                            params: Value::Null,
                            label: lang.pick("清空审计记录", "Clear audit records").to_string(),
                        });
                        self.nt_confirm_clear = None;
                    }
                    if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                        self.nt_confirm_clear = None;
                    }
                });
            }
            match &view {
                None => {
                    design::empty(ui, lang.pick("暂无审计记录。", "No audit records yet."));
                }
                Some(view) if view.events.is_empty() => {
                    design::empty(
                        ui,
                        lang.pick(
                            "没有匹配当前条件的审计记录。",
                            "No audit records match the current filter.",
                        ),
                    );
                }
                Some(view) => {
                    let mut events = view.events.clone();
                    let Some(plan) = plan_slot else {
                        return;
                    };
                    render_plan_table_with(
                        ui,
                        lang,
                        plan,
                        &mut events,
                        |event, column| match column {
                            0 => event.time_unix_ms.to_string(),
                            1 => event.kind.clone(),
                            2 => event.process_path.clone(),
                            3 => format!("{}:{}", event.remote_address, event.remote_port),
                            _ => event.domain.clone().unwrap_or_default(),
                        },
                        |ui, event, column| match column {
                            0 => {
                                ui.label(design::mono(format_local_time(event.time_unix_ms)));
                            }
                            1 => {
                                let tone = match event.kind.as_str() {
                                    "connect" => Some(design::Tone::Ok),
                                    "blocked" => Some(design::Tone::Bad),
                                    _ => None,
                                };
                                match tone {
                                    Some(tone) => {
                                        design::chip(ui, audit_kind_label(&event.kind, lang), tone);
                                    }
                                    None => {
                                        ui.label(audit_kind_label(&event.kind, lang));
                                    }
                                }
                            }
                            2 => match display_file_name(&event.process_path) {
                                Some(name) => {
                                    ui.label(name).on_hover_text(event.process_path.as_str());
                                }
                                None => {
                                    ui.label("-");
                                }
                            },
                            3 => {
                                let remote = if event.remote_address.trim().is_empty() {
                                    "-".to_string()
                                } else {
                                    format!("{}:{}", event.remote_address, event.remote_port)
                                };
                                ui.label(design::mono(remote.clone())).on_hover_text(remote);
                            }
                            _ => {
                                let domain = audit_domain_label(
                                    event.domain.as_deref(),
                                    event.domain_is_guess,
                                    lang,
                                );
                                ui.label(domain.as_str()).on_hover_text(domain.as_str());
                            }
                        },
                        |_, _| {},
                        None,
                    );
                }
            }
        });
        if requery {
            self.audit_requery_pending = true;
        }
        if self.audit_requery_pending {
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::Audit, now) {
                self.spawn_audit_query();
            }
        }
        self.flush_actions(pending);
    }

    fn dns_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.dns_view.clone();
        let local_error = self.dns_error.clone();
        let mut requery = false;

        let total = view.as_ref().map_or(0, |v| v.total);
        let collecting_cell = match view.as_ref().map(|v| v.collecting) {
            Some(true) => design::stat_tone(
                lang.pick("采集", "Collecting"),
                lang.pick("采集中", "Collecting"),
                design::Tone::Ok,
            ),
            Some(false) => design::stat_tone(
                lang.pick("采集", "Collecting"),
                lang.pick("未采集", "Not collecting"),
                design::Tone::Warn,
            ),
            None => design::stat_tone(lang.pick("采集", "Collecting"), "-", design::Tone::Mute),
        };
        design::stats_strip(
            ui,
            &[
                design::stat(lang.pick("总条数", "Total"), total.to_string()),
                collecting_cell,
            ],
        );
        let last_error = view
            .as_ref()
            .and_then(|v| v.last_error.clone())
            .or(local_error);
        if let Some(err) = &last_error {
            ui.colored_label(
                design::pal(ui).bad,
                format!("{}: {err}", lang.pick("最近错误", "Last error")),
            );
            ui.add_space(8.0);
        }

        let before_dns_retention = self.dns_retention_input;
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("采集设置", "Collection settings"), |_| {});
            design::form_grid(ui, |grid| {
                grid.item(lang.pick("DNS 保留期", "DNS retention"), None, |ui| {
                    let selected = retention_label(self.dns_retention_input, lang);
                    egui::ComboBox::from_id_salt("dns_retention")
                        .selected_text(selected)
                        .show_ui(ui, |ui| {
                            for index in 0..RETENTION_VALUES.len() {
                                let label = retention_label(index, lang);
                                ui.selectable_value(&mut self.dns_retention_input, index, label);
                            }
                        });
                });
            });
        });
        if before_dns_retention != self.dns_retention_input {
            self.schedule_auto_save(PendingAction {
                command: AUDIT_CONFIGURE,
                params: json!({
                    "dnsRetentionDays": retention_value(self.dns_retention_input),
                }),
                label: lang.pick("应用 DNS 设置", "Apply DNS settings").to_string(),
            });
        }
        ui.add_space(12.0);

        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                lang.pick("本地时间", "Local time"),
                lang.pick("进程", "Process"),
                "PID",
                lang.pick("查询域名", "Query name"),
                lang.pick("状态", "Status"),
            ];
            let widths = [150.0, 160.0, 64.0, 240.0, 110.0];
            let mut plan_slot = None;
            design::panel_toolbar(ui, |ui| {
                let response = ui.add(
                    egui::TextEdit::singleline(&mut self.dns_search_input)
                        .hint_text(lang.pick("搜索进程或域名", "Search process or domain"))
                        .desired_width(280.0),
                );
                let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if design::button(ui, lang.pick("查询", "Search")).clicked() || enter {
                    self.dns_search = self.dns_search_input.trim().to_string();
                    self.dns_offset = 0;
                    requery = true;
                }
                if design::danger_button(ui, lang.pick("清空 DNS 记录", "Clear DNS records"))
                    .clicked()
                {
                    self.nt_confirm_clear = Some("dns");
                }
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "dns_records_table",
                    &labels,
                    &widths,
                    full_width,
                ));
            });
            if self.nt_confirm_clear == Some("dns") {
                design::panel_toolbar(ui, |ui| {
                    ui.colored_label(
                        design::pal(ui).bad,
                        lang.pick("确认清空全部 DNS 记录？", "Clear all DNS records?"),
                    );
                    if design::danger_button(ui, lang.pick("确认清空", "Confirm clear")).clicked() {
                        pending.push(PendingAction {
                            command: CLEAR_DNS,
                            params: Value::Null,
                            label: lang.pick("清空 DNS 记录", "Clear DNS records").to_string(),
                        });
                        self.nt_confirm_clear = None;
                    }
                    if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                        self.nt_confirm_clear = None;
                    }
                });
            }
            match &view {
                None => {
                    design::empty(ui, lang.pick("暂无 DNS 记录。", "No DNS records yet."));
                }
                Some(view) if view.records.is_empty() => {
                    design::empty(
                        ui,
                        lang.pick(
                            "没有匹配当前条件的 DNS 记录。",
                            "No DNS records match the current filter.",
                        ),
                    );
                }
                Some(view) => {
                    let mut records = view.records.clone();
                    let Some(plan) = plan_slot else {
                        return;
                    };
                    render_plan_table_with(
                        ui,
                        lang,
                        plan,
                        &mut records,
                        |record, column| match column {
                            0 => record.time_unix_ms.to_string(),
                            1 => record.process_name.clone(),
                            2 => record.pid.to_string(),
                            3 => record.query_name.clone(),
                            _ => record.status.clone(),
                        },
                        |ui, record, column| match column {
                            0 => {
                                ui.label(design::mono(format_local_time(record.time_unix_ms)));
                            }
                            1 => {
                                let name = if record.process_name.trim().is_empty() {
                                    format!("PID {}", record.pid)
                                } else {
                                    record.process_name.clone()
                                };
                                let hover = if record.process_path.trim().is_empty() {
                                    name.clone()
                                } else {
                                    record.process_path.clone()
                                };
                                ui.label(name.as_str()).on_hover_text(hover.as_str());
                            }
                            2 => {
                                design::num_cell(ui, record.pid.to_string());
                            }
                            3 => {
                                ui.label(design::mono(record.query_name.clone()))
                                    .on_hover_text(record.query_name.as_str());
                            }
                            _ => {
                                let status = record.status.trim();
                                if status.is_empty() {
                                    ui.label("-");
                                } else {
                                    let tone = match status.to_ascii_uppercase().as_str() {
                                        "OK" => design::Tone::Ok,
                                        "NXDOMAIN" => design::Tone::Warn,
                                        _ => design::Tone::Mute,
                                    };
                                    design::chip(ui, status, tone).on_hover_text(status);
                                }
                            }
                        },
                        |_, _| {},
                        None,
                    );
                }
            }
        });
        if requery {
            self.dns_requery_pending = true;
        }
        if self.dns_requery_pending {
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::Dns, now) {
                self.spawn_dns_query();
            }
        }
        self.flush_actions(pending);
    }

    fn traffic_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.traffic_view.clone();
        let local_error = self.traffic_error.clone();

        if let Some(view) = &view {
            let status = &view.status;
            if !status.npcap_available {
                let mut warning = format!(
                    "{}: {}",
                    lang.pick(
                        "未检测到 Npcap，流量统计不可用",
                        "Npcap is not available; traffic stats are disabled",
                    ),
                    lang.pick(
                        "请安装 Npcap（安装时勾选 WinPcap 兼容模式），并确认 WinAppGuard 服务以管理员权限运行。",
                        "Install Npcap (enable WinPcap compatible mode) and ensure the WinAppGuard service runs as administrator.",
                    ),
                );
                if let Some(err) = status
                    .last_error
                    .as_deref()
                    .map(str::trim)
                    .filter(|err| !err.is_empty())
                {
                    warning.push_str(&format!("\n{}: {err}", lang.pick("最近错误", "Last error")));
                }
                egui::Frame::group(ui.style())
                    .stroke(egui::Stroke::new(1.0, TRAFFIC_WARN_COLOR))
                    .show(ui, |ui| {
                        ui.colored_label(TRAFFIC_WARN_COLOR, egui::RichText::new(warning).strong());
                    });
                ui.add_space(4.0);
            } else {
                ui.horizontal(|ui| {
                    let version = status
                        .npcap_version
                        .as_deref()
                        .map(str::trim)
                        .filter(|version| !version.is_empty());
                    let text = match version {
                        Some(version) => format!("Npcap {version}"),
                        None => "Npcap".to_string(),
                    };
                    let resp = ui.label(text);
                    if let Some(path) = status
                        .wpcap_path
                        .as_deref()
                        .map(str::trim)
                        .filter(|path| !path.is_empty())
                    {
                        resp.on_hover_text(format!("wpcap: {path}"));
                    }
                });
            }

            let (state_text, state_tone) = if !status.collecting {
                (lang.pick("未采集", "Not collecting"), design::Tone::Warn)
            } else if status.paused {
                (lang.pick("已暂停", "Paused"), design::Tone::Warn)
            } else {
                (lang.pick("采集中", "Collecting"), design::Tone::Ok)
            };
            let adapter_value = if status.failed_adapter_count > 0 {
                format!(
                    "{} ({} {})",
                    status.adapter_count,
                    lang.pick("失败", "failed"),
                    status.failed_adapter_count
                )
            } else {
                status.adapter_count.to_string()
            };
            let adapter_cell = if status.failed_adapter_count > 0 {
                design::stat_tone(
                    lang.pick("网卡", "Adapters"),
                    adapter_value,
                    design::Tone::Warn,
                )
            } else {
                design::stat(lang.pick("网卡", "Adapters"), adapter_value)
            };
            let pps_value = if status.sampled {
                format!("~{}", status.pps)
            } else {
                status.pps.to_string()
            };
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("采集状态", "Capture status"),
                        state_text,
                        state_tone,
                    ),
                    design::stat(
                        lang.pick("上传速率", "Upload rate"),
                        format!("{}/s", format_bytes(status.rate_out_bps)),
                    ),
                    design::stat(
                        lang.pick("下载速率", "Download rate"),
                        format!("{}/s", format_bytes(status.rate_in_bps)),
                    ),
                    adapter_cell,
                    design::stat(
                        lang.pick("程序数", "Programs"),
                        view.programs.len().to_string(),
                    ),
                    design::stat("PPS", pps_value),
                    design::stat(lang.pick("丢包", "Dropped"), status.dropped.to_string()),
                ],
            );
        }
        let last_error = view
            .as_ref()
            .and_then(|v| {
                v.status
                    .last_error
                    .as_deref()
                    .map(str::trim)
                    .filter(|err| !err.is_empty())
                    .map(str::to_string)
            })
            .or(local_error);
        if let Some(err) = &last_error {
            ui.colored_label(
                TRAFFIC_WARN_COLOR,
                format!("{}: {err}", lang.pick("最近错误", "Last error")),
            );
        }
        ui.add_space(4.0);

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(12.0, 8.0);
            if let Some(view) = &view {
                let status = &view.status;
                let hover = view
                    .adapters
                    .iter()
                    .map(|adapter| {
                        let mut line =
                            format!("{} ({}) {}", adapter.device, adapter.name, adapter.state);
                        if let Some(err) = adapter
                            .last_error
                            .as_deref()
                            .map(str::trim)
                            .filter(|err| !err.is_empty())
                        {
                            line.push_str(" - ");
                            line.push_str(err);
                        }
                        line
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let label_resp = ui.label(design::label(lang.pick("监听网卡", "Capture adapter")));
                if !hover.is_empty() {
                    label_resp.on_hover_text(hover);
                }
                let selected_device = status
                    .device_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|name| !name.is_empty());
                let mut device_options: Vec<(String, String)> = view
                    .devices
                    .iter()
                    .map(|device| (device.device.clone(), device.name.clone()))
                    .collect();
                for adapter in &view.adapters {
                    if !device_options
                        .iter()
                        .any(|(device, _)| device.eq_ignore_ascii_case(adapter.device.as_str()))
                    {
                        device_options.push((adapter.device.clone(), adapter.name.clone()));
                    }
                }
                let selected_text = if status.default_route_only {
                    lang.pick("默认路由网卡", "Default route adapter")
                        .to_string()
                } else if let Some(name) = selected_device {
                    device_options
                        .iter()
                        .find(|(device, description)| {
                            device.eq_ignore_ascii_case(name)
                                || description.eq_ignore_ascii_case(name)
                        })
                        .map(|(device, description)| {
                            if description.trim().is_empty() {
                                device.clone()
                            } else {
                                description.clone()
                            }
                        })
                        .unwrap_or_else(|| name.to_string())
                } else {
                    lang.pick("全部网卡", "All adapters").to_string()
                };
                let mut selection: Option<(String, bool)> = None;
                egui::ComboBox::from_id_salt("traffic_adapter_select")
                    .selected_text(selected_text)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(
                                selected_device.is_none() && !status.default_route_only,
                                lang.pick("全部网卡", "All adapters"),
                            )
                            .clicked()
                        {
                            selection = Some((String::new(), false));
                        }
                        if ui
                            .selectable_label(
                                status.default_route_only,
                                lang.pick("默认路由网卡", "Default route adapter"),
                            )
                            .clicked()
                        {
                            selection = Some((String::new(), true));
                        }
                        for (device, description) in &device_options {
                            let label = if description.trim().is_empty() {
                                device.clone()
                            } else {
                                description.clone()
                            };
                            let selected = selected_device.is_some_and(|name| {
                                device.eq_ignore_ascii_case(name)
                                    || description.eq_ignore_ascii_case(name)
                            });
                            if ui.selectable_label(selected, label).clicked() {
                                selection = Some((device.clone(), false));
                            }
                        }
                    });
                if let Some((device_name, default_route_only)) = selection {
                    pending.push(PendingAction {
                        command: CONFIGURE_TRAFFIC,
                        params: json!({
                            "deviceName": device_name,
                            "defaultRouteOnly": default_route_only,
                        }),
                        label: lang
                            .pick("切换流量采集网卡", "Change traffic capture adapter")
                            .to_string(),
                    });
                }
                let paused = status.paused;
                let label = if paused {
                    lang.pick("继续采集", "Resume")
                } else {
                    lang.pick("暂停采集", "Pause")
                };
                if design::primary_button(ui, label).clicked() {
                    pending.push(PendingAction {
                        command: CONFIGURE_TRAFFIC,
                        params: json!({ "paused": !paused }),
                        label: label.to_string(),
                    });
                }
            }
            if design::button(ui, lang.pick("清空", "Clear")).clicked() {
                self.traffic_confirm_clear = true;
            }
        });
        if self.traffic_confirm_clear {
            ui.horizontal(|ui| {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    lang.pick(
                        "确认清空全部流量统计（累计值清零并重置趋势图）？",
                        "Clear all traffic stats (totals reset and chart cleared)?",
                    ),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    pending.push(PendingAction {
                        command: CLEAR_TRAFFIC,
                        params: Value::Null,
                        label: lang.pick("清空流量统计", "Clear traffic stats").to_string(),
                    });
                    self.traffic_confirm_clear = false;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    self.traffic_confirm_clear = false;
                }
            });
        }
        if let Some(view) = &view {
            if view.status.sampled {
                egui::Frame::group(ui.style())
                    .stroke(egui::Stroke::new(1.0, TRAFFIC_CAUTION_COLOR))
                    .show(ui, |ui| {
                        ui.colored_label(
                            TRAFFIC_CAUTION_COLOR,
                            egui::RichText::new(lang.pick(
                                "高流量采样估算中（1/N 估算，数值为近似值）",
                                "High traffic sampling active (estimated values)",
                            ))
                            .strong(),
                        );
                    });
                ui.add_space(4.0);
            }
        }
        ui.add_space(6.0);

        let Some(view) = view else {
            if let Some(err) = &last_error {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    format!(
                        "{}: {err}",
                        lang.pick("流量查询失败", "Traffic query failed")
                    ),
                );
            } else {
                ui.label(lang.pick(
                    "暂无流量统计数据，等待服务采集…",
                    "No traffic stats yet; waiting for the service to collect.",
                ));
            }
            self.flush_actions(pending);
            return;
        };

        design::panel(ui, |ui| {
            let peak_in = traffic_series_peak(&view.series.bytes_in);
            let peak_out = traffic_series_peak(&view.series.bytes_out);
            let p = design::pal(ui);
            design::panel_head(
                ui,
                lang.pick("实时速率", "Real-time rate"),
                |ui| {
                    ui.label(
                        design::muted(format!(
                            "{} {} · {} {}",
                            lang.pick("下载峰值", "Download peak"),
                            format_bytes(peak_in),
                            lang.pick("上传峰值", "Upload peak"),
                            format_bytes(peak_out)
                        ))
                        .color(p.text3),
                    );
                },
            );
            design::panel_body(ui, |ui| {
                if peak_in.max(peak_out) == 0 {
                    design::empty(
                        ui,
                        lang.pick("暂无可绘制的流量数据", "No traffic data to plot yet"),
                    );
                } else {
                    traffic_series_chart(ui, lang, &view.series);
                }
                ui.vertical_centered(|ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        let (line_rect, _) = ui
                            .allocate_exact_size(egui::vec2(28.0, 18.0), egui::Sense::hover());
                        ui.painter().line_segment(
                            [
                                egui::pos2(line_rect.left(), line_rect.center().y),
                                egui::pos2(line_rect.right(), line_rect.center().y),
                            ],
                            egui::Stroke::new(2.0, TRAFFIC_IN_COLOR),
                        );
                        ui.label(design::label(lang.pick("下载", "Download")).color(TRAFFIC_IN_COLOR));
                        ui.add_space(20.0);
                        let (line_rect, _) = ui
                            .allocate_exact_size(egui::vec2(28.0, 18.0), egui::Sense::hover());
                        ui.painter().line_segment(
                            [
                                egui::pos2(line_rect.left(), line_rect.center().y),
                                egui::pos2(line_rect.right(), line_rect.center().y),
                            ],
                            egui::Stroke::new(2.0, TRAFFIC_OUT_COLOR),
                        );
                        ui.label(design::label(lang.pick("上传", "Upload")).color(TRAFFIC_OUT_COLOR));
                    });
                });
            });
        });
        ui.add_space(12.0);

        let view_programs = view.programs.clone();
        let view_adapters = view.adapters.clone();
        let mut new_search = self.traffic_search.clone();

        let mut render_programs = |ui: &mut egui::Ui| {
            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let labels = vec![
                    lang.text(Text::ColumnProcess),
                    lang.text(Text::ColumnPath),
                    lang.pick("上传", "Upload"),
                    lang.pick("下载", "Download"),
                    lang.pick("总计", "Total"),
                    lang.pick("最后活动", "Last active"),
                ];
                let defaults = vec![150.0, 220.0, 86.0, 86.0, 86.0, 150.0];
                let mut head_plan = None;
                let p = design::pal(ui);
                let head = ui.horizontal(|ui| {
                    ui.set_min_height(36.0);
                    ui.add_space(14.0);
                    ui.label(design::title(lang.pick("程序流量", "Program traffic")));
                    ui.add(
                        egui::TextEdit::singleline(&mut new_search)
                            .hint_text(lang.pick(
                                "按程序名、路径或 PID 过滤",
                                "Filter by program, path or PID",
                            ))
                            .desired_width(240.0),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(14.0);
                        head_plan = Some(head_table_plan(
                            ui,
                            lang,
                            "traffic_programs",
                            &labels,
                            &defaults,
                            full_width,
                        ));
                    });
                });
                ui.painter().hline(
                    head.response.rect.x_range(),
                    head.response.rect.bottom(),
                    egui::Stroke::new(1.0, p.border),
                );
                let mut plan = head_plan.expect("traffic programs table plan");
                if view_programs.is_empty() {
                    design::empty(
                        ui,
                        lang.pick(
                            "本次服务运行以来还没有统计到任何程序流量",
                            "No program traffic has been recorded since the service started",
                        ),
                    );
                    return;
                }
                let search = new_search.trim().to_string();
                let mut filtered = filtered_traffic_programs(&view_programs, &search);
                if filtered.is_empty() {
                    design::empty(
                        ui,
                        lang.pick(
                            "没有匹配当前过滤条件的程序流量。",
                            "No program traffic matches the current filter.",
                        ),
                    );
                    return;
                }
                table_sorted_rows(&mut filtered, &plan, |program, column| match column {
                    0 => program.name.clone(),
                    1 => program
                        .path
                        .as_deref()
                        .map(str::to_string)
                        .unwrap_or_default(),
                    2 => format!("{:020}", program.bytes_out),
                    3 => format!("{:020}", program.bytes_in),
                    4 => format!("{:020}", program.bytes_in.saturating_add(program.bytes_out)),
                    5 => format!("{:020}", program.last_seen_unix_ms.max(0)),
                    _ => String::new(),
                });
                let visible = plan.visible.clone();
                let mut pending_sort = None;
                table_scroll_ui(ui, "traffic_programs", |ui| {
                    let table = egui_extras::TableBuilder::new(ui)
                        .id_salt("traffic_programs")
                        .striped(false)
                        .resizable(true)
                        .auto_shrink([false, false])
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                    let table = table_add_columns(table, &plan.widths);
                    table
                        .header(28.0, |header| {
                            table_sortable_header(header, lang, &plan, &mut pending_sort);
                        })
                        .body(|body| {
                            body.rows(32.0, filtered.len(), |mut row| {
                                let program = filtered[row.index()];
                                for column in &visible {
                                    match column {
                                        0 => row.col(|ui| {
                                            let name = if program.name.trim().is_empty() {
                                                program.key.as_str()
                                            } else {
                                                program.name.as_str()
                                            };
                                            let mut hover = name.to_string();
                                            if !program.pids.is_empty() {
                                                let pids = program
                                                    .pids
                                                    .iter()
                                                    .map(u32::to_string)
                                                    .collect::<Vec<_>>()
                                                    .join(", ");
                                                hover.push_str(&format!("\nPID: {pids}"));
                                            }
                                            if !program.key.trim().is_empty() {
                                                hover.push_str(&format!("\n{}", program.key));
                                            }
                                            ui.label(name).on_hover_text(hover);
                                        }),
                                        1 => row.col(|ui| {
                                            let path = program
                                                .path
                                                .as_deref()
                                                .map(str::trim)
                                                .filter(|path| !path.is_empty());
                                            match path {
                                                Some(path) if program.is_path_known => {
                                                    ui.label(design::mono(path))
                                                        .on_hover_text(path);
                                                }
                                                Some(path) => {
                                                    ui.label(
                                                        lang.pick("(无法获取)", "(unavailable)"),
                                                    )
                                                    .on_hover_text(path);
                                                }
                                                None => {
                                                    ui.label(
                                                        lang.pick("(无法获取)", "(unavailable)"),
                                                    )
                                                    .on_hover_text(program.key.as_str());
                                                }
                                            }
                                        }),
                                        2 => row.col(|ui| {
                                            design::num_cell(ui, format_bytes(program.bytes_out));
                                        }),
                                        3 => row.col(|ui| {
                                            design::num_cell(ui, format_bytes(program.bytes_in));
                                        }),
                                        4 => row.col(|ui| {
                                            design::num_cell(
                                                ui,
                                                format_bytes(
                                                    program
                                                        .bytes_in
                                                        .saturating_add(program.bytes_out),
                                                ),
                                            );
                                        }),
                                        5 => row.col(|ui| {
                                            let last = if program.last_seen_unix_ms > 0 {
                                                format_local_time(program.last_seen_unix_ms)
                                            } else {
                                                "-".to_string()
                                            };
                                            ui.label(design::mono(last));
                                        }),
                                        _ => row.col(|_ui| {}),
                                    };
                                }
                            });
                        });
                });
                table_finish_sort(ui, &mut plan, pending_sort);
            });
        };

        let render_adapters = |ui: &mut egui::Ui| {
            design::panel(ui, |ui| {
                let full_width = ui.available_width();
                let labels = vec![
                    lang.pick("设备", "Device"),
                    lang.pick("名称", "Name"),
                    lang.pick("状态", "State"),
                    lang.pick("上传", "Upload"),
                    lang.pick("下载", "Download"),
                    lang.pick("TCP 包", "TCP pkts"),
                    lang.pick("UDP 包", "UDP pkts"),
                    lang.pick("接收", "Received"),
                    lang.pick("丢包", "Dropped"),
                    lang.pick("错误", "Error"),
                ];
                let defaults = vec![
                    110.0, 110.0, 64.0, 78.0, 78.0, 72.0, 72.0, 78.0, 68.0, 100.0,
                ];
                let mut head_plan = None;
                design::panel_head(ui, lang.pick("网卡统计", "Adapter stats"), |ui| {
                    head_plan = Some(head_table_plan(
                        ui,
                        lang,
                        "traffic_adapters",
                        &labels,
                        &defaults,
                        full_width,
                    ));
                });
                let mut plan = head_plan.expect("traffic adapters table plan");
                if view_adapters.is_empty() {
                    design::empty(
                        ui,
                        lang.pick(
                            "暂无网卡统计（未采集或未找到 Npcap）。",
                            "No adapter stats yet (not collecting or Npcap not found).",
                        ),
                    );
                    return;
                }
                let mut adapters = view_adapters.clone();
                table_sorted_rows(&mut adapters, &plan, |adapter, column| match column {
                    0 => adapter.device.clone(),
                    1 => adapter.name.clone(),
                    2 => adapter.state.clone(),
                    3 => format!("{:020}", adapter.bytes_out),
                    4 => format!("{:020}", adapter.bytes_in),
                    5 => format!("{:020}", adapter.tcp_packets),
                    6 => format!("{:020}", adapter.udp_packets),
                    7 => format!("{:020}", adapter.received),
                    8 => format!("{:020}", adapter.dropped),
                    9 => adapter.last_error.clone().unwrap_or_default(),
                    _ => String::new(),
                });
                let visible = plan.visible.clone();
                let mut pending_sort = None;
                table_scroll_ui(ui, "traffic_adapters", |ui| {
                    let table = egui_extras::TableBuilder::new(ui)
                        .id_salt("traffic_adapters")
                        .striped(false)
                        .resizable(true)
                        .auto_shrink([false, false])
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                    let table = table_add_columns(table, &plan.widths);
                    table
                        .header(28.0, |header| {
                            table_sortable_header(header, lang, &plan, &mut pending_sort);
                        })
                        .body(|body| {
                            body.rows(32.0, adapters.len(), |mut row| {
                                let adapter = &adapters[row.index()];
                                for column in &visible {
                                    match column {
                                        0 => row.col(|ui| {
                                            ui.label(design::mono(adapter.device.as_str()))
                                                .on_hover_text(&adapter.device);
                                        }),
                                        1 => row.col(|ui| {
                                            ui.label(&adapter.name).on_hover_text(&adapter.name);
                                        }),
                                        2 => row.col(|ui| {
                                            let tone = match adapter.state.as_str() {
                                                "running" => design::Tone::Ok,
                                                "failed" => design::Tone::Bad,
                                                _ => design::Tone::Mute,
                                            };
                                            design::chip(ui, &adapter.state, tone)
                                                .on_hover_text(&adapter.state);
                                        }),
                                        3 => row.col(|ui| {
                                            design::num_cell(ui, format_bytes(adapter.bytes_out));
                                        }),
                                        4 => row.col(|ui| {
                                            design::num_cell(ui, format_bytes(adapter.bytes_in));
                                        }),
                                        5 => row.col(|ui| {
                                            design::num_cell(ui, adapter.tcp_packets.to_string());
                                        }),
                                        6 => row.col(|ui| {
                                            design::num_cell(ui, adapter.udp_packets.to_string());
                                        }),
                                        7 => row.col(|ui| {
                                            design::num_cell(ui, adapter.received.to_string());
                                        }),
                                        8 => row.col(|ui| {
                                            design::num_cell(ui, adapter.dropped.to_string());
                                        }),
                                        9 => row.col(|ui| {
                                            match adapter
                                                .last_error
                                                .as_deref()
                                                .map(str::trim)
                                                .filter(|err| !err.is_empty())
                                            {
                                                Some(err) => {
                                                    ui.colored_label(TRAFFIC_WARN_COLOR, err)
                                                        .on_hover_text(err);
                                                }
                                                None => {
                                                    ui.label("-");
                                                }
                                            }
                                        }),
                                        _ => row.col(|_ui| {}),
                                    };
                                }
                            });
                        });
                });
                table_finish_sort(ui, &mut plan, pending_sort);
            });
        };

        if ui.available_width() >= 960.0 {
            design::split_columns(ui, 2, 12.0, |columns| {
                render_programs(&mut columns[0]);
                render_adapters(&mut columns[1]);
            });
        } else {
            render_programs(ui);
            ui.add_space(12.0);
            render_adapters(ui);
        }
        self.traffic_search = new_search;
        self.flush_actions(pending);
    }

    fn ids_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.ids_view.clone();
        let local_error = self.ids_error.clone();
        if let Some(err) = &local_error {
            ui.colored_label(
                design::pal(ui).bad,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
            ui.add_space(8.0);
        }
        if let Some(view) = &view {
            let status = &view.status;
            let mut cells = vec![
                design::stat_tone(
                    lang.pick("状态", "Status"),
                    if status.enabled {
                        lang.pick("已启用", "Enabled")
                    } else {
                        lang.pick("未启用", "Disabled")
                    },
                    if status.enabled {
                        design::Tone::Ok
                    } else {
                        design::Tone::Warn
                    },
                ),
                design::stat_tone(
                    lang.pick("采集", "Collecting"),
                    if status.collecting {
                        lang.pick("采集中", "Collecting")
                    } else {
                        lang.pick("未采集", "Not collecting")
                    },
                    if status.collecting {
                        design::Tone::Ok
                    } else {
                        design::Tone::Warn
                    },
                ),
                design::stat(
                    lang.pick("敏感度", "Sensitivity"),
                    ids_sensitivity_label(&status.sensitivity, lang),
                ),
                design::stat(lang.pick("流数量", "Flows"), status.flow_count.to_string()),
                design::stat(
                    lang.pick("事件 / 丢失", "Events / lost"),
                    format!("{} / {}", status.events_seen, status.events_lost),
                ),
                design::stat_tone(
                    lang.pick("告警（新/总）", "Alerts (new/total)"),
                    format!("{} / {}", status.alerts_new, status.alerts_total),
                    if status.alerts_new > 0 {
                        design::Tone::Warn
                    } else {
                        design::Tone::Mute
                    },
                ),
                design::stat(
                    lang.pick("抑制数", "Suppressions"),
                    status.suppression_count.to_string(),
                ),
                design::stat_tone(
                    "IOC",
                    if status.ioc_loaded {
                        lang.pick("已加载", "loaded")
                    } else {
                        lang.pick("未加载", "not loaded")
                    },
                    if status.ioc_loaded {
                        design::Tone::Ok
                    } else {
                        design::Tone::Mute
                    },
                ),
                design::stat(
                    lang.pick("IOC 匹配 / 坏行", "IOC matches / bad"),
                    format!("{} / {}", status.ioc_matches, status.ioc_bad_lines),
                ),
                design::stat_tone(
                    lang.pick("IOC 来源时间", "IOC source"),
                    status
                        .ioc_source_unix_ms
                        .map(format_local_time)
                        .unwrap_or_else(|| "-".to_string()),
                    design::Tone::Mute,
                ),
            ];
            if status.ioc_dataset_ip_count > 0 || status.ioc_dataset_domain_count > 0 {
                cells.push(design::stat(
                    lang.pick("IOC 数据集", "IOC dataset"),
                    format!(
                        "{} IP / {} {}",
                        status.ioc_dataset_ip_count,
                        status.ioc_dataset_domain_count,
                        lang.pick("域名", "domains")
                    ),
                ));
            }
            if let Some(last_alert) = status.last_alert_unix_ms {
                cells.push(design::stat(
                    lang.pick("最近告警", "Last alert"),
                    format_local_time(last_alert),
                ));
            }
            design::stats_strip(ui, &cells);
            if let Some(err) = status
                .ioc_last_error
                .as_deref()
                .map(str::trim)
                .filter(|err| !err.is_empty())
            {
                ui.colored_label(
                    design::pal(ui).warn,
                    format!("{}: {err}", lang.pick("IOC 最近错误", "IOC last error")),
                );
                ui.add_space(8.0);
            }
        } else if local_error.is_none() {
            ui.label(lang.pick("正在查询 IDS 状态…", "Loading IDS status…"));
            ui.add_space(8.0);
        }

        let ioc_count = view.as_ref().map(|v| v.status.ioc_count).unwrap_or(0);
        let before_ids = (
            self.ids_enabled_input,
            self.ids_sensitivity_input.clone(),
            self.ids_retention_input,
            self.ids_beaconing_input,
            self.ids_scan_input,
            self.ids_lateral_input,
            self.ids_dns_input,
            self.ids_ioc_input,
            self.ids_ioc_min_confidence_input,
        );
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("检测设置", "Detection settings"), |_| {});
            design::form_grid(ui, |grid| {
                grid.item(lang.pick("启用 IDS", "Enable IDS"), None, |ui| {
                    ui.checkbox(&mut self.ids_enabled_input, lang.pick("启用", "Enable"));
                });
                grid.item(
                    lang.pick("敏感度 / 保留", "Sensitivity / retention"),
                    None,
                    |ui| {
                        egui::ComboBox::from_id_salt("ids_sensitivity")
                            .selected_text(ids_sensitivity_label(&self.ids_sensitivity_input, lang))
                            .show_ui(ui, |ui| {
                                for option in IDS_SENSITIVITIES {
                                    ui.selectable_value(
                                        &mut self.ids_sensitivity_input,
                                        option.to_string(),
                                        ids_sensitivity_label(option, lang),
                                    );
                                }
                            });
                        let unit = lang.pick("天", "days");
                        egui::ComboBox::from_id_salt("ids_retention")
                            .selected_text(format!("{} {unit}", self.ids_retention_input))
                            .show_ui(ui, |ui| {
                                for days in IDS_RETENTION_DAYS {
                                    ui.selectable_value(
                                        &mut self.ids_retention_input,
                                        days,
                                        format!("{days} {unit}"),
                                    );
                                }
                            });
                    },
                );
                grid.item_full_row(lang.pick("检测项", "Detection rules"), None, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(
                            &mut self.ids_beaconing_input,
                            lang.pick("Beaconing 检测", "Beaconing rule"),
                        );
                        ui.checkbox(&mut self.ids_scan_input, lang.pick("扫描检测", "Scan rule"));
                        ui.checkbox(
                            &mut self.ids_lateral_input,
                            lang.pick("横向移动检测", "Lateral movement rule"),
                        );
                        ui.checkbox(&mut self.ids_dns_input, lang.pick("DNS 检测", "DNS rule"));
                        ui.checkbox(&mut self.ids_ioc_input, lang.pick("IOC 检测", "IOC rule"));
                    });
                });
                grid.item(
                    lang.pick("IOC 最低置信度", "IOC min confidence"),
                    None,
                    |ui| {
                        egui::ComboBox::from_id_salt("ids_ioc_min_confidence")
                            .selected_text(self.ids_ioc_min_confidence_input.to_string())
                            .show_ui(ui, |ui| {
                                for value in IDS_IOC_MIN_CONFIDENCE {
                                    ui.selectable_value(
                                        &mut self.ids_ioc_min_confidence_input,
                                        value,
                                        value.to_string(),
                                    );
                                }
                            });
                        ui.label(
                            design::muted(format!("{} {}", lang.pick("条数", "count"), ioc_count))
                                .color(design::pal(ui).text3),
                        );
                    },
                );
            });
        });
        let after_ids = (
            self.ids_enabled_input,
            self.ids_sensitivity_input.clone(),
            self.ids_retention_input,
            self.ids_beaconing_input,
            self.ids_scan_input,
            self.ids_lateral_input,
            self.ids_dns_input,
            self.ids_ioc_input,
            self.ids_ioc_min_confidence_input,
        );
        if before_ids != after_ids {
            let settings = IdsSettingsDto {
                enabled: self.ids_enabled_input,
                sensitivity: if self.ids_sensitivity_input == "conservative" {
                    "conservative".to_string()
                } else {
                    "standard".to_string()
                },
                retention_days: self.ids_retention_input,
                beaconing_rule: self.ids_beaconing_input,
                scan_rule: self.ids_scan_input,
                lateral_rule: self.ids_lateral_input,
                dns_rule: self.ids_dns_input,
                ioc_rule: self.ids_ioc_input,
                ioc_min_confidence: self.ids_ioc_min_confidence_input,
            };
            let request = IdsCommandRequest {
                ids_settings: Some(settings),
                ..Default::default()
            };
            self.schedule_auto_save(PendingAction {
                command: CONFIGURE_IDS,
                params: serde_json::to_value(request).unwrap_or(Value::Null),
                label: lang.pick("应用 IDS 设置", "Apply IDS settings").to_string(),
            });
        }
        ui.add_space(12.0);

        let alerts_new = view.as_ref().map(|v| v.status.alerts_new).unwrap_or(0);
        let alerts_total = view.as_ref().map(|v| v.status.alerts_total).unwrap_or(0);
        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                lang.pick("时间", "Time"),
                lang.pick("级别", "Severity"),
                lang.pick("规则", "Rule"),
                lang.pick("进程", "Process"),
                "PID",
                lang.pick("目标", "Target"),
                lang.pick("证据", "Evidence"),
                lang.pick("状态", "Status"),
                lang.pick("远端", "Remote"),
                lang.pick("操作", "Actions"),
            ];
            let widths = [
                140.0, 58.0, 120.0, 120.0, 54.0, 120.0, 160.0, 64.0, 130.0, 110.0,
            ];
            let mut plan_slot = None;
            design::panel_head(ui, lang.pick("IDS 告警", "IDS alerts"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "ids_alerts_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                if design::danger_button(ui, lang.pick("清空", "Clear")).clicked() {
                    self.ids_confirm_clear = true;
                }
                if design::button(ui, lang.pick("全部已读", "Ack all")).clicked() {
                    pending.push(PendingAction {
                        command: ALERT_IDS_ACK_ALL,
                        params: Value::Null,
                        label: lang
                            .pick("全部 IDS 告警标为已读", "Ack all IDS alerts")
                            .to_string(),
                    });
                }
                ui.label(
                    design::muted(format!(
                        "{} {} / {} {}",
                        lang.pick("新", "new"),
                        alerts_new,
                        lang.pick("总", "total"),
                        alerts_total
                    ))
                    .color(design::pal(ui).text3),
                );
            });
            design::panel_toolbar(ui, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.ids_search)
                        .hint_text(lang.pick(
                            "搜索规则、进程、目标、证据或远端",
                            "Filter by rule, process, target, evidence or remote",
                        ))
                        .desired_width(220.0),
                );
                ui.checkbox(
                    &mut self.ids_only_unread,
                    lang.pick("只看未读", "Only unread"),
                );
            });
            design::panel_toolbar(ui, |ui| {
                ui.label(lang.pick("临时封禁分钟", "Block minutes"));
                ui.add(egui::DragValue::new(&mut self.ids_block_minutes_input).range(1..=1440));
                let selected = self.ids_selected_alert.clone();
                let can_block = selected.as_deref().is_some_and(|id| !id.trim().is_empty());
                let p = design::pal(ui);
                let block_button = egui::Button::new(
                    design::label(lang.pick("封禁选中告警", "Block selected alert")).color(p.bad),
                )
                .fill(p.panel)
                .stroke(egui::Stroke::new(1.0, p.bad_border))
                .min_size(egui::Vec2::new(0.0, 28.0))
                .corner_radius(egui::CornerRadius::same(4));
                if ui.add_enabled(can_block, block_button).clicked() {
                    if let Some(id) = selected {
                        pending.push(PendingAction {
                            command: BLOCK_IDS_ALERT,
                            params: json!({
                                "idsAlertId": id,
                                "idsBlockMinutes": self.ids_block_minutes_input,
                            }),
                            label: format!("{} {id}", lang.pick("封禁 IDS 告警", "Block IDS alert")),
                        });
                    }
                }
                ui.label(
                    design::muted(lang.pick(
                        "点击告警行选中，或使用行内“封禁”按钮",
                        "Select a row or use the inline Block button",
                    ))
                    .color(design::pal(ui).text3),
                );
            });
            if self.ids_confirm_clear {
                design::panel_toolbar(ui, |ui| {
                    ui.colored_label(
                        design::pal(ui).bad,
                        lang.pick("确认清空全部 IDS 告警？", "Clear all IDS alerts?"),
                    );
                    if design::danger_button(ui, lang.pick("确认清空", "Confirm clear")).clicked() {
                        pending.push(PendingAction {
                            command: ALERT_IDS_CLEAR,
                            params: Value::Null,
                            label: lang.pick("清空 IDS 告警", "Clear IDS alerts").to_string(),
                        });
                        self.ids_confirm_clear = false;
                    }
                    if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                        self.ids_confirm_clear = false;
                    }
                });
            }
            if let Some(view) = &view {
                let alerts = view.alerts.clone();
                if alerts.is_empty() {
                    design::empty(ui, lang.pick("暂无 IDS 告警。", "No IDS alerts yet."));
                } else {
                    let mut filtered: Vec<IdsAlertDto> =
                        filtered_ids_alerts(&alerts, &self.ids_search, self.ids_only_unread)
                            .into_iter()
                            .cloned()
                            .collect();
                    if filtered.is_empty() {
                        design::empty(
                            ui,
                            lang.pick(
                                "没有匹配当前条件的 IDS 告警。",
                                "No IDS alerts match the current filter.",
                            ),
                        );
                    } else {
                        let selected = self.ids_selected_alert.clone();
                        let minutes = self.ids_block_minutes_input;
                        let mut clicked_alert: Option<String> = None;
                        let ip_ownership_enabled = self.ip_ownership_enabled;
                        let ip_ownership = &self.ip_ownership;
                        let Some(plan) = plan_slot else {
                            return;
                        };
                        render_plan_table_with_selected(
                            ui,
                            lang,
                            plan,
                            &mut filtered,
                            |alert, column| match column {
                                0 => alert.time_unix_ms.to_string(),
                                1 => alert.severity.clone(),
                                2 => alert.rule_name.clone(),
                                3 => alert.process_name.clone(),
                                4 => alert.pid.to_string(),
                                5 => alert.target.clone(),
                                6 => alert.evidence.clone(),
                                7 => alert.status.clone(),
                                8 => alert.remote_address.clone().unwrap_or_default(),
                                _ => String::new(),
                            },
                            |ui, alert, column| match column {
                                0 => {
                                    ui.label(design::mono(format_local_time(alert.time_unix_ms)));
                                }
                                1 => {
                                    ui.colored_label(severity_color(&alert.severity), &alert.severity);
                                }
                                2 => {
                                    let rule = if alert.rule_name.trim().is_empty() {
                                        alert.rule_id.as_str()
                                    } else {
                                        alert.rule_name.as_str()
                                    };
                                    ui.label(rule).on_hover_text(format!(
                                        "{} / {}",
                                        alert.rule_id, alert.rule_name
                                    ));
                                }
                                3 => {
                                    let name = if alert.process_name.trim().is_empty() {
                                        format!("PID {}", alert.pid)
                                    } else {
                                        alert.process_name.clone()
                                    };
                                    let hover =
                                        alert.process_path.clone().unwrap_or_else(|| name.clone());
                                    ui.label(name).on_hover_text(hover);
                                }
                                4 => {
                                    design::num_cell(ui, alert.pid.to_string());
                                }
                                5 => {
                                    ui.label(&alert.target).on_hover_text(&alert.target);
                                }
                                6 => {
                                    ui.label(&alert.evidence).on_hover_text(&alert.evidence);
                                }
                                7 => {
                                    ui.label(ids_alert_status_label(&alert.status, lang));
                                }
                                8 => {
                                    let remote = format_remote(
                                        alert.remote_address.as_deref(),
                                        alert.remote_port,
                                    );
                                    let response = ui.label(design::mono(remote.clone()));
                                    let mut tip = remote.clone();
                                    if let Some(extra) =
                                        alert.remote_address.as_deref().and_then(|ip| {
                                            ownership_tooltip(
                                                lang,
                                                ip_ownership_enabled,
                                                ip_ownership,
                                                ip,
                                            )
                                        })
                                    {
                                        tip = format!("{remote}\n{extra}");
                                    }
                                    response.on_hover_text(tip);
                                }
                                _ => {
                                    ui.horizontal(|ui| {
                                        if ui.small_button(lang.pick("已读", "Ack")).clicked() {
                                            pending.push(PendingAction {
                                                command: ALERT_IDS_ACK,
                                                params: json!({"idsAlertId": alert.id}),
                                                label: format!(
                                                    "{} {}",
                                                    lang.pick("标记 IDS 告警已读", "Ack IDS alert"),
                                                    alert.id
                                                ),
                                            });
                                        }
                                        if ui.small_button(lang.pick("封禁", "Block")).clicked() {
                                            pending.push(PendingAction {
                                                command: BLOCK_IDS_ALERT,
                                                params: json!({
                                                    "idsAlertId": alert.id,
                                                    "idsBlockMinutes": minutes,
                                                }),
                                                label: format!(
                                                    "{} {}",
                                                    lang.pick("封禁 IDS 告警", "Block IDS alert"),
                                                    alert.id
                                                ),
                                            });
                                        }
                                    });
                                }
                            },
                            |alert, response| {
                                if response.clicked() {
                                    clicked_alert = Some(alert.id.clone());
                                }
                            },
                            |alert| selected.as_deref() == Some(alert.id.as_str()),
                            None,
                        );
                        if let Some(id) = clicked_alert {
                            self.ids_selected_alert = Some(id);
                        }
                    }
                }
            }
        });
        ui.add_space(12.0);

        let suppression_count = view.as_ref().map(|v| v.suppressions.len()).unwrap_or(0);
        let mut add_suppression = false;
        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                "ID",
                lang.pick("规则", "Rule"),
                lang.pick("进程", "Process"),
                lang.pick("目标", "Target"),
                lang.pick("到期", "Expires"),
                lang.pick("操作", "Actions"),
            ];
            let widths = [120.0, 110.0, 180.0, 130.0, 160.0, 70.0];
            let mut plan_slot = None;
            design::panel_head(ui, lang.pick("抑制规则", "Suppressions"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "ids_suppressions_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                ui.label(
                    design::muted(suppression_count.to_string()).color(design::pal(ui).text3),
                );
            });
            if let Some(view) = &view {
                if view.suppressions.is_empty() {
                    design::empty(ui, lang.pick("暂无抑制规则。", "No suppressions yet."));
                } else {
                    let mut suppressions = view.suppressions.clone();
                    let Some(plan) = plan_slot else {
                        return;
                    };
                    render_plan_table_with(
                        ui,
                        lang,
                        plan,
                        &mut suppressions,
                        |suppression, column| match column {
                            0 => suppression.id.clone(),
                            1 => suppression.rule_id.clone(),
                            2 => suppression.process_path.clone().unwrap_or_default(),
                            3 => suppression.target.clone().unwrap_or_default(),
                            4 => suppression
                                .until_unix_ms
                                .map(|ts| ts.to_string())
                                .unwrap_or_default(),
                            _ => String::new(),
                        },
                        |ui, suppression, column| match column {
                            0 => {
                                ui.label(design::mono(suppression.id.clone()))
                                    .on_hover_text(&suppression.id);
                            }
                            1 => {
                                ui.label(&suppression.rule_id);
                            }
                            2 => {
                                let process = suppression
                                    .process_path
                                    .clone()
                                    .or_else(|| suppression.process_name.clone())
                                    .unwrap_or_default();
                                let text = if process.is_empty() {
                                    "-"
                                } else {
                                    process.as_str()
                                };
                                ui.label(text).on_hover_text(text);
                            }
                            3 => {
                                let target = suppression.target.as_deref().unwrap_or("-");
                                ui.label(target).on_hover_text(target);
                            }
                            4 => {
                                let text = suppression
                                    .until_unix_ms
                                    .map(format_local_time)
                                    .unwrap_or_else(|| lang.pick("永久", "Permanent").to_string());
                                ui.label(design::mono(text));
                            }
                            _ => {
                                if ui.small_button(lang.pick("删除", "Delete")).clicked() {
                                    let request = IdsCommandRequest {
                                        ids_remove_suppression: true,
                                        ids_remove_suppression_ids: Some(vec![suppression.id.clone()]),
                                        ..Default::default()
                                    };
                                    pending.push(PendingAction {
                                        command: ALERT_IDS_SUPPRESS,
                                        params: serde_json::to_value(request).unwrap_or(Value::Null),
                                        label: format!(
                                            "{} {}",
                                            lang.pick("删除抑制规则", "Remove suppression"),
                                            suppression.id
                                        ),
                                    });
                                }
                            }
                        },
                        |_, _| {},
                        None,
                    );
                }
            }
            design::panel_toolbar(ui, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.ids_supp_rule_input)
                        .hint_text(lang.pick("规则 ID *", "Rule ID *"))
                        .desired_width(120.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.ids_supp_process_input)
                        .hint_text(lang.pick("进程路径/名", "Process path/name"))
                        .desired_width(200.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.ids_supp_target_input)
                        .hint_text(lang.pick("目标", "Target"))
                        .desired_width(160.0),
                );
                egui::ComboBox::from_id_salt("ids_supp_duration")
                    .selected_text(ids_suppress_duration_label(
                        self.ids_supp_duration_input,
                        lang,
                    ))
                    .show_ui(ui, |ui| {
                        for index in 0..3 {
                            ui.selectable_value(
                                &mut self.ids_supp_duration_input,
                                index,
                                ids_suppress_duration_label(index, lang),
                            );
                        }
                    });
                if design::button(ui, lang.pick("添加抑制", "Add suppression")).clicked() {
                    add_suppression = true;
                }
            });
        });
        if add_suppression {
            let rule_id = if self.ids_supp_rule_input.trim().is_empty() {
                "*".to_string()
            } else {
                self.ids_supp_rule_input.trim().to_string()
            };
            let process_input = self.ids_supp_process_input.trim().to_string();
            let process_path = if process_input.contains('\\') || process_input.contains('/') {
                Some(process_input.clone())
            } else {
                None
            };
            let process_name = if process_input.is_empty() || process_path.is_some() {
                None
            } else {
                Some(process_input.clone())
            };
            let target = self.ids_supp_target_input.trim().to_string();
            let suppress_hours = match self.ids_supp_duration_input {
                0 => Some(1),
                1 => Some(24),
                _ => None,
            };
            let suppression = IdsSuppressionDto {
                id: String::new(),
                rule_id,
                process_path,
                process_name,
                target: if target.is_empty() {
                    None
                } else {
                    Some(target)
                },
                until_unix_ms: None,
            };
            let request = IdsCommandRequest {
                ids_suppression: Some(suppression),
                ids_suppress_hours: suppress_hours,
                ..Default::default()
            };
            pending.push(PendingAction {
                command: ALERT_IDS_SUPPRESS,
                params: serde_json::to_value(request).unwrap_or(Value::Null),
                label: lang
                    .pick("添加 IDS 抑制规则", "Add IDS suppression")
                    .to_string(),
            });
        }
        self.flush_actions(pending);
    }

    fn network_detection_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.network_view.clone();
        let local_error = self.network_error.clone();
        if let Some(err) = &local_error {
            ui.colored_label(
                design::pal(ui).bad,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
            ui.add_space(8.0);
        }
        if let Some(view) = &view {
            let status = &view.status;
            let engine_base = if status.running {
                lang.pick("运行中", "Running")
            } else if status.preparing {
                lang.pick("准备中", "Preparing")
            } else {
                lang.pick("停止", "Stopped")
            };
            let engine_value = if status.collecting {
                format!("{engine_base} · {}", lang.pick("采集中", "collecting"))
            } else {
                engine_base.to_string()
            };
            let engine_tone = if status.running {
                design::Tone::Ok
            } else if status.preparing {
                design::Tone::Warn
            } else {
                design::Tone::Mute
            };
            let capture_value = match status.capture_device_name.as_deref() {
                Some(name) if status.capture_device_fallback => {
                    format!("{name} ({})", lang.pick("已回退网卡", "fallback"))
                }
                Some(name) => name.to_string(),
                None => "-".to_string(),
            };
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("状态", "Status"),
                        if status.enabled {
                            lang.pick("已启用", "Enabled")
                        } else {
                            lang.pick("未启用", "Disabled")
                        },
                        if status.enabled {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat_tone(lang.pick("引擎", "Engine"), engine_value, engine_tone),
                    design::stat(
                        lang.pick("Suricata / 规则版本", "Suricata / rules"),
                        format!(
                            "{} / {}",
                            status.suricata_version.as_deref().unwrap_or("-"),
                            status.rules_version.as_deref().unwrap_or("-")
                        ),
                    ),
                    design::stat(
                        lang.pick("规则数", "Rule count"),
                        format!(
                            "{} ({})",
                            status.rule_count,
                            network_profile_label(&status.rule_profile, lang)
                        ),
                    ),
                    design::stat(
                        lang.pick("事件 / 丢失", "Events / lost"),
                        format!("{} / {}", status.events_seen, status.events_lost),
                    ),
                    design::stat_tone(
                        lang.pick("告警（新/总）", "Alerts (new/total)"),
                        format!("{} / {}", status.alerts_new, status.alerts_total),
                        if status.alerts_new > 0 {
                            design::Tone::Warn
                        } else {
                            design::Tone::Mute
                        },
                    ),
                    design::stat(
                        lang.pick("活动封禁", "Active blocks"),
                        status.active_blocks.to_string(),
                    ),
                    design::stat_tone(
                        lang.pick("捕获网卡", "Capture device"),
                        capture_value,
                        design::Tone::Mute,
                    ),
                    design::stat_tone(
                        "EVE",
                        status.eve_path.as_deref().unwrap_or("-"),
                        design::Tone::Mute,
                    ),
                ],
            );
            if let Some(note) = status
                .capture_device_note
                .as_deref()
                .map(str::trim)
                .filter(|note| !note.is_empty())
            {
                ui.label(design::muted(note).color(design::pal(ui).text3));
            }
            if let Some(err) = status
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|err| !err.is_empty())
            {
                ui.colored_label(
                    design::pal(ui).bad,
                    format!("{}: {err}", lang.pick("最近错误", "Last error")),
                );
            }
            ui.add_space(8.0);
        } else if local_error.is_none() {
            ui.label(lang.pick("正在查询网络检测状态…", "Loading network detection status…"));
            ui.add_space(8.0);
        }

        let before_network = (
            self.network_enabled_input,
            self.network_notify_input,
            self.network_profile_input.clone(),
            self.network_retention_input,
            self.network_categories_input,
            self.network_device_input.clone(),
        );
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("检测设置", "Detection settings"), |_| {});
            design::form_grid(ui, |grid| {
                grid.item(
                    lang.pick("启用网络检测", "Enable network detection"),
                    None,
                    |ui| {
                        ui.checkbox(&mut self.network_enabled_input, lang.pick("启用", "Enable"));
                        ui.checkbox(
                            &mut self.network_notify_input,
                            lang.pick("弹窗通知", "Notify"),
                        );
                    },
                );
                grid.item(lang.pick("档位 / 保留", "Profile / retention"), None, |ui| {
                    egui::ComboBox::from_id_salt("network_profile")
                        .selected_text(network_profile_label(&self.network_profile_input, lang))
                        .show_ui(ui, |ui| {
                            for profile in NETWORK_PROFILES {
                                ui.selectable_value(
                                    &mut self.network_profile_input,
                                    profile.to_string(),
                                    network_profile_label(profile, lang),
                                );
                            }
                        });
                    let unit = lang.pick("天", "days");
                    egui::ComboBox::from_id_salt("network_retention")
                        .selected_text(format!("{} {unit}", self.network_retention_input))
                        .show_ui(ui, |ui| {
                            for days in NETWORK_RETENTION_DAYS {
                                ui.selectable_value(
                                    &mut self.network_retention_input,
                                    days,
                                    format!("{days} {unit}"),
                                );
                            }
                        });
                });
                grid.item(lang.pick("规则分类", "Rule categories"), None, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        for (index, category) in NETWORK_RULE_CATEGORIES.iter().enumerate() {
                            ui.checkbox(
                                &mut self.network_categories_input[index],
                                network_category_label(category, lang),
                            );
                        }
                    });
                });
                grid.item(
                    lang.pick("监听网卡 ID", "Capture device ID"),
                    Some(lang.pick("空 = 自动", "empty = auto")),
                    |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.network_device_input)
                                .desired_width(280.0)
                                .hint_text(lang.pick("自动", "auto")),
                        );
                    },
                );
            });
        });
        let after_network = (
            self.network_enabled_input,
            self.network_notify_input,
            self.network_profile_input.clone(),
            self.network_retention_input,
            self.network_categories_input,
            self.network_device_input.clone(),
        );
        if before_network != after_network {
            let categories: Vec<String> = NETWORK_RULE_CATEGORIES
                .iter()
                .enumerate()
                .filter(|(index, _)| self.network_categories_input[*index])
                .map(|(_, category)| (*category).to_string())
                .collect();
            let settings = NetworkDetectionSettingsDto {
                enabled: self.network_enabled_input,
                rule_profile: self.network_profile_input.clone(),
                notify: self.network_notify_input,
                retention_days: self.network_retention_input,
                enabled_rule_categories: categories,
                capture_device_id: self.network_device_input.trim().to_string(),
            };
            let request = NetworkRequest {
                network_detection_settings: Some(settings),
                ..Default::default()
            };
            self.schedule_auto_save(PendingAction {
                command: CONFIGURE_NETWORK_DETECTION,
                params: serde_json::to_value(request).unwrap_or(Value::Null),
                label: lang
                    .pick("应用网络检测设置", "Apply network detection settings")
                    .to_string(),
            });
        }
        ui.add_space(12.0);

        let alerts_new = view.as_ref().map(|v| v.status.alerts_new).unwrap_or(0);
        let alerts_total = view.as_ref().map(|v| v.status.alerts_total).unwrap_or(0);
        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                lang.pick("时间", "Time"),
                lang.pick("级别", "Severity"),
                lang.pick("分类", "Category"),
                lang.pick("置信度", "Confidence"),
                lang.pick("规则", "Signature"),
                lang.pick("协议", "Protocol"),
                lang.pick("本机", "Local"),
                lang.pick("远端", "Remote"),
                lang.pick("进程", "Process"),
                lang.pick("证据", "Evidence"),
                lang.pick("状态", "Status"),
                lang.pick("拦截", "Block"),
            ];
            let widths = [
                112.0, 46.0, 70.0, 46.0, 100.0, 44.0, 86.0, 86.0, 86.0, 160.0, 48.0, 48.0,
            ];
            let mut plan_slot = None;
            design::panel_head(ui, lang.pick("网络检测告警", "Network detection alerts"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "network_alerts_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                if design::danger_button(ui, lang.pick("清空", "Clear")).clicked() {
                    self.network_confirm_clear = true;
                }
                if design::button(ui, lang.pick("全部已读", "Ack all")).clicked() {
                    pending.push(PendingAction {
                        command: ALERT_NETWORK_ACK_ALL,
                        params: Value::Null,
                        label: lang
                            .pick("全部网络告警标为已读", "Ack all network alerts")
                            .to_string(),
                    });
                }
                let selected = self.network_selected_alert.clone();
                let can_ack = selected.as_deref().is_some_and(|id| !id.trim().is_empty());
                if ui
                    .add_enabled(
                        can_ack,
                        egui::Button::new(design::label(lang.pick("标记已读", "Ack selected"))),
                    )
                    .clicked()
                {
                    if let Some(id) = selected {
                        pending.push(PendingAction {
                            command: ALERT_NETWORK_ACK,
                            params: json!({"networkAlertId": id}),
                            label: format!(
                                "{} {id}",
                                lang.pick("标记网络告警已读", "Ack network alert")
                            ),
                        });
                    }
                }
                ui.label(
                    design::muted(format!(
                        "{} {} / {} {}",
                        lang.pick("新", "new"),
                        alerts_new,
                        lang.pick("总", "total"),
                        alerts_total
                    ))
                    .color(design::pal(ui).text3),
                );
            });
            design::panel_toolbar(ui, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.network_search)
                        .hint_text(lang.pick(
                            "搜索规则、协议、地址、进程或证据",
                            "Filter by rule, protocol, address, process or evidence",
                        ))
                        .desired_width(220.0),
                );
                ui.label(lang.pick("置信度", "Confidence"));
                egui::ComboBox::from_id_salt("network_confidence_filter")
                    .selected_text(if self.network_confidence_filter <= 0 {
                        lang.pick("全部", "All").to_string()
                    } else {
                        format!("≥{}", self.network_confidence_filter)
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut self.network_confidence_filter,
                            0,
                            lang.pick("全部", "All"),
                        );
                        ui.selectable_value(&mut self.network_confidence_filter, 60, "≥60");
                        ui.selectable_value(&mut self.network_confidence_filter, 80, "≥80");
                    });
                ui.label(lang.pick("分类", "Category"));
                let category_label = if self.network_category_filter.is_empty() {
                    lang.pick("全部", "All").to_string()
                } else if self.network_category_filter == NETWORK_UNCATEGORIZED {
                    lang.pick("未分类", "Uncategorized").to_string()
                } else {
                    network_category_label(&self.network_category_filter, lang).to_string()
                };
                egui::ComboBox::from_id_salt("network_category_filter")
                    .selected_text(category_label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut self.network_category_filter,
                            String::new(),
                            lang.pick("全部", "All"),
                        );
                        ui.selectable_value(
                            &mut self.network_category_filter,
                            NETWORK_UNCATEGORIZED.to_string(),
                            lang.pick("未分类", "Uncategorized"),
                        );
                        for category in NETWORK_RULE_CATEGORIES {
                            ui.selectable_value(
                                &mut self.network_category_filter,
                                category.to_string(),
                                network_category_label(category, lang),
                            );
                        }
                    });
            });
            design::panel_toolbar(ui, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.network_block_target_input)
                        .desired_width(220.0)
                        .hint_text(lang.pick(
                            "封禁目标（留空则从选中告警推导）",
                            "Block target (empty = derive from alert)",
                        )),
                );
                egui::ComboBox::from_id_salt("network_block_kind")
                    .selected_text(network_block_kind_label(
                        &self.network_block_kind_input,
                        lang,
                    ))
                    .show_ui(ui, |ui| {
                        for kind in NETWORK_BLOCK_KINDS {
                            ui.selectable_value(
                                &mut self.network_block_kind_input,
                                kind.to_string(),
                                network_block_kind_label(kind, lang),
                            );
                        }
                    });
                ui.add(
                    egui::DragValue::new(&mut self.network_block_minutes_input).range(1..=1440),
                );
                ui.label(design::muted(lang.pick("分钟", "Minutes")).color(design::pal(ui).text3));
                let selected = self.network_selected_alert.clone();
                let target_text = self.network_block_target_input.trim().to_string();
                let can_block = selected.is_some() || !target_text.is_empty();
                let p = design::pal(ui);
                let block_button = egui::Button::new(
                    design::label(lang.pick("执行封禁", "Block")).color(p.bad),
                )
                .fill(p.panel)
                .stroke(egui::Stroke::new(1.0, p.bad_border))
                .min_size(egui::Vec2::new(0.0, 28.0))
                .corner_radius(egui::CornerRadius::same(4));
                if ui.add_enabled(can_block, block_button).clicked() {
                    let kind = self.network_block_kind_input.clone();
                    let target = if target_text.is_empty() {
                        selected.as_deref().and_then(|id| {
                            view.as_ref().and_then(|view| {
                                view.alerts
                                    .iter()
                                    .find(|alert| alert.id == id)
                                    .and_then(|alert| network_block_target_for(alert, &kind))
                            })
                        })
                    } else {
                        Some(target_text.clone())
                    };
                    let request = NetworkRequest {
                        network_alert_id: selected.clone(),
                        network_block_kind: Some(kind),
                        network_block_target: target,
                        network_block_minutes: self.network_block_minutes_input,
                        ..Default::default()
                    };
                    pending.push(PendingAction {
                        command: BLOCK_NETWORK_ALERT,
                        params: serde_json::to_value(request).unwrap_or(Value::Null),
                        label: lang
                            .pick("封禁网络检测告警", "Block network detection alert")
                            .to_string(),
                    });
                }
            });
            if self.network_confirm_clear {
                design::panel_toolbar(ui, |ui| {
                    ui.colored_label(
                        design::pal(ui).bad,
                        lang.pick(
                            "确认清空全部网络检测告警？",
                            "Clear all network detection alerts?",
                        ),
                    );
                    if design::danger_button(ui, lang.pick("确认清空", "Confirm clear")).clicked() {
                        pending.push(PendingAction {
                            command: ALERT_NETWORK_CLEAR,
                            params: Value::Null,
                            label: lang
                                .pick("清空网络检测告警", "Clear network detection alerts")
                                .to_string(),
                        });
                        self.network_confirm_clear = false;
                    }
                    if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                        self.network_confirm_clear = false;
                    }
                });
            }
            if let Some(view) = &view {
                let alerts = view.alerts.clone();
                if alerts.is_empty() {
                    design::empty(
                        ui,
                        lang.pick("暂无网络检测告警。", "No network detection alerts yet."),
                    );
                } else {
                    let mut filtered: Vec<NetworkAlertDto> = filtered_network_alerts(
                        &alerts,
                        &self.network_search,
                        self.network_confidence_filter,
                        &self.network_category_filter,
                    )
                    .into_iter()
                    .cloned()
                    .collect();
                    if filtered.is_empty() {
                        design::empty(
                            ui,
                            lang.pick(
                                "没有匹配当前条件的网络检测告警。",
                                "No network detection alerts match the current filter.",
                            ),
                        );
                    } else {
                        let selected = self.network_selected_alert.clone();
                        let mut clicked_alert: Option<String> = None;
                        let ip_ownership_enabled = self.ip_ownership_enabled;
                        let ip_ownership = &self.ip_ownership;
                        let Some(plan) = plan_slot else {
                            return;
                        };
                        render_plan_table_with_selected(
                            ui,
                            lang,
                            plan,
                            &mut filtered,
                            |alert, column| match column {
                                0 => alert.time_unix_ms.to_string(),
                                1 => alert.severity.clone(),
                                2 => network_alert_category(alert).to_string(),
                                3 => alert.confidence.to_string(),
                                4 => alert.signature.clone(),
                                5 => alert.protocol.clone(),
                                6 => format_remote(Some(&alert.local_address), alert.local_port),
                                7 => format_remote(Some(&alert.remote_address), alert.remote_port),
                                8 => alert.process_name.clone(),
                                9 => alert.evidence.clone(),
                                10 => alert.status.clone(),
                                _ => alert.block_state.clone(),
                            },
                            |ui, alert, column| match column {
                                0 => {
                                    ui.label(design::mono(format_local_time(alert.time_unix_ms)));
                                }
                                1 => {
                                    ui.colored_label(severity_color(&alert.severity), &alert.severity);
                                }
                                2 => {
                                    let category = network_alert_category(alert);
                                    let text = if category.is_empty() {
                                        lang.pick("未分类", "Uncategorized")
                                    } else {
                                        category
                                    };
                                    ui.label(text);
                                }
                                3 => {
                                    design::num_cell(ui, alert.confidence.to_string());
                                }
                                4 => {
                                    ui.label(&alert.signature).on_hover_text(format!(
                                        "{} / {}",
                                        alert.signature, alert.signature_id
                                    ));
                                }
                                5 => {
                                    ui.label(&alert.protocol).on_hover_text(&alert.app_proto);
                                }
                                6 => {
                                    ui.label(design::mono(format_remote(
                                        Some(&alert.local_address),
                                        alert.local_port,
                                    )));
                                }
                                7 => {
                                    let remote =
                                        format_remote(Some(&alert.remote_address), alert.remote_port);
                                    let response = ui.label(design::mono(remote.clone()));
                                    if let Some(tip) = ownership_tooltip(
                                        lang,
                                        ip_ownership_enabled,
                                        ip_ownership,
                                        &alert.remote_address,
                                    ) {
                                        response.on_hover_text(tip);
                                    }
                                }
                                8 => {
                                    let name = if alert.process_name.trim().is_empty() {
                                        format!("PID {}", alert.pid)
                                    } else {
                                        alert.process_name.clone()
                                    };
                                    let hover =
                                        alert.process_path.clone().unwrap_or_else(|| name.clone());
                                    ui.label(name).on_hover_text(hover);
                                }
                                9 => {
                                    ui.label(&alert.evidence).on_hover_text(&alert.evidence);
                                }
                                10 => {
                                    ui.label(&alert.status);
                                }
                                _ => {
                                    ui.label(&alert.block_state);
                                }
                            },
                            |alert, response| {
                                if response.clicked() {
                                    clicked_alert = Some(alert.id.clone());
                                }
                            },
                            |alert| selected.as_deref() == Some(alert.id.as_str()),
                            None,
                        );
                        if let Some(id) = clicked_alert {
                            if let Some(alert) = alerts.iter().find(|alert| alert.id == id) {
                                self.network_selected_alert = Some(id);
                                if let Some(target) =
                                    network_block_target_for(alert, &self.network_block_kind_input)
                                {
                                    self.network_block_target_input = target;
                                }
                            }
                        }
                    }
                }
            }
        });
        ui.add_space(12.0);

        let block_count = view.as_ref().map(|v| v.blocks.len()).unwrap_or(0);
        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                "ID",
                lang.pick("类型", "Kind"),
                lang.pick("目标", "Target"),
                lang.pick("规则", "Rule"),
                lang.pick("告警", "Alert"),
                lang.pick("创建", "Created"),
                lang.pick("到期", "Expires"),
                lang.pick("操作", "Actions"),
            ];
            let widths = [110.0, 74.0, 150.0, 130.0, 110.0, 140.0, 140.0, 160.0];
            let mut plan_slot = None;
            design::panel_head(ui, lang.pick("封禁列表", "Blocks"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "network_blocks_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                if design::button(ui, lang.pick("解除全部封禁", "Release all blocks")).clicked() {
                    pending.push(PendingAction {
                        command: RELEASE_ALL_NETWORK_BLOCKS,
                        params: json!({"networkBlockReleaseAll": true}),
                        label: lang
                            .pick("解除全部网络封禁", "Release all network blocks")
                            .to_string(),
                    });
                }
                ui.label(design::muted(block_count.to_string()).color(design::pal(ui).text3));
            });
            if let Some(view) = &view {
                if view.blocks.is_empty() {
                    design::empty(ui, lang.pick("当前没有网络封禁。", "No network blocks."));
                } else {
                    let mut blocks = view.blocks.clone();
                    let Some(plan) = plan_slot else {
                        return;
                    };
                    render_plan_table_with(
                        ui,
                        lang,
                        plan,
                        &mut blocks,
                        |block, column| match column {
                            0 => block.id.clone(),
                            1 => block.kind.clone(),
                            2 => block.target.clone(),
                            3 => block.rule_name.clone().unwrap_or_default(),
                            4 => block.alert_id.clone().unwrap_or_default(),
                            5 => block.created_unix_ms.to_string(),
                            6 => block.expires_unix_ms.to_string(),
                            _ => String::new(),
                        },
                        |ui, block, column| match column {
                            0 => {
                                ui.label(design::mono(block.id.clone()))
                                    .on_hover_text(&block.id);
                            }
                            1 => {
                                ui.label(&block.kind).on_hover_text(&block.kind);
                            }
                            2 => {
                                ui.label(&block.target).on_hover_text(&block.target);
                            }
                            3 => {
                                let text = block.rule_name.as_deref().unwrap_or("-");
                                ui.label(text).on_hover_text(text);
                            }
                            4 => {
                                let text = block.alert_id.as_deref().unwrap_or("-");
                                ui.label(design::mono(text)).on_hover_text(text);
                            }
                            5 => {
                                ui.label(design::mono(format_local_time(block.created_unix_ms)));
                            }
                            6 => {
                                ui.label(design::mono(format_local_time(block.expires_unix_ms)));
                            }
                            _ => {
                                if ui.small_button(lang.pick("解除", "Release")).clicked() {
                                    pending.push(PendingAction {
                                        command: RELEASE_NETWORK_BLOCK,
                                        params: json!({"networkBlockId": block.id}),
                                        label: format!(
                                            "{} {}",
                                            lang.pick("解除网络封禁", "Release network block"),
                                            block.id
                                        ),
                                    });
                                }
                            }
                        },
                        |_, _| {},
                        None,
                    );
                }
            }
        });
        self.flush_actions(pending);
    }

    fn incidents_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let view = self.incidents_view.clone();
        let local_error = self.incidents_error.clone();
        if let Some(err) = &local_error {
            ui.colored_label(
                design::pal(ui).bad,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
            ui.add_space(8.0);
        }
        if let Some(view) = &view {
            let status = &view.status;
            design::stats_strip(
                ui,
                &[
                    design::stat_tone(
                        lang.pick("状态", "Status"),
                        if status.started {
                            lang.pick("已启动", "Started")
                        } else {
                            lang.pick("未启动", "Not started")
                        },
                        if status.started {
                            design::Tone::Ok
                        } else {
                            design::Tone::Warn
                        },
                    ),
                    design::stat_tone(
                        lang.pick("活动事件链", "Active incidents"),
                        status.active_incidents.to_string(),
                        if status.active_incidents > 0 {
                            design::Tone::Warn
                        } else {
                            design::Tone::Mute
                        },
                    ),
                    design::stat(lang.pick("进程数", "Processes"), status.processes.to_string()),
                    design::stat(lang.pick("待处理", "Pending"), status.pending.to_string()),
                    design::stat(
                        lang.pick("Story 触发", "Story fires"),
                        status.story_fires.to_string(),
                    ),
                    design::stat(
                        lang.pick("总线发布 / 丢弃", "Bus pub/drop"),
                        format!("{} / {}", status.bus_published, status.bus_dropped),
                    ),
                    design::stat(
                        lang.pick("候选 / 未归属", "Candidates/unattributed"),
                        format!("{} / {}", status.candidates, status.unattributed),
                    ),
                    design::stat(
                        lang.pick("待处理丢弃 / 截断", "Pending dropped/truncated"),
                        format!("{} / {}", status.pending_dropped, status.truncated_incidents),
                    ),
                ],
            );
        } else if local_error.is_none() {
            ui.label(lang.pick("正在查询事件链状态…", "Loading incident status…"));
            ui.add_space(8.0);
        }

        let before_incidents = (
            self.incidents_script_input,
            self.incidents_lolbin_input,
            self.incidents_evasion_input,
        );
        design::panel(ui, |ui| {
            design::panel_head(ui, lang.pick("Story 开关", "Story switches"), |_| {});
            design::form_grid(ui, |grid| {
                grid.item(lang.pick("启用的 Story", "Enabled stories"), None, |ui| {
                    ui.checkbox(
                        &mut self.incidents_script_input,
                        lang.pick("脚本投递", "Script delivery"),
                    );
                    ui.checkbox(
                        &mut self.incidents_lolbin_input,
                        lang.pick("LOLBin C2", "LOLBin C2"),
                    );
                    ui.checkbox(
                        &mut self.incidents_evasion_input,
                        lang.pick("阻断规避", "Block evasion"),
                    );
                });
            });
        });
        let after_incidents = (
            self.incidents_script_input,
            self.incidents_lolbin_input,
            self.incidents_evasion_input,
        );
        if before_incidents != after_incidents {
            let settings = IncidentSettingsDto {
                script_delivery_enabled: self.incidents_script_input,
                lolbin_c2_enabled: self.incidents_lolbin_input,
                block_evasion_enabled: self.incidents_evasion_input,
            };
            let request = IncidentCommandRequest {
                incident_settings: Some(settings),
                ..Default::default()
            };
            self.schedule_auto_save(PendingAction {
                command: CONFIGURE_INCIDENTS,
                params: serde_json::to_value(request).unwrap_or(Value::Null),
                label: lang
                    .pick("应用事件链设置", "Apply incident settings")
                    .to_string(),
            });
        }
        ui.add_space(12.0);

        let incident_count = view.as_ref().map(|v| v.incidents.len()).unwrap_or(0);
        let before_status = self.incidents_status_filter.clone();
        let before_story = self.incidents_story_filter.clone();
        let before_confidence = self.incidents_min_confidence_input;
        let mut clicked_incident: Option<i64> = None;
        design::panel(ui, |ui| {
            let full_width = ui.available_width();
            let labels = [
                "ID",
                "Story",
                lang.pick("标题", "Title"),
                lang.pick("状态", "Status"),
                lang.pick("置信度", "Confidence"),
                lang.pick("根 PID", "Root PID"),
                lang.pick("首次", "First"),
                lang.pick("最近", "Last"),
                lang.pick("截断", "Trunc"),
            ];
            let widths = [48.0, 100.0, 220.0, 74.0, 58.0, 64.0, 140.0, 140.0, 50.0];
            let mut plan_slot = None;
            design::panel_head(ui, lang.pick("事件链列表", "Incidents"), |ui| {
                plan_slot = Some(head_table_plan(
                    ui,
                    lang,
                    "incidents_table",
                    &labels,
                    &widths,
                    full_width,
                ));
                ui.label(design::muted(incident_count.to_string()).color(design::pal(ui).text3));
            });
            design::panel_toolbar(ui, |ui| {
                ui.label(lang.pick("状态", "Status"));
                egui::ComboBox::from_id_salt("incident_status_filter")
                    .selected_text(incident_status_label(&self.incidents_status_filter, lang))
                    .show_ui(ui, |ui| {
                        for option in INCIDENT_STATUS_FILTERS {
                            ui.selectable_value(
                                &mut self.incidents_status_filter,
                                option.to_string(),
                                incident_status_label(option, lang),
                            );
                        }
                    });
                ui.label(lang.pick("Story", "Story"));
                egui::ComboBox::from_id_salt("incident_story_filter")
                    .selected_text(incident_story_label(&self.incidents_story_filter, lang))
                    .show_ui(ui, |ui| {
                        for option in INCIDENT_STORY_FILTERS {
                            ui.selectable_value(
                                &mut self.incidents_story_filter,
                                option.to_string(),
                                incident_story_label(option, lang),
                            );
                        }
                    });
                ui.label(lang.pick("最低置信度", "Min confidence"));
                egui::ComboBox::from_id_salt("incident_min_confidence")
                    .selected_text(if self.incidents_min_confidence_input <= 0 {
                        lang.pick("全部", "All").to_string()
                    } else {
                        format!("≥{}", self.incidents_min_confidence_input)
                    })
                    .show_ui(ui, |ui| {
                        for value in INCIDENT_MIN_CONFIDENCES {
                            ui.selectable_value(
                                &mut self.incidents_min_confidence_input,
                                value,
                                if value <= 0 {
                                    lang.pick("全部", "All").to_string()
                                } else {
                                    format!("≥{value}")
                                },
                            );
                        }
                    });
                ui.add(
                    egui::TextEdit::singleline(&mut self.incidents_search)
                        .hint_text(lang.pick("按标题搜索", "Search title"))
                        .desired_width(200.0),
                );
            });
            if let Some(view) = &view {
                let incidents = view.incidents.clone();
                if incidents.is_empty() {
                    design::empty(ui, lang.pick("暂无事件链。", "No incidents yet."));
                } else {
                    let mut filtered: Vec<IncidentDto> = filtered_incidents(
                        &incidents,
                        &self.incidents_search,
                        &self.incidents_status_filter,
                        &self.incidents_story_filter,
                        self.incidents_min_confidence_input,
                    )
                    .into_iter()
                    .cloned()
                    .collect();
                    if filtered.is_empty() {
                        design::empty(
                            ui,
                            lang.pick(
                                "没有匹配当前条件的事件链。",
                                "No incidents match the current filter.",
                            ),
                        );
                    } else {
                        let selected = self.incidents_selected_id;
                        let Some(plan) = plan_slot else {
                            return;
                        };
                        render_plan_table_with_selected(
                            ui,
                            lang,
                            plan,
                            &mut filtered,
                            |incident, column| match column {
                                0 => incident.id.to_string(),
                                1 => incident.story.clone(),
                                2 => incident.title.clone(),
                                3 => incident.status.clone(),
                                4 => incident.confidence.to_string(),
                                5 => incident.root_pid.to_string(),
                                6 => incident.first_unix_ms.to_string(),
                                7 => incident.last_unix_ms.to_string(),
                                _ => incident.truncated.to_string(),
                            },
                            |ui, incident, column| match column {
                                0 => {
                                    design::num_cell(ui, incident.id.to_string());
                                }
                                1 => {
                                    ui.label(incident_story_label(&incident.story, lang))
                                        .on_hover_text(&incident.story);
                                }
                                2 => {
                                    let title = if incident.title.trim().is_empty() {
                                        "-"
                                    } else {
                                        incident.title.as_str()
                                    };
                                    ui.label(title).on_hover_text(title);
                                }
                                3 => {
                                    ui.label(incident_status_label(&incident.status, lang));
                                }
                                4 => {
                                    if incident.confidence >= INCIDENT_ALERT_CONFIDENCE {
                                        design::chip(
                                            ui,
                                            &incident.confidence.to_string(),
                                            design::Tone::Warn,
                                        );
                                    } else {
                                        design::num_cell(ui, incident.confidence.to_string());
                                    }
                                }
                                5 => {
                                    design::num_cell(ui, incident.root_pid.to_string());
                                }
                                6 => {
                                    ui.label(design::mono(format_local_time(
                                        incident.first_unix_ms,
                                    )));
                                }
                                7 => {
                                    ui.label(design::mono(format_local_time(
                                        incident.last_unix_ms,
                                    )));
                                }
                                _ => {
                                    ui.label(if incident.truncated { "Y" } else { "-" });
                                }
                            },
                            |incident, response| {
                                if response.clicked() {
                                    clicked_incident = Some(incident.id);
                                }
                            },
                            |incident| selected == Some(incident.id),
                            None,
                        );
                    }
                }
            }
        });
        let filters_changed = self.incidents_status_filter != before_status
            || self.incidents_story_filter != before_story
            || self.incidents_min_confidence_input != before_confidence;
        if filters_changed {
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::Incidents, now) {
                self.spawn_incidents_query();
            }
        }
        if let Some(id) = clicked_incident {
            self.incidents_selected_id = Some(id);
            self.incident_detail = None;
            self.incident_detail_error = None;
            self.spawn_incident_detail_query(id);
        }

        if let Some(id) = self.incidents_selected_id {
            ui.add_space(12.0);
            design::panel(ui, |ui| {
                design::panel_head(
                    ui,
                    &format!("{} #{id}", lang.pick("事件链详情", "Incident detail")),
                    |ui| {
                        let mut timeline = self.incident_view_timeline;
                        if ui
                            .selectable_label(!timeline, lang.pick("进程树", "Process tree"))
                            .clicked()
                        {
                            timeline = false;
                        }
                        if ui
                            .selectable_label(timeline, lang.pick("时间线", "Timeline"))
                            .clicked()
                        {
                            timeline = true;
                        }
                        self.incident_view_timeline = timeline;
                    },
                );
                design::panel_body(ui, |ui| {
                    if let Some(err) = &self.incident_detail_error {
                        ui.colored_label(design::pal(ui).bad, err);
                    }
                    match self.incident_detail.clone() {
                        Some(detail) => match detail.incident.clone() {
                            Some(incident) => {
                                let text = if self.incident_view_timeline {
                                    incident_timeline_text(&incident, lang)
                                } else {
                                    incident_tree_text(&incident, lang)
                                };
                                egui::ScrollArea::vertical()
                                    .id_salt("incident_detail_scroll")
                                    .max_height(260.0)
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        ui.add(
                                            egui::Label::new(design::mono(text)).wrap(),
                                        );
                                    });
                                ui.add_space(4.0);
                                let mut submit_verdict = false;
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(lang.pick("裁决", "Verdict"));
                                    egui::ComboBox::from_id_salt("incident_verdict")
                                        .selected_text(incident_verdict_label(
                                            &self.incident_verdict_input,
                                            lang,
                                        ))
                                        .show_ui(ui, |ui| {
                                            for option in INCIDENT_VERDICTS {
                                                ui.selectable_value(
                                                    &mut self.incident_verdict_input,
                                                    option.to_string(),
                                                    incident_verdict_label(option, lang),
                                                );
                                            }
                                        });
                                    ui.label(lang.pick("理由", "Reason"));
                                    ui.add(
                                        egui::TextEdit::singleline(
                                            &mut self.incident_verdict_reason_input,
                                        )
                                        .desired_width(240.0),
                                    );
                                    if design::button(ui, lang.pick("提交裁决", "Submit verdict"))
                                        .clicked()
                                    {
                                        submit_verdict = true;
                                    }
                                });
                                if submit_verdict {
                                    self.spawn_incident_verdict(incident.id);
                                }
                                let mut export_format: Option<IncidentExportFormat> = None;
                                ui.horizontal_wrapped(|ui| {
                                    if design::button(ui, lang.pick("导出 JSON", "Export JSON"))
                                        .clicked()
                                    {
                                        export_format = Some(IncidentExportFormat::Json);
                                    }
                                    if design::button(
                                        ui,
                                        lang.pick("导出 Markdown", "Export Markdown"),
                                    )
                                    .clicked()
                                    {
                                        export_format = Some(IncidentExportFormat::Markdown);
                                    }
                                    ui.label(
                                        design::hint(lang.pick(
                                            "导出到 LOCALAPPDATA\\WinAppGuard\\exports",
                                            "Exported under LOCALAPPDATA\\WinAppGuard\\exports",
                                        ))
                                        .color(design::pal(ui).text3),
                                    );
                                });
                                if let Some(format) = export_format {
                                    match export_incident_file(
                                        &incident,
                                        self.paths.local_data_dir(),
                                        format,
                                    ) {
                                        Ok(path) => {
                                            self.push_toast(
                                                true,
                                                format!(
                                                    "{}: {}",
                                                    lang.pick("已导出事件链", "Exported incident"),
                                                    path.display()
                                                ),
                                            );
                                        }
                                        Err(err) => {
                                            self.push_toast(false, err);
                                        }
                                    }
                                }
                            }
                            None => {
                                ui.label(lang.pick(
                                    "未找到该事件链（可能已清理）。",
                                    "Incident not found (may have been cleaned up).",
                                ));
                            }
                        },
                        None => {
                            if self.incident_detail_error.is_none() {
                                ui.label(lang.pick("正在加载事件链详情…", "Loading incident detail…"));
                            }
                        }
                    }
                });
            });
        }
    }

    fn incident_banner_bar(&mut self, ui: &mut egui::Ui) {
        let Some(incident) = self.incident_banner.clone() else {
            return;
        };
        let lang = self.lang;
        let mut dismiss = false;
        let mut open = false;
        ui.horizontal(|ui| {
            let text = format!(
                "{}: #{}{}{} ({} {})",
                lang.pick("新事件链提醒", "New incident alert"),
                incident.id,
                if incident.title.trim().is_empty() {
                    ""
                } else {
                    " "
                },
                incident.title,
                lang.pick("置信度", "confidence"),
                incident.confidence
            );
            ui.colored_label(TRAFFIC_WARN_COLOR, text)
                .on_hover_text(lang.pick(
                    "仅应用内顶部横幅与托盘 tooltip 提示，不弹系统 Toast。",
                    "In-app top banner and tray tooltip only; no system toast.",
                ));
            if ui.small_button(lang.pick("查看", "View")).clicked() {
                open = true;
            }
            if ui.small_button("x").clicked() {
                dismiss = true;
            }
        });
        if open {
            self.page = UiPage::Incidents;
            self.incidents_selected_id = Some(incident.id);
            self.incident_detail = None;
            self.incident_detail_error = None;
            self.spawn_incident_detail_query(incident.id);
            self.incident_banner = None;
            self.update_tray_tooltip();
        } else if dismiss {
            self.incident_banner = None;
            self.update_tray_tooltip();
        }
    }

    fn first_request_pending_prompt(&self) -> Option<FirstRequestPromptDto> {
        let view = self.first_request_view.as_ref()?;
        view.pending
            .iter()
            .find(|prompt| !self.first_request_dismissed.contains(&prompt.id))
            .cloned()
    }

    fn first_request_window(&mut self, ctx: &egui::Context) {
        let Some(prompt) = self.first_request_pending_prompt() else {
            self.first_request_window_prompt_id = None;
            return;
        };
        let viewport_id = egui::ViewportId::from_hash_of("wag_first_request_prompt");
        if self.first_request_window_prompt_id.as_deref() != Some(prompt.id.as_str()) {
            self.first_request_window_prompt_id = Some(prompt.id.clone());
            ctx.send_viewport_cmd_to(viewport_id, egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd_to(viewport_id, egui::ViewportCommand::Focus);
        }
        let lang = self.lang;
        let busy = self.first_request_busy;
        let title = lang.pick(
            "WinAppGuard - 联网权限申请",
            "WinAppGuard - Network Permission Request",
        );
        let metrics = first_request_dialog_metrics();
        let builder = egui::ViewportBuilder::default()
            .with_title(title)
            .with_inner_size(metrics.inner_size)
            .with_resizable(false)
            .with_always_on_top()
            .with_visible(true)
            .with_active(true);
        let mut action: Option<&'static str> = None;
        let mut dismiss = false;
        ctx.show_viewport_immediate(viewport_id, builder, |ui, _class| {
            if ui.input(|i| i.viewport().close_requested()) {
                dismiss = true;
            }
            egui::CentralPanel::default().show(ui, |ui| {
                ui.heading(lang.pick("联网权限申请", "Network permission request"));
                ui.add_space(metrics.section_gap);

                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(metrics.card_margin as i8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        for (index, row) in
                            first_request_detail_rows(&prompt, lang).iter().enumerate()
                        {
                            if index > 0 {
                                ui.add_space(metrics.item_gap);
                            }
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [metrics.label_width, 20.0],
                                    egui::Label::new(egui::RichText::new(row.label).weak()),
                                );
                                let mut value = egui::RichText::new(&row.value);
                                if row.monospace {
                                    value = value.monospace();
                                }
                                if row.strong {
                                    value = value.strong().size(16.0);
                                }
                                ui.add(egui::Label::new(value).wrap());
                            });
                        }
                    });
                ui.add_space(metrics.section_gap);

                let actions = first_request_action_specs(lang);
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(metrics.card_margin as i8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.add_enabled_ui(!busy, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = metrics.button_gap;
                                for spec in &actions {
                                    let clicked = ui
                                        .button(spec.label)
                                        .on_hover_text(spec.hint)
                                        .clicked();
                                    if clicked {
                                        action = Some(spec.action);
                                    }
                                }
                                if ui
                                    .button(first_request_dismiss_label(lang))
                                    .on_hover_text(first_request_dialog_hint(lang))
                                    .clicked()
                                {
                                    dismiss = true;
                                }
                            });
                            ui.add_space(metrics.item_gap);
                            ui.label(
                                egui::RichText::new(first_request_dialog_hint(lang))
                                    .small()
                                    .weak(),
                            );
                        });
                    });
            });
        });
        if let Some(action) = action {
            self.spawn_first_request_decision(&prompt, action);
        }
        if dismiss {
            self.first_request_dismissed.insert(prompt.id.clone());
            ctx.request_repaint();
        }
    }

    fn settings_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let before_lang = self.lang;
        let before_theme = self.theme_mode;

        // 把 i18n 长句按 P1–P9 标记拆成九段；找不到标记时整句落在 P1。
        fn about_sections(body: &str) -> [String; 9] {
            let mut sections: [String; 9] = std::array::from_fn(|_| String::new());
            let marks: Vec<Option<usize>> = (1..=9)
                .map(|n| body.find(&format!("P{n} ")))
                .collect();
            if marks.iter().all(Option::is_some) {
                let positions: Vec<usize> = marks.iter().map(|mark| mark.unwrap()).collect();
                if positions.windows(2).all(|pair| pair[0] < pair[1]) {
                    for index in 0..9 {
                        let start = positions[index] + 3;
                        let end = positions.get(index + 1).copied().unwrap_or(body.len());
                        sections[index] = body[start..end]
                            .trim()
                            .trim_end_matches(|c| c == '；' || c == ';')
                            .trim()
                            .to_string();
                    }
                    return sections;
                }
            }
            sections[0] = body.to_string();
            sections
        }

        fn render_left(app: &mut WagApp, ui: &mut egui::Ui) {
            let language_label = app.t(Text::Language);
            let theme_label = app.t(Text::Theme);
            let auto_label = app.t(Text::ThemeAuto);
            let light_label = app.t(Text::ThemeLight);
            let dark_label = app.t(Text::ThemeDark);
            design::panel(ui, |ui| {
                design::panel_head(ui, app.lang.pick("常规", "General"), |_| {});
                design::form_grid(ui, |grid| {
                    grid.item(language_label, None, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            for value in Lang::ALL {
                                ui.radio_value(&mut app.lang, value, value.display_name());
                            }
                        });
                    });
                    grid.item(theme_label, None, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.radio_value(&mut app.theme_mode, ThemeMode::Auto, auto_label);
                            ui.radio_value(&mut app.theme_mode, ThemeMode::Light, light_label);
                            ui.radio_value(&mut app.theme_mode, ThemeMode::Dark, dark_label);
                        });
                    });
                    let lang = app.lang;
                    grid.item(
                        lang.pick("开机自启", "Start with Windows"),
                        Some(lang.pick(
                            "退出界面不会删除已有防火墙规则；规则仍在服务中持续生效。",
                            "Closing the UI does not remove firewall rules; they remain enforced by the service.",
                        )),
                        |ui| {
                            ui.vertical(|ui| {
                                let mut autostart_enabled = app.autostart_enabled;
                                if ui
                                    .checkbox(
                                        &mut autostart_enabled,
                                        if app.autostart_enabled {
                                            lang.pick(
                                                "已开启（当前用户登录后自动启动）",
                                                "Enabled for current user",
                                            )
                                        } else {
                                            lang.pick("已关闭", "Disabled")
                                        },
                                    )
                                    .changed()
                                {
                                    match autostart::set_enabled(autostart_enabled) {
                                        Ok(()) => {
                                            app.autostart_enabled = autostart_enabled;
                                            app.autostart_error = None;
                                        }
                                        Err(err) => app.autostart_error = Some(err),
                                    }
                                }
                                if let Some(err) = &app.autostart_error {
                                    ui.colored_label(design::pal(ui).bad, err);
                                }
                            });
                        },
                    );
                });
            });
            ui.add_space(12.0);

            let lang = app.lang;
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("网络与隐私", "Network & privacy"), |_| {});
                design::form_grid(ui, |grid| {
                    grid.item(
                        lang.pick("IP 归属查询", "IP ownership lookup"),
                        Some(lang.pick(
                            "Team Cymru WHOIS · 默认关闭；开启后仅向 whois.cymru.com:43 发送公网 IP。",
                            "Team Cymru WHOIS · off by default; only public IPs are sent to whois.cymru.com:43.",
                        )),
                        |ui| {
                            ui.vertical(|ui| {
                                let mut ip_enabled = app.ip_ownership_enabled;
                                if ui
                                    .checkbox(
                                        &mut ip_enabled,
                                        lang.pick("启用 IP 归属查询", "Enable IP ownership lookup"),
                                    )
                                    .changed()
                                {
                                    if ip_enabled && !app.ip_ownership_enabled {
                                        app.ip_ownership_confirm = true;
                                    } else if !ip_enabled && app.ip_ownership_enabled {
                                        app.ip_ownership_enabled = false;
                                        app.ip_ownership_confirm = false;
                                        app.save_settings();
                                    }
                                }
                                if app.ip_ownership_confirm {
                                    ui.colored_label(
                                        design::pal(ui).warn,
                                        lang.pick(
                                            "隐私提示：开启后，程序只会把公网 IP 发送到 whois.cymru.com:43（TCP）用于查询 AS/国家/网段；私有、回环、链路本地、组播等地址绝不会发送。默认关闭，关闭时不会产生任何网络流量。",
                                            "Privacy: when enabled, only public IPs are sent to whois.cymru.com:43 (TCP) to look up AS/country/prefix; private, loopback, link-local and multicast addresses are never sent. Off by default with zero network traffic.",
                                        ),
                                    );
                                    ui.horizontal(|ui| {
                                        if design::button(ui, lang.pick("确认开启", "Confirm enable"))
                                            .clicked()
                                        {
                                            app.ip_ownership_enabled = true;
                                            app.ip_ownership_notice_shown = true;
                                            app.ip_ownership_confirm = false;
                                            app.save_settings();
                                        }
                                        if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                                            app.ip_ownership_confirm = false;
                                        }
                                    });
                                }
                                if app.ip_ownership_enabled {
                                    design::chip(
                                        ui,
                                        lang.pick(
                                            "已开启（仅公网 IP 会离开本机）",
                                            "Enabled (only public IPs leave this machine)",
                                        ),
                                        design::Tone::Ok,
                                    );
                                } else {
                                    design::chip(
                                        ui,
                                        lang.pick(
                                            "已关闭（零网络流量）",
                                            "Disabled (zero network traffic)",
                                        ),
                                        design::Tone::Mute,
                                    );
                                }
                            });
                        },
                    );
                });
            });
            ui.add_space(12.0);

            let (service_protected, service_owner, service_fingerprint, service_rejections) =
                match &app.service {
                    ServiceState::Online(payload) => (
                        Some(payload.protected_mode),
                        payload.owner_sid.clone(),
                        payload.key_fingerprint.clone(),
                        Some(payload.auth_rejections),
                    ),
                    _ => (None, None, None, None),
                };
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("受保护模式", "Protected Mode"), |_| {});
                design::kv_row(ui, lang.pick("本地受保护模式", "Local protected mode"), |ui| {
                    if app.protected_info.configured {
                        design::chip(ui, lang.pick("已配置", "Configured"), design::Tone::Ok);
                    } else {
                        design::chip(ui, lang.pick("未配置", "Not configured"), design::Tone::Mute);
                    }
                });
                design::kv_row(ui, lang.pick("本地请求签名器", "Local request signer"), |ui| {
                    if app.protected_info.signer_ready {
                        design::chip(
                            ui,
                            lang.pick("可用（所有请求将自动签名）", "Ready (requests are signed)"),
                            design::Tone::Ok,
                        );
                    } else {
                        design::chip(ui, lang.pick("不可用", "Unavailable"), design::Tone::Mute);
                    }
                });
                design::kv_row(
                    ui,
                    lang.pick("服务端受保护模式", "Service protected mode"),
                    |ui| match service_protected {
                        Some(true) => {
                            design::chip(ui, lang.pick("已启用", "Enabled"), design::Tone::Ok);
                        }
                        Some(false) => {
                            design::chip(ui, lang.pick("未启用", "Disabled"), design::Tone::Warn);
                        }
                        None => {
                            design::chip(
                                ui,
                                lang.pick("服务离线", "Service offline"),
                                design::Tone::Mute,
                            );
                        }
                    },
                );
                if app.protected_info.configured
                    || app.protected_info.error.is_some()
                    || service_protected != Some(false)
                {
                    egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(14, 8))
                        .show(ui, |ui| {
                            let p = design::pal(ui);
                            if app.protected_info.configured {
                                if let Some(owner) = &app.protected_info.owner_sid {
                                    ui.label(design::mono(format!("Owner SID: {owner}")));
                                }
                                if let Some(fingerprint) = &app.protected_info.key_fingerprint {
                                    ui.label(design::mono(format!(
                                        "Key fingerprint: {fingerprint}"
                                    )));
                                }
                            }
                            if let Some(err) = &app.protected_info.error {
                                ui.colored_label(p.bad, err);
                            }
                            if service_protected == Some(true) {
                                ui.label(design::mono(format!(
                                    "Owner SID: {}  Key fingerprint: {}  Auth rejections: {}",
                                    service_owner.as_deref().unwrap_or("-"),
                                    service_fingerprint.as_deref().unwrap_or("-"),
                                    service_rejections.unwrap_or(0)
                                )));
                            }
                            if service_protected.is_none() {
                                ui.label(
                                    design::muted(lang.pick(
                                        "服务离线，无法查询服务端受保护模式状态。",
                                        "Service offline; service protected mode status unavailable.",
                                    ))
                                    .color(p.text3),
                                );
                            }
                        });
                }
            });
        }

        fn render_right(app: &mut WagApp, ui: &mut egui::Ui) {
            design::panel(ui, |ui| {
                design::panel_head(ui, app.t(Text::DataPaths), |_| {});
                design::kv_row(ui, app.t(Text::ServiceDataDir), |ui| {
                    let path = app.paths.service_data_dir().display().to_string();
                    ui.add(egui::Label::new(design::mono(path.clone())).truncate())
                        .on_hover_text(path);
                });
                design::kv_row(ui, app.t(Text::LocalDataDir), |ui| {
                    let path = app.paths.local_data_dir().display().to_string();
                    ui.add(egui::Label::new(design::mono(path.clone())).truncate())
                        .on_hover_text(path);
                });
                design::kv_row(ui, app.t(Text::SettingsFile), |ui| {
                    let path = app.settings_store.path().display().to_string();
                    ui.add(egui::Label::new(design::mono(path.clone())).truncate())
                        .on_hover_text(path);
                });
            });
            ui.add_space(12.0);

            let lang = app.lang;
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("测试数据清理", "Test data cleanup"), |_| {});
                design::panel_body(ui, |ui| {
                    ui.label(design::muted(lang.pick(
                        "删除测试期间产生的规则、日志、事件、统计、告警、程序画像、导出和诊断数据。保留界面设置与受保护模式密钥。",
                        "Delete rules, logs, events, statistics, alerts, program profiles, exports and diagnostics created during testing. UI settings and protected-mode keys are kept.",
                    )));
                    ui.add_space(8.0);
                    if !app.op_in_flight
                        && design::danger_button(
                            ui,
                            lang.pick("删除软件产生的数据", "Delete generated data"),
                        )
                        .clicked()
                    {
                        app.settings_confirm_cleanup = true;
                    }
                    if app.settings_confirm_cleanup {
                        ui.add_space(8.0);
                        ui.colored_label(
                            design::pal(ui).bad,
                            lang.pick(
                                "确认删除软件产生的数据？此操作不可恢复。",
                                "Delete all generated data? This cannot be undone.",
                            ),
                        );
                        ui.horizontal(|ui| {
                            if design::danger_button(ui, lang.pick("确认删除", "Confirm delete"))
                                .clicked()
                            {
                                app.spawn_cleanup_test_data();
                            }
                            if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                                app.settings_confirm_cleanup = false;
                            }
                        });
                    }
                });
            });
            ui.add_space(12.0);

            design::panel(ui, |ui| {
                design::panel_head(ui, app.t(Text::About), |ui| {
                    ui.label(design::mono(format!(
                        "ui {} · {} {PROTOCOL_VERSION} · rules rev {}",
                        env!("CARGO_PKG_VERSION"),
                        app.t(Text::Protocol),
                        app.rules_revision
                    )));
                });
                let sections = about_sections(app.t(Text::AboutBody));
                for (index, text) in sections.iter().enumerate() {
                    let show_separator = index + 1 < sections.len();
                    design::form_row_width_with_separator(
                        ui,
                        56.0,
                        &format!("P{}", index + 1),
                        None,
                        show_separator,
                        |ui| {
                            ui.label(design::label(text.clone()));
                        },
                    );
                }
            });
        }

        if ui.available_width() >= 960.0 {
            design::split_columns(ui, 2, 12.0, |columns| {
                render_left(self, &mut columns[0]);
                render_right(self, &mut columns[1]);
            });
        } else {
            render_left(self, ui);
            ui.add_space(12.0);
            render_right(self, ui);
        }

        if self.theme_mode != before_theme {
            self.last_system_dark = theme::system_prefers_dark();
            theme::apply(ui.ctx(), self.theme_mode);
            self.last_theme_check_ms = self.now_ms();
        }
        if self.lang != before_lang || self.theme_mode != before_theme {
            self.save_settings();
        }
    }
}

impl eframe::App for WagApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.main_window_hidden {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }

    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        crate::design::palette(visuals.dark_mode)
            .canvas
            .to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let _ = UI_CONTEXT.set(ui.ctx().clone());
        if let Some(tray) = &self.tray {
            for action in tray.poll() {
                match action {
                    TrayAction::ShowWindow => {
                        ui.ctx()
                            .send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
                        self.hide_on_first_frame = false;
                        self.main_window_hidden = false;
                    }
                    TrayAction::Quit => {
                        self.allow_quit = true;
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
        }
        if self.hide_on_first_frame {
            self.hide_on_first_frame = false;
            self.main_window_hidden = true;
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        if ui.ctx().input(|i| i.viewport().close_requested()) && !self.allow_quit {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Visible(false));
            self.main_window_hidden = true;
        }
        if self.main_window_hidden {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
        }
        let now_ms = self.now_ms();
        let refresh_shortcut =
            ui.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::R));
        if refresh_shortcut {
            self.request_manual_refresh(now_ms);
        }
        self.poll_background();
        self.flush_auto_save();
        self.maybe_update_system_theme(ui.ctx(), now_ms);
        self.maybe_start_refresh(now_ms);
        ui.ctx().request_repaint_after(Duration::from_millis(200));

        let palette = crate::design::pal(ui);
        let menu_bar_fill = crate::design::menu_bar_fill(ui.visuals().dark_mode);
        egui::Panel::top("wag_menu_bar")
            .exact_size(crate::design::MENU_BAR_HEIGHT)
            .frame(
                egui::Frame::new()
                    .fill(menu_bar_fill)
                    .inner_margin(egui::Margin::ZERO),
            )
            .show_separator_line(false)
            .show(ui, |ui| self.nav_menu(ui));
        if self.incident_banner.is_some() {
            egui::Panel::top("wag_incident_banner")
                .frame(egui::Frame::new().fill(palette.panel))
                .show_separator_line(false)
                .show(ui, |ui| self.incident_banner_bar(ui));
        }
        egui::Panel::bottom("wag_status_bar")
            .frame(egui::Frame::new().fill(palette.panel))
            .show_separator_line(false)
            .show(ui, |ui| self.status_bar(ui));
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(palette.canvas)
                    .inner_margin(egui::Margin::symmetric(20, 16)),
            )
            .show(ui, |ui| self.central_panel(ui));
        if self.auto_save_pending.is_some() {
            ui.ctx().request_repaint();
            self.flush_auto_save();
        }
        self.toast_overlay(ui);
        self.first_request_window(ui.ctx());
    }
}

fn ownership_tooltip(
    lang: Lang,
    enabled: bool,
    service: &IpOwnershipService,
    raw_ip: &str,
) -> Option<String> {
    if !enabled {
        return None;
    }
    let ip = raw_ip
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<std::net::IpAddr>()
        .ok()?;
    let key = ip.to_string();
    match service.lookup_or_enqueue(&key) {
        Some(info) => {
            let text = info.tooltip_text(lang == Lang::Zh);
            if text.is_empty() {
                None
            } else {
                Some(text)
            }
        }
        None => Some(format!(
            "{}\n{}",
            lang.pick(
                "IP 归属（来源：whois.cymru.com）",
                "IP ownership (source: whois.cymru.com)",
            ),
            lang.pick("查询中…", "Looking up…")
        )),
    }
}

fn format_remote(address: Option<&str>, port: u32) -> String {
    let Some(address) = address.map(str::trim).filter(|address| !address.is_empty()) else {
        return "-".to_string();
    };
    if port == 0 {
        address.to_string()
    } else if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

#[cfg(test)]
fn first_request_prompt_matches(prompt: &FirstRequestPromptDto, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let fields: [&str; 8] = [
        &prompt.id,
        &prompt.process_name,
        &prompt.process_path,
        &prompt.remote_address,
        &prompt.protocol,
        &prompt.status,
        prompt.decision_target.as_deref().unwrap_or(""),
        "",
    ];
    fields
        .iter()
        .any(|field| field.to_ascii_lowercase().contains(&query))
        || prompt.pid.to_string().contains(&query)
        || prompt.remote_port.to_string().contains(&query)
}

fn prompt_display_name(prompt: &FirstRequestPromptDto) -> &str {
    if !prompt.process_name.trim().is_empty() {
        prompt.process_name.as_str()
    } else if !prompt.process_path.trim().is_empty() {
        prompt.process_path.as_str()
    } else {
        "(unknown)"
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct FirstRequestDialogMetrics {
    inner_size: [f32; 2],
    card_margin: f32,
    section_gap: f32,
    item_gap: f32,
    label_width: f32,
    button_gap: f32,
}

fn first_request_dialog_metrics() -> FirstRequestDialogMetrics {
    FirstRequestDialogMetrics {
        inner_size: [500.0, 420.0],
        card_margin: 10.0,
        section_gap: 10.0,
        item_gap: 5.0,
        label_width: 80.0,
        button_gap: 8.0,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FirstRequestDetailRow {
    label: &'static str,
    value: String,
    monospace: bool,
    strong: bool,
}

fn first_request_detail_rows(
    prompt: &FirstRequestPromptDto,
    lang: Lang,
) -> Vec<FirstRequestDetailRow> {
    let path = prompt.process_path.trim();
    let protocol = prompt.protocol.trim();
    vec![
        FirstRequestDetailRow {
            label: lang.pick("程序", "Program"),
            value: prompt_display_name(prompt).to_string(),
            monospace: false,
            strong: true,
        },
        FirstRequestDetailRow {
            label: lang.pick("完整路径", "Full path"),
            value: if path.is_empty() {
                "-".to_string()
            } else {
                path.to_string()
            },
            monospace: true,
            strong: false,
        },
        FirstRequestDetailRow {
            label: lang.pick("进程 PID", "Process PID"),
            value: prompt.pid.to_string(),
            monospace: false,
            strong: false,
        },
        FirstRequestDetailRow {
            label: lang.pick("远端地址", "Remote address"),
            value: format_remote(Some(&prompt.remote_address), prompt.remote_port),
            monospace: true,
            strong: false,
        },
        FirstRequestDetailRow {
            label: lang.pick("协议", "Protocol"),
            value: if protocol.is_empty() {
                "-".to_string()
            } else {
                protocol.to_string()
            },
            monospace: false,
            strong: false,
        },
        FirstRequestDetailRow {
            label: lang.pick("时间", "Time"),
            value: format_local_time(prompt.time_unix_ms),
            monospace: true,
            strong: false,
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FirstRequestActionSpec {
    action: &'static str,
    label: &'static str,
    hint: &'static str,
}

fn first_request_action_specs(lang: Lang) -> [FirstRequestActionSpec; 3] {
    [
        FirstRequestActionSpec {
            action: "allow",
            label: lang.pick("允许联网", "Allow"),
            hint: lang.pick(
                "放行该程序访问任意远端地址",
                "Allow this program to reach any remote address",
            ),
        },
        FirstRequestActionSpec {
            action: "block",
            label: lang.pick("禁止联网", "Block"),
            hint: lang.pick(
                "移除该程序已有放行规则并继续默认拦截",
                "Remove existing allow rules and keep blocking",
            ),
        },
        FirstRequestActionSpec {
            action: "allow_target",
            label: lang.pick("仅允许该目标 IP", "Allow target IP only"),
            hint: lang.pick(
                "仅放行本次远端地址，其余连接继续拦截",
                "Allow only this remote endpoint and keep blocking other connections",
            ),
        },
    ]
}

fn first_request_dismiss_label(lang: Lang) -> &'static str {
    lang.pick("稍后处理", "Decide later")
}

fn first_request_dialog_hint(lang: Lang) -> &'static str {
    lang.pick(
        "仅允许该目标 IP：只放行本次远端地址；关闭窗口等同于稍后处理。",
        "Allow target IP only: allow just this endpoint; closing the window means decide later.",
    )
}

fn first_request_action_label(action: &str) -> (&'static str, &'static str) {
    match action {
        "allow" => ("允许联网", "allow"),
        "block" => ("禁止联网", "block"),
        "allow_target" => ("仅允许目标 IP", "allow_target"),
        _ => ("处理", "decide"),
    }
}

fn first_request_decision_params(prompt: &FirstRequestPromptDto, action: &str) -> Value {
    json!({
        "promptId": prompt.id,
        "action": action,
        "targetIp": prompt.remote_address,
    })
}

fn severity_color(severity: &str) -> egui::Color32 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => TRAFFIC_WARN_COLOR,
        "medium" => TRAFFIC_CAUTION_COLOR,
        "low" | "info" => TRAFFIC_OK_COLOR,
        _ => egui::Color32::GRAY,
    }
}

fn ids_sensitivity_label(value: &str, lang: Lang) -> &'static str {
    if value.eq_ignore_ascii_case("conservative") {
        lang.pick("保守", "Conservative")
    } else {
        lang.pick("标准", "Standard")
    }
}

fn ids_suppress_duration_label(index: usize, lang: Lang) -> &'static str {
    match index {
        0 => lang.pick("1 小时", "1 hour"),
        1 => lang.pick("24 小时", "24 hours"),
        _ => lang.pick("永久", "Permanent"),
    }
}

fn ids_alert_unread(status: &str) -> bool {
    let status = status.trim();
    status.is_empty() || status.eq_ignore_ascii_case("new")
}

fn ids_alert_status_label(status: &str, lang: Lang) -> &'static str {
    let status = status.trim();
    if status.is_empty() || status.eq_ignore_ascii_case("new") {
        lang.pick("未读", "New")
    } else if status.eq_ignore_ascii_case("ack")
        || status.eq_ignore_ascii_case("acked")
        || status.eq_ignore_ascii_case("acknowledged")
    {
        lang.pick("已读", "Acked")
    } else if status.eq_ignore_ascii_case("suppressed") {
        lang.pick("已抑制", "Suppressed")
    } else {
        lang.pick("其它", "Other")
    }
}

fn ids_alert_matches(alert: &IdsAlertDto, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let fields: [&str; 10] = [
        &alert.id,
        &alert.rule_id,
        &alert.rule_name,
        &alert.process_name,
        alert.process_path.as_deref().unwrap_or(""),
        &alert.target,
        &alert.evidence,
        &alert.status,
        alert.remote_address.as_deref().unwrap_or(""),
        alert.protocol.as_deref().unwrap_or(""),
    ];
    fields
        .iter()
        .any(|field| field.to_ascii_lowercase().contains(&query))
        || alert.pid.to_string().contains(&query)
}

fn filtered_ids_alerts<'a>(
    alerts: &'a [IdsAlertDto],
    query: &str,
    only_unread: bool,
) -> Vec<&'a IdsAlertDto> {
    alerts
        .iter()
        .filter(|alert| {
            (!only_unread || ids_alert_unread(&alert.status)) && ids_alert_matches(alert, query)
        })
        .collect()
}

fn network_category_label(category: &str, lang: Lang) -> &'static str {
    match category {
        "malware" => lang.pick("恶意软件", "Malware"),
        "exploit" => lang.pick("漏洞利用", "Exploit"),
        "dns" => "DNS",
        "ja3" => "JA3",
        "coinminer" => lang.pick("挖矿", "Coinminer"),
        "phishing" => lang.pick("钓鱼", "Phishing"),
        "web_client" => lang.pick("Web 客户端", "Web client"),
        _ => lang.pick("其他", "Other"),
    }
}

fn network_profile_label(profile: &str, lang: Lang) -> &'static str {
    match profile {
        "standard" => lang.pick("标准", "Standard"),
        "full" => lang.pick("全量", "Full"),
        _ => lang.pick("精选", "Curated"),
    }
}

fn network_block_kind_label(kind: &str, lang: Lang) -> &'static str {
    match kind {
        "ip" => "IP",
        "connection" => lang.pick("连接", "Connection"),
        _ => lang.pick("IP:端口", "IP:port"),
    }
}

fn network_alert_category(alert: &NetworkAlertDto) -> &str {
    let rule_category = alert.rule_category.trim();
    if rule_category.is_empty() {
        alert.category.trim()
    } else {
        rule_category
    }
}

fn network_alert_matches(alert: &NetworkAlertDto, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let fields: [&str; 14] = [
        &alert.id,
        &alert.signature,
        &alert.category,
        &alert.rule_category,
        &alert.protocol,
        &alert.app_proto,
        &alert.local_address,
        &alert.remote_address,
        &alert.process_name,
        alert.process_path.as_deref().unwrap_or(""),
        &alert.evidence,
        &alert.status,
        &alert.block_state,
        &alert.severity,
    ];
    fields
        .iter()
        .any(|field| field.to_ascii_lowercase().contains(&query))
        || alert.pid.to_string().contains(&query)
        || alert.remote_port.to_string().contains(&query)
}

fn filtered_network_alerts<'a>(
    alerts: &'a [NetworkAlertDto],
    query: &str,
    min_confidence: i32,
    category_filter: &str,
) -> Vec<&'a NetworkAlertDto> {
    alerts
        .iter()
        .filter(|alert| {
            let confidence_ok = min_confidence <= 0 || alert.confidence >= min_confidence;
            let category = network_alert_category(alert);
            let category_ok = if category_filter.is_empty() {
                true
            } else if category_filter == NETWORK_UNCATEGORIZED {
                category.is_empty()
            } else {
                category.eq_ignore_ascii_case(category_filter)
            };
            confidence_ok && category_ok && network_alert_matches(alert, query)
        })
        .collect()
}

fn network_block_target_for(alert: &NetworkAlertDto, kind: &str) -> Option<String> {
    let remote = alert.remote_address.trim();
    if remote.is_empty() {
        return None;
    }
    match kind {
        "ip" => Some(remote.to_string()),
        "connection" => {
            let local = alert.local_address.trim();
            if local.is_empty() {
                Some(format_remote(Some(remote), alert.remote_port))
            } else {
                Some(format!(
                    "{} -> {}",
                    format_remote(Some(local), alert.local_port),
                    format_remote(Some(remote), alert.remote_port)
                ))
            }
        }
        _ => Some(format_remote(Some(remote), alert.remote_port)),
    }
}

fn incidents_query_params(status_filter: &str, story_filter: &str, min_confidence: i32) -> Value {
    let mut map = serde_json::Map::new();
    let status = status_filter.trim();
    if !status.is_empty() && status != "all" {
        map.insert("status".to_string(), Value::String(status.to_string()));
    }
    let story = story_filter.trim();
    if !story.is_empty() && story != "all" {
        map.insert("story".to_string(), Value::String(story.to_string()));
    }
    if min_confidence > 0 {
        map.insert("minConfidence".to_string(), json!(min_confidence));
    }
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

fn filtered_incidents<'a>(
    incidents: &'a [IncidentDto],
    search: &str,
    status_filter: &str,
    story_filter: &str,
    min_confidence: i32,
) -> Vec<&'a IncidentDto> {
    let query = search.trim().to_ascii_lowercase();
    incidents
        .iter()
        .filter(|incident| {
            let status_ok = status_filter.trim().is_empty()
                || status_filter == "all"
                || incident.status.eq_ignore_ascii_case(status_filter);
            let story_ok = story_filter.trim().is_empty()
                || story_filter == "all"
                || incident.story.eq_ignore_ascii_case(story_filter);
            let confidence_ok = min_confidence <= 0 || incident.confidence >= min_confidence;
            let search_ok = query.is_empty()
                || incident.title.to_ascii_lowercase().contains(&query)
                || incident.story.to_ascii_lowercase().contains(&query);
            status_ok && story_ok && confidence_ok && search_ok
        })
        .collect()
}

fn detect_new_active_incidents(
    incidents: &[IncidentDto],
    seen: &mut HashSet<i64>,
) -> Option<IncidentDto> {
    let mut newest: Option<IncidentDto> = None;
    for incident in incidents {
        if incident.status.eq_ignore_ascii_case("active")
            && incident.confidence >= INCIDENT_ALERT_CONFIDENCE
            && seen.insert(incident.id)
        {
            newest = Some(incident.clone());
        }
    }
    newest
}

fn incident_status_label(value: &str, lang: Lang) -> &'static str {
    match value.trim() {
        "active" => lang.pick("活动", "Active"),
        "resolved" => lang.pick("已解决", "Resolved"),
        "dismissed" => lang.pick("已忽略", "Dismissed"),
        "all" | "" => lang.pick("全部", "All"),
        _ => lang.pick("其它", "Other"),
    }
}

fn incident_story_label(value: &str, lang: Lang) -> &'static str {
    match value.trim() {
        "script_delivery" => lang.pick("脚本投递", "Script delivery"),
        "lolbin_c2" => "LOLBin C2",
        "block_evasion" => lang.pick("阻断规避", "Block evasion"),
        "all" | "" => lang.pick("全部", "All"),
        _ => lang.pick("其它", "Other"),
    }
}

fn incident_verdict_label(value: &str, lang: Lang) -> &'static str {
    match value.trim() {
        "false_positive" => lang.pick("标记误报", "False positive"),
        "resolved" => lang.pick("已解决", "Resolved"),
        "allowed" => lang.pick("允许", "Allow"),
        "blocked" => lang.pick("阻断", "Block"),
        _ => lang.pick("其它", "Other"),
    }
}

fn format_incident_node(node: &contracts::IncidentNodeDto, lang: Lang) -> String {
    let mut parts: Vec<String> = Vec::new();
    let kind = if node.kind.trim().is_empty() {
        "node"
    } else {
        node.kind.as_str()
    };
    parts.push(format!("#{} {}", node.id, kind));
    if node.observed_unix_ms > 0 {
        parts.push(format_local_time(node.observed_unix_ms));
    }
    if !node.source.trim().is_empty() {
        parts.push(node.source.clone());
    }
    let process = match node
        .exe_path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
    {
        Some(path) => format!("{path} (PID {})", node.pid),
        None => format!("PID {}", node.pid),
    };
    parts.push(process);
    let remote = format_remote(node.remote.as_deref(), node.remote_port);
    if remote != "-" {
        parts.push(format!("{} {remote}", lang.pick("远端", "remote")));
    }
    if let Some(domain) = node
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
    {
        parts.push(format!("{} {domain}", lang.pick("域名", "domain")));
    }
    if let Some(signature) = node
        .signature_id
        .as_deref()
        .map(str::trim)
        .filter(|signature| !signature.is_empty())
    {
        parts.push(format!("{} {signature}", lang.pick("签名", "sig")));
    }
    if let Some(category) = node
        .category
        .as_deref()
        .map(str::trim)
        .filter(|category| !category.is_empty())
    {
        parts.push(format!("{} {category}", lang.pick("分类", "category")));
    }
    parts.push(format!(
        "{} {}",
        lang.pick("置信度", "conf"),
        node.confidence
    ));
    if !node.verdict.trim().is_empty() && !node.verdict.eq_ignore_ascii_case("none") {
        parts.push(format!("verdict={}", node.verdict));
    }
    if node.uncertain {
        parts.push(lang.pick("不确定", "uncertain").to_string());
    }
    parts.join(" | ")
}

fn incident_timeline_text(incident: &IncidentDto, lang: Lang) -> String {
    if incident.nodes.is_empty() {
        return lang.pick("暂无节点。", "No nodes.").to_string();
    }
    let mut nodes: Vec<&contracts::IncidentNodeDto> = incident.nodes.iter().collect();
    nodes.sort_by(|a, b| {
        a.observed_unix_ms
            .cmp(&b.observed_unix_ms)
            .then(a.id.cmp(&b.id))
    });
    nodes
        .iter()
        .map(|node| format_incident_node(node, lang))
        .collect::<Vec<_>>()
        .join("\n")
}

fn incident_tree_text(incident: &IncidentDto, lang: Lang) -> String {
    if incident.nodes.is_empty() {
        return lang.pick("暂无节点。", "No nodes.").to_string();
    }
    let nodes_by_id: HashMap<i64, &contracts::IncidentNodeDto> =
        incident.nodes.iter().map(|node| (node.id, node)).collect();
    let mut children: HashMap<i64, Vec<i64>> = HashMap::new();
    let mut has_parent: HashSet<i64> = HashSet::new();
    for edge in &incident.edges {
        if edge.relation.eq_ignore_ascii_case("spawned")
            && nodes_by_id.contains_key(&edge.from_node_id)
            && nodes_by_id.contains_key(&edge.to_node_id)
        {
            children
                .entry(edge.from_node_id)
                .or_default()
                .push(edge.to_node_id);
            has_parent.insert(edge.to_node_id);
        }
    }
    for kids in children.values_mut() {
        kids.sort_by_key(|id| {
            nodes_by_id
                .get(id)
                .map(|node| (node.observed_unix_ms, *id))
                .unwrap_or((0, *id))
        });
        kids.dedup();
    }
    let mut roots: Vec<i64> = incident
        .nodes
        .iter()
        .filter(|node| !has_parent.contains(&node.id))
        .map(|node| node.id)
        .collect();
    roots.sort_by_key(|id| {
        nodes_by_id
            .get(id)
            .map(|node| (node.observed_unix_ms, *id))
            .unwrap_or((0, *id))
    });

    let mut lines: Vec<String> = Vec::new();
    let mut visited: HashSet<i64> = HashSet::new();
    let mut stack: Vec<(i64, usize)> = roots.into_iter().rev().map(|id| (id, 0)).collect();
    while let Some((id, depth)) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        let Some(node) = nodes_by_id.get(&id) else {
            continue;
        };
        lines.push(format!(
            "{}{}",
            "  ".repeat(depth),
            format_incident_node(node, lang)
        ));
        if let Some(kids) = children.get(&id) {
            for kid in kids.iter().rev() {
                stack.push((*kid, depth + 1));
            }
        }
    }
    // 未通过 spawned 边连到根节点的节点按时间顺序补在末尾。
    let mut remaining: Vec<&contracts::IncidentNodeDto> = incident
        .nodes
        .iter()
        .filter(|node| !visited.contains(&node.id))
        .collect();
    remaining.sort_by_key(|node| (node.observed_unix_ms, node.id));
    for node in remaining {
        lines.push(format_incident_node(node, lang));
    }
    lines.join("\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncidentExportFormat {
    Json,
    Markdown,
}

fn export_incident_file(
    incident: &IncidentDto,
    local_data_dir: &Path,
    format: IncidentExportFormat,
) -> Result<PathBuf, String> {
    let dir = local_data_dir.join("exports");
    std::fs::create_dir_all(&dir).map_err(|err| format!("创建导出目录失败: {err}"))?;
    let (content, extension) = match format {
        IncidentExportFormat::Json => (
            incidents::export_incident_json(incident)
                .map_err(|err| format!("导出 JSON 失败: {err}"))?,
            "json",
        ),
        IncidentExportFormat::Markdown => (incidents::export_incident_markdown(incident), "md"),
    };
    let path = dir.join(format!("incident-{}.{extension}", incident.id));
    std::fs::write(&path, content)
        .map_err(|err| format!("写入导出文件失败 {}: {err}", path.display()))?;
    Ok(path)
}

fn parse_allow_list(input: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in input.split(['\n', '\r', ',', ';', '，', '；']) {
        let item = token.trim();
        if item.is_empty() {
            continue;
        }
        if !out
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(item))
        {
            out.push(item.to_string());
        }
    }
    out
}

fn lang_tray_tooltip(lang: Lang, new_program: bool, incident: bool) -> &'static str {
    match (new_program, incident) {
        (true, true) => lang.pick(
            "WinAppGuard - 新程序与事件链提醒",
            "WinAppGuard - New program & incident alerts",
        ),
        (true, false) => lang.pick(
            "WinAppGuard - 新程序联网提醒",
            "WinAppGuard - New program alert",
        ),
        (false, true) => lang.pick(
            "WinAppGuard - 新事件链提醒",
            "WinAppGuard - New incident alert",
        ),
        (false, false) => "WinAppGuard",
    }
}

fn lan_events_table_plan(
    ui: &mut egui::Ui,
    lang: Lang,
    key: &str,
    show_action: bool,
    view_width: f32,
) -> TablePlan {
    let mut labels = vec![
        lang.pick("时间", "Time"),
        lang.pick("类别", "Category"),
        lang.pick("级别", "Severity"),
        lang.pick("来源", "Source"),
        lang.pick("摘要", "Summary"),
    ];
    let mut widths = vec![150.0, 64.0, 64.0, 150.0, 240.0];
    if show_action {
        labels.push(lang.pick("操作", "Actions"));
        widths.push(80.0);
    }
    head_table_plan(ui, lang, key, &labels, &widths, view_width)
}

fn lan_blocks_table_plan(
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

fn lan_events_table(
    ui: &mut egui::Ui,
    lang: Lang,
    plan: TablePlan,
    events: &[LanEventDto],
    block: Option<(&'static str, &str, u32)>,
    pending: &mut Vec<PendingAction>,
) {
    let mut rows: Vec<LanEventDto> = events.to_vec();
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
                ui.label(&event.category).on_hover_text(&event.category);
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
                ui.monospace(source.as_str()).on_hover_text(source.as_str());
            }
            4 => {
                ui.label(&event.summary).on_hover_text(&event.summary);
            }
            _ => {
                if let Some((command, fallback_category, minutes)) = block {
                    let source_ip = event.source_ip.trim();
                    if source_ip.is_empty() {
                        ui.label("-");
                    } else if ui.small_button(lang.pick("封禁", "Block")).clicked() {
                        let category = if event.category.trim().is_empty() {
                            fallback_category.to_string()
                        } else {
                            event.category.clone()
                        };
                        pending.push(PendingAction {
                            command,
                            params: json!({
                                "sourceIp": source_ip,
                                "category": category,
                                "minutes": minutes,
                            }),
                            label: format!("{} {source_ip}", lang.pick("临时封禁", "Block IP")),
                        });
                    }
                }
            }
        },
        |_, _| {},
        None,
    );
}

fn lan_blocks_table(ui: &mut egui::Ui, lang: Lang, plan: TablePlan, blocks: &[LanBlockDto]) {
    let mut rows: Vec<LanBlockDto> = blocks.to_vec();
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
                ui.monospace(&block.source_ip)
                    .on_hover_text(&block.source_ip);
            }
            1 => {
                ui.label(&block.category).on_hover_text(&block.category);
            }
            2 => {
                ui.monospace(format_local_time(block.created_unix_ms));
            }
            3 => {
                ui.monospace(format_local_time(block.expires_unix_ms));
            }
            _ => {
                ui.label(&block.summary).on_hover_text(&block.summary);
            }
        },
        |_, _| {},
        None,
    );
}

fn summary_sign_sort_key(
    summary: &crate::p1::ProgramSummary,
    signatures: &HashMap<String, SignatureStatus>,
    lang: Lang,
) -> String {
    signature_cell_text(signatures, &summary.path, lang).to_string()
}

fn sortable_header<T: Copy + PartialEq>(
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
            .on_hover_text(lang.pick("升序", "Ascending"))
            .clicked()
        {
            *pending = Some((column, true));
        }
        if ui
            .add(egui::Button::new(egui::RichText::new("▼").small().color(desc_color)).frame(false))
            .on_hover_text(lang.pick("降序", "Descending"))
            .clicked()
        {
            *pending = Some((column, false));
        }
    });
}

fn signature_label(status: SignatureStatus, lang: Lang) -> &'static str {
    match status {
        SignatureStatus::Verified => lang.pick("已签名", "Signed"),
        SignatureStatus::Unsigned => lang.pick("未签名", "Unsigned"),
        SignatureStatus::Invalid(_) => lang.pick("签名无效", "Invalid"),
        SignatureStatus::Error(_) => lang.pick("无法检查", "Error"),
    }
}

fn company_tooltip<'a>(
    path: &str,
    companies: &'a HashMap<String, Option<String>>,
) -> Option<&'a str> {
    companies
        .get(path)
        .and_then(|value| value.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn signature_cell_text(
    signatures: &HashMap<String, SignatureStatus>,
    path: &str,
    lang: Lang,
) -> &'static str {
    if path.trim().is_empty() {
        return signature_label(SignatureStatus::Error(-1), lang);
    }
    match signatures.get(path) {
        Some(status) => signature_label(*status, lang),
        None => lang.pick("检查中…", "Checking…"),
    }
}

fn tcp_state_label(state: TcpState, lang: Lang) -> &'static str {
    match state {
        TcpState::Closed => lang.pick("已关闭", "Closed"),
        TcpState::Listen => lang.pick("监听", "Listen"),
        TcpState::SynSent => lang.pick("同步已发送", "SYN sent"),
        TcpState::SynReceived => lang.pick("同步已接收", "SYN received"),
        TcpState::Established => lang.pick("已建立", "Established"),
        TcpState::FinWait1 => lang.pick("等待关闭 1", "FIN wait 1"),
        TcpState::FinWait2 => lang.pick("等待关闭 2", "FIN wait 2"),
        TcpState::CloseWait => lang.pick("等待关闭", "Close wait"),
        TcpState::Closing => lang.pick("关闭中", "Closing"),
        TcpState::LastAck => lang.pick("最后确认", "Last ACK"),
        TcpState::TimeWait => lang.pick("时间等待", "Time wait"),
        TcpState::DeleteTcb => lang.pick("删除 TCB", "Delete TCB"),
        TcpState::Unknown(_) => lang.pick("未知", "Unknown"),
    }
}

fn blockable_target_ip(ip: IpAddr) -> Option<String> {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        None
    } else {
        Some(ip.to_string())
    }
}

fn summary_context_target_ip(summary: &crate::p1::ProgramSummary) -> Option<String> {
    let mut ips: Vec<String> = Vec::new();
    for endpoint in &summary.remote_endpoints {
        let ip = endpoint
            .parse::<SocketAddr>()
            .ok()
            .map(|addr| addr.ip())
            .or_else(|| {
                endpoint
                    .trim()
                    .trim_matches(|c| c == '[' || c == ']')
                    .parse::<IpAddr>()
                    .ok()
            });
        let Some(ip) = ip else {
            continue;
        };
        let Some(target) = blockable_target_ip(ip) else {
            continue;
        };
        if !ips.iter().any(|existing| existing == &target) {
            ips.push(target);
        }
    }
    if ips.len() == 1 {
        ips.pop()
    } else {
        None
    }
}

fn permission_filter_label(filter: &str, lang: Lang) -> &'static str {
    match filter {
        "allowed" => lang.pick("已允许", "Allowed"),
        "all" => lang.pick("全部", "All"),
        _ => lang.pick("被禁止", "Blocked"),
    }
}

fn program_state_label(state: &str, lang: Lang) -> &'static str {
    match state {
        "pending" => lang.pick("等待审批", "Pending"),
        "blocked" => lang.pick("已禁止", "Blocked"),
        "allowed" => lang.pick("已允许", "Allowed"),
        _ => lang.pick("仅观察", "Observed"),
    }
}

fn permission_row_context_menu(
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

fn connection_row_context_menu(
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

#[cfg(test)]
fn collect_groups(rules: &[RuleDto]) -> Vec<String> {
    let mut groups: Vec<String> = rules
        .iter()
        .map(|r| r.group.trim().to_string())
        .filter(|g| !g.is_empty())
        .collect();
    groups.sort();
    groups.dedup();
    groups
}

#[cfg(test)]
fn group_matches(group: &str, filter: &str) -> bool {
    match filter {
        GROUP_ALL => true,
        GROUP_UNGROUPED => group.trim().is_empty(),
        other => group.eq_ignore_ascii_case(other),
    }
}

#[cfg(test)]
fn group_filter_label(filter: &str, lang: Lang) -> String {
    match filter {
        GROUP_ALL => lang.pick("全部分组", "All groups").to_string(),
        GROUP_UNGROUPED => lang.pick("未分组", "Ungrouped").to_string(),
        other => other.to_string(),
    }
}

fn format_seconds(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    format!("{hours:02}:{minutes:02}:{secs:02}")
}

fn format_uptime(ms: u64) -> String {
    let total_secs = ms / 1000;
    let hours = total_secs / 3600;
    let minutes = (total_secs % 3600) / 60;
    let seconds = total_secs % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

fn status_uptime_text(uptime_ms: u64, lang: Lang) -> String {
    format!("{} {}", lang.text(Text::Uptime), format_uptime(uptime_ms))
}

fn status_rule_counts_text(allowed: u32, lang: Lang) -> String {
    format!("{} {}", lang.pick("白名单", "Whitelist"), allowed)
}

fn status_modules_text(running: usize, total: usize, failed: usize, lang: Lang) -> String {
    if failed > 0 {
        format!(
            "{} {running}/{total} ({} {failed})",
            lang.text(Text::Modules),
            lang.text(Text::Failed)
        )
    } else {
        format!("{} {running}/{total}", lang.text(Text::Modules))
    }
}

fn format_local_time(unix_ms: i64) -> String {
    match Local.timestamp_millis_opt(unix_ms).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        None => "-".to_string(),
    }
}

fn display_file_name(path: &str) -> Option<&str> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let name = stripped.rsplit(['\\', '/']).next().unwrap_or(stripped);
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn audit_kind_label(kind: &str, lang: Lang) -> &'static str {
    match kind {
        "connect" => lang.pick("连接", "Connect"),
        "blocked" => lang.pick("拦截", "Blocked"),
        "" => "-",
        _ => lang.pick("其它", "Other"),
    }
}

fn audit_filter_label(kind: &str, lang: Lang) -> &'static str {
    match kind {
        "connect" => lang.pick("连接", "Connect"),
        "blocked" => lang.pick("拦截", "Blocked"),
        _ => lang.pick("全部", "All"),
    }
}

fn audit_domain_label(domain: Option<&str>, is_guess: bool, lang: Lang) -> String {
    match domain.map(str::trim).filter(|d| !d.is_empty()) {
        Some(domain) if is_guess => {
            format!("{domain} ({})", lang.pick("推测", "guess"))
        }
        Some(domain) => domain.to_string(),
        None => "-".to_string(),
    }
}

fn retention_index(days: i64) -> usize {
    RETENTION_VALUES
        .iter()
        .position(|&value| value == days)
        .unwrap_or(3)
}

fn retention_value(index: usize) -> i64 {
    RETENTION_VALUES
        .get(index)
        .copied()
        .unwrap_or(RETENTION_VALUES[3])
}

fn retention_label(index: usize, lang: Lang) -> String {
    let value = retention_value(index);
    if value == 0 {
        lang.pick("上限 5000 条", "Cap 5000 entries").to_string()
    } else {
        let unit = if value == 1 {
            lang.pick("天", "day")
        } else {
            lang.pick("天", "days")
        };
        format!("{value} {unit}")
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let value = bytes as f64;
    if value < KB {
        format!("{bytes} B")
    } else if value < MB {
        format!("{:.1} KB", value / KB)
    } else if value < GB {
        format!("{:.1} MB", value / MB)
    } else {
        format!("{:.1} GB", value / GB)
    }
}

fn traffic_program_matches(program: &TrafficProgramDto, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    if program.name.to_ascii_lowercase().contains(&query) {
        return true;
    }
    if let Some(path) = &program.path {
        if path.to_ascii_lowercase().contains(&query) {
            return true;
        }
    }
    program
        .pids
        .iter()
        .any(|pid| pid.to_string().contains(&query))
}

fn filtered_traffic_programs<'a>(
    programs: &'a [TrafficProgramDto],
    query: &str,
) -> Vec<&'a TrafficProgramDto> {
    programs
        .iter()
        .filter(|program| traffic_program_matches(program, query))
        .collect()
}

fn normalize_series(values: &[u64], max: u64) -> Vec<f32> {
    if values.is_empty() {
        return Vec::new();
    }
    if max == 0 {
        return vec![0.0; values.len()];
    }
    let denom = max as f64;
    values
        .iter()
        .map(|&value| ((value as f64) / denom).clamp(0.0, 1.0) as f32)
        .collect()
}

/// 纯函数：X 轴按整分钟生成刻度，返回 (0..=1 横向位置, 标签)。
fn traffic_time_axis_ticks(lang: Lang, duration_secs: u64) -> Vec<(f32, String)> {
    let minutes = ((duration_secs as f64) / 60.0).round() as u64;
    let total = minutes.max(1);
    (0..=total)
        .map(|index| {
            let remaining = total - index;
            let fraction = index as f32 / total as f32;
            let label = if remaining == 0 {
                lang.pick("现在", "now").to_string()
            } else {
                format!("-{remaining}m")
            };
            (fraction, label)
        })
        .collect()
}

fn traffic_series_duration_secs(series: &TrafficSeriesDto) -> u64 {
    let points = series.bytes_in.len().max(series.bytes_out.len()) as u64;
    points.saturating_mul(u64::from(series.interval_ms.max(1))) / 1000
}

fn traffic_series_peak(values: &[u64]) -> u64 {
    values.iter().copied().max().unwrap_or(0)
}

fn traffic_series_chart(ui: &mut egui::Ui, lang: Lang, series: &TrafficSeriesDto) {
    let max_in = traffic_series_peak(&series.bytes_in);
    let max_out = traffic_series_peak(&series.bytes_out);
    let max = max_in.max(max_out);
    let (response, painter) = ui.allocate_painter(
        egui::vec2(ui.available_width(), 190.0),
        egui::Sense::hover(),
    );
    let rect = response.rect;
    let visuals = ui.visuals();
    painter.rect_filled(rect, 2.0, visuals.extreme_bg_color);
    let plot = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 72.0, rect.top() + 10.0),
        egui::pos2(rect.right() - 12.0, rect.bottom() - 24.0),
    );
    if plot.width() <= 0.0 || plot.height() <= 0.0 {
        return;
    }
    let axis_color = visuals.weak_text_color();
    let grid_stroke = egui::Stroke::new(1.0, visuals.widgets.noninteractive.bg_stroke.color);
    for tick in 0..=4 {
        let fraction = tick as f32 / 4.0;
        let y = plot.bottom() - plot.height() * fraction;
        painter.line_segment(
            [egui::pos2(plot.left(), y), egui::pos2(plot.right(), y)],
            grid_stroke,
        );
        let value = ((max as f64) * f64::from(fraction)).round() as u64;
        painter.text(
            egui::pos2(plot.left() - 6.0, y),
            egui::Align2::RIGHT_CENTER,
            format_bytes(value),
            egui::FontId::monospace(10.0),
            axis_color,
        );
    }
    painter.line_segment(
        [
            egui::pos2(plot.left(), plot.top()),
            egui::pos2(plot.left(), plot.bottom()),
        ],
        egui::Stroke::new(1.0, axis_color),
    );
    painter.line_segment(
        [
            egui::pos2(plot.left(), plot.bottom()),
            egui::pos2(plot.right(), plot.bottom()),
        ],
        egui::Stroke::new(1.0, axis_color),
    );
    let ticks = traffic_time_axis_ticks(lang, traffic_series_duration_secs(series));
    for (fraction, label) in &ticks {
        let x = plot.left() + plot.width() * fraction;
        painter.line_segment(
            [
                egui::pos2(x, plot.bottom()),
                egui::pos2(x, plot.bottom() + 4.0),
            ],
            egui::Stroke::new(1.0, axis_color),
        );
        let (align, pos) = if *fraction <= 0.0 {
            (egui::Align2::LEFT_TOP, egui::pos2(x, plot.bottom() + 6.0))
        } else if *fraction >= 1.0 {
            (egui::Align2::RIGHT_TOP, egui::pos2(x, plot.bottom() + 6.0))
        } else {
            (egui::Align2::CENTER_TOP, egui::pos2(x, plot.bottom() + 6.0))
        };
        painter.text(
            pos,
            align,
            label,
            egui::FontId::monospace(10.0),
            axis_color,
        );
    }
    if max == 0 {
        painter.text(
            plot.center(),
            egui::Align2::CENTER_CENTER,
            lang.pick("暂无可绘制的流量数据", "No traffic data to plot yet"),
            egui::FontId::proportional(13.0),
            visuals.weak_text_color(),
        );
        return;
    }
    let draw_series = |values: &[u64], color: egui::Color32| {
        let count = values.len();
        if count == 0 {
            return;
        }
        let normalized = normalize_series(values, max);
        let points: Vec<egui::Pos2> = normalized
            .iter()
            .enumerate()
            .map(|(index, value)| {
                let x = if count == 1 {
                    plot.center().x
                } else {
                    plot.left() + plot.width() * (index as f32) / ((count - 1) as f32)
                };
                let y = plot.bottom() - plot.height() * value.clamp(0.0, 1.0);
                egui::pos2(x, y)
            })
            .collect();
        if points.len() == 1 {
            painter.circle_filled(points[0], 2.0, color);
        } else {
            for pair in points.windows(2) {
                painter.line_segment([pair[0], pair[1]], egui::Stroke::new(1.5, color));
            }
        }
    };
    draw_series(&series.bytes_in, TRAFFIC_IN_COLOR);
    draw_series(&series.bytes_out, TRAFFIC_OUT_COLOR);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn uptime_and_seconds_formatting() {
        assert_eq!(format_uptime(0), "00:00:00");
        assert_eq!(format_uptime(999), "00:00:00");
        assert_eq!(format_uptime(59_999), "00:00:59");
        assert_eq!(format_uptime(60_000), "00:01:00");
        assert_eq!(format_uptime(3_661_000), "01:01:01");
        assert_eq!(format_uptime(90_061_000), "25:01:01");
        assert_eq!(format_seconds(0), "00:00:00");
        assert_eq!(format_seconds(1800), "00:30:00");
        assert_eq!(format_seconds(7200), "02:00:00");
        assert_eq!(format_seconds(3661), "01:01:01");
    }

    #[test]
    fn legacy_csharp_ui_settings_with_bom_loads_without_corrupt_backup() {
        let dir = std::env::temp_dir().join(format!(
            "wag-ui-legacy-settings-{}-{}",
            std::process::id(),
            corelib::clock::compact_timestamp()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(
            br#"{"IpOwnershipEnabled":true,"DarkModeEnabled":false,"AuditRetentionDays":7}"#,
        );
        std::fs::write(&path, bytes).unwrap();
        let store = JsonStateFile::<UiSettings>::new(&path, SETTINGS_SCHEMA);
        let loaded = store.load().unwrap().expect("legacy settings load");
        assert_eq!(loaded.value.theme_mode, ThemeMode::Auto);
        assert_eq!(loaded.value.language, "zh");
        // 旧 C# 的 IpOwnershipEnabled 不应绕过 Rust 版默认关闭的隐私选择。
        assert!(!loaded.value.ip_ownership_enabled);
        let corrupts = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"))
            .count();
        assert_eq!(corrupts, 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn settings_default_and_serde_roundtrip() {
        let defaults: UiSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults.language, "zh");
        assert_eq!(defaults.theme_mode, ThemeMode::Auto);
        assert!(!defaults.new_program_mode_enabled);
        assert!(!defaults.new_program_auto_block);

        let legacy: UiSettings = serde_json::from_str(r#"{"language":"en","dark":false}"#).unwrap();
        assert_eq!(legacy.language, "en");
        assert_eq!(legacy.theme_mode, ThemeMode::Light);
        assert!(!legacy.new_program_mode_enabled);
        assert!(!legacy.new_program_auto_block);
        assert!(!legacy.ip_ownership_enabled);
        assert!(!legacy.ip_ownership_notice_shown);

        let legacy_dark: UiSettings = serde_json::from_str(r#"{"dark":true}"#).unwrap();
        assert_eq!(legacy_dark.theme_mode, ThemeMode::Dark);

        let explicit: UiSettings =
            serde_json::from_str(r#"{"themeMode":"dark","dark":false}"#).unwrap();
        assert_eq!(explicit.theme_mode, ThemeMode::Dark);

        let custom = UiSettings {
            language: "en".to_string(),
            theme_mode: ThemeMode::Dark,
            new_program_mode_enabled: true,
            new_program_auto_block: true,
            ip_ownership_enabled: false,
            ip_ownership_notice_shown: false,
        };
        let json = serde_json::to_string(&custom).unwrap();
        assert!(json.contains("\"themeMode\":\"dark\""));
        assert!(!json.contains("\"dark\":"));
        let parsed: UiSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.language, "en");
        assert_eq!(parsed.theme_mode, ThemeMode::Dark);
        assert!(parsed.new_program_mode_enabled);
        assert!(parsed.new_program_auto_block);
        assert!(!parsed.ip_ownership_enabled);
    }

    #[test]
    fn ui_settings_ip_ownership_defaults_off_and_roundtrips() {
        let default = UiSettings::default();
        assert!(!default.ip_ownership_enabled);
        assert!(!default.ip_ownership_notice_shown);
        let legacy: UiSettings =
            serde_json::from_str(r#"{"language":"zh","themeMode":"auto"}"#).unwrap();
        assert!(!legacy.ip_ownership_enabled);
        let enabled: UiSettings = serde_json::from_str(
            r#"{"language":"zh","themeMode":"dark","ip_ownership_enabled":true,"ip_ownership_notice_shown":true}"#,
        )
        .unwrap();
        assert!(enabled.ip_ownership_enabled);
        assert!(enabled.ip_ownership_notice_shown);
    }

    #[test]
    fn settings_persist_via_state_file() {
        let dir = std::env::temp_dir().join(format!(
            "wag-ui-settings-{}-{}",
            std::process::id(),
            corelib::clock::compact_timestamp()
        ));
        let path = dir.join("settings.json");
        let store = JsonStateFile::<UiSettings>::new(&path, SETTINGS_SCHEMA);
        let value = UiSettings {
            language: "en".to_string(),
            theme_mode: ThemeMode::Light,
            new_program_mode_enabled: true,
            new_program_auto_block: true,
            ip_ownership_enabled: false,
            ip_ownership_notice_shown: false,
        };
        store.save(&value).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("\"themeMode\": \"light\""));
        assert!(!raw.contains("\"dark\":"));
        let loaded = store.load().unwrap().expect("settings file");
        assert_eq!(loaded.value.language, value.language);
        assert_eq!(loaded.value.theme_mode, value.theme_mode);
        assert_eq!(
            loaded.value.new_program_mode_enabled,
            value.new_program_mode_enabled
        );
        assert_eq!(
            loaded.value.new_program_auto_block,
            value.new_program_auto_block
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pages_have_unique_non_empty_titles_in_both_languages() {
        assert_eq!(UiPage::ALL.len(), 11);
        for lang in Lang::ALL {
            let titles: Vec<&str> = UiPage::ALL.iter().map(|p| p.title(lang)).collect();
            assert!(titles.iter().all(|t| !t.is_empty()));
            let unique: HashSet<&str> = titles.iter().copied().collect();
            assert_eq!(unique.len(), titles.len(), "{lang:?} 页签标题应唯一");
        }
        assert_eq!(UiPage::Profiles.title(Lang::Zh), "联网权限");
        assert_eq!(UiPage::Profiles.title(Lang::En), "Network Permissions");
        assert_eq!(UiPage::NetworkDetection.title(Lang::Zh), "网络检测");
        assert_eq!(
            UiPage::NetworkDetection.title(Lang::En),
            "Network Detection"
        );
        assert_eq!(UiPage::Incidents.title(Lang::Zh), "事件链");
        assert_eq!(UiPage::Incidents.title(Lang::En), "Incidents");
    }

    #[test]
    fn connection_helpers_map_states_companies_and_targets() {
        assert_eq!(tcp_state_label(TcpState::Established, Lang::Zh), "已建立");
        assert_eq!(tcp_state_label(TcpState::Listen, Lang::Zh), "监听");
        assert_eq!(tcp_state_label(TcpState::TimeWait, Lang::Zh), "时间等待");
        assert_eq!(tcp_state_label(TcpState::Unknown(99), Lang::Zh), "未知");
        assert_eq!(
            tcp_state_label(TcpState::Established, Lang::En),
            "Established"
        );

        let mut companies: HashMap<String, Option<String>> = HashMap::new();
        companies.insert(
            r"C:\Tools\App.exe".to_string(),
            Some(" Acme Corp ".to_string()),
        );
        companies.insert(r"C:\Tools\Empty.exe".to_string(), Some("   ".to_string()));
        companies.insert(r"C:\Tools\None.exe".to_string(), None);
        assert_eq!(
            company_tooltip(r"C:\Tools\App.exe", &companies),
            Some("Acme Corp")
        );
        assert_eq!(company_tooltip(r"C:\Tools\Empty.exe", &companies), None);
        assert_eq!(company_tooltip(r"C:\Tools\None.exe", &companies), None);
        assert_eq!(company_tooltip(r"C:\Missing.exe", &companies), None);

        assert_eq!(
            blockable_target_ip("203.0.113.9".parse().unwrap()).as_deref(),
            Some("203.0.113.9")
        );
        assert_eq!(blockable_target_ip("127.0.0.1".parse().unwrap()), None);
        assert_eq!(blockable_target_ip("::1".parse().unwrap()), None);
        assert_eq!(blockable_target_ip("224.0.0.1".parse().unwrap()), None);
        assert_eq!(blockable_target_ip("0.0.0.0".parse().unwrap()), None);

        let mut summary = crate::p1::ProgramSummary {
            key: "k".to_string(),
            process_name: "App.exe".to_string(),
            path: r"C:\Tools\App.exe".to_string(),
            pids: vec![1],
            connection_count: 1,
            remote_endpoints: vec!["203.0.113.5:443".to_string()],
            established_count: 1,
            listening_count: 0,
        };
        assert_eq!(
            summary_context_target_ip(&summary).as_deref(),
            Some("203.0.113.5")
        );
        summary.remote_endpoints =
            vec!["203.0.113.5:443".to_string(), "203.0.113.6:443".to_string()];
        assert_eq!(summary_context_target_ip(&summary), None);
        summary.remote_endpoints = vec!["127.0.0.1:80".to_string()];
        assert_eq!(summary_context_target_ip(&summary), None);

        let mut signatures = HashMap::new();
        signatures.insert(r"C:\Tools\App.exe".to_string(), SignatureStatus::Verified);
        assert_eq!(
            signature_cell_text(&signatures, r"C:\Tools\App.exe", Lang::Zh),
            "已签名"
        );
        assert_eq!(
            signature_cell_text(&signatures, r"C:\Tools\Other.exe", Lang::Zh),
            "检查中…"
        );
        assert_eq!(
            signature_cell_text(&signatures, r"C:\Tools\Other.exe", Lang::En),
            "Checking…"
        );
        assert_eq!(signature_cell_text(&signatures, "", Lang::Zh), "无法检查");
        assert_eq!(signature_cell_text(&signatures, "   ", Lang::En), "Error");
    }

    #[test]
    fn connection_column_visibility_and_widths_fill_viewport() {
        let all = ConnectionColumns::default();
        assert_eq!(active_connection_columns(false, all).len(), 7);
        assert_eq!(active_connection_columns(true, all).len(), 7);
        assert!(active_connection_columns(false, all).contains(&ConnectionColumn::Local));
        assert!(!active_connection_columns(true, all).contains(&ConnectionColumn::Local));
        assert!(active_connection_columns(true, all).contains(&ConnectionColumn::Connections));

        let mut hidden = all;
        hidden.local = false;
        hidden.sign = false;
        let raw = active_connection_columns(false, hidden);
        assert!(!raw.contains(&ConnectionColumn::Local));
        assert!(!raw.contains(&ConnectionColumn::Sign));

        let mut none = all;
        for column in ConnectionColumn::RAW {
            none.set(column, false);
        }
        assert_eq!(
            active_connection_columns(false, none),
            vec![ConnectionColumn::Path]
        );

        let widths = connection_column_widths(&ConnectionColumn::RAW, 1400.0, 8.0);
        let spacing = 8.0 * widths.len() as f32 + widths.len() as f32;
        let total: f32 = widths.iter().map(|(_, width)| *width).sum::<f32>() + spacing;
        assert!(total >= 1400.0, "表格总宽度不应小于窗口宽度: {total}");
        let narrow = connection_column_widths(&ConnectionColumn::RAW, 500.0, 8.0);
        let narrow_total: f32 = narrow.iter().map(|(_, width)| *width).sum::<f32>() + spacing;
        assert!(
            narrow_total > 500.0,
            "窄窗口允许超过窗口宽度: {narrow_total}"
        );
        assert_eq!(ConnectionColumn::State.default_width(), 90.0);
        assert!(ConnectionColumn::State.default_width() < 150.0);
    }

    #[test]
    fn fit_table_widths_expands_shrinks_and_respects_min() {
        assert!(fit_table_widths(&[], 10.0, 510.0).is_empty());
        assert_eq!(
            fit_table_widths(&[100.0, 200.0], 10.0, 510.0),
            vec![100.0, 400.0]
        );
        let fitted = fit_table_widths(&[400.0, 100.0], 20.0, 300.0);
        assert!((fitted.iter().sum::<f32>() - 280.0).abs() < 0.01);
        assert!(fitted[0] > fitted[1]);
        assert!(fitted.iter().all(|width| *width >= TABLE_MIN_COL_WIDTH));
        let clamped = fit_table_widths(&[10.0, 500.0], 10.0, 400.0);
        assert_eq!(clamped[0], TABLE_MIN_COL_WIDTH);
        assert!((clamped.iter().sum::<f32>() - 390.0).abs() < 0.01);
        assert_eq!(
            fit_table_widths(&[100.0, 100.0, 100.0], 10.0, 80.0),
            vec![TABLE_MIN_COL_WIDTH; 3]
        );
    }

    #[test]
    fn toast_expires_after_five_seconds() {
        assert_eq!(TOAST_DURATION_MS, 5_000);
        assert!(!toast_expired(1_000, 1_000));
        assert!(!toast_expired(1_000, 5_999));
        assert!(toast_expired(1_000, 6_000));
        assert!(toast_expired(1_000, 7_000));
        assert!(!toast_expired(5_000, 0));
    }

    #[test]
    fn local_cleanup_preserves_ui_settings_only() {
        assert!(should_preserve_local_data_file("settings.json"));
        assert!(should_preserve_local_data_file("SETTINGS.JSON"));
        assert!(!should_preserve_local_data_file("exports"));
        assert!(!should_preserve_local_data_file("ui-state.json"));
    }

    #[test]
    fn nav_menu_lists_all_pages_in_order() {
        for lang in Lang::ALL {
            let items = nav_menu_items(lang);
            assert_eq!(items.len(), UiPage::ALL.len());
            for ((title, page), expected) in items.iter().zip(UiPage::ALL.iter()) {
                assert_eq!(page, expected);
                assert_eq!(*title, page.title(lang));
            }
        }
    }

    #[test]
    fn status_bar_texts_omit_app_title_and_format_values() {
        assert_eq!(status_uptime_text(3_661_000, Lang::Zh), "运行时间 01:01:01");
        assert_eq!(status_uptime_text(3_661_000, Lang::En), "Uptime 01:01:01");
        assert_eq!(status_rule_counts_text(5, Lang::Zh), "白名单 5");
        assert_eq!(status_rule_counts_text(5, Lang::En), "Whitelist 5");
        assert_eq!(status_modules_text(2, 3, 0, Lang::Zh), "模块 2/3");
        assert_eq!(
            status_modules_text(2, 3, 1, Lang::En),
            "Modules 2/3 (failed 1)"
        );
        for lang in Lang::ALL {
            for text in [
                lang.text(Text::StatusOnline),
                lang.text(Text::StatusOffline),
                lang.text(Text::StatusConnecting),
                status_uptime_text(0, lang).as_str(),
                status_rule_counts_text(0, lang).as_str(),
                status_modules_text(0, 0, 0, lang).as_str(),
            ] {
                assert!(!text.contains("WinAppGuard"), "状态栏文案不应包含标题");
            }
        }
    }

    #[test]
    fn group_filters_and_labels() {
        let rules = vec![RuleDto {
            name: "n".to_string(),
            kind: "program".to_string(),
            value: "v".to_string(),
            action: "block".to_string(),
            expiry: String::new(),
            scope: String::new(),
            group: "work".to_string(),
            enabled: true,
            remote_ip: None,
        }];
        assert_eq!(collect_groups(&rules), vec!["work".to_string()]);
        assert!(group_matches("work", "work"));
        assert!(!group_matches("home", "work"));
        assert!(group_matches("", GROUP_UNGROUPED));
        assert!(!group_matches("work", GROUP_UNGROUPED));
        assert!(group_matches("anything", GROUP_ALL));
        assert_eq!(group_filter_label(GROUP_ALL, Lang::Zh), "全部分组");
        assert_eq!(group_filter_label(GROUP_UNGROUPED, Lang::En), "Ungrouped");
        assert_eq!(group_filter_label("work", Lang::En), "work");
        assert_eq!(EXPIRY_VALUES.len(), 4);
    }

    #[test]
    fn audit_and_dns_query_params_omit_empty_filters() {
        let params = audit_query_params("blocked", " chrome ", 2);
        assert_eq!(params["kind"], "blocked");
        assert_eq!(params["search"], "chrome");
        assert_eq!(params["page"], 2);
        assert_eq!(params["size"], 100);

        let params = audit_query_params("", "", 1);
        assert!(params.get("kind").is_none());
        assert!(params.get("search").is_none());
        assert_eq!(params["page"], 1);
        assert_eq!(params["size"], 100);

        let params = dns_query_params("", 500);
        assert!(params.get("search").is_none());
        assert_eq!(params["limit"], 500);
        assert_eq!(params["offset"], 500);

        let params = dns_query_params("example", 0);
        assert_eq!(params["search"], "example");
        assert_eq!(params["offset"], 0);
    }

    #[test]
    fn retention_choices_map_between_index_and_days() {
        assert_eq!(RETENTION_VALUES.len(), 5);
        for (index, days) in RETENTION_VALUES.iter().enumerate() {
            assert_eq!(retention_value(index), *days);
            assert_eq!(retention_index(*days), index);
        }
        assert_eq!(retention_index(999), 3);
        assert_eq!(retention_value(999), 7);
        assert!(retention_label(0, Lang::Zh).contains("5000"));
        assert!(retention_label(3, Lang::En).contains('7'));
        assert_eq!(retention_label(1, Lang::En), "1 day");
        assert_eq!(retention_label(2, Lang::En), "3 days");
    }

    #[test]
    fn local_time_and_audit_labels_format_safely() {
        assert!(!format_local_time(0).is_empty());
        assert!(!format_local_time(1_700_000_000_000).is_empty());
        assert_eq!(format_local_time(i64::MAX), "-");
        assert_eq!(audit_kind_label("connect", Lang::Zh), "连接");
        assert_eq!(audit_kind_label("blocked", Lang::En), "Blocked");
        assert_eq!(audit_kind_label("", Lang::En), "-");
        assert_eq!(audit_kind_label("weird", Lang::Zh), "其它");
        assert_eq!(audit_filter_label("", Lang::En), "All");
        assert_eq!(audit_filter_label("blocked", Lang::Zh), "拦截");
    }

    #[test]
    fn process_names_and_domain_labels() {
        assert_eq!(
            display_file_name(r"C:\Apps\Browser.exe"),
            Some("Browser.exe")
        );
        assert_eq!(
            display_file_name(r"\\?\C:\Apps\Browser.exe"),
            Some("Browser.exe")
        );
        assert_eq!(display_file_name(""), None);
        assert_eq!(display_file_name("   "), None);
        assert_eq!(
            audit_domain_label(Some("example.com"), true, Lang::Zh),
            "example.com (推测)"
        );
        assert_eq!(
            audit_domain_label(Some("example.com"), false, Lang::En),
            "example.com"
        );
        assert_eq!(audit_domain_label(None, false, Lang::En), "-");
        assert_eq!(audit_domain_label(Some("   "), true, Lang::En), "-");
    }

    #[test]
    fn p2_dtos_parse_from_json() {
        let audit: AuditQueryResult = serde_json::from_value(json!({
            "events": [{
                "timeUnixMs": 1_700_000_000_000i64,
                "kind": "connect",
                "processPath": r"C:\Apps\Browser.exe",
                "processId": 42,
                "remoteAddress": "93.184.216.34",
                "remotePort": 443,
                "domain": "example.com",
                "domainIsGuess": true
            }],
            "total": 1,
            "page": 1,
            "size": 100,
            "settings": {
                "enabled": true,
                "domainLookup": false,
                "retentionDays": 7,
                "dnsRetentionDays": 3
            },
            "collecting": true
        }))
        .unwrap();
        assert_eq!(audit.events.len(), 1);
        assert_eq!(audit.events[0].kind, "connect");
        assert_eq!(audit.events[0].remote_port, 443);
        assert_eq!(audit.events[0].domain.as_deref(), Some("example.com"));
        assert!(audit.events[0].domain_is_guess);
        assert_eq!(audit.settings.dns_retention_days, 3);
        assert_eq!(audit.page, 1);
        assert!(audit.collecting);
        assert!(audit.last_error.is_none());

        let dns: DnsQueryResult = serde_json::from_value(json!({
            "records": [{
                "timeUnixMs": 1_700_000_000_000i64,
                "pid": 7,
                "processName": "svc.exe",
                "queryName": "example.com",
                "status": "ok"
            }],
            "total": 1,
            "collecting": false,
            "retentionDays": 7
        }))
        .unwrap();
        assert_eq!(dns.records.len(), 1);
        assert_eq!(dns.records[0].query_name, "example.com");
        assert_eq!(dns.records[0].pid, 7);
        assert_eq!(dns.retention_days, 7);
        assert!(!dns.collecting);

        let config: ConfigIntegrityView = serde_json::from_value(json!({
            "status": {
                "baselineReady": true,
                "baselineUnixMs": 1_700_000_000_000i64,
                "itemCount": 2,
                "changedCount": 1,
                "eventCount": 1
            },
            "items": [{
                "kind": "dns",
                "scope": "system",
                "current": "1.1.1.1",
                "baseline": "8.8.8.8",
                "baselineExists": true,
                "changed": true,
                "severity": "high"
            }],
            "events": [{
                "timeUnixMs": 1_700_000_000_000i64,
                "kind": "dns",
                "scope": "system",
                "summary": "dns changed",
                "oldValue": "8.8.8.8",
                "newValue": "1.1.1.1"
            }]
        }))
        .unwrap();
        assert!(config.status.baseline_ready);
        assert_eq!(config.status.item_count, 2);
        assert_eq!(config.status.changed_count, 1);
        assert_eq!(config.items.len(), 1);
        assert_eq!(config.items[0].kind, "dns");
        assert!(config.items[0].changed);
        assert_eq!(config.events.len(), 1);
        assert_eq!(config.events[0].summary, "dns changed");
        assert_eq!(config.events[0].new_value, "1.1.1.1");
    }

    fn sample_program(name: &str, path: Option<&str>, pids: Vec<u32>) -> TrafficProgramDto {
        TrafficProgramDto {
            key: path
                .map(|value| value.to_ascii_lowercase())
                .unwrap_or_else(|| "unattributed".to_string()),
            path: path.map(str::to_string),
            name: name.to_string(),
            is_path_known: path.is_some(),
            pids,
            bytes_in: 0,
            bytes_out: 0,
            tcp_bytes_in: 0,
            tcp_bytes_out: 0,
            udp_bytes_in: 0,
            udp_bytes_out: 0,
            packets_in: 0,
            packets_out: 0,
            last_seen_unix_ms: 0,
        }
    }

    #[test]
    fn traffic_byte_formatting() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1), "1 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(1_572_864), "1.5 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.0 GB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.0 GB");
    }

    #[test]
    fn traffic_filter_matches_name_path_and_pid_case_insensitively() {
        let programs = vec![
            sample_program("Browser.exe", Some(r"C:\Apps\Browser.exe"), vec![42]),
            sample_program("svc.exe", Some(r"C:\Windows\System32\svc.exe"), vec![7]),
            sample_program("unattributed", None, vec![]),
        ];
        assert_eq!(filtered_traffic_programs(&programs, "").len(), 3);
        assert_eq!(filtered_traffic_programs(&programs, "   ").len(), 3);
        assert_eq!(filtered_traffic_programs(&programs, "BROWSER").len(), 1);
        assert_eq!(filtered_traffic_programs(&programs, "system32").len(), 1);
        assert_eq!(filtered_traffic_programs(&programs, "42").len(), 1);
        assert_eq!(
            filtered_traffic_programs(&programs, "unattributed").len(),
            1
        );
        assert!(filtered_traffic_programs(&programs, "does-not-exist").is_empty());

        let names: Vec<&str> = filtered_traffic_programs(&programs, "exe")
            .iter()
            .map(|program| program.name.as_str())
            .collect();
        assert_eq!(names, vec!["Browser.exe", "svc.exe"]);
    }

    #[test]
    fn traffic_series_normalization_is_safe() {
        assert!(normalize_series(&[], 100).is_empty());
        assert!(normalize_series(&[0, 5], 0)
            .iter()
            .all(|value| value.abs() < 1e-6));

        let normalized = normalize_series(&[0, 50, 100], 100);
        assert_eq!(normalized.len(), 3);
        assert!((normalized[0] - 0.0).abs() < 1e-6);
        assert!((normalized[1] - 0.5).abs() < 1e-6);
        assert!((normalized[2] - 1.0).abs() < 1e-6);

        let clamped = normalize_series(&[200], 100);
        assert_eq!(clamped.len(), 1);
        assert!((clamped[0] - 1.0).abs() < 1e-6);
    }

    #[test]
    fn traffic_time_axis_ticks_are_per_minute() {
        let zh = traffic_time_axis_ticks(Lang::Zh, 600);
        assert_eq!(zh.len(), 11);
        assert_eq!(zh[0], (0.0, "-10m".to_string()));
        assert_eq!(zh[5], (0.5, "-5m".to_string()));
        assert_eq!(zh[10], (1.0, "现在".to_string()));
        for (index, (fraction, _)) in zh.iter().enumerate() {
            assert!((*fraction - index as f32 / 10.0).abs() < 1e-6);
        }
        let en = traffic_time_axis_ticks(Lang::En, 600);
        assert_eq!(en[10].1, "now");
        let short = traffic_time_axis_ticks(Lang::Zh, 0);
        assert_eq!(short.len(), 2);
        assert_eq!(short[0].1, "-1m");
        assert_eq!(short[1].1, "现在");
    }

    #[test]
    fn p3_traffic_view_parses_from_json() {
        let view: TrafficView = serde_json::from_value(json!({
            "programs": [{
                "key": r"c:\apps\browser.exe",
                "path": r"C:\Apps\Browser.exe",
                "name": "Browser.exe",
                "isPathKnown": true,
                "pids": [42, 43],
                "bytesIn": 2048,
                "bytesOut": 1024,
                "tcpBytesIn": 2048,
                "tcpBytesOut": 1024,
                "udpBytesIn": 0,
                "udpBytesOut": 0,
                "packetsIn": 10,
                "packetsOut": 8,
                "lastSeenUnixMs": 1_700_000_000_000i64
            }],
            "status": {
                "collecting": true,
                "paused": false,
                "npcapAvailable": true,
                "npcapVersion": "1.79",
                "wpcapPath": r"C:\Windows\System32\Npcap\wpcap.dll",
                "defaultRouteOnly": true,
                "startedUnixMs": 1_700_000_000_000i64,
                "adapterCount": 2,
                "failedAdapterCount": 1,
                "rateInBps": 4096,
                "rateOutBps": 1024,
                "pps": 30,
                "sampled": true,
                "dropped": 2
            },
            "series": {
                "startUnixMs": 1_700_000_000_000i64,
                "intervalMs": 1000,
                "bytesIn": [0, 100, 200],
                "bytesOut": [10, 20]
            },
            "adapters": [{
                "device": r"\Device\NPF_{1}",
                "name": "Ethernet",
                "state": "running",
                "bytesIn": 100,
                "bytesOut": 50,
                "tcpBytesIn": 100,
                "tcpBytesOut": 50,
                "udpBytesIn": 0,
                "udpBytesOut": 0,
                "tcpPackets": 3,
                "udpPackets": 0,
                "received": 5,
                "dropped": 1
            }]
        }))
        .unwrap();
        assert_eq!(view.programs.len(), 1);
        assert_eq!(view.programs[0].pids, vec![42, 43]);
        assert_eq!(view.programs[0].bytes_in, 2048);
        assert_eq!(view.programs[0].bytes_out, 1024);
        assert!(view.programs[0].is_path_known);
        assert_eq!(view.programs[0].last_seen_unix_ms, 1_700_000_000_000);
        assert!(view.status.collecting);
        assert!(!view.status.paused);
        assert!(view.status.npcap_available);
        assert_eq!(view.status.npcap_version.as_deref(), Some("1.79"));
        assert_eq!(view.status.adapter_count, 2);
        assert_eq!(view.status.failed_adapter_count, 1);
        assert_eq!(view.status.rate_in_bps, 4096);
        assert!(view.status.sampled);
        assert_eq!(view.series.interval_ms, 1000);
        assert_eq!(view.series.bytes_in, vec![0, 100, 200]);
        assert_eq!(view.series.bytes_out, vec![10, 20]);
        assert_eq!(view.adapters.len(), 1);
        assert_eq!(view.adapters[0].tcp_packets, 3);
        assert_eq!(view.adapters[0].received, 5);
        assert!(view.adapters[0].last_error.is_none());

        let minimal: TrafficView = serde_json::from_value(json!({
            "programs": [],
            "status": {
                "collecting": false,
                "paused": false,
                "npcapAvailable": false,
                "defaultRouteOnly": false,
                "startedUnixMs": 0,
                "adapterCount": 0,
                "failedAdapterCount": 0,
                "rateInBps": 0,
                "rateOutBps": 0,
                "pps": 0,
                "dropped": 0
            },
            "series": {
                "startUnixMs": 0,
                "intervalMs": 1000,
                "bytesIn": [],
                "bytesOut": []
            },
            "adapters": []
        }))
        .unwrap();
        assert!(minimal.programs.is_empty());
        assert!(!minimal.status.npcap_available);
        assert!(!minimal.status.sampled);
        assert!(normalize_series(&minimal.series.bytes_in, 0).is_empty());
    }

    #[test]
    fn allow_list_parsing_trims_dedups_and_splits_separators() {
        let parsed = parse_allow_list(" 1.1.1.1 , 2.2.2.2\n1.1.1.1;\n , 3.3.3.3 ");
        assert_eq!(parsed, vec!["1.1.1.1", "2.2.2.2", "3.3.3.3"]);
        assert!(parse_allow_list("  ,, ").is_empty());
        assert!(parse_allow_list("").is_empty());
    }

    #[test]
    fn protection_tabs_and_lan_subtabs_have_unique_labels() {
        assert_eq!(ProtectionTab::default(), ProtectionTab::ConfigIntegrity);
        assert_eq!(LanSubTab::default(), LanSubTab::Devices);
        for lang in Lang::ALL {
            let labels: HashSet<&str> = ProtectionTab::ALL.iter().map(|t| t.label(lang)).collect();
            assert_eq!(labels.len(), ProtectionTab::ALL.len());
            let sub_labels: HashSet<&str> = LanSubTab::ALL.iter().map(|t| t.label(lang)).collect();
            assert_eq!(sub_labels.len(), LanSubTab::ALL.len());
        }
    }

    #[test]
    fn p5_p6_dtos_parse_from_json() {
        let anti: AntiScanView = serde_json::from_value(json!({
            "status": {
                "enabled": true,
                "collecting": true,
                "npcapAvailable": true,
                "blockedCount": 1,
                "eventCount": 2,
                "lastError": "boom"
            },
            "settings": {
                "enabled": true,
                "sensitivity": "conservative",
                "autoBlock": true,
                "blockTtlMinutes": 30,
                "allowList": ["10.0.0.1"]
            },
            "events": [{
                "id": "e1",
                "timeUnixMs": 1_700_000_000_000i64,
                "sourceIp": "10.0.0.9",
                "severity": "high",
                "uniquePorts": 12,
                "uniqueLocalIps": 2,
                "summary": "port scan"
            }],
            "blocks": [{
                "sourceIp": "10.0.0.9",
                "createdUnixMs": 1_700_000_000_000i64,
                "expiresUnixMs": 1_700_000_600_000i64,
                "summary": "auto block"
            }]
        }))
        .unwrap();
        assert!(anti.status.enabled);
        assert_eq!(anti.status.blocked_count, 1);
        assert_eq!(anti.settings.allow_list, vec!["10.0.0.1"]);
        assert_eq!(anti.events[0].unique_ports, 12);
        assert_eq!(anti.blocks[0].source_ip, "10.0.0.9");
        assert_eq!(anti.status.last_error.as_deref(), Some("boom"));

        let lan: LanView = serde_json::from_value(json!({
            "status": {
                "enabled": true,
                "collecting": true,
                "npcapAvailable": false,
                "deviceCount": 1,
                "eventCount": 1,
                "trustedCount": 1,
                "blockedCount": 0
            },
            "settings": {
                "enabled": true,
                "autoBlockDhcp": false,
                "retentionDays": 7
            },
            "devices": [{
                "mac": "AA:BB:CC:DD:EE:FF",
                "ip": "192.168.1.20",
                "hostname": "host",
                "vendor": "Acme",
                "firstSeenUnixMs": 1,
                "lastSeenUnixMs": 2
            }],
            "events": [{
                "id": "l1",
                "timeUnixMs": 3,
                "category": "dhcp",
                "severity": "medium",
                "sourceIp": "192.168.1.99",
                "sourceMac": "00:11:22:33:44:55",
                "summary": "rogue dhcp"
            }],
            "trusted": ["AA:BB:CC:DD:EE:FF"],
            "scanning": true
        }))
        .unwrap();
        assert_eq!(lan.devices.len(), 1);
        assert_eq!(lan.events[0].category, "dhcp");
        assert_eq!(lan.trusted, vec!["AA:BB:CC:DD:EE:FF"]);
        assert!(lan.scanning);
        assert_eq!(lan.settings.retention_days, 7);

        let security: SecurityView = serde_json::from_value(json!({
            "status": {
                "enabled": true,
                "collecting": false,
                "npcapAvailable": true,
                "deviceCount": 0,
                "eventCount": 1,
                "trustedCount": 1,
                "blockedCount": 1
            },
            "events": [{
                "id": "s1",
                "timeUnixMs": 4,
                "category": "ipv6",
                "severity": "info",
                "summary": "ra"
            }],
            "trusted": ["fe80::1"],
            "blocks": [{
                "sourceIp": "fe80::2",
                "category": "ipv6",
                "createdUnixMs": 5,
                "expiresUnixMs": 6,
                "summary": "block"
            }]
        }))
        .unwrap();
        assert_eq!(security.events[0].category, "ipv6");
        assert_eq!(security.trusted, vec!["fe80::1"]);
        assert_eq!(security.blocks[0].category, "ipv6");
    }

    fn sample_ids_alert(id: &str, status: &str) -> IdsAlertDto {
        IdsAlertDto {
            id: id.to_string(),
            time_unix_ms: 1_700_000_000_000,
            severity: "high".to_string(),
            rule_id: "ids.beaconing".to_string(),
            rule_name: "Beaconing".to_string(),
            pid: 42,
            process_name: "evil.exe".to_string(),
            process_path: Some(r"C:\Temp\evil.exe".to_string()),
            target: "api.example.com".to_string(),
            evidence: "periodic".to_string(),
            status: status.to_string(),
            remote_address: Some("203.0.113.5".to_string()),
            remote_port: 443,
            ..Default::default()
        }
    }

    #[test]
    fn ids_alert_filters_search_unread_and_params() {
        let alerts = vec![
            sample_ids_alert("a1", "new"),
            sample_ids_alert("a2", "acked"),
        ];
        assert_eq!(filtered_ids_alerts(&alerts, "", false).len(), 2);
        assert_eq!(filtered_ids_alerts(&alerts, "", true).len(), 1);
        assert_eq!(filtered_ids_alerts(&alerts, "", true)[0].id, "a1");
        assert_eq!(filtered_ids_alerts(&alerts, "EVIL", false).len(), 2);
        assert_eq!(filtered_ids_alerts(&alerts, "beaconing", false).len(), 2);
        assert!(filtered_ids_alerts(&alerts, "nomatch", false).is_empty());
        assert!(ids_alert_unread("new"));
        assert!(ids_alert_unread(""));
        assert!(!ids_alert_unread("acked"));
        assert_eq!(ids_alert_status_label("new", Lang::Zh), "未读");
        assert_eq!(ids_alert_status_label("acked", Lang::En), "Acked");
        assert_eq!(ids_sensitivity_label("conservative", Lang::Zh), "保守");
        assert_eq!(ids_suppress_duration_label(2, Lang::En), "Permanent");
    }

    fn sample_network_alert(id: &str, confidence: i32, category: &str) -> NetworkAlertDto {
        NetworkAlertDto {
            id: id.to_string(),
            time_unix_ms: 1_700_000_000_000,
            severity: "high".to_string(),
            category: String::new(),
            rule_category: category.to_string(),
            confidence,
            protocol: "tcp".to_string(),
            local_address: "192.168.1.2".to_string(),
            local_port: 50000,
            remote_address: "203.0.113.9".to_string(),
            remote_port: 443,
            process_name: "browser.exe".to_string(),
            evidence: "et notice".to_string(),
            status: "new".to_string(),
            block_state: "none".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn network_alert_filters_and_block_targets() {
        let alerts = vec![
            sample_network_alert("n1", 85, "malware"),
            sample_network_alert("n2", 60, ""),
            sample_network_alert("n3", 40, "dns"),
        ];
        assert_eq!(filtered_network_alerts(&alerts, "", 0, "").len(), 3);
        assert_eq!(filtered_network_alerts(&alerts, "", 60, "").len(), 2);
        assert_eq!(filtered_network_alerts(&alerts, "", 80, "").len(), 1);
        assert_eq!(
            filtered_network_alerts(&alerts, "", 0, NETWORK_UNCATEGORIZED).len(),
            1
        );
        assert_eq!(filtered_network_alerts(&alerts, "", 0, "malware").len(), 1);
        assert_eq!(filtered_network_alerts(&alerts, "browser", 0, "").len(), 3);
        assert_eq!(filtered_network_alerts(&alerts, "n3", 0, "").len(), 1);

        let alert = &alerts[0];
        assert_eq!(
            network_block_target_for(alert, "ip-port").as_deref(),
            Some("203.0.113.9:443")
        );
        assert_eq!(
            network_block_target_for(alert, "ip").as_deref(),
            Some("203.0.113.9")
        );
        assert_eq!(
            network_block_target_for(alert, "connection").as_deref(),
            Some("192.168.1.2:50000 -> 203.0.113.9:443")
        );
        assert_eq!(network_profile_label("full", Lang::Zh), "全量");
        assert_eq!(network_block_kind_label("ip-port", Lang::En), "IP:port");
        assert_eq!(network_category_label("coinminer", Lang::Zh), "挖矿");
    }

    fn sample_incident(id: i64, status: &str, confidence: i32) -> IncidentDto {
        IncidentDto {
            id,
            story: "script_delivery".to_string(),
            title: format!("incident {id}"),
            status: status.to_string(),
            confidence,
            ..Default::default()
        }
    }

    #[test]
    fn incident_query_params_and_filters() {
        assert!(incidents_query_params("all", "all", 0).is_null());
        let params = incidents_query_params("active", "lolbin_c2", 80);
        assert_eq!(params["status"], "active");
        assert_eq!(params["story"], "lolbin_c2");
        assert_eq!(params["minConfidence"], 80);

        let incidents = vec![
            sample_incident(1, "active", 90),
            sample_incident(2, "resolved", 70),
            sample_incident(3, "dismissed", 85),
        ];
        assert_eq!(filtered_incidents(&incidents, "", "all", "all", 0).len(), 3);
        assert_eq!(
            filtered_incidents(&incidents, "", "active", "all", 0).len(),
            1
        );
        assert_eq!(
            filtered_incidents(&incidents, "", "all", "script_delivery", 80).len(),
            2
        );
        assert_eq!(
            filtered_incidents(&incidents, "incident 2", "all", "all", 0).len(),
            1
        );
        assert!(filtered_incidents(&incidents, "missing", "all", "all", 0).is_empty());

        let mut seen = HashSet::new();
        let first = detect_new_active_incidents(&incidents, &mut seen);
        assert_eq!(first.map(|incident| incident.id), Some(1));
        assert!(detect_new_active_incidents(&incidents, &mut seen).is_none());
        let more = vec![
            sample_incident(1, "active", 90),
            sample_incident(4, "active", 79),
            sample_incident(5, "active", 80),
        ];
        assert_eq!(
            detect_new_active_incidents(&more, &mut seen).map(|incident| incident.id),
            Some(5)
        );
    }

    #[test]
    fn incident_timeline_and_tree_text_render_nodes() {
        let incident = IncidentDto {
            id: 9,
            story: "script_delivery".to_string(),
            title: "chain".to_string(),
            status: "active".to_string(),
            confidence: 85,
            root_pid: 100,
            nodes: vec![
                contracts::IncidentNodeDto {
                    id: 1,
                    kind: "process".to_string(),
                    observed_unix_ms: 1000,
                    source: "process".to_string(),
                    exe_path: Some(r"C:\Windows\System32\cmd.exe".to_string()),
                    pid: 100,
                    confidence: 80,
                    verdict: "none".to_string(),
                    ..Default::default()
                },
                contracts::IncidentNodeDto {
                    id: 2,
                    kind: "network".to_string(),
                    observed_unix_ms: 2000,
                    source: "net".to_string(),
                    remote: Some("203.0.113.1".to_string()),
                    remote_port: 443,
                    domain: Some("example.com".to_string()),
                    confidence: 90,
                    uncertain: true,
                    verdict: "none".to_string(),
                    ..Default::default()
                },
            ],
            edges: vec![contracts::IncidentEdgeDto {
                from_node_id: 1,
                to_node_id: 2,
                relation: "spawned".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let timeline = incident_timeline_text(&incident, Lang::En);
        let lines: Vec<&str> = timeline.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("cmd.exe"));
        assert!(lines[1].contains("203.0.113.1:443"));
        assert!(lines[1].contains("example.com"));
        assert!(lines[1].contains("uncertain"));

        let tree = incident_tree_text(&incident, Lang::Zh);
        let lines: Vec<&str> = tree.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("#1"));
        assert!(lines[1].starts_with("  #2"));
        assert!(incident_timeline_text(&IncidentDto::default(), Lang::Zh).contains("暂无"));
    }

    #[test]
    fn first_request_decision_params_include_target_ip() {
        let prompt = FirstRequestPromptDto {
            id: "p1".to_string(),
            pid: 7,
            process_name: "app.exe".to_string(),
            process_path: r"C:\Apps\app.exe".to_string(),
            remote_address: "203.0.113.4".to_string(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            time_unix_ms: 1,
            ..Default::default()
        };
        let params = first_request_decision_params(&prompt, "allow_target");
        assert_eq!(params["promptId"], "p1");
        assert_eq!(params["action"], "allow_target");
        assert_eq!(params["targetIp"], "203.0.113.4");
        assert_eq!(prompt_display_name(&prompt), "app.exe");
        assert_eq!(first_request_action_label("allow_target").1, "allow_target");
        assert_eq!(first_request_action_label("unknown").1, "decide");
        assert!(first_request_prompt_matches(&prompt, ""));
        assert!(first_request_prompt_matches(&prompt, "APP.EXE"));
        assert!(first_request_prompt_matches(&prompt, "203.0.113.4"));
        assert!(first_request_prompt_matches(&prompt, "7"));
        assert!(!first_request_prompt_matches(&prompt, "missing"));
    }

    #[test]
    fn first_request_detail_rows_keep_order_and_labels() {
        let prompt = FirstRequestPromptDto {
            id: "p2".to_string(),
            pid: 4242,
            process_name: "qoder cn.exe".to_string(),
            process_path: r"C:\Program Files\Qoder\qoder cn.exe".to_string(),
            remote_address: "188.142.116.47".to_string(),
            remote_port: 47873,
            protocol: " TCP ".to_string(),
            time_unix_ms: 1,
            ..Default::default()
        };

        let zh = first_request_detail_rows(&prompt, Lang::Zh);
        let zh_labels: Vec<&str> = zh.iter().map(|row| row.label).collect();
        assert_eq!(
            zh_labels,
            vec!["程序", "完整路径", "进程 PID", "远端地址", "协议", "时间"]
        );
        assert_eq!(zh[0].value, "qoder cn.exe");
        assert!(zh[0].strong);
        assert_eq!(zh[1].value, r"C:\Program Files\Qoder\qoder cn.exe");
        assert_eq!(zh[2].value, "4242");
        assert_eq!(zh[3].value, "188.142.116.47:47873");
        assert_eq!(zh[4].value, "TCP");
        assert_eq!(zh[5].value, format_local_time(1));
        let zh_monospace: Vec<bool> = zh.iter().map(|row| row.monospace).collect();
        assert_eq!(
            zh_monospace,
            vec![false, true, false, true, false, true]
        );

        let en = first_request_detail_rows(&prompt, Lang::En);
        let en_labels: Vec<&str> = en.iter().map(|row| row.label).collect();
        assert_eq!(
            en_labels,
            vec![
                "Program",
                "Full path",
                "Process PID",
                "Remote address",
                "Protocol",
                "Time"
            ]
        );
    }

    #[test]
    fn first_request_detail_rows_fall_back_for_missing_values() {
        let empty = FirstRequestPromptDto::default();
        let rows = first_request_detail_rows(&empty, Lang::Zh);
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[0].value, "(unknown)");
        assert_eq!(rows[1].value, "-");
        assert_eq!(rows[2].value, "0");
        assert_eq!(rows[3].value, "-");
        assert_eq!(rows[4].value, "-");

        let ipv6 = FirstRequestPromptDto {
            remote_address: "2001:db8::1".to_string(),
            remote_port: 8443,
            protocol: "  ".to_string(),
            ..Default::default()
        };
        let rows = first_request_detail_rows(&ipv6, Lang::En);
        assert_eq!(rows[3].value, "[2001:db8::1]:8443");
        assert_eq!(rows[4].value, "-");
    }

    #[test]
    fn first_request_action_specs_cover_decisions_in_order() {
        let zh = first_request_action_specs(Lang::Zh);
        let actions: Vec<&str> = zh.iter().map(|spec| spec.action).collect();
        assert_eq!(actions, vec!["allow", "block", "allow_target"]);
        let labels: Vec<&str> = zh.iter().map(|spec| spec.label).collect();
        assert_eq!(labels, vec!["允许联网", "禁止联网", "仅允许该目标 IP"]);
        assert!(zh.iter().all(|spec| !spec.hint.trim().is_empty()));
        assert_eq!(first_request_dismiss_label(Lang::Zh), "稍后处理");
        assert!(first_request_dialog_hint(Lang::Zh).contains("目标 IP"));

        let en = first_request_action_specs(Lang::En);
        let labels: Vec<&str> = en.iter().map(|spec| spec.label).collect();
        assert_eq!(labels, vec!["Allow", "Block", "Allow target IP only"]);
        let actions: Vec<&str> = en.iter().map(|spec| spec.action).collect();
        assert_eq!(actions, vec!["allow", "block", "allow_target"]);
        assert_eq!(first_request_dismiss_label(Lang::En), "Decide later");
        assert!(!first_request_dialog_hint(Lang::En).trim().is_empty());
    }

    #[test]
    fn first_request_dialog_metrics_keep_sections_separated() {
        let metrics = first_request_dialog_metrics();
        assert!(metrics.card_margin > 0.0);
        assert!(metrics.item_gap > 0.0);
        assert!(metrics.section_gap > metrics.item_gap);
        assert!(metrics.button_gap > 0.0);
        assert!(metrics.label_width > 0.0);
        assert!(metrics.inner_size[0] >= 480.0 && metrics.inner_size[1] >= 380.0);
        assert!(metrics.label_width < metrics.inner_size[0] / 3.0);
    }

    #[test]
    fn incident_export_writes_json_and_markdown_under_exports() {
        let dir = std::env::temp_dir().join(format!(
            "wag-ui-export-{}-{}",
            std::process::id(),
            corelib::clock::compact_timestamp()
        ));
        let incident = sample_incident(77, "active", 90);
        let json_path = export_incident_file(&incident, &dir, IncidentExportFormat::Json).unwrap();
        let md_path =
            export_incident_file(&incident, &dir, IncidentExportFormat::Markdown).unwrap();
        assert_eq!(json_path.file_name().unwrap(), "incident-77.json");
        assert_eq!(md_path.file_name().unwrap(), "incident-77.md");
        assert!(json_path.starts_with(dir.join("exports")));
        let raw = std::fs::read_to_string(&json_path).unwrap();
        assert!(raw.contains("\"id\": 77"));
        let md = std::fs::read_to_string(&md_path).unwrap();
        assert!(md.contains("incident 77"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tray_tooltip_reflects_alert_sources() {
        assert_eq!(lang_tray_tooltip(Lang::En, false, false), "WinAppGuard");
        assert!(lang_tray_tooltip(Lang::En, true, false).contains("New program"));
        assert!(lang_tray_tooltip(Lang::En, false, true).contains("incident"));
        assert!(lang_tray_tooltip(Lang::Zh, true, true).contains("事件链"));
    }
}
