use crate::autostart;
use crate::elevation;
use crate::i18n::{Lang, Text};
use crate::ip_geo::IpGeoService;
use crate::ip_ownership::IpOwnershipService;
use crate::p1::{
    filtered_connections, sort_summaries, summarize_connections, ConnectionFilter, SortColumn,
    SummarySortColumn,
};
use crate::refresh::{RefreshTask, UiRefreshScheduler};
use crate::theme::{self, ThemeMode};
use crate::tray::{TrayAction, TrayHandle};
use crate::update::{
    download_complete_message, installer_starting_message, new_version_message,
    up_to_date_message, ReleaseInfo,
    UpdateDownloadProgress, UpdateError,
};
use crate::ProtectedBootInfo;
use chrono::{Local, TimeZone};
use contracts::commands::{
    ALERT_IDS_ACK, ALERT_IDS_ACK_ALL, ALERT_IDS_CLEAR, ALERT_IDS_SUPPRESS, ALERT_NETWORK_ACK,
    ALERT_NETWORK_ACK_ALL, ALERT_NETWORK_CLEAR, AUDIT_CLEAR, AUDIT_CONFIGURE, BLOCK_IDS_ALERT,
    BLOCK_IPV6, BLOCK_LAN_DHCP, BLOCK_NETWORK_ALERT, CLEANUP_TEST_DATA, CLEAR_ANTISCAN,
    CLEAR_CONFIG_INTEGRITY, CLEAR_DNS, CLEAR_DNS_SECURITY, CLEAR_IPV6_SECURITY, CLEAR_LAN,
    CLEAR_NAME_RESOLUTION, CLEAR_TRAFFIC, CONFIGURE_ANTISCAN, CONFIGURE_DNS_MONITOR,
    CONFIGURE_FIRST_REQUEST_PROMPTS, CONFIGURE_IDS, CONFIGURE_INCIDENTS, CONFIGURE_LAN,
    CONFIGURE_NETWORK_DETECTION, CONFIGURE_TRAFFIC, DECIDE_FIRST_REQUEST_PROMPT,
    IMPORT_IDS_IOC, IMPORT_NETWORK_RULES, INCIDENT_VERDICT,
    QUERY_ANTISCAN, QUERY_AUDIT, QUERY_CONFIG_INTEGRITY, QUERY_DNS, QUERY_DNS_MONITOR,
    QUERY_DNS_SECURITY, QUERY_FIRST_REQUEST_PROMPTS, QUERY_IDS_ALERTS, QUERY_INCIDENT,
    QUERY_INCIDENTS, QUERY_IPV6_SECURITY, QUERY_LAN, QUERY_NAME_RESOLUTION,
    QUERY_NETWORK_DETECTION, QUERY_NETWORK_PERMISSIONS, QUERY_PROCESS_PATHS, QUERY_TRAFFIC,
    REBASELINE_CONFIG_INTEGRITY, RELEASE_ALL_NETWORK_BLOCKS, RELEASE_ANTISCAN_BLOCK,
    RELEASE_NETWORK_BLOCK, RESET_IPV6_BASELINE, RESET_LAN_BASELINE, RULES_ADD_PROGRAM,
    RULES_CLEAR_ALL, RULES_DELETE, RULES_DELETE_FOR_PROGRAM, RULES_DELETE_INVALID,
    RULES_DELETE_INVALID_PROGRAM, RULES_EXPORT, RULES_IMPORT,
    RULES_LIST, RULES_SAVE_POLICY, RULES_SET_ENABLED,
    SCAN_LAN, SET_FEATURE_ENABLED, STOP_LAN_SCAN, TRUST_IPV6, TRUST_LAN, UNTRUST_LAN,
};
use contracts::{
    AntiScanBlockDto, AntiScanSettingsDto, AntiScanView, AuditQueryResult, ConfigIntegrityView,
    DnsMonitorView,
    DnsQueryResult, FeatureSwitchRequest, FirstRequestPromptDto, FirstRequestPromptView,
    IdsAlertDto, IdsCommandRequest,
    IdsSettingsDto, IdsSuppressionDto, IdsView, IncidentCommandRequest, IncidentDetailView,
    IncidentDto, IncidentQueryRequest, IncidentSettingsDto, IncidentsView, LanBlockDto,
    LanEventDto, LanView, ModuleState, NetworkAlertDto, NetworkCaptureDeviceDto,
    NetworkDetectionSettingsDto, NetworkDetectionView, NetworkPermissionDto, NetworkPermissionsView, NetworkRequest, PipeClient,
    RuleConflictDto, RuleDto, RulePolicyRequest, RulesView, SecurityView, ServiceRequest,
    StatusPayload, TrafficProgramDto, TrafficSeriesDto, TrafficView, NETWORK_RULE_CATEGORIES,
};use corelib::{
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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod background;
mod format;
mod labels;
mod lan_tables;
mod menus;
mod pages;
mod queries;
mod shell;
mod table;
mod tooltips;
#[cfg(test)]
mod tests;
#[allow(unused_imports)]
pub(crate) use self::background::*;
pub(crate) use self::format::*;
pub(crate) use self::labels::*;
pub(crate) use self::lan_tables::*;
pub(crate) use self::menus::*;
pub(crate) use self::pages::first_request::*;
pub(crate) use self::pages::{list_height, tab_switch};
#[allow(unused_imports)]
pub(crate) use self::queries::*;
#[allow(unused_imports)]
pub(crate) use self::shell::*;
pub(crate) use self::table::*;
pub(crate) use self::tooltips::*;

const SETTINGS_SCHEMA: u32 = 1;
#[cfg(test)]
const EXPIRY_VALUES: [&str; 4] = ["permanent", "30m", "2h", "next-boot"];
#[cfg(test)]
const GROUP_ALL: &str = "";
#[cfg(test)]
const GROUP_UNGROUPED: &str = "__ungrouped__";
const RULE_GROUP_UNGROUPED: &str = "__ungrouped__";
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

pub(crate) fn settings_run_as_admin_enabled(paths: &AppPaths) -> bool {
    let store = JsonStateFile::<UiSettings>::new(paths.ui_settings_file(), SETTINGS_SCHEMA);
    store
        .load()
        .ok()
        .flatten()
        .map(|outcome| outcome.value.run_as_admin)
        .unwrap_or(false)
}

fn request_ui_repaint() {
    if let Some(ctx) = UI_CONTEXT.get() {
        ctx.request_repaint();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum UiPage {
    Connections,
    Rules,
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
    const ALL: [UiPage; 12] = [
        UiPage::Connections,
        UiPage::Profiles,
        UiPage::Rules,
        UiPage::Traffic,
        UiPage::Logs,
        UiPage::Protection,
        UiPage::Dns,
        UiPage::Ids,
        UiPage::NetworkDetection,
        UiPage::Incidents,
        UiPage::Health,
        UiPage::Settings,
    ];

    fn title(self, lang: Lang) -> &'static str {
        lang.text(match self {
            UiPage::Connections => Text::NavConnections,
            UiPage::Rules => Text::NavRules,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
enum ConfigListTab {
    #[default]
    Items,
    Events,
}

impl ConfigListTab {
    fn label(self, lang: Lang) -> &'static str {
        match self {
            ConfigListTab::Items => lang.pick("配置项", "Config items"),
            ConfigListTab::Events => lang.pick("变更事件", "Change events"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
enum AntiScanListTab {
    #[default]
    Events,
    Blocks,
}

impl AntiScanListTab {
    fn label(self, lang: Lang) -> &'static str {
        match self {
            AntiScanListTab::Events => lang.pick("扫描事件", "Scan events"),
            AntiScanListTab::Blocks => lang.pick("当前封禁", "Active blocks"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
enum LanDevicesListTab {
    #[default]
    Devices,
    Gateways,
    Dhcp,
    Events,
}

impl LanDevicesListTab {
    fn label(self, lang: Lang) -> &'static str {
        match self {
            LanDevicesListTab::Devices => lang.pick("设备列表", "Devices"),
            LanDevicesListTab::Gateways => lang.pick("网关", "Gateways"),
            LanDevicesListTab::Dhcp => lang.pick("DHCP 服务器", "DHCP servers"),
            LanDevicesListTab::Events => lang.pick("事件", "Events"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
enum LanSecurityListTab {
    #[default]
    Events,
    Blocks,
}

impl LanSecurityListTab {
    fn label(self, lang: Lang) -> &'static str {
        match self {
            LanSecurityListTab::Events => lang.pick("事件", "Events"),
            LanSecurityListTab::Blocks => lang.pick("封禁", "Blocks"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
enum IdsListTab {
    #[default]
    Alerts,
    Suppressions,
}

impl IdsListTab {
    fn label(self, lang: Lang) -> &'static str {
        match self {
            IdsListTab::Alerts => lang.pick("IDS 告警", "IDS alerts"),
            IdsListTab::Suppressions => lang.pick("抑制规则", "Suppressions"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
enum NetworkListTab {
    #[default]
    Alerts,
    Blocks,
}

impl NetworkListTab {
    fn label(self, lang: Lang) -> &'static str {
        match self {
            NetworkListTab::Alerts => lang.pick("网络检测告警", "Alerts"),
            NetworkListTab::Blocks => lang.pick("封禁列表", "Blocks"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CloseAction {
    MinimizeToTray,
    Close,
    ExitDirectly,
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
    #[serde(default)]
    close_action: Option<CloseAction>,
    #[serde(default)]
    run_as_admin: bool,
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
            close_action: None,
            run_as_admin: false,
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
            close_action: Option<CloseAction>,
            run_as_admin: bool,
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
            close_action: raw.close_action,
            run_as_admin: raw.run_as_admin,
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

struct UpdateCheckMsg {
    result: Result<ReleaseInfo, UpdateError>,
}

struct UpdateDownloadMsg {
    version: String,
    result: Result<PathBuf, UpdateError>,
}

struct UpdateInstallMsg {
    version: String,
    result: Result<(), String>,
}

pub(crate) struct OpMsg {
    success: bool,
    message: String,
    feature_toggle: Option<String>,
    protected_refresh: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct RulesDownloadSnapshot {
    pub received: u64,
    pub total: Option<u64>,
    pub installing: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct RulesDownloadProgress {
    received: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
    installing: Arc<AtomicBool>,
}

impl RulesDownloadProgress {
    pub(crate) fn new() -> Self {
        Self {
            received: Arc::new(AtomicU64::new(0)),
            total: Arc::new(AtomicU64::new(0)),
            installing: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn update_download(&self, received: u64, total: Option<u64>) {
        self.received.store(received, Ordering::Relaxed);
        self.total.store(total.unwrap_or(0), Ordering::Relaxed);
    }

    pub(crate) fn mark_installing(&self) {
        self.installing.store(true, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> RulesDownloadSnapshot {
        let total = self.total.load(Ordering::Relaxed);
        RulesDownloadSnapshot {
            received: self.received.load(Ordering::Relaxed),
            total: (total > 0).then_some(total),
            installing: self.installing.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Toast {
    success: bool,
    message: String,
    created_ms: u64,
}

const TOAST_WIDTH: f32 = 360.0;
const TOAST_BOTTOM_OFFSET: f32 = 44.0;
const TOAST_MAX_COUNT: usize = 12;
const TOAST_DURATION_MS: u64 = 5_000;
const LOCAL_DATA_SETTINGS_FILE: &str = "settings.json";

#[derive(Debug, Clone)]
pub(crate) struct PendingAction {
    command: &'static str,
    params: Value,
    label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RulePortRow {
    pub protocol: String,
    pub from: String,
    pub to: String,
}

impl Default for RulePortRow {
    fn default() -> Self {
        Self {
            protocol: "tcp".to_string(),
            from: String::new(),
            to: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum RuleEditorTab {
    #[default]
    General,
    Rules,
    Programs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessPickerItem {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone)]
pub(crate) struct RuleEditorState {
    pub tab: RuleEditorTab,
    pub replace_name: Option<String>,
    pub name: String,
    pub comment: String,
    pub action: String,
    pub direction: String,
    pub all_programs: bool,
    pub programs: Vec<String>,
    pub remote_ips: Vec<String>,
    pub exclude_ips: Vec<String>,
    pub port_rows: Vec<RulePortRow>,
    pub group: String,
    pub custom_group: bool,
}

impl Default for RuleEditorState {
    fn default() -> Self {
        Self {
            tab: RuleEditorTab::General,
            replace_name: None,
            name: String::new(),
            comment: String::new(),
            action: "allow".to_string(),
            direction: "outbound".to_string(),
            all_programs: false,
            programs: Vec::new(),
            remote_ips: Vec::new(),
            exclude_ips: Vec::new(),
            port_rows: Vec::new(),
            group: String::new(),
            custom_group: false,
        }
    }
}

const TABLE_MIN_COL_WIDTH: f32 = 36.0;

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
    rules_error: Option<String>,
    rules: Vec<RuleDto>,
    rules_conflicts: Vec<RuleConflictDto>,
    rule_search: String,
    rule_action_filter: String,
    rule_direction_filter: String,
    rule_group_filter: String,
    rule_status_filter: String,
    rule_conflict_modal: Option<String>,
    rule_editor: RuleEditorState,
    rule_editor_open: bool,
    rule_editor_error: Option<String>,
    process_picker_open: bool,
    process_picker_search: String,
    process_picker_items: Vec<ProcessPickerItem>,
    process_picker_selected: Vec<String>,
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
    dns_enabled_input: bool,
    dns_input_synced: bool,
    dns_requery_pending: bool,
    config_view: Option<ConfigIntegrityView>,
    config_error: Option<String>,
    traffic_view: Option<TrafficView>,
    traffic_error: Option<String>,
    traffic_search: String,
    protection_tab: ProtectionTab,
    config_list_tab: ConfigListTab,
    antiscan_list_tab: AntiScanListTab,
    lan_sub_tab: LanSubTab,
    lan_devices_list_tab: LanDevicesListTab,
    lan_security_list_tab: LanSecurityListTab,
    ids_list_tab: IdsListTab,
    network_list_tab: NetworkListTab,
    antiscan_view: Option<AntiScanView>,
    antiscan_error: Option<String>,
    antiscan_enabled_input: bool,
    antiscan_sensitivity_input: String,
    antiscan_auto_block_input: bool,
    antiscan_ttl_input: u32,
    antiscan_allow_list_input: String,
    antiscan_allow_list_open: bool,
    antiscan_allow_list_add_input: String,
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
    network_selected_alert: Option<String>,
    network_rules_download: Option<RulesDownloadProgress>,
    incidents_view: Option<IncidentsView>,
    incidents_error: Option<String>,
    incidents_settings_synced: bool,
    incidents_enabled_input: bool,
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
    first_request_action_error: Option<String>,
    first_request_dismissed: HashSet<String>,
    first_request_busy: bool,
    first_request_window_prompt_id: Option<String>,
    profiles_tx: Sender<ProfilesMsg>,
    profiles_rx: Receiver<ProfilesMsg>,
    profiles_view: Option<NetworkPermissionsView>,
    profiles_error: Option<String>,
    profiles_search: String,
    profiles_state_filter: String,
    page_error_notified: HashMap<String, String>,
    dns_monitor_tx: Sender<DnsMonitorMsg>,
    dns_monitor_rx: Receiver<DnsMonitorMsg>,
    dns_monitor_view: Option<DnsMonitorView>,
    dns_monitor_error: Option<String>,
    dns_monitor_confirm_enable: bool,
    dns_monitor_max_records_input: u32,
    dns_monitor_settings_synced: bool,
    ip_ownership: IpOwnershipService,
    ip_geo: IpGeoService,
    ip_detail: Option<String>,
    ip_detail_from_first_request: bool,
    ip_map_view: Option<(String, crate::ip_geo::map::MapViewport)>,
    ip_ownership_enabled: bool,
    ip_ownership_notice_shown: bool,
    ip_ownership_confirm: bool,
    close_action: Option<CloseAction>,
    close_choice_open: bool,
    close_choice_remember: bool,
    close_confirm_open: bool,
    close_confirm_remember: bool,
    close_confirm_direct: bool,
    run_as_admin_enabled: bool,
    privilege_advice_open: bool,
    protected_confirm_open: bool,
    update_check_tx: Sender<UpdateCheckMsg>,
    update_check_rx: Receiver<UpdateCheckMsg>,
    update_download_tx: Sender<UpdateDownloadMsg>,
    update_download_rx: Receiver<UpdateDownloadMsg>,
    update_install_tx: Sender<UpdateInstallMsg>,
    update_install_rx: Receiver<UpdateInstallMsg>,
    update_installing: bool,
    quit_for_update: bool,
    update_checking: bool,
    update_release: Option<ReleaseInfo>,
    update_check_error: Option<String>,
    update_up_to_date: Option<String>,
    update_download_progress: Option<UpdateDownloadProgress>,
    update_download_error: Option<String>,
    update_downloaded: Option<(String, PathBuf)>,
    admin_relaunch_tx: Sender<Result<(), String>>,
    admin_relaunch_rx: Receiver<Result<(), String>>,
    quit_after_admin_restart: bool,
    op_in_flight: bool,
    toasts: Vec<Toast>,
    toast_stack_rect: egui::Rect,
    auto_save_pending: Option<PendingAction>,
    autostart_enabled: bool,
    autostart_error: Option<String>,
    tray: Option<TrayHandle>,
    allow_quit: bool,
    hide_on_first_frame: bool,
    main_window_hidden: bool,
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
        let close_action = loaded.close_action;
        let run_as_admin_enabled = loaded.run_as_admin;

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
        let (update_check_tx, update_check_rx) = mpsc::channel();
        let (update_download_tx, update_download_rx) = mpsc::channel();
        let (update_install_tx, update_install_rx) = mpsc::channel();
        let (admin_relaunch_tx, admin_relaunch_rx) = mpsc::channel();
        let is_elevated = protected::is_current_process_elevated();
        let privilege_advice_open =
            !start_hidden && !is_elevated && !protected_info.configured;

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
            rules_error: None,
            rules: Vec::new(),
            rules_conflicts: Vec::new(),
            rule_search: String::new(),
            rule_action_filter: String::new(),
            rule_direction_filter: String::new(),
            rule_group_filter: String::new(),
            rule_status_filter: String::new(),
            rule_conflict_modal: None,
            rule_editor: RuleEditorState::default(),
            rule_editor_open: false,
            rule_editor_error: None,
            process_picker_open: false,
            process_picker_search: String::new(),
            process_picker_items: Vec::new(),
            process_picker_selected: Vec::new(),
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
            dns_enabled_input: true,
            dns_input_synced: false,
            dns_requery_pending: false,
            config_view: None,
            config_error: None,
            traffic_view: None,
            traffic_error: None,
            traffic_search: String::new(),
            protection_tab: ProtectionTab::ConfigIntegrity,
            config_list_tab: ConfigListTab::Items,
            antiscan_list_tab: AntiScanListTab::Events,
            lan_sub_tab: LanSubTab::Devices,
            lan_devices_list_tab: LanDevicesListTab::Devices,
            lan_security_list_tab: LanSecurityListTab::Events,
            ids_list_tab: IdsListTab::Alerts,
            network_list_tab: NetworkListTab::Alerts,
            antiscan_view: None,
            antiscan_error: None,
            antiscan_enabled_input: false,
            antiscan_sensitivity_input: "standard".to_string(),
            antiscan_auto_block_input: false,
            antiscan_ttl_input: 10,
            antiscan_allow_list_input: String::new(),
            antiscan_allow_list_open: false,
            antiscan_allow_list_add_input: String::new(),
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
            network_selected_alert: None,
            network_rules_download: None,
            incidents_view: None,
            incidents_error: None,
            incidents_settings_synced: false,
            incidents_enabled_input: true,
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
            first_request_action_error: None,
            first_request_dismissed: HashSet::new(),
            first_request_busy: false,
            first_request_window_prompt_id: None,
            profiles_tx,
            profiles_rx,
            profiles_view: None,
            profiles_error: None,
            profiles_search: String::new(),
            profiles_state_filter: "blocked".to_string(),
            page_error_notified: HashMap::new(),
            dns_monitor_tx,
            dns_monitor_rx,
            dns_monitor_view: None,
            dns_monitor_error: None,
            dns_monitor_confirm_enable: false,
            dns_monitor_max_records_input: contracts::DNS_MONITOR_DEFAULT_MAX_RECORDS,
            dns_monitor_settings_synced: false,
            ip_ownership: IpOwnershipService::new(),
            ip_geo: IpGeoService::new(),
            ip_detail: None,
            ip_detail_from_first_request: false,
            ip_map_view: None,
            ip_ownership_enabled,
            ip_ownership_notice_shown,
            ip_ownership_confirm: false,
            close_action,
            close_choice_open: false,
            close_choice_remember: false,
            close_confirm_open: false,
            close_confirm_remember: false,
            close_confirm_direct: false,
            run_as_admin_enabled,
            privilege_advice_open,
            protected_confirm_open: false,
            update_check_tx,
            update_check_rx,
            update_download_tx,
            update_download_rx,
            update_install_tx,
            update_install_rx,
            update_installing: false,
            quit_for_update: false,
            update_checking: false,
            update_release: None,
            update_check_error: None,
            update_up_to_date: None,
            update_download_progress: None,
            update_download_error: None,
            update_downloaded: None,
            admin_relaunch_tx,
            admin_relaunch_rx,
            quit_after_admin_restart: false,
            op_in_flight: false,
            toasts: Vec::new(),
            toast_stack_rect: egui::Rect::NOTHING,
            auto_save_pending: None,
            autostart_enabled: autostart::is_enabled(),
            autostart_error: None,
            tray: TrayHandle::try_build(lang, is_elevated),
            allow_quit: false,
            hide_on_first_frame: start_hidden,
            main_window_hidden: false,
        }
    }

    pub(crate) fn t(&self, key: Text) -> &'static str {
        self.lang.text(key)
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub(crate) fn save_settings(&self) {
        let value = UiSettings {
            language: self.lang.code().to_string(),
            theme_mode: self.theme_mode,
            new_program_mode_enabled: false,
            new_program_auto_block: false,
            ip_ownership_enabled: self.ip_ownership_enabled,
            ip_ownership_notice_shown: self.ip_ownership_notice_shown,
            close_action: self.close_action,
            run_as_admin: self.run_as_admin_enabled,
        };
        let _ = self.settings_store.save(&value);
    }

    pub(crate) fn switch_page(&mut self, page: UiPage) {
        if self.page == page {
            return;
        }
        self.page = page;
        self.clear_page_error_notifications();
        self.request_manual_refresh(self.now_ms());
    }

    pub(crate) fn minimize_to_tray(&mut self, ctx: &egui::Context) {
        self.close_choice_open = false;
        self.close_choice_remember = false;
        self.hide_on_first_frame = false;
        self.main_window_hidden = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
    }

    pub(crate) fn begin_run_as_admin(&mut self) {
        if protected::is_current_process_elevated() {
            return;
        }
        let tx = self.admin_relaunch_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-run-as-admin".to_string())
            .spawn(move || {
                let result = crate::elevation::relaunch_self_elevated_restart();
                let _ = tx.send(result);
                request_ui_repaint();
            })
            .is_ok();
        if !spawned {
            self.push_toast(
                false,
                self.lang
                    .pick(
                        "无法启动管理员进程：创建线程失败",
                        "Failed to launch as administrator: could not start thread",
                    )
                    .to_string(),
            );
        }
    }

    pub(crate) fn central_panel(&mut self, ui: &mut egui::Ui) {
        let scroll = !matches!(
            self.page,
            UiPage::Protection | UiPage::Ids | UiPage::NetworkDetection
        );
        if scroll {
            egui::ScrollArea::vertical()
                .id_salt(("wag_page_scroll", self.page))
                .auto_shrink([false, false])
                .show(ui, |ui| self.render_page(ui));
        } else {
            self.render_page(ui);
        }
    }

    fn render_page(&mut self, ui: &mut egui::Ui) {
        match self.page {
            UiPage::Connections => self.connections_page(ui),
            UiPage::Rules => self.rules_page(ui),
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
        let mut tray_quit = false;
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
                    TrayAction::RunAsAdmin => {
                        self.begin_run_as_admin();
                    }
                    TrayAction::Quit => {
                        tray_quit = true;
                    }
                }
            }
        }
        if tray_quit {
            if self.close_action == Some(CloseAction::ExitDirectly) {
                self.allow_quit = true;
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
                self.hide_on_first_frame = false;
                self.main_window_hidden = false;
                self.close_choice_open = false;
                self.close_choice_remember = false;
                if !self.close_confirm_open {
                    self.close_confirm_remember = false;
                    self.close_confirm_direct = false;
                }
                self.close_confirm_open = true;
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
            match self.close_action {
                Some(CloseAction::MinimizeToTray) => {
                    self.minimize_to_tray(ui.ctx());
                }
                Some(CloseAction::Close) => {
                    self.close_choice_open = false;
                    self.close_choice_remember = false;
                    if !self.close_confirm_open {
                        self.close_confirm_remember = false;
                        self.close_confirm_direct = false;
                    }
                    self.close_confirm_open = true;
                }
                Some(CloseAction::ExitDirectly) => {
                    self.allow_quit = true;
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
                None => {
                    if !self.close_choice_open && !self.close_confirm_open {
                        self.close_choice_remember = false;
                    }
                    self.close_choice_open = true;
                }
            }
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
        if self.quit_for_update {
            self.quit_for_update = false;
            self.allow_quit = true;
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if self.quit_after_admin_restart {
            self.quit_after_admin_restart = false;
            self.allow_quit = true;
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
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
        self.exit_prompt_modal(ui.ctx());
        self.privilege_advice_modal(ui.ctx());
        self.first_request_window(ui.ctx());
        if self.ip_detail_from_first_request {
            self.ip_detail_window(ui.ctx());
        } else {
            self.ip_detail_modal(ui);
        }
    }
}

