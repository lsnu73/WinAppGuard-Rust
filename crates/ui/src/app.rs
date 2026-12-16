use crate::autostart;
use crate::elevation;
use crate::i18n::{Lang, Text};
use crate::new_programs::{
    connection_paths, filtered_new_programs, NewProgramRecord, NewProgramStore, ToastThrottle,
};
use crate::p1::{
    expiry_display, filtered_connections, rule_state_for, summarize_connections, ConnectionFilter,
    RuleState, SortColumn,
};
use crate::refresh::{RefreshTask, UiRefreshScheduler};
use crate::theme;
use crate::tray::{TrayAction, TrayHandle};
use chrono::{Local, TimeZone};
use contracts::commands::{
    AUDIT_CLEAR, AUDIT_CONFIGURE, BLOCK_IPV6, BLOCK_LAN_DHCP, CLEAR_ANTISCAN,
    CLEAR_CONFIG_INTEGRITY, CLEAR_DNS, CLEAR_DNS_SECURITY, CLEAR_IPV6_SECURITY, CLEAR_LAN,
    CLEAR_NAME_RESOLUTION, CLEAR_TRAFFIC, CONFIGURE_ANTISCAN, CONFIGURE_LAN, CONFIGURE_TRAFFIC,
    GUARD_NEW_PROGRAM_BLOCK, GUARD_NEW_PROGRAM_RELEASE, QUERY_ANTISCAN, QUERY_AUDIT,
    QUERY_CONFIG_INTEGRITY, QUERY_DNS, QUERY_DNS_SECURITY, QUERY_IPV6_SECURITY, QUERY_LAN,
    QUERY_NAME_RESOLUTION, QUERY_TRAFFIC, REBASELINE_CONFIG_INTEGRITY, RELEASE_ANTISCAN_BLOCK,
    RESET_IPV6_BASELINE, RESET_LAN_BASELINE, RULES_ADD_FOLDER, RULES_ADD_IP, RULES_ADD_PROGRAM,
    RULES_CLEAR_ALL, RULES_CLEAR_BLOCKLIST, RULES_CLEAR_WHITELIST, RULES_DELETE,
    RULES_DELETE_FOR_GROUP, RULES_DELETE_FOR_PROGRAM, RULES_EXPORT, RULES_IMPORT, RULES_LIST,
    RULES_SET_GROUP, SCAN_LAN, STOP_LAN_SCAN, STRICT_DISABLE, STRICT_ENABLE, STRICT_LOCKDOWN,
    STRICT_REFRESH, TRUST_IPV6, TRUST_LAN, UNTRUST_LAN,
};
use contracts::{
    AntiScanBlockDto, AntiScanView, AuditQueryResult, ConfigIntegrityView, DnsQueryResult,
    LanBlockDto, LanEventDto, LanView, ModuleState, PipeClient, RuleDto, RuleExportResult,
    RulesView, SecurityView, ServiceRequest, StatusPayload, TrafficProgramDto, TrafficSeriesDto,
    TrafficView, PROTOCOL_VERSION,
};
use corelib::{
    verify_authenticode, AppPaths, JsonStateFile, ProcessPathCache, SignatureStatus, TcpConnection,
};
use eframe::egui;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

const SETTINGS_SCHEMA: u32 = 1;
const EXPIRY_VALUES: [&str; 4] = ["permanent", "30m", "2h", "next-boot"];
const GROUP_ALL: &str = "";
const GROUP_UNGROUPED: &str = "__ungrouped__";
const AUDIT_PAGE_SIZE: u32 = 100;
const DNS_PAGE_SIZE: u32 = 500;
const RETENTION_VALUES: [i64; 5] = [0, 1, 3, 7, 30];
const AUDIT_KINDS: [&str; 3] = ["", "connect", "blocked"];
const ANTISCAN_TTL_OPTIONS: [u32; 4] = [5, 10, 30, 60];
const ANTISCAN_SENSITIVITIES: [&str; 2] = ["standard", "conservative"];
const LAN_RETENTION_DAYS: [u32; 4] = [1, 3, 7, 30];
const LAN_BLOCK_CATEGORIES: [&str; 5] = ["dhcp", "arp", "ipv6", "dns", "name"];
const NEW_PROGRAM_SAVE_INTERVAL_MS: u64 = 30_000;
const TRAFFIC_IN_COLOR: egui::Color32 = egui::Color32::from_rgb(0x3b, 0x82, 0xf6);
const TRAFFIC_OUT_COLOR: egui::Color32 = egui::Color32::from_rgb(0xd9, 0x7a, 0x1f);
const TRAFFIC_WARN_COLOR: egui::Color32 = egui::Color32::from_rgb(0xd9, 0x3c, 0x3c);
const TRAFFIC_CAUTION_COLOR: egui::Color32 = egui::Color32::from_rgb(0xc9, 0x8b, 0x1f);
const TRAFFIC_OK_COLOR: egui::Color32 = egui::Color32::from_rgb(0x2e, 0xa0, 0x43);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum UiPage {
    Connections,
    Traffic,
    Protection,
    NewPrograms,
    Blocklist,
    StrictWhitelist,
    Logs,
    Dns,
    Ids,
    Settings,
}

impl UiPage {
    const ALL: [UiPage; 10] = [
        UiPage::Connections,
        UiPage::Traffic,
        UiPage::Protection,
        UiPage::NewPrograms,
        UiPage::Blocklist,
        UiPage::StrictWhitelist,
        UiPage::Logs,
        UiPage::Dns,
        UiPage::Ids,
        UiPage::Settings,
    ];

    fn title(self, lang: Lang) -> &'static str {
        match self {
            UiPage::NewPrograms => lang.pick("新程序联网提醒", "New Program Alerts"),
            other => lang.text(match other {
                UiPage::Connections => Text::NavConnections,
                UiPage::Traffic => Text::NavTraffic,
                UiPage::Protection => Text::NavProtection,
                UiPage::Blocklist => Text::NavBlocklist,
                UiPage::StrictWhitelist => Text::NavStrictWhitelist,
                UiPage::Logs => Text::NavLogs,
                UiPage::Dns => Text::NavDns,
                UiPage::Ids => Text::NavIds,
                UiPage::Settings => Text::NavSettings,
                UiPage::NewPrograms => unreachable!(),
            }),
        }
    }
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct UiSettings {
    language: String,
    dark: bool,
    new_program_mode_enabled: bool,
    new_program_auto_block: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            language: Lang::Zh.code().to_string(),
            dark: true,
            new_program_mode_enabled: false,
            new_program_auto_block: false,
        }
    }
}

enum ServiceState {
    Connecting,
    Online(StatusPayload),
    Offline(String),
}

struct StatusMsg {
    result: Result<StatusPayload, String>,
}

struct ConnMsg {
    result: Result<Vec<TcpConnection>, String>,
    cache: ProcessPathCache,
    signatures: HashMap<String, SignatureStatus>,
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

struct OpMsg {
    success: bool,
    message: String,
}

#[derive(Debug, Clone)]
struct NewProgramAlert {
    process_name: String,
    path: String,
}

struct PendingAction {
    command: &'static str,
    params: Value,
    label: String,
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
    dark: bool,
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
    connections: Vec<TcpConnection>,
    connections_error: Option<String>,
    connection_search: String,
    last_scan_duration_ms: Option<u64>,
    hide_loopback: bool,
    hide_listening: bool,
    hide_closed: bool,
    summary_by_program: bool,
    sort_column: Option<SortColumn>,
    sort_ascending: bool,
    rules: Vec<RuleDto>,
    rules_revision: u64,
    rules_error: Option<String>,
    program_input: String,
    ip_input: String,
    folder_input: String,
    group_input: String,
    expiry_choice: usize,
    io_path: String,
    rule_group_filter: String,
    confirm_clear: Option<&'static str>,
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
    traffic_show_adapters: bool,
    protection_tab: ProtectionTab,
    lan_sub_tab: LanSubTab,
    antiscan_view: Option<AntiScanView>,
    antiscan_error: Option<String>,
    antiscan_enabled_input: bool,
    antiscan_sensitivity_input: String,
    antiscan_auto_block_input: bool,
    antiscan_ttl_input: u32,
    antiscan_allow_list_input: String,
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
    new_program_store: NewProgramStore,
    new_program_mode_enabled: bool,
    new_program_auto_block: bool,
    new_program_search: String,
    new_program_only_new: bool,
    new_program_confirm_clear: bool,
    new_program_temp_blocked: HashSet<String>,
    new_program_toast: Option<NewProgramAlert>,
    toast_queue: VecDeque<NewProgramAlert>,
    toast_throttle: ToastThrottle,
    pending_auto_blocks: VecDeque<String>,
    last_new_program_save_ms: u64,
    nt_confirm_clear: Option<&'static str>,
    op_in_flight: bool,
    op_status: Option<(bool, String)>,
    autostart_enabled: bool,
    autostart_error: Option<String>,
    tray: Option<TrayHandle>,
    allow_quit: bool,
    hide_on_first_frame: bool,
}

impl WagApp {
    pub fn new(cc: &eframe::CreationContext<'_>, start_hidden: bool) -> Self {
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
        let dark = loaded.dark;
        let new_program_mode_enabled = loaded.new_program_mode_enabled;
        let new_program_auto_block = loaded.new_program_auto_block;
        let new_program_store =
            NewProgramStore::load(paths.local_data_dir().join("first-seen-programs.json"));

        theme::install_fonts(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx, dark);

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

        Self {
            paths,
            lang,
            dark,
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
            connections: Vec::new(),
            connections_error: None,
            connection_search: String::new(),
            last_scan_duration_ms: None,
            hide_loopback: true,
            hide_listening: true,
            hide_closed: true,
            summary_by_program: false,
            sort_column: None,
            sort_ascending: true,
            rules: Vec::new(),
            rules_revision: 0,
            rules_error: None,
            program_input: String::new(),
            ip_input: String::new(),
            folder_input: String::new(),
            group_input: String::new(),
            expiry_choice: 0,
            io_path: String::new(),
            rule_group_filter: String::new(),
            confirm_clear: None,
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
            traffic_show_adapters: false,
            protection_tab: ProtectionTab::ConfigIntegrity,
            lan_sub_tab: LanSubTab::Devices,
            antiscan_view: None,
            antiscan_error: None,
            antiscan_enabled_input: false,
            antiscan_sensitivity_input: "standard".to_string(),
            antiscan_auto_block_input: false,
            antiscan_ttl_input: 10,
            antiscan_allow_list_input: String::new(),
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
            new_program_store,
            new_program_mode_enabled,
            new_program_auto_block,
            new_program_search: String::new(),
            new_program_only_new: false,
            new_program_confirm_clear: false,
            new_program_temp_blocked: HashSet::new(),
            new_program_toast: None,
            toast_queue: VecDeque::new(),
            toast_throttle: ToastThrottle::new(),
            pending_auto_blocks: VecDeque::new(),
            last_new_program_save_ms: 0,
            nt_confirm_clear: None,
            op_in_flight: false,
            op_status: None,
            autostart_enabled: autostart::is_enabled(),
            autostart_error: None,
            tray: TrayHandle::try_build(lang),
            allow_quit: false,
            hide_on_first_frame: start_hidden,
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
            dark: self.dark,
            new_program_mode_enabled: self.new_program_mode_enabled,
            new_program_auto_block: self.new_program_auto_block,
        };
        let _ = self.settings_store.save(&value);
    }

    fn poll_background(&mut self) {
        while let Ok(msg) = self.status_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::ServiceStatus);
            self.service = match msg.result {
                Ok(payload) => ServiceState::Online(payload),
                Err(err) => ServiceState::Offline(err),
            };
        }
        let mut connections_updated = false;
        while let Ok(msg) = self.conn_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Connections);
            self.path_cache = msg.cache;
            self.signature_cache = msg.signatures;
            self.last_scan_duration_ms = Some(msg.elapsed_ms);
            match msg.result {
                Ok(connections) => {
                    self.connections = connections;
                    self.connections_error = None;
                    connections_updated = true;
                }
                Err(err) => self.connections_error = Some(err),
            }
        }
        if connections_updated {
            self.observe_new_programs();
        }
        while let Ok(msg) = self.rules_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Rules);
            match msg.result {
                Ok(view) => {
                    self.rules = view.rules;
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
        let mut op_finished = false;
        while let Ok(msg) = self.op_rx.try_recv() {
            self.op_in_flight = false;
            self.op_status = Some((msg.success, msg.message));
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
            self.refresh_protection_visible(now, false);
            if self.page == UiPage::Traffic && self.scheduler.force_start(RefreshTask::Traffic, now)
            {
                self.spawn_traffic_query();
            }
        }
    }

    fn connections_refresh_needed(&self) -> bool {
        self.page == UiPage::Connections
            || self.page == UiPage::NewPrograms
            || self.new_program_mode_enabled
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

    fn observe_new_programs(&mut self) {
        if !self.new_program_mode_enabled {
            return;
        }
        let now_unix = corelib::clock::now_unix_ms();
        let new_paths = self
            .new_program_store
            .observe_connections(&self.connections, now_unix);
        if !new_paths.is_empty() {
            let now_app = self.now_ms();
            self.last_new_program_save_ms = now_app;
            let due = self.new_program_store.collect_due_notifications(now_unix);
            for path in due {
                match self.new_program_store.record(&path) {
                    Some(record) => self.toast_queue.push_back(NewProgramAlert {
                        process_name: record.process_name.clone(),
                        path: record.path.clone(),
                    }),
                    None => self.toast_queue.push_back(NewProgramAlert {
                        process_name: String::new(),
                        path,
                    }),
                }
            }
            let _ = self.new_program_store.save();
            if self.new_program_auto_block {
                for path in new_paths {
                    self.pending_auto_blocks.push_back(path);
                }
            }
        } else if self.new_program_store.has_unsaved_changes() {
            let now_app = self.now_ms();
            if now_app.saturating_sub(self.last_new_program_save_ms) >= NEW_PROGRAM_SAVE_INTERVAL_MS
            {
                self.last_new_program_save_ms = now_app;
                let _ = self.new_program_store.save();
            }
        }
    }

    fn pump_auto_blocks(&mut self) {
        if !self.new_program_auto_block {
            self.pending_auto_blocks.clear();
            return;
        }
        if self.op_in_flight {
            return;
        }
        if let Some(path) = self.pending_auto_blocks.pop_front() {
            let label = format!(
                "{} {path}",
                self.lang
                    .pick("自动阻止新程序联网", "Auto-block new program")
            );
            self.flush_actions(vec![PendingAction {
                command: GUARD_NEW_PROGRAM_BLOCK,
                params: json!({ "value": path }),
                label,
            }]);
        }
    }

    fn pump_toasts(&mut self) {
        if self.toast_queue.is_empty() {
            return;
        }
        let now_unix = corelib::clock::now_unix_ms();
        if !self.toast_throttle.can_emit(now_unix) {
            return;
        }
        if let Some(alert) = self.toast_queue.pop_front() {
            self.toast_throttle.mark_emitted(now_unix);
            if let Some(tray) = &self.tray {
                tray.set_tooltip(lang_tray_tooltip(self.lang, true));
            }
            self.new_program_toast = Some(alert);
        }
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
        if self.page == UiPage::Traffic && self.scheduler.try_start(RefreshTask::Traffic, now_ms) {
            self.spawn_traffic_query();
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
        if self.page == UiPage::Traffic && self.scheduler.force_start(RefreshTask::Traffic, now_ms)
        {
            self.spawn_traffic_query();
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
        let mut signatures = std::mem::take(&mut self.signature_cache);
        let spawned = std::thread::Builder::new()
            .name("ui-conn-scan".to_string())
            .spawn(move || {
                let started = Instant::now();
                let result = corelib::scan_tcp_connections_with_cache(&mut cache)
                    .map_err(|err| err.to_string());
                if let Ok(connections) = &result {
                    for conn in connections {
                        let path = conn.process.path.as_str();
                        if !path.is_empty() && !signatures.contains_key(path) {
                            signatures.insert(path.to_string(), verify_authenticode(path));
                        }
                    }
                }
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let _ = tx.send(ConnMsg {
                    result,
                    cache,
                    signatures,
                    elapsed_ms,
                });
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
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Lan);
            self.name_res_view = None;
            self.name_res_error = Some("无法创建名称解析查询线程".to_string());
        }
    }

    fn spawn_op<F>(&mut self, work: F)
    where
        F: FnOnce() -> OpMsg + Send + 'static,
    {
        if self.op_in_flight {
            self.op_status = Some((
                false,
                self.lang
                    .pick("请等待当前操作完成", "Another operation is still running")
                    .to_string(),
            ));
            return;
        }
        self.op_in_flight = true;
        let tx = self.op_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-op".to_string())
            .spawn(move || {
                let msg = work();
                let _ = tx.send(msg);
            })
            .is_ok();
        if !spawned {
            self.op_in_flight = false;
            self.op_status = Some((
                false,
                self.lang
                    .pick("无法创建操作线程", "Failed to spawn operation thread")
                    .to_string(),
            ));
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

    fn spawn_export(&mut self, action: &'static str, path: String) {
        if path.trim().is_empty() {
            self.op_status = Some((
                false,
                self.lang
                    .pick("请先填写导出文件路径", "Enter an export file path first")
                    .to_string(),
            ));
            return;
        }
        self.spawn_op(move || {
            let request = ServiceRequest::new(RULES_EXPORT, json!({"action": action}));
            let result = PipeClient::new().request(&request, Duration::from_secs(3));
            match result {
                Ok(resp) if resp.ok => {
                    match serde_json::from_value::<RuleExportResult>(resp.data) {
                        Ok(exported) => match std::fs::write(&path, exported.json) {
                            Ok(()) => OpMsg {
                                success: true,
                                message: format!("已导出规则到 {path}"),
                            },
                            Err(err) => OpMsg {
                                success: false,
                                message: format!("写入导出文件失败: {err}"),
                            },
                        },
                        Err(err) => OpMsg {
                            success: false,
                            message: format!("解析导出结果失败: {err}"),
                        },
                    }
                }
                Ok(resp) => OpMsg {
                    success: false,
                    message: resp
                        .message
                        .or(resp.error_code)
                        .unwrap_or_else(|| "导出失败".to_string()),
                },
                Err(err) => OpMsg {
                    success: false,
                    message: format!("导出请求失败: {err}"),
                },
            }
        });
    }

    fn spawn_import(&mut self, action: &'static str, path: String) {
        if path.trim().is_empty() {
            self.op_status = Some((
                false,
                self.lang
                    .pick("请先填写导入文件路径", "Enter an import file path first")
                    .to_string(),
            ));
            return;
        }
        self.spawn_op(move || {
            let raw = match std::fs::read_to_string(&path) {
                Ok(raw) => raw,
                Err(err) => {
                    return OpMsg {
                        success: false,
                        message: format!("读取导入文件失败: {err}"),
                    };
                }
            };
            match elevation::send_command(RULES_IMPORT, json!({"action": action, "json": raw})) {
                Ok(resp) if resp.ok => OpMsg {
                    success: true,
                    message: format!("已从 {path} 导入规则"),
                },
                Ok(resp) => OpMsg {
                    success: false,
                    message: resp
                        .message
                        .or(resp.error_code)
                        .unwrap_or_else(|| "导入失败".to_string()),
                },
                Err(err) => OpMsg {
                    success: false,
                    message: format!("导入请求失败: {err}"),
                },
            }
        });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.heading("WinAppGuard");
            ui.separator();
            match &self.service {
                ServiceState::Online(payload) => {
                    ui.colored_label(
                        egui::Color32::from_rgb(0x2e, 0xa0, 0x43),
                        self.t(Text::StatusOnline),
                    );
                    ui.separator();
                    ui.label(format!(
                        "{} {}",
                        self.t(Text::Uptime),
                        format_uptime(payload.uptime_ms)
                    ));
                    ui.separator();
                    ui.label(format!(
                        "{} {} / {} {}",
                        self.lang.pick("阻止", "Blocked"),
                        payload.block_rule_count,
                        self.lang.pick("允许", "Allowed"),
                        payload.allow_rule_count
                    ));
                    if payload.strict_mode_active {
                        ui.separator();
                        let text = if payload.strict_mode_lockdown_active {
                            format!(
                                "{}({})",
                                self.lang.pick("严格模式·锁网", "Strict·Lockdown"),
                                format_seconds(payload.strict_mode_lockdown_remaining_seconds)
                            )
                        } else {
                            self.lang.pick("严格模式", "Strict mode").to_string()
                        };
                        ui.colored_label(egui::Color32::from_rgb(0xd9, 0x7a, 0x1f), text);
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
                    let summary = if failed > 0 {
                        format!(
                            "{} {running}/{total} ({} {failed})",
                            self.t(Text::Modules),
                            self.t(Text::Failed)
                        )
                    } else {
                        format!("{} {running}/{total}", self.t(Text::Modules))
                    };
                    let hover = payload
                        .modules
                        .iter()
                        .map(|m| format!("{}: {} - {}", m.name, m.state.as_str(), m.detail))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.label(summary).on_hover_text(hover);
                }
                ServiceState::Offline(err) => {
                    ui.colored_label(
                        egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                        self.t(Text::StatusOffline),
                    )
                    .on_hover_text(err.clone());
                }
                ServiceState::Connecting => {
                    ui.colored_label(
                        egui::Color32::from_rgb(0xc9, 0x8b, 0x1f),
                        self.t(Text::StatusConnecting),
                    );
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let refresh_label = self.t(Text::Refresh);
                let auto_label = self.t(Text::AutoRefresh);
                if ui.button(refresh_label).clicked() {
                    let now = self.now_ms();
                    self.request_manual_refresh(now);
                }
                let mut auto = self.scheduler.auto_refresh();
                if ui.checkbox(&mut auto, auto_label).changed() {
                    self.scheduler.set_auto_refresh(auto);
                }
            });
        });
        if let Some((success, message)) = self.op_status.clone() {
            let mut dismiss = false;
            ui.horizontal(|ui| {
                let color = if success {
                    egui::Color32::from_rgb(0x2e, 0xa0, 0x43)
                } else {
                    egui::Color32::from_rgb(0xd9, 0x3c, 0x3c)
                };
                ui.colored_label(color, message);
                if ui.small_button("x").clicked() {
                    dismiss = true;
                }
            });
            if dismiss {
                self.op_status = None;
            }
        }
        if let Some(alert) = self.new_program_toast.clone() {
            let mut dismiss = false;
            ui.horizontal(|ui| {
                let name = if alert.process_name.trim().is_empty() {
                    display_file_name(&alert.path).unwrap_or(alert.path.as_str())
                } else {
                    alert.process_name.as_str()
                };
                let text = format!(
                    "{}: {} ({})",
                    self.lang.pick("新程序联网提醒", "New program alert"),
                    name,
                    alert.path
                );
                ui.colored_label(TRAFFIC_CAUTION_COLOR, text);
                if ui.small_button("x").clicked() {
                    dismiss = true;
                }
            });
            if dismiss {
                self.new_program_toast = None;
                if let Some(tray) = &self.tray {
                    tray.set_tooltip(lang_tray_tooltip(self.lang, false));
                }
            }
        }
        ui.add_space(4.0);
    }

    fn nav_panel(&mut self, ui: &mut egui::Ui) {
        ui.add_space(8.0);
        for page in UiPage::ALL {
            if ui
                .selectable_label(self.page == page, page.title(self.lang))
                .clicked()
                && self.page != page
            {
                self.page = page;
                self.nt_confirm_clear = None;
                self.new_program_confirm_clear = false;
                if page == UiPage::NewPrograms
                    && self.new_program_mode_enabled
                    && self.connections.is_empty()
                {
                    let now = self.now_ms();
                    if self.scheduler.force_start(RefreshTask::Connections, now) {
                        self.spawn_connections_scan();
                    }
                }
            }
        }
        ui.add_space(16.0);
        ui.separator();
        ui.label(egui::RichText::new(format!("v{}", env!("CARGO_PKG_VERSION"))).small());
    }

    fn central_panel(&mut self, ui: &mut egui::Ui) {
        match self.page {
            UiPage::Connections => self.connections_page(ui),
            UiPage::NewPrograms => self.new_programs_page(ui),
            UiPage::Blocklist => self.blocklist_page(ui),
            UiPage::StrictWhitelist => self.whitelist_page(ui),
            UiPage::Logs => self.logs_page(ui),
            UiPage::Dns => self.dns_page(ui),
            UiPage::Traffic => self.traffic_page(ui),
            UiPage::Protection => self.protection_page(ui),
            UiPage::Settings => self.settings_page(ui),
            UiPage::Ids => self.placeholder_page(ui, UiPage::Ids),
        }
    }

    fn placeholder_page(&mut self, ui: &mut egui::Ui, page: UiPage) {
        ui.heading(page.title(self.lang));
        ui.add_space(12.0);
        ui.label(self.t(Text::PlaceholderNote));
    }

    fn connections_page(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let rules = self.rules.clone();
        let signatures = self.signature_cache.clone();
        ui.horizontal(|ui| {
            ui.heading(lang.text(Text::NavConnections));
            ui.separator();
            ui.label(format!(
                "{} {}",
                lang.text(Text::ConnectionsCount),
                self.connections.len()
            ));
            if let Some(elapsed_ms) = self.last_scan_duration_ms {
                ui.separator();
                ui.label(format!("{}: {elapsed_ms} ms", lang.text(Text::LastScan)));
            }
            if self.rules_error.is_some() {
                ui.separator();
                ui.colored_label(
                    egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                    lang.pick("规则状态离线", "Rules offline"),
                );
            }
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(lang.text(Text::Search));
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
        });
        ui.horizontal(|ui| {
            let sort_label = |col: Option<SortColumn>| match col {
                None => lang.pick("不排序", "Unsorted"),
                Some(SortColumn::Process) => lang.pick("进程", "Process"),
                Some(SortColumn::Pid) => "PID",
                Some(SortColumn::Local) => lang.pick("本地地址", "Local"),
                Some(SortColumn::Remote) => lang.pick("远端地址", "Remote"),
                Some(SortColumn::State) => lang.pick("状态", "State"),
                Some(SortColumn::Path) => lang.pick("路径", "Path"),
            };
            ui.label(lang.pick("排序", "Sort"));
            egui::ComboBox::from_id_salt("connection_sort")
                .selected_text(sort_label(self.sort_column))
                .show_ui(ui, |ui| {
                    for (value, label) in [
                        (None, lang.pick("不排序", "Unsorted")),
                        (Some(SortColumn::Process), lang.pick("进程", "Process")),
                        (Some(SortColumn::Pid), "PID"),
                        (Some(SortColumn::Local), lang.pick("本地地址", "Local")),
                        (Some(SortColumn::Remote), lang.pick("远端地址", "Remote")),
                        (Some(SortColumn::State), lang.pick("状态", "State")),
                        (Some(SortColumn::Path), lang.pick("路径", "Path")),
                    ] {
                        ui.selectable_value(&mut self.sort_column, value, label);
                    }
                });
            ui.checkbox(&mut self.sort_ascending, lang.pick("升序", "Ascending"));
        });
        ui.add_space(6.0);

        if let Some(err) = &self.connections_error {
            ui.colored_label(
                egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                format!("TCP 连接扫描失败: {err}"),
            );
            return;
        }
        if self.connections.is_empty() {
            ui.label(lang.text(Text::ConnectionsEmpty));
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
        let filtered = filtered_connections(&self.connections, &filter);
        if filtered.is_empty() {
            ui.label(lang.text(Text::ConnectionsNoMatch));
            return;
        }

        if self.summary_by_program {
            let summaries = summarize_connections(&filtered);
            egui_extras::TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(egui_extras::Column::initial(115.0).clip(true))
                .column(egui_extras::Column::exact(64.0))
                .column(egui_extras::Column::exact(48.0))
                .column(egui_extras::Column::initial(140.0).clip(true))
                .column(egui_extras::Column::initial(108.0).clip(true))
                .column(egui_extras::Column::initial(60.0).clip(true))
                .column(egui_extras::Column::exact(62.0))
                .column(egui_extras::Column::remainder().clip(true))
                .column(egui_extras::Column::exact(160.0))
                .header(24.0, |mut header| {
                    for key in [
                        lang.text(Text::ColumnProcess),
                        lang.text(Text::ColumnPid),
                        lang.text(Text::ConnectionsCount),
                        lang.text(Text::ColumnRemote),
                        lang.text(Text::ColumnState),
                        lang.pick("规则", "Rule"),
                        lang.pick("签名", "Sign"),
                        lang.text(Text::ColumnPath),
                        lang.pick("操作", "Actions"),
                    ] {
                        header.col(|ui| {
                            ui.strong(key);
                        });
                    }
                })
                .body(|body| {
                    body.rows(22.0, summaries.len(), |mut row| {
                        let summary = &summaries[row.index()];
                        let state = rule_state_for(&summary.path, &rules);
                        row.col(|ui| {
                            ui.label(&summary.process_name);
                        });
                        row.col(|ui| {
                            ui.monospace(summary.pid_text());
                        });
                        row.col(|ui| {
                            ui.monospace(summary.connection_count.to_string());
                        });
                        row.col(|ui| {
                            let text = summary.remote_endpoints.join(", ");
                            ui.label(if text.is_empty() {
                                "—"
                            } else {
                                text.as_str()
                            });
                        });
                        row.col(|ui| {
                            ui.label(summary.state_text());
                        });
                        row.col(|ui| {
                            ui.label(rule_state_label(state, lang));
                        });
                        row.col(|ui| {
                            let status = signatures
                                .get(&summary.path)
                                .copied()
                                .unwrap_or(SignatureStatus::Error(-1));
                            ui.label(signature_label(status, lang));
                        });
                        row.col(|ui| {
                            let path = if summary.path.is_empty() {
                                "—"
                            } else {
                                summary.path.as_str()
                            };
                            ui.label(path).on_hover_text(path);
                        });
                        row.col(|ui| {
                            connection_action_button_only(
                                ui,
                                &summary.path,
                                state,
                                lang,
                                &mut pending,
                            );
                        });
                    });
                });
        } else {
            egui_extras::TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(egui_extras::Column::initial(115.0).clip(true))
                .column(egui_extras::Column::exact(48.0))
                .column(egui_extras::Column::initial(130.0).clip(true))
                .column(egui_extras::Column::initial(130.0).clip(true))
                .column(egui_extras::Column::initial(74.0).clip(true))
                .column(egui_extras::Column::exact(60.0))
                .column(egui_extras::Column::exact(62.0))
                .column(egui_extras::Column::remainder().clip(true))
                .column(egui_extras::Column::exact(160.0))
                .header(24.0, |mut header| {
                    for key in [
                        lang.text(Text::ColumnProcess),
                        lang.text(Text::ColumnPid),
                        lang.text(Text::ColumnLocal),
                        lang.text(Text::ColumnRemote),
                        lang.text(Text::ColumnState),
                        lang.pick("规则", "Rule"),
                        lang.pick("签名", "Sign"),
                        lang.text(Text::ColumnPath),
                        lang.pick("操作", "Actions"),
                    ] {
                        header.col(|ui| {
                            ui.strong(key);
                        });
                    }
                })
                .body(|body| {
                    body.rows(22.0, filtered.len(), |mut row| {
                        let conn = filtered[row.index()];
                        let state = rule_state_for(&conn.process.path, &rules);
                        row.col(|ui| {
                            let process_name = if conn.process.process_name.is_empty() {
                                lang.text(Text::UnknownProcess)
                            } else {
                                conn.process.process_name.as_str()
                            };
                            let hover = if conn.process.path.is_empty() {
                                "-"
                            } else {
                                conn.process.path.as_str()
                            };
                            ui.label(process_name).on_hover_text(hover);
                        });
                        row.col(|ui| {
                            ui.monospace(conn.pid.to_string());
                        });
                        row.col(|ui| {
                            ui.monospace(conn.local.to_string());
                        });
                        row.col(|ui| {
                            ui.monospace(conn.remote.to_string());
                        });
                        row.col(|ui| {
                            ui.label(conn.state.as_str());
                        });
                        row.col(|ui| {
                            ui.label(rule_state_label(state, lang));
                        });
                        row.col(|ui| {
                            let status = signatures
                                .get(&conn.process.path)
                                .copied()
                                .unwrap_or(SignatureStatus::Error(-1));
                            ui.label(signature_label(status, lang));
                        });
                        row.col(|ui| {
                            let path = if conn.process.path.is_empty() {
                                "-"
                            } else {
                                conn.process.path.as_str()
                            };
                            ui.label(path).on_hover_text(path);
                        });
                        row.col(|ui| {
                            connection_actions(ui, &conn.process.path, state, lang, &mut pending);
                        });
                    });
                });
        }
        self.flush_actions(pending);
    }

    fn expiry_combo(&mut self, ui: &mut egui::Ui, lang: Lang, id: &str) {
        let options = [
            lang.pick("永久", "Permanent"),
            lang.pick("30 分钟", "30 minutes"),
            lang.pick("2 小时", "2 hours"),
            lang.pick("下次重启", "Next reboot"),
        ];
        let mut choice = self.expiry_choice;
        egui::ComboBox::from_id_salt(id)
            .selected_text(options[choice])
            .show_ui(ui, |ui| {
                for (index, label) in options.iter().enumerate() {
                    if ui.selectable_value(&mut choice, index, *label).clicked() {
                        self.expiry_choice = index;
                    }
                }
            });
    }

    fn rule_add_form(
        &mut self,
        ui: &mut egui::Ui,
        action: &'static str,
        lang: Lang,
        pending: &mut Vec<PendingAction>,
    ) {
        let expiry = EXPIRY_VALUES[self.expiry_choice];
        let group = self.group_input.trim().to_string();
        ui.horizontal(|ui| {
            ui.label(lang.pick("分组", "Group"));
            ui.add(
                egui::TextEdit::singleline(&mut self.group_input)
                    .desired_width(140.0)
                    .hint_text(lang.pick("可选", "optional")),
            );
            ui.label(lang.pick("到期", "Expiry"));
            self.expiry_combo(ui, lang, "rule_expiry");
        });
        ui.horizontal(|ui| {
            ui.label(lang.pick("程序路径", "Program path"));
            ui.add(
                egui::TextEdit::singleline(&mut self.program_input)
                    .desired_width(360.0)
                    .hint_text(r"C:\Tools\App.exe"),
            );
            let text = if action == "block" {
                lang.pick("添加阻止", "Add block")
            } else {
                lang.pick("加入白名单", "Add to whitelist")
            };
            if ui.button(text).clicked() && !self.program_input.trim().is_empty() {
                pending.push(PendingAction {
                    command: RULES_ADD_PROGRAM,
                    params: json!({
                        "value": self.program_input.trim(),
                        "action": action,
                        "expiry": expiry,
                        "group": group,
                    }),
                    label: format!("{text} {}", self.program_input.trim()),
                });
            }
        });
        ui.horizontal(|ui| {
            ui.label(lang.pick("文件夹路径", "Folder path"));
            ui.add(
                egui::TextEdit::singleline(&mut self.folder_input)
                    .desired_width(360.0)
                    .hint_text(
                        lang.pick("快照添加文件夹内全部 .exe", "Add all .exe files in folder"),
                    ),
            );
            let text = if action == "block" {
                lang.pick("添加文件夹阻止", "Add folder block")
            } else {
                lang.pick("添加文件夹白名单", "Add folder whitelist")
            };
            if ui.button(text).clicked() && !self.folder_input.trim().is_empty() {
                pending.push(PendingAction {
                    command: RULES_ADD_FOLDER,
                    params: json!({
                        "value": self.folder_input.trim(),
                        "action": action,
                        "expiry": expiry,
                        "group": group,
                    }),
                    label: format!("{text} {}", self.folder_input.trim()),
                });
            }
        });
        if action == "block" {
            ui.horizontal(|ui| {
                ui.label(lang.pick("封禁 IP", "Block IP"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.ip_input)
                        .desired_width(200.0)
                        .hint_text("203.0.113.10 / 2001:db8::1"),
                );
                if ui
                    .button(lang.pick("添加 IP 阻止", "Add IP block"))
                    .clicked()
                    && !self.ip_input.trim().is_empty()
                {
                    pending.push(PendingAction {
                        command: RULES_ADD_IP,
                        params: json!({
                            "value": self.ip_input.trim(),
                            "expiry": expiry,
                            "group": group,
                        }),
                        label: format!(
                            "{} {}",
                            lang.pick("阻止 IP", "Block IP"),
                            self.ip_input.trim()
                        ),
                    });
                }
            });
        }
    }

    fn rule_list_table(
        &mut self,
        ui: &mut egui::Ui,
        action: &'static str,
        lang: Lang,
        rules: &[RuleDto],
        pending: &mut Vec<PendingAction>,
    ) {
        let group_input = self.group_input.trim().to_string();
        let table_rules: Vec<RuleDto> = rules.to_vec();
        let empty_text = if action == "block" {
            lang.pick(
                "黑名单是空的：可在连接页阻止程序或在下方添加规则。",
                "Blocklist is empty: block from Connections or add a rule below.",
            )
        } else {
            lang.pick(
                "白名单是空的：严格模式开启后只有白名单与系统必需程序可联网。",
                "Whitelist is empty: only whitelisted and essential programs can connect in strict mode.",
            )
        };
        if table_rules.is_empty() {
            ui.label(empty_text);
            return;
        }
        egui_extras::TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(egui_extras::Column::initial(200.0).clip(true))
            .column(egui_extras::Column::exact(58.0))
            .column(egui_extras::Column::remainder().clip(true))
            .column(egui_extras::Column::initial(150.0).clip(true))
            .column(egui_extras::Column::initial(110.0).clip(true))
            .column(egui_extras::Column::exact(130.0))
            .header(24.0, |mut header| {
                for key in [
                    lang.pick("规则名", "Rule"),
                    lang.pick("类型", "Kind"),
                    lang.pick("目标", "Target"),
                    lang.pick("到期", "Expiry"),
                    lang.pick("分组", "Group"),
                    lang.pick("操作", "Actions"),
                ] {
                    header.col(|ui| {
                        ui.strong(key);
                    });
                }
            })
            .body(|body| {
                body.rows(22.0, table_rules.len(), |mut row| {
                    let rule = &table_rules[row.index()];
                    row.col(|ui| {
                        ui.label(&rule.name).on_hover_text(&rule.name);
                    });
                    row.col(|ui| {
                        ui.label(if rule.kind == "ip" {
                            "IP"
                        } else {
                            lang.pick("程序", "Program")
                        });
                    });
                    row.col(|ui| {
                        ui.label(&rule.value).on_hover_text(&rule.value);
                    });
                    row.col(|ui| {
                        ui.label(expiry_display(&rule.expiry));
                    });
                    row.col(|ui| {
                        ui.label(if rule.group.is_empty() {
                            "—"
                        } else {
                            rule.group.as_str()
                        });
                    });
                    row.col(|ui| {
                        ui.horizontal(|ui| {
                            if ui.small_button(lang.pick("分组", "Group")).clicked() {
                                pending.push(PendingAction {
                                    command: RULES_SET_GROUP,
                                    params: json!({
                                        "ruleName": rule.name,
                                        "group": group_input,
                                    }),
                                    label: format!(
                                        "{} {}",
                                        lang.pick("设置分组", "Set group"),
                                        rule.name
                                    ),
                                });
                            }
                            if ui.small_button(lang.pick("删除", "Delete")).clicked() {
                                pending.push(PendingAction {
                                    command: RULES_DELETE,
                                    params: json!({"ruleName": rule.name}),
                                    label: format!(
                                        "{} {}",
                                        lang.pick("删除规则", "Delete rule"),
                                        rule.name
                                    ),
                                });
                            }
                        });
                    });
                });
            });
    }

    fn rule_io_row(
        &mut self,
        ui: &mut egui::Ui,
        action: &'static str,
        lang: Lang,
        pending: &mut Vec<PendingAction>,
    ) {
        let mut export_clicked = false;
        let mut import_clicked = false;
        ui.horizontal(|ui| {
            ui.label(lang.pick("导入/导出文件", "Import/export file"));
            ui.add(
                egui::TextEdit::singleline(&mut self.io_path)
                    .desired_width(360.0)
                    .hint_text(r"C:\Temp\rules.json"),
            );
            if ui.button(lang.pick("导出", "Export")).clicked() {
                export_clicked = true;
            }
            if ui.button(lang.pick("导入", "Import")).clicked() {
                import_clicked = true;
            }
        });
        if export_clicked {
            let path = self.io_path.trim().to_string();
            self.spawn_export(action, path);
        }
        if import_clicked {
            let path = self.io_path.trim().to_string();
            self.spawn_import(action, path);
        }
        let _ = pending;
    }

    fn blocklist_page(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let all_rules = self.rules.clone();
        let block_rules: Vec<RuleDto> = all_rules
            .iter()
            .filter(|r| r.action == "block")
            .cloned()
            .collect();
        let groups = collect_groups(&block_rules);

        ui.horizontal(|ui| {
            ui.heading(lang.text(Text::NavBlocklist));
            ui.separator();
            ui.label(format!(
                "{} {}",
                lang.pick("黑名单共", "Blocklist"),
                block_rules.len()
            ));
            if let Some(err) = &self.rules_error {
                ui.separator();
                ui.colored_label(egui::Color32::from_rgb(0xd9, 0x3c, 0x3c), err);
            }
        });
        ui.label(lang.pick(
            "被阻止的程序不会出现在联网连接页，可随时在此解除。",
            "Blocked programs disappear from Connections; unblock them here anytime.",
        ));
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let mut filter = self.rule_group_filter.clone();
            let selected_text = group_filter_label(&filter, lang);
            egui::ComboBox::from_id_salt("block_group_filter")
                .selected_text(selected_text)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut filter,
                        GROUP_ALL.to_string(),
                        lang.pick("全部分组", "All groups"),
                    );
                    ui.selectable_value(
                        &mut filter,
                        GROUP_UNGROUPED.to_string(),
                        lang.pick("未分组", "Ungrouped"),
                    );
                    for group in &groups {
                        ui.selectable_value(&mut filter, group.clone(), group);
                    }
                });
            self.rule_group_filter = filter;

            let filtered: Vec<RuleDto> = block_rules
                .iter()
                .filter(|r| group_matches(&r.group, &self.rule_group_filter))
                .cloned()
                .collect();
            if !self.rule_group_filter.is_empty()
                && self.rule_group_filter != GROUP_UNGROUPED
                && ui
                    .button(lang.pick("删除本组规则", "Delete group rules"))
                    .clicked()
            {
                let group = self.rule_group_filter.clone();
                pending.push(PendingAction {
                    command: RULES_DELETE_FOR_GROUP,
                    params: json!({"value": group, "action": "block"}),
                    label: format!("{} {group}", lang.pick("删除分组规则", "Delete group")),
                });
            }
            let _ = filtered;
            if ui
                .button(lang.pick("清空黑名单…", "Clear blocklist…"))
                .clicked()
            {
                self.confirm_clear = Some("block");
            }
            ui.separator();
            let _ = filtered;
        });

        if self.confirm_clear == Some("block") {
            ui.horizontal(|ui| {
                ui.colored_label(
                    egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                    lang.pick(
                        "确认清空全部阻止规则（程序与 IP）？此操作会立即恢复这些程序联网。",
                        "Clear all block rules (program and IP)? Blocked programs will regain network.",
                    ),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    pending.push(PendingAction {
                        command: RULES_CLEAR_BLOCKLIST,
                        params: Value::Null,
                        label: lang.pick("清空黑名单", "Clear blocklist").to_string(),
                    });
                    self.confirm_clear = None;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    self.confirm_clear = None;
                }
            });
        }

        ui.add_space(4.0);
        self.rule_add_form(ui, "block", lang, &mut pending);
        ui.add_space(4.0);
        self.rule_io_row(ui, "block", lang, &mut pending);
        ui.add_space(6.0);
        let filtered: Vec<RuleDto> = block_rules
            .iter()
            .filter(|r| group_matches(&r.group, &self.rule_group_filter))
            .cloned()
            .collect();
        self.rule_list_table(ui, "block", lang, &filtered, &mut pending);
        self.flush_actions(pending);
    }

    fn whitelist_page(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let (online, strict_active, permitted, lockdown_active, remaining) = match &self.service {
            ServiceState::Online(payload) => (
                true,
                payload.strict_mode_active,
                payload.strict_mode_permitted_count,
                payload.strict_mode_lockdown_active,
                payload.strict_mode_lockdown_remaining_seconds,
            ),
            _ => (false, false, 0, false, 0),
        };
        let all_rules = self.rules.clone();
        let allow_rules: Vec<RuleDto> = all_rules
            .iter()
            .filter(|r| r.action == "allow")
            .cloned()
            .collect();
        let groups = collect_groups(&allow_rules);

        ui.horizontal(|ui| {
            ui.heading(lang.text(Text::NavStrictWhitelist));
            ui.separator();
            ui.label(format!(
                "{} {}",
                lang.pick("白名单", "Whitelist"),
                allow_rules.len()
            ));
            if online {
                let (text, color) = if strict_active {
                    if lockdown_active {
                        (
                            format!(
                                "{}({})",
                                lang.pick("临时锁网进行中", "Lockdown active"),
                                format_seconds(remaining)
                            ),
                            egui::Color32::from_rgb(0xd9, 0x7a, 0x1f),
                        )
                    } else {
                        (
                            format!(
                                "{}（{}）",
                                lang.pick("严格模式生效中", "Strict mode active"),
                                permitted
                            ),
                            egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                        )
                    }
                } else {
                    (
                        lang.pick("严格模式未开启", "Strict mode off").to_string(),
                        egui::Color32::from_rgb(0x2e, 0xa0, 0x43),
                    )
                };
                ui.separator();
                ui.colored_label(color, text);
            } else {
                ui.separator();
                ui.colored_label(
                    egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                    lang.pick("服务离线，规则只读", "Service offline, read-only"),
                );
            }
        });
        ui.label(
            lang.pick(
                "严格模式开启后只放行白名单程序、本程序与系统必需程序；关闭或服务停止后网络立即恢复。",
                "Strict mode only permits whitelisted, self and essential system programs; stopping it or the service restores network immediately.",
            ),
        );
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    online && !strict_active,
                    egui::Button::new(lang.pick("开启严格模式", "Enable strict mode")),
                )
                .clicked()
            {
                pending.push(PendingAction {
                    command: STRICT_ENABLE,
                    params: Value::Null,
                    label: lang.pick("开启严格模式", "Enable strict mode").to_string(),
                });
            }
            if ui
                .add_enabled(
                    online && strict_active,
                    egui::Button::new(lang.pick("关闭严格模式", "Disable strict mode")),
                )
                .clicked()
            {
                pending.push(PendingAction {
                    command: STRICT_DISABLE,
                    params: Value::Null,
                    label: lang.pick("关闭严格模式", "Disable strict mode").to_string(),
                });
            }
            if ui
                .add_enabled(
                    online && strict_active,
                    egui::Button::new(lang.pick("刷新白名单会话", "Refresh session")),
                )
                .clicked()
            {
                pending.push(PendingAction {
                    command: STRICT_REFRESH,
                    params: Value::Null,
                    label: lang.pick("刷新严格模式", "Refresh strict mode").to_string(),
                });
            }
            if ui
                .add_enabled(
                    online && !strict_active,
                    egui::Button::new(lang.pick("临时锁网 30 分钟", "Lockdown 30 min")),
                )
                .clicked()
            {
                pending.push(PendingAction {
                    command: STRICT_LOCKDOWN,
                    params: json!({"lockdownSeconds": 1800}),
                    label: lang.pick("临时锁网 30 分钟", "Lockdown 30 min").to_string(),
                });
            }
            if ui
                .add_enabled(
                    online && !strict_active,
                    egui::Button::new(lang.pick("临时锁网 2 小时", "Lockdown 2 hours")),
                )
                .clicked()
            {
                pending.push(PendingAction {
                    command: STRICT_LOCKDOWN,
                    params: json!({"lockdownSeconds": 7200}),
                    label: lang.pick("临时锁网 2 小时", "Lockdown 2 hours").to_string(),
                });
            }
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let mut filter = self.rule_group_filter.clone();
            let selected_text = group_filter_label(&filter, lang);
            egui::ComboBox::from_id_salt("whitelist_group_filter")
                .selected_text(selected_text)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut filter,
                        GROUP_ALL.to_string(),
                        lang.pick("全部分组", "All groups"),
                    );
                    ui.selectable_value(
                        &mut filter,
                        GROUP_UNGROUPED.to_string(),
                        lang.pick("未分组", "Ungrouped"),
                    );
                    for group in &groups {
                        ui.selectable_value(&mut filter, group.clone(), group);
                    }
                });
            self.rule_group_filter = filter;
            if !self.rule_group_filter.is_empty()
                && self.rule_group_filter != GROUP_UNGROUPED
                && ui
                    .button(lang.pick("删除本组规则", "Delete group rules"))
                    .clicked()
            {
                let group = self.rule_group_filter.clone();
                pending.push(PendingAction {
                    command: RULES_DELETE_FOR_GROUP,
                    params: json!({"value": group, "action": "allow"}),
                    label: format!("{} {group}", lang.pick("删除分组规则", "Delete group")),
                });
            }
            if ui
                .button(lang.pick("清空白名单…", "Clear whitelist…"))
                .clicked()
            {
                self.confirm_clear = Some("allow");
            }
        });
        if self.confirm_clear == Some("allow") {
            ui.horizontal(|ui| {
                ui.colored_label(
                    egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                    lang.pick(
                        "确认清空全部白名单规则？严格模式生效时这些程序会立即断网。",
                        "Clear all whitelist rules? Strict mode will immediately block these programs.",
                    ),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    pending.push(PendingAction {
                        command: RULES_CLEAR_WHITELIST,
                        params: Value::Null,
                        label: lang.pick("清空白名单", "Clear whitelist").to_string(),
                    });
                    self.confirm_clear = None;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    self.confirm_clear = None;
                }
            });
        }
        ui.add_space(4.0);
        self.rule_add_form(ui, "allow", lang, &mut pending);
        ui.add_space(4.0);
        self.rule_io_row(ui, "allow", lang, &mut pending);
        ui.add_space(6.0);
        let filtered: Vec<RuleDto> = allow_rules
            .iter()
            .filter(|r| group_matches(&r.group, &self.rule_group_filter))
            .cloned()
            .collect();
        self.rule_list_table(ui, "allow", lang, &filtered, &mut pending);
        if ui
            .button(lang.pick(
                "清空全部规则（黑名单+白名单）…",
                "Clear all rules (block + allow)…",
            ))
            .clicked()
        {
            self.confirm_clear = Some("all");
        }
        if self.confirm_clear == Some("all") {
            ui.horizontal(|ui| {
                ui.colored_label(
                    egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                    lang.pick(
                        "确认删除本程序创建的全部规则？",
                        "Delete every rule created by WinAppGuard?",
                    ),
                );
                if ui
                    .button(lang.pick("确认全部清空", "Confirm clear all"))
                    .clicked()
                {
                    pending.push(PendingAction {
                        command: RULES_CLEAR_ALL,
                        params: Value::Null,
                        label: lang.pick("清空全部规则", "Clear all rules").to_string(),
                    });
                    self.confirm_clear = None;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    self.confirm_clear = None;
                }
            });
        }
        self.flush_actions(pending);
    }

    fn new_programs_page(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let records: Vec<NewProgramRecord> = self.new_program_store.records().to_vec();
        let new_count = records.iter().filter(|record| record.is_new()).count();
        let rules = self.rules.clone();
        let now_for_refresh = self.now_ms();

        ui.horizontal_wrapped(|ui| {
            ui.heading(lang.pick("新程序联网提醒", "New Program Alerts"));
            ui.separator();
            ui.label(format!(
                "{} {}",
                lang.pick("记录数", "Records"),
                records.len()
            ));
            ui.separator();
            let pending_text = format!(
                "{} {new_count}",
                lang.pick("待处理新程序", "Pending new programs")
            );
            if new_count > 0 {
                ui.colored_label(TRAFFIC_CAUTION_COLOR, pending_text);
            } else {
                ui.label(pending_text);
            }
            if self.scheduler.is_in_flight(RefreshTask::Connections) {
                ui.separator();
                ui.label(lang.pick("连接扫描中…", "Scanning connections…"));
            }
        });
        if let Some(err) = self.new_program_store.error() {
            ui.colored_label(
                TRAFFIC_WARN_COLOR,
                format!(
                    "{}: {err}",
                    lang.pick("提醒记录读写错误", "Alert store error")
                ),
            );
        }
        ui.add_space(4.0);

        let mut mode = self.new_program_mode_enabled;
        let mut auto_block = self.new_program_auto_block;
        let mut mode_changed = false;
        let mut auto_changed = false;
        ui.horizontal(|ui| {
            mode_changed = ui
                .checkbox(
                    &mut mode,
                    lang.pick("启用新程序联网提醒", "Enable new program alerts"),
                )
                .changed();
            auto_changed = ui
                .checkbox(
                    &mut auto_block,
                    lang.pick("自动阻止新程序", "Auto-block new programs"),
                )
                .changed();
        });
        if mode_changed {
            self.new_program_mode_enabled = mode;
            self.save_settings();
            if mode {
                let paths = connection_paths(&self.connections);
                let count = self.new_program_store.enable_baseline(&paths);
                let _ = self.new_program_store.save();
                self.op_status = Some((
                    true,
                    format!(
                        "{}: {count} ({})",
                        lang.pick(
                            "已启用提醒并基线化当前联网程序",
                            "Alerts enabled; baselined current programs"
                        ),
                        lang.pick("这些程序不会触发提醒", "these will not alert")
                    ),
                ));
                if self.connections.is_empty()
                    && self
                        .scheduler
                        .force_start(RefreshTask::Connections, now_for_refresh)
                {
                    self.spawn_connections_scan();
                }
            } else {
                self.pending_auto_blocks.clear();
            }
        }
        if auto_changed {
            self.new_program_auto_block = auto_block;
            self.save_settings();
            if !auto_block {
                self.pending_auto_blocks.clear();
            }
        }
        ui.colored_label(
            TRAFFIC_WARN_COLOR,
            lang.pick(
                "自动阻止默认关闭。开启后，新发现联网的程序会立即经提权通道发送临时封禁命令（guard.new-program.block），可能弹出 UAC 授权窗口；受保护的系统进程或非管理员身份会被服务拒绝。",
                "Auto-block is off by default. When enabled, newly seen programs are immediately blocked through the elevated command path (guard.new-program.block), which may show a UAC prompt; protected system processes or non-admin callers are rejected by the service.",
            ),
        );
        ui.label(lang.pick(
            "仅在本机保存程序路径、进程名与首次/最近联网时间，不记录 IP、域名、端口或命令行。",
            "Only program paths, process names and first/last seen times are stored locally; no IPs, domains, ports or command lines are recorded.",
        ));
        ui.add_space(4.0);

        let mut manual_refresh = false;
        let mut mark_all_known = false;
        ui.horizontal(|ui| {
            ui.label(lang.text(Text::Search));
            ui.add(
                egui::TextEdit::singleline(&mut self.new_program_search)
                    .hint_text(lang.pick("按程序名或路径过滤", "Filter by process or path"))
                    .desired_width(240.0),
            );
            ui.checkbox(
                &mut self.new_program_only_new,
                lang.pick("只看新程序", "Only new"),
            );
            ui.separator();
            if ui.button(lang.pick("全部已读", "Mark all known")).clicked() {
                mark_all_known = true;
            }
            if ui
                .button(lang.pick("清空记录…", "Clear records…"))
                .clicked()
            {
                self.new_program_confirm_clear = true;
            }
            if ui.button(lang.text(Text::Refresh)).clicked() {
                manual_refresh = true;
            }
        });
        if mark_all_known {
            let changed = self.new_program_store.mark_all_known();
            if changed > 0 {
                let _ = self.new_program_store.save();
            }
            self.op_status = Some((
                true,
                format!("{}: {changed}", lang.pick("全部已读", "Mark all known")),
            ));
        }
        if manual_refresh {
            let now = self.now_ms();
            if self.scheduler.force_start(RefreshTask::Connections, now) {
                self.spawn_connections_scan();
            }
        }
        if self.new_program_confirm_clear {
            let mut confirmed = false;
            let mut cancelled = false;
            ui.horizontal(|ui| {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    lang.pick(
                        "确认清空全部新程序联网记录？",
                        "Clear all new program records?",
                    ),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    confirmed = true;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    cancelled = true;
                }
            });
            if confirmed {
                self.new_program_store.clear();
                let _ = self.new_program_store.save();
                self.new_program_confirm_clear = false;
            }
            if cancelled {
                self.new_program_confirm_clear = false;
            }
        }
        ui.add_space(6.0);

        let filtered: Vec<NewProgramRecord> = filtered_new_programs(
            &records,
            &self.new_program_search,
            self.new_program_only_new,
        )
        .into_iter()
        .cloned()
        .collect();
        let mut filtered = filtered;
        filtered.sort_by(|a, b| {
            b.is_new()
                .cmp(&a.is_new())
                .then(b.last_seen_unix_ms.cmp(&a.last_seen_unix_ms))
                .then(a.path.cmp(&b.path))
        });

        if records.is_empty() {
            ui.label(lang.pick("暂无新程序记录。", "No new program records yet."));
        } else if filtered.is_empty() {
            ui.label(lang.pick(
                "没有匹配当前过滤条件的程序。",
                "No programs match the current filter.",
            ));
        } else {
            let mut temp_blocked = std::mem::take(&mut self.new_program_temp_blocked);
            let mut mark_known_paths: Vec<String> = Vec::new();
            let mut delete_paths: Vec<String> = Vec::new();
            egui_extras::TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(egui_extras::Column::initial(130.0).clip(true))
                .column(egui_extras::Column::initial(220.0).clip(true))
                .column(egui_extras::Column::initial(145.0).clip(true))
                .column(egui_extras::Column::initial(145.0).clip(true))
                .column(egui_extras::Column::exact(60.0))
                .column(egui_extras::Column::exact(90.0))
                .column(egui_extras::Column::remainder().clip(true))
                .header(24.0, |mut header| {
                    for key in [
                        lang.pick("程序名", "Process"),
                        lang.pick("路径", "Path"),
                        lang.pick("首次联网时间", "First seen"),
                        lang.pick("最近联网时间", "Last seen"),
                        lang.pick("状态", "Status"),
                        lang.pick("来源", "Source"),
                        lang.pick("操作", "Actions"),
                    ] {
                        header.col(|ui| {
                            ui.strong(key);
                        });
                    }
                })
                .body(|body| {
                    body.rows(22.0, filtered.len(), |mut row| {
                        let record = &filtered[row.index()];
                        row.col(|ui| {
                            let name = if record.process_name.trim().is_empty() {
                                display_file_name(&record.path).unwrap_or("-").to_string()
                            } else {
                                record.process_name.clone()
                            };
                            ui.label(name).on_hover_text(record.path.as_str());
                        });
                        row.col(|ui| {
                            ui.label(record.path.as_str())
                                .on_hover_text(record.path.as_str());
                        });
                        row.col(|ui| {
                            ui.monospace(format_local_time(record.first_seen_unix_ms));
                        });
                        row.col(|ui| {
                            ui.monospace(format_local_time(record.last_seen_unix_ms));
                        });
                        row.col(|ui| {
                            if record.is_new() {
                                ui.colored_label(TRAFFIC_CAUTION_COLOR, lang.pick("新", "New"));
                            } else {
                                ui.label(lang.pick("已知", "Known"));
                            }
                        });
                        row.col(|ui| {
                            if record.baseline {
                                ui.label(lang.pick("启用时基线", "Baseline"));
                            } else {
                                ui.label(lang.pick("首次发现", "First seen"));
                            }
                        });
                        row.col(|ui| {
                            ui.horizontal(|ui| {
                                let blocked = temp_blocked.contains(&record.path);
                                let block_label = if blocked {
                                    lang.pick("释放阻止", "Unblock")
                                } else {
                                    lang.pick("阻止", "Block")
                                };
                                if ui.small_button(block_label).clicked() {
                                    let command = if blocked {
                                        GUARD_NEW_PROGRAM_RELEASE
                                    } else {
                                        GUARD_NEW_PROGRAM_BLOCK
                                    };
                                    pending.push(PendingAction {
                                        command,
                                        params: json!({ "value": record.path }),
                                        label: format!("{block_label} {}", record.path),
                                    });
                                    if blocked {
                                        temp_blocked.remove(&record.path);
                                    } else {
                                        temp_blocked.insert(record.path.clone());
                                    }
                                }
                                let rule_state = rule_state_for(&record.path, &rules);
                                let allow_label = if rule_state == RuleState::Allowed {
                                    lang.pick("移出白名单", "Unwhitelist")
                                } else {
                                    lang.pick("加入白名单", "Whitelist")
                                };
                                if ui.small_button(allow_label).clicked() {
                                    let command = if rule_state == RuleState::Allowed {
                                        RULES_DELETE_FOR_PROGRAM
                                    } else {
                                        RULES_ADD_PROGRAM
                                    };
                                    pending.push(PendingAction {
                                        command,
                                        params: json!({ "value": record.path, "action": "allow" }),
                                        label: format!("{allow_label} {}", record.path),
                                    });
                                }
                                if record.is_new()
                                    && ui
                                        .small_button(lang.pick("标记已知", "Mark known"))
                                        .clicked()
                                {
                                    mark_known_paths.push(record.path.clone());
                                }
                                if ui.small_button(lang.pick("删除", "Delete")).clicked() {
                                    delete_paths.push(record.path.clone());
                                }
                            });
                        });
                    });
                });
            self.new_program_temp_blocked = temp_blocked;
            let mut changed = false;
            for path in mark_known_paths {
                changed |= self.new_program_store.mark_known(&path);
            }
            for path in delete_paths {
                changed |= self.new_program_store.delete(&path);
            }
            if changed {
                let _ = self.new_program_store.save();
            }
        }
        self.flush_actions(pending);
    }

    fn protection_page(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut switch_tab: Option<ProtectionTab> = None;
        ui.horizontal(|ui| {
            ui.heading(lang.text(Text::NavProtection));
            ui.separator();
            for tab in ProtectionTab::ALL {
                if ui
                    .selectable_label(self.protection_tab == tab, tab.label(lang))
                    .clicked()
                    && self.protection_tab != tab
                {
                    switch_tab = Some(tab);
                }
            }
        });
        if let Some(tab) = switch_tab {
            self.protection_tab = tab;
            self.nt_confirm_clear = None;
            let now = self.now_ms();
            self.force_refresh_protection(now);
        }
        ui.add_space(4.0);
        match self.protection_tab {
            ProtectionTab::ConfigIntegrity => self.config_integrity_section(ui),
            ProtectionTab::AntiScan => self.antiscan_section(ui),
            ProtectionTab::Lan => self.lan_section(ui),
        }
    }

    fn config_integrity_section(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.config_view.clone();
        let local_error = self.config_error.clone();

        ui.horizontal(|ui| {
            ui.label(lang.pick("本机配置完整性", "Local config integrity"));
            if let Some(view) = &view {
                let status = &view.status;
                ui.separator();
                if status.baseline_ready {
                    ui.colored_label(
                        egui::Color32::from_rgb(0x2e, 0xa0, 0x43),
                        lang.pick("基线就绪", "Baseline ready"),
                    );
                } else {
                    ui.colored_label(
                        egui::Color32::from_rgb(0xc9, 0x8b, 0x1f),
                        lang.pick("基线未就绪", "Baseline not ready"),
                    );
                }
                if let Some(ts) = status.baseline_unix_ms {
                    ui.separator();
                    ui.label(format!(
                        "{} {}",
                        lang.pick("基线时间", "Baseline time"),
                        format_local_time(ts)
                    ));
                }
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    lang.pick("项数", "Items"),
                    status.item_count
                ));
                ui.separator();
                let changed_text = format!(
                    "{} {}",
                    lang.pick("变化项", "Changed"),
                    status.changed_count
                );
                if status.changed_count > 0 {
                    ui.colored_label(egui::Color32::from_rgb(0xd9, 0x3c, 0x3c), changed_text);
                } else {
                    ui.label(changed_text);
                }
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    lang.pick("事件数", "Events"),
                    status.event_count
                ));
            }
        });
        let last_error = view
            .as_ref()
            .and_then(|v| v.status.last_error.clone())
            .or(local_error);
        if let Some(err) = &last_error {
            ui.colored_label(
                egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                format!("{}: {err}", lang.pick("最近错误", "Last error")),
            );
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button(lang.pick("重新采基线", "Rebaseline")).clicked() {
                pending.push(PendingAction {
                    command: REBASELINE_CONFIG_INTEGRITY,
                    params: Value::Null,
                    label: lang.pick("重新采基线", "Rebaseline").to_string(),
                });
            }
            if ui.button(lang.pick("清空事件…", "Clear events…")).clicked() {
                self.nt_confirm_clear = Some("config");
            }
        });
        if self.nt_confirm_clear == Some("config") {
            ui.horizontal(|ui| {
                ui.colored_label(
                    egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                    lang.pick(
                        "确认清空本机配置完整性事件记录？",
                        "Clear all local config integrity events?",
                    ),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    pending.push(PendingAction {
                        command: CLEAR_CONFIG_INTEGRITY,
                        params: Value::Null,
                        label: lang
                            .pick("清空配置完整性事件", "Clear config events")
                            .to_string(),
                    });
                    self.nt_confirm_clear = None;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    self.nt_confirm_clear = None;
                }
            });
        }
        ui.add_space(6.0);

        let Some(view) = view else {
            ui.label(lang.pick(
                "暂无本机配置完整性数据。",
                "No local config integrity data yet.",
            ));
            self.flush_actions(pending);
            return;
        };

        ui.strong(lang.pick("配置项", "Config items"));
        if view.items.is_empty() {
            ui.label(lang.pick("暂无配置项数据。", "No config items yet."));
        } else {
            let items = view.items.clone();
            egui_extras::TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(egui_extras::Column::initial(110.0).clip(true))
                .column(egui_extras::Column::initial(160.0).clip(true))
                .column(egui_extras::Column::exact(80.0))
                .column(egui_extras::Column::remainder().clip(true))
                .column(egui_extras::Column::remainder().clip(true))
                .header(24.0, |mut header| {
                    for key in [
                        lang.pick("类型", "Kind"),
                        lang.pick("范围", "Scope"),
                        lang.pick("状态变化", "Change"),
                        lang.pick("当前值", "Current"),
                        lang.pick("基线值", "Baseline"),
                    ] {
                        header.col(|ui| {
                            ui.strong(key);
                        });
                    }
                })
                .body(|body| {
                    body.rows(22.0, items.len(), |mut row| {
                        let item = &items[row.index()];
                        row.col(|ui| {
                            ui.label(&item.kind).on_hover_text(&item.kind);
                        });
                        row.col(|ui| {
                            ui.label(&item.scope).on_hover_text(&item.scope);
                        });
                        row.col(|ui| {
                            let text = if item.changed {
                                lang.pick("已变化", "Changed")
                            } else {
                                lang.pick("未变化", "Unchanged")
                            };
                            if item.severity.trim().is_empty() {
                                ui.label(text);
                            } else {
                                ui.label(text).on_hover_text(&item.severity);
                            }
                        });
                        row.col(|ui| {
                            let text = if item.current.is_empty() {
                                "—"
                            } else {
                                item.current.as_str()
                            };
                            ui.label(text).on_hover_text(item.current.as_str());
                        });
                        row.col(|ui| {
                            let text = if !item.baseline_exists || item.baseline.is_empty() {
                                "—"
                            } else {
                                item.baseline.as_str()
                            };
                            ui.label(text).on_hover_text(item.baseline.as_str());
                        });
                    });
                });
        }
        ui.add_space(8.0);
        ui.strong(lang.pick("变更事件", "Change events"));
        if view.events.is_empty() {
            ui.label(lang.pick("暂无配置变更事件。", "No config change events yet."));
        } else {
            let events = view.events.clone();
            egui_extras::TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(egui_extras::Column::initial(150.0).clip(true))
                .column(egui_extras::Column::initial(100.0).clip(true))
                .column(egui_extras::Column::initial(140.0).clip(true))
                .column(egui_extras::Column::remainder().clip(true))
                .column(egui_extras::Column::initial(120.0).clip(true))
                .column(egui_extras::Column::initial(120.0).clip(true))
                .header(24.0, |mut header| {
                    for key in [
                        lang.pick("本地时间", "Local time"),
                        lang.pick("类型", "Kind"),
                        lang.pick("范围", "Scope"),
                        lang.pick("摘要", "Summary"),
                        lang.pick("旧值", "Old"),
                        lang.pick("新值", "New"),
                    ] {
                        header.col(|ui| {
                            ui.strong(key);
                        });
                    }
                })
                .body(|body| {
                    body.rows(22.0, events.len(), |mut row| {
                        let event = &events[row.index()];
                        row.col(|ui| {
                            ui.monospace(format_local_time(event.time_unix_ms));
                        });
                        row.col(|ui| {
                            ui.label(&event.kind).on_hover_text(&event.kind);
                        });
                        row.col(|ui| {
                            ui.label(&event.scope).on_hover_text(&event.scope);
                        });
                        row.col(|ui| {
                            ui.label(&event.summary).on_hover_text(&event.summary);
                        });
                        row.col(|ui| {
                            let text = if event.old_value.is_empty() {
                                "—"
                            } else {
                                event.old_value.as_str()
                            };
                            ui.label(text).on_hover_text(event.old_value.as_str());
                        });
                        row.col(|ui| {
                            let text = if event.new_value.is_empty() {
                                "—"
                            } else {
                                event.new_value.as_str()
                            };
                            ui.label(text).on_hover_text(event.new_value.as_str());
                        });
                    });
                });
        }
        self.flush_actions(pending);
    }

    fn antiscan_section(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.antiscan_view.clone();
        let local_error = self.antiscan_error.clone();
        let mut manual_refresh = false;

        ui.horizontal_wrapped(|ui| {
            ui.strong(lang.pick("反扫描（P5）", "Anti-scan (P5)"));
            ui.separator();
            if self.scheduler.is_in_flight(RefreshTask::AntiScan) {
                ui.label(lang.pick("刷新中…", "Refreshing…"));
            } else {
                ui.label(lang.pick("自动刷新（1.5 秒）", "Auto refresh (1.5s)"));
            }
            if ui.button(lang.text(Text::Refresh)).clicked() {
                manual_refresh = true;
            }
        });
        if manual_refresh {
            let now = self.now_ms();
            self.request_manual_refresh(now);
        }
        if let Some(err) = &local_error {
            ui.colored_label(
                TRAFFIC_WARN_COLOR,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }
        if let Some(view) = &view {
            let status = &view.status;
            ui.horizontal_wrapped(|ui| {
                ui.strong(lang.pick("状态", "Status"));
                ui.separator();
                if status.enabled {
                    ui.colored_label(TRAFFIC_OK_COLOR, lang.pick("已启用", "Enabled"));
                } else {
                    ui.colored_label(TRAFFIC_CAUTION_COLOR, lang.pick("未启用", "Disabled"));
                }
                ui.separator();
                if status.collecting {
                    ui.colored_label(TRAFFIC_OK_COLOR, lang.pick("采集中", "Collecting"));
                } else {
                    ui.colored_label(TRAFFIC_CAUTION_COLOR, lang.pick("未采集", "Not collecting"));
                }
                ui.separator();
                if status.npcap_available {
                    ui.label(lang.pick("Npcap 可用", "Npcap available"));
                } else {
                    ui.colored_label(
                        TRAFFIC_WARN_COLOR,
                        lang.pick("Npcap 不可用", "Npcap unavailable"),
                    );
                }
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    lang.pick("封禁数", "Blocked"),
                    status.blocked_count
                ));
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    lang.pick("事件数", "Events"),
                    status.event_count
                ));
            });
            if let Some(err) = status
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|err| !err.is_empty())
            {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    format!("{}: {err}", lang.pick("最近错误", "Last error")),
                );
            }
        } else if local_error.is_none() {
            ui.label(lang.pick("正在查询反扫描状态…", "Loading anti-scan status…"));
        }
        ui.add_space(4.0);

        ui.horizontal_wrapped(|ui| {
            ui.checkbox(
                &mut self.antiscan_enabled_input,
                lang.pick("启用反扫描", "Enable anti-scan"),
            );
            ui.separator();
            ui.label(lang.pick("敏感度", "Sensitivity"));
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
            ui.separator();
            ui.checkbox(
                &mut self.antiscan_auto_block_input,
                lang.pick("自动封禁扫描源", "Auto-block scanners"),
            );
            ui.separator();
            ui.label(lang.pick("封禁时长", "Block TTL"));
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
        ui.label(lang.pick(
            "允许名单（每行或逗号分隔一个 IP）",
            "Allow list (one IP per line or comma-separated)",
        ));
        ui.add(
            egui::TextEdit::multiline(&mut self.antiscan_allow_list_input)
                .desired_rows(2)
                .desired_width(420.0),
        );
        let mut apply_antiscan = false;
        ui.horizontal(|ui| {
            if ui.button(lang.pick("应用设置", "Apply settings")).clicked() {
                apply_antiscan = true;
            }
            if let Some(view) = &view {
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    lang.pick("允许名单条数", "Allow list entries"),
                    view.settings.allow_list.len()
                ));
            }
        });
        if apply_antiscan {
            let allow_list = parse_allow_list(&self.antiscan_allow_list_input);
            let sensitivity = if self.antiscan_sensitivity_input == "conservative" {
                "conservative"
            } else {
                "standard"
            };
            pending.push(PendingAction {
                command: CONFIGURE_ANTISCAN,
                params: json!({
                    "enabled": self.antiscan_enabled_input,
                    "sensitivity": sensitivity,
                    "autoBlock": self.antiscan_auto_block_input,
                    "blockTtlMinutes": self.antiscan_ttl_input,
                    "allowList": allow_list,
                }),
                label: lang
                    .pick("应用反扫描设置", "Apply anti-scan settings")
                    .to_string(),
            });
        }
        ui.add_space(6.0);

        ui.strong(lang.pick("扫描事件", "Scan events"));
        if let Some(view) = &view {
            if view.events.is_empty() {
                ui.label(lang.pick("暂无扫描事件。", "No scan events yet."));
            } else {
                let events = view.events.clone();
                egui_extras::TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(egui_extras::Column::initial(150.0).clip(true))
                    .column(egui_extras::Column::initial(130.0).clip(true))
                    .column(egui_extras::Column::exact(70.0))
                    .column(egui_extras::Column::initial(70.0).clip(true))
                    .column(egui_extras::Column::initial(80.0).clip(true))
                    .column(egui_extras::Column::remainder().clip(true))
                    .header(24.0, |mut header| {
                        for key in [
                            lang.pick("时间", "Time"),
                            lang.pick("来源 IP", "Source IP"),
                            lang.pick("级别", "Severity"),
                            lang.pick("端口数", "Ports"),
                            lang.pick("本机 IP 数", "Local IPs"),
                            lang.pick("摘要", "Summary"),
                        ] {
                            header.col(|ui| {
                                ui.strong(key);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, events.len(), |mut row| {
                            let event = &events[row.index()];
                            row.col(|ui| {
                                ui.monospace(format_local_time(event.time_unix_ms));
                            });
                            row.col(|ui| {
                                ui.monospace(&event.source_ip)
                                    .on_hover_text(&event.source_ip);
                            });
                            row.col(|ui| {
                                ui.label(&event.severity);
                            });
                            row.col(|ui| {
                                ui.monospace(event.unique_ports.to_string());
                            });
                            row.col(|ui| {
                                ui.monospace(event.unique_local_ips.to_string());
                            });
                            row.col(|ui| {
                                ui.label(&event.summary).on_hover_text(&event.summary);
                            });
                        });
                    });
            }
        }

        ui.add_space(6.0);
        let mut clear_antiscan_clicked = false;
        ui.horizontal(|ui| {
            ui.strong(lang.pick("当前封禁", "Active blocks"));
            ui.separator();
            if ui
                .button(lang.pick("解除全部封禁", "Release all blocks"))
                .clicked()
            {
                pending.push(PendingAction {
                    command: RELEASE_ANTISCAN_BLOCK,
                    params: json!({ "value": "" }),
                    label: lang
                        .pick("解除全部反扫描封禁", "Release all anti-scan blocks")
                        .to_string(),
                });
            }
            if ui.button(lang.pick("清空事件…", "Clear events…")).clicked() {
                clear_antiscan_clicked = true;
            }
        });
        if clear_antiscan_clicked {
            self.nt_confirm_clear = Some("antiscan");
        }
        if self.nt_confirm_clear == Some("antiscan") {
            let mut confirmed = false;
            let mut cancelled = false;
            ui.horizontal(|ui| {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    lang.pick("确认清空全部反扫描事件？", "Clear all anti-scan events?"),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    confirmed = true;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    cancelled = true;
                }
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
        if let Some(view) = &view {
            if view.blocks.is_empty() {
                ui.label(lang.pick("当前没有封禁来源。", "No blocked sources."));
            } else {
                let blocks: Vec<AntiScanBlockDto> = view.blocks.clone();
                egui_extras::TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(egui_extras::Column::initial(130.0).clip(true))
                    .column(egui_extras::Column::initial(150.0).clip(true))
                    .column(egui_extras::Column::initial(150.0).clip(true))
                    .column(egui_extras::Column::remainder().clip(true))
                    .column(egui_extras::Column::exact(80.0))
                    .header(24.0, |mut header| {
                        for key in [
                            lang.pick("来源 IP", "Source IP"),
                            lang.pick("创建时间", "Created"),
                            lang.pick("到期时间", "Expires"),
                            lang.pick("摘要", "Summary"),
                            lang.pick("操作", "Actions"),
                        ] {
                            header.col(|ui| {
                                ui.strong(key);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, blocks.len(), |mut row| {
                            let block = &blocks[row.index()];
                            row.col(|ui| {
                                ui.monospace(&block.source_ip)
                                    .on_hover_text(&block.source_ip);
                            });
                            row.col(|ui| {
                                ui.monospace(format_local_time(block.created_unix_ms));
                            });
                            row.col(|ui| {
                                ui.monospace(format_local_time(block.expires_unix_ms));
                            });
                            row.col(|ui| {
                                ui.label(&block.summary).on_hover_text(&block.summary);
                            });
                            row.col(|ui| {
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
                            });
                        });
                    });
            }
        }
        self.flush_actions(pending);
    }

    fn lan_section(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut switch_sub: Option<LanSubTab> = None;
        ui.horizontal_wrapped(|ui| {
            for sub in LanSubTab::ALL {
                if ui
                    .selectable_label(self.lan_sub_tab == sub, sub.label(lang))
                    .clicked()
                    && self.lan_sub_tab != sub
                {
                    switch_sub = Some(sub);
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
        ui.add_space(4.0);
        match self.lan_sub_tab {
            LanSubTab::Devices => self.lan_devices_section(ui),
            LanSubTab::Ipv6 => self.ipv6_security_section(ui),
            LanSubTab::DnsSecurity => self.dns_security_section(ui),
            LanSubTab::NameResolution => self.name_resolution_section(ui),
        }
    }

    fn lan_devices_section(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.lan_view.clone();
        let local_error = self.lan_error.clone();
        let mut manual_refresh = false;
        let scanning = view.as_ref().map(|v| v.scanning).unwrap_or(false);

        ui.horizontal_wrapped(|ui| {
            ui.strong(lang.pick(
                "局域网设备发现（ARP/DHCP）",
                "LAN device discovery (ARP/DHCP)",
            ));
            ui.separator();
            if self.scheduler.is_in_flight(RefreshTask::Lan) {
                ui.label(lang.pick("刷新中…", "Refreshing…"));
            } else {
                ui.label(lang.pick("自动刷新（2 秒）", "Auto refresh (2s)"));
            }
            if ui.button(lang.text(Text::Refresh)).clicked() {
                manual_refresh = true;
            }
        });
        if manual_refresh {
            let now = self.now_ms();
            self.request_manual_refresh(now);
        }
        if let Some(err) = &local_error {
            ui.colored_label(
                TRAFFIC_WARN_COLOR,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }
        if let Some(view) = &view {
            let status = &view.status;
            ui.horizontal_wrapped(|ui| {
                ui.strong(lang.pick("状态", "Status"));
                ui.separator();
                if status.enabled {
                    ui.colored_label(TRAFFIC_OK_COLOR, lang.pick("已启用", "Enabled"));
                } else {
                    ui.colored_label(TRAFFIC_CAUTION_COLOR, lang.pick("未启用", "Disabled"));
                }
                ui.separator();
                if status.collecting {
                    ui.colored_label(TRAFFIC_OK_COLOR, lang.pick("采集中", "Collecting"));
                } else {
                    ui.colored_label(TRAFFIC_CAUTION_COLOR, lang.pick("未采集", "Not collecting"));
                }
                if status.npcap_available {
                    ui.separator();
                    ui.label(lang.pick("Npcap 可用", "Npcap available"));
                } else {
                    ui.separator();
                    ui.colored_label(
                        TRAFFIC_WARN_COLOR,
                        lang.pick("Npcap 不可用", "Npcap unavailable"),
                    );
                }
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    lang.pick("设备数", "Devices"),
                    status.device_count
                ));
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    lang.pick("事件数", "Events"),
                    status.event_count
                ));
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    lang.pick("信任数", "Trusted"),
                    status.trusted_count
                ));
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    lang.pick("封禁数", "Blocked"),
                    status.blocked_count
                ));
                if view.scanning {
                    ui.separator();
                    ui.colored_label(TRAFFIC_CAUTION_COLOR, lang.pick("主动扫描中…", "Scanning…"));
                }
            });
            if let Some(err) = status
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|err| !err.is_empty())
            {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    format!("{}: {err}", lang.pick("最近错误", "Last error")),
                );
            }
        } else if local_error.is_none() {
            ui.label(lang.pick("正在查询局域网状态…", "Loading LAN status…"));
        }
        ui.add_space(4.0);

        ui.horizontal_wrapped(|ui| {
            ui.checkbox(
                &mut self.lan_enabled_input,
                lang.pick("启用局域网防护", "Enable LAN protection"),
            );
            ui.separator();
            ui.checkbox(
                &mut self.lan_auto_block_dhcp_input,
                lang.pick("自动封禁非法 DHCP", "Auto-block rogue DHCP"),
            );
            ui.separator();
            ui.label(lang.pick("保留天数", "Retention"));
            let unit = lang.pick("天", "days");
            egui::ComboBox::from_id_salt("lan_retention")
                .selected_text(format!("{} {unit}", self.lan_retention_days_input))
                .show_ui(ui, |ui| {
                    for days in LAN_RETENTION_DAYS {
                        ui.selectable_value(
                            &mut self.lan_retention_days_input,
                            days,
                            format!("{days} {unit}"),
                        );
                    }
                });
        });
        let mut apply_lan = false;
        ui.horizontal(|ui| {
            if ui.button(lang.pick("应用设置", "Apply settings")).clicked() {
                apply_lan = true;
            }
        });
        if apply_lan {
            pending.push(PendingAction {
                command: CONFIGURE_LAN,
                params: json!({
                    "enabled": self.lan_enabled_input,
                    "autoBlockDhcp": self.lan_auto_block_dhcp_input,
                    "retentionDays": self.lan_retention_days_input,
                }),
                label: lang
                    .pick("应用局域网设置", "Apply LAN settings")
                    .to_string(),
            });
        }

        let mut start_scan = false;
        let mut stop_scan = false;
        let mut reset_baseline = false;
        let mut clear_events = false;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    !scanning,
                    egui::Button::new(lang.pick("主动扫描", "Scan now")),
                )
                .clicked()
            {
                start_scan = true;
            }
            if ui
                .add_enabled(
                    scanning,
                    egui::Button::new(lang.pick("停止扫描", "Stop scan")),
                )
                .clicked()
            {
                stop_scan = true;
            }
            if ui
                .button(lang.pick("重置基线…", "Reset baseline…"))
                .clicked()
            {
                reset_baseline = true;
            }
            if ui.button(lang.pick("清空事件…", "Clear events…")).clicked() {
                clear_events = true;
            }
        });
        if start_scan {
            pending.push(PendingAction {
                command: SCAN_LAN,
                params: Value::Null,
                label: lang.pick("主动扫描局域网", "Scan LAN").to_string(),
            });
        }
        if stop_scan {
            pending.push(PendingAction {
                command: STOP_LAN_SCAN,
                params: Value::Null,
                label: lang.pick("停止局域网扫描", "Stop LAN scan").to_string(),
            });
        }
        if reset_baseline {
            self.nt_confirm_clear = Some("lan_baseline");
        }
        if clear_events {
            self.nt_confirm_clear = Some("lan_clear");
        }
        if self.nt_confirm_clear == Some("lan_baseline") {
            let mut confirmed = false;
            let mut cancelled = false;
            ui.horizontal(|ui| {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    lang.pick("确认重置局域网设备基线？", "Reset LAN device baseline?"),
                );
                if ui.button(lang.pick("确认重置", "Confirm reset")).clicked() {
                    confirmed = true;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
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
                self.nt_confirm_clear = None;
            }
            if cancelled {
                self.nt_confirm_clear = None;
            }
        }
        if self.nt_confirm_clear == Some("lan_clear") {
            let mut confirmed = false;
            let mut cancelled = false;
            ui.horizontal(|ui| {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    lang.pick("确认清空全部局域网事件？", "Clear all LAN events?"),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    confirmed = true;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    cancelled = true;
                }
            });
            if confirmed {
                pending.push(PendingAction {
                    command: CLEAR_LAN,
                    params: Value::Null,
                    label: lang.pick("清空局域网事件", "Clear LAN events").to_string(),
                });
                self.nt_confirm_clear = None;
            }
            if cancelled {
                self.nt_confirm_clear = None;
            }
        }

        ui.horizontal_wrapped(|ui| {
            ui.label(lang.pick("信任设备（MAC/IP）", "Trust device (MAC/IP)"));
            ui.add(egui::TextEdit::singleline(&mut self.lan_trust_input).desired_width(160.0));
            let value = self.lan_trust_input.trim().to_string();
            if ui.button(lang.pick("添加信任", "Trust")).clicked() && !value.is_empty() {
                pending.push(PendingAction {
                    command: TRUST_LAN,
                    params: json!({ "value": value.clone() }),
                    label: format!("{} {value}", lang.pick("信任设备", "Trust device")),
                });
            }
            if ui.button(lang.pick("移除信任", "Untrust")).clicked() && !value.is_empty() {
                pending.push(PendingAction {
                    command: UNTRUST_LAN,
                    params: json!({ "value": value.clone() }),
                    label: format!("{} {value}", lang.pick("移除信任", "Untrust device")),
                });
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(lang.pick("临时封禁来源 IP", "Temporary block source IP"));
            ui.add(egui::TextEdit::singleline(&mut self.lan_block_ip_input).desired_width(150.0));
            ui.label(lang.pick("类别", "Category"));
            let current_category = self.lan_block_category_input.clone();
            egui::ComboBox::from_id_salt("lan_block_category")
                .selected_text(current_category)
                .show_ui(ui, |ui| {
                    for category in LAN_BLOCK_CATEGORIES {
                        ui.selectable_value(
                            &mut self.lan_block_category_input,
                            category.to_string(),
                            category,
                        );
                    }
                });
            ui.label(lang.pick("分钟", "Minutes"));
            ui.add(egui::DragValue::new(&mut self.lan_block_minutes_input).range(1..=1440));
            let ip = self.lan_block_ip_input.trim().to_string();
            if ui.button(lang.pick("封禁", "Block")).clicked() && !ip.is_empty() {
                pending.push(PendingAction {
                    command: BLOCK_LAN_DHCP,
                    params: json!({
                        "sourceIp": ip.clone(),
                        "category": self.lan_block_category_input.clone(),
                        "minutes": self.lan_block_minutes_input,
                    }),
                    label: format!("{} {ip}", lang.pick("临时封禁", "Block IP")),
                });
            }
        });
        ui.add_space(6.0);

        ui.strong(lang.pick("设备列表", "Devices"));
        if let Some(view) = &view {
            if !view.trusted.is_empty() {
                ui.label(format!(
                    "{}: {}",
                    lang.pick("已信任", "Trusted"),
                    view.trusted.join(", ")
                ));
            }
            if view.devices.is_empty() {
                ui.label(lang.pick("暂无设备记录。", "No devices yet."));
            } else {
                let devices = view.devices.clone();
                let trusted = view.trusted.clone();
                egui_extras::TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(egui_extras::Column::initial(130.0).clip(true))
                    .column(egui_extras::Column::initial(120.0).clip(true))
                    .column(egui_extras::Column::initial(130.0).clip(true))
                    .column(egui_extras::Column::initial(130.0).clip(true))
                    .column(egui_extras::Column::initial(145.0).clip(true))
                    .column(egui_extras::Column::initial(145.0).clip(true))
                    .column(egui_extras::Column::exact(70.0))
                    .header(24.0, |mut header| {
                        for key in [
                            "MAC",
                            lang.pick("IP", "IP"),
                            lang.pick("主机名", "Hostname"),
                            lang.pick("厂商", "Vendor"),
                            lang.pick("首次发现", "First seen"),
                            lang.pick("最近发现", "Last seen"),
                            lang.pick("信任", "Trusted"),
                        ] {
                            header.col(|ui| {
                                ui.strong(key);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, devices.len(), |mut row| {
                            let device = &devices[row.index()];
                            let is_trusted = trusted.iter().any(|entry| {
                                let entry = entry.trim();
                                !entry.is_empty()
                                    && (entry.eq_ignore_ascii_case(device.mac.trim())
                                        || (!device.ip.trim().is_empty()
                                            && entry.eq_ignore_ascii_case(device.ip.trim())))
                            });
                            row.col(|ui| {
                                ui.monospace(&device.mac).on_hover_text(&device.mac);
                            });
                            row.col(|ui| {
                                let ip = if device.ip.is_empty() {
                                    "-"
                                } else {
                                    device.ip.as_str()
                                };
                                ui.monospace(ip).on_hover_text(ip);
                            });
                            row.col(|ui| {
                                let host = if device.hostname.is_empty() {
                                    "-"
                                } else {
                                    device.hostname.as_str()
                                };
                                ui.label(host).on_hover_text(host);
                            });
                            row.col(|ui| {
                                ui.label(&device.vendor).on_hover_text(&device.vendor);
                            });
                            row.col(|ui| {
                                ui.monospace(format_local_time(device.first_seen_unix_ms));
                            });
                            row.col(|ui| {
                                ui.monospace(format_local_time(device.last_seen_unix_ms));
                            });
                            row.col(|ui| {
                                if is_trusted {
                                    ui.colored_label(
                                        TRAFFIC_OK_COLOR,
                                        lang.pick("已信任", "Trusted"),
                                    );
                                } else {
                                    ui.label("-");
                                }
                            });
                        });
                    });
            }
        }

        ui.add_space(6.0);
        ui.strong(lang.pick("事件", "Events"));
        if let Some(view) = &view {
            if view.events.is_empty() {
                ui.label(lang.pick("暂无局域网事件。", "No LAN events yet."));
            } else {
                let events = view.events.clone();
                let category = self.lan_block_category_input.clone();
                let minutes = self.lan_block_minutes_input;
                lan_events_table(
                    ui,
                    lang,
                    &events,
                    Some((BLOCK_LAN_DHCP, category.as_str(), minutes)),
                    &mut pending,
                );
            }
        }
        self.flush_actions(pending);
    }

    fn ipv6_security_section(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.ipv6_view.clone();
        let local_error = self.ipv6_error.clone();
        let mut manual_refresh = false;

        ui.horizontal_wrapped(|ui| {
            ui.strong(lang.pick("IPv6 安全（P6）", "IPv6 security (P6)"));
            ui.separator();
            if self.scheduler.is_in_flight(RefreshTask::Lan) {
                ui.label(lang.pick("刷新中…", "Refreshing…"));
            } else {
                ui.label(lang.pick("自动刷新（2 秒）", "Auto refresh (2s)"));
            }
            if ui.button(lang.text(Text::Refresh)).clicked() {
                manual_refresh = true;
            }
        });
        if manual_refresh {
            let now = self.now_ms();
            self.request_manual_refresh(now);
        }
        if let Some(err) = &local_error {
            ui.colored_label(
                TRAFFIC_WARN_COLOR,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }
        if let Some(view) = &view {
            render_security_status(ui, lang, &view.status);
        } else if local_error.is_none() {
            ui.label(lang.pick("正在查询 IPv6 安全状态…", "Loading IPv6 security status…"));
        }
        ui.add_space(4.0);

        let mut reset_baseline = false;
        let mut clear_events = false;
        ui.horizontal_wrapped(|ui| {
            if ui.button(lang.pick("重置基线", "Reset baseline")).clicked() {
                reset_baseline = true;
            }
            if ui.button(lang.pick("清空事件…", "Clear events…")).clicked() {
                clear_events = true;
            }
        });
        if reset_baseline {
            pending.push(PendingAction {
                command: RESET_IPV6_BASELINE,
                params: Value::Null,
                label: lang
                    .pick("重置 IPv6 基线", "Reset IPv6 baseline")
                    .to_string(),
            });
        }
        if clear_events {
            self.nt_confirm_clear = Some("ipv6_clear");
        }
        if self.nt_confirm_clear == Some("ipv6_clear") {
            let mut confirmed = false;
            let mut cancelled = false;
            ui.horizontal(|ui| {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    lang.pick(
                        "确认清空全部 IPv6 安全事件？",
                        "Clear all IPv6 security events?",
                    ),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    confirmed = true;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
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

        ui.horizontal_wrapped(|ui| {
            ui.label(lang.pick("信任 IPv6 地址", "Trust IPv6 address"));
            ui.add(egui::TextEdit::singleline(&mut self.ipv6_trust_input).desired_width(220.0));
            let value = self.ipv6_trust_input.trim().to_string();
            if ui.button(lang.pick("添加信任", "Trust")).clicked() && !value.is_empty() {
                pending.push(PendingAction {
                    command: TRUST_IPV6,
                    params: json!({ "value": value.clone() }),
                    label: format!("{} {value}", lang.pick("信任 IPv6", "Trust IPv6")),
                });
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(lang.pick("封禁 IPv6 来源", "Block IPv6 source"));
            ui.add(egui::TextEdit::singleline(&mut self.ipv6_block_ip_input).desired_width(220.0));
            ui.label(lang.pick("分钟", "Minutes"));
            ui.add(egui::DragValue::new(&mut self.ipv6_block_minutes_input).range(1..=1440));
            let ip = self.ipv6_block_ip_input.trim().to_string();
            if ui.button(lang.pick("封禁", "Block")).clicked() && !ip.is_empty() {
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
        ui.add_space(6.0);

        if let Some(view) = &view {
            if !view.trusted.is_empty() {
                ui.label(format!(
                    "{}: {}",
                    lang.pick("已信任", "Trusted"),
                    view.trusted.join(", ")
                ));
            }
            ui.strong(lang.pick("IPv6 事件", "IPv6 events"));
            let ipv6_events: Vec<LanEventDto> = view
                .events
                .iter()
                .filter(|event| event.category.eq_ignore_ascii_case("ipv6"))
                .cloned()
                .collect();
            if ipv6_events.is_empty() {
                ui.label(lang.pick("暂无 IPv6 事件。", "No IPv6 events yet."));
            } else {
                lan_events_table(ui, lang, &ipv6_events, None, &mut pending);
            }
            ui.add_space(6.0);
            ui.strong(lang.pick("IPv6 封禁", "IPv6 blocks"));
            if view.blocks.is_empty() {
                ui.label(lang.pick("当前没有 IPv6 封禁。", "No IPv6 blocks."));
            } else {
                lan_blocks_table(ui, lang, &view.blocks);
            }
        }
        self.flush_actions(pending);
    }

    fn dns_security_section(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.dns_security_view.clone();
        let local_error = self.dns_security_error.clone();
        let mut manual_refresh = false;

        ui.horizontal_wrapped(|ui| {
            ui.strong(lang.pick("DNS 安全（P6）", "DNS security (P6)"));
            ui.separator();
            if self.scheduler.is_in_flight(RefreshTask::Lan) {
                ui.label(lang.pick("刷新中…", "Refreshing…"));
            } else {
                ui.label(lang.pick("自动刷新（2 秒）", "Auto refresh (2s)"));
            }
            if ui.button(lang.text(Text::Refresh)).clicked() {
                manual_refresh = true;
            }
        });
        if manual_refresh {
            let now = self.now_ms();
            self.request_manual_refresh(now);
        }
        if let Some(err) = &local_error {
            ui.colored_label(
                TRAFFIC_WARN_COLOR,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }
        if let Some(view) = &view {
            render_security_status(ui, lang, &view.status);
        } else if local_error.is_none() {
            ui.label(lang.pick("正在查询 DNS 安全状态…", "Loading DNS security status…"));
        }
        ui.add_space(4.0);

        let mut clear_events = false;
        ui.horizontal(|ui| {
            if ui.button(lang.pick("清空事件…", "Clear events…")).clicked() {
                clear_events = true;
            }
        });
        if clear_events {
            self.nt_confirm_clear = Some("dns_security");
        }
        if self.nt_confirm_clear == Some("dns_security") {
            let mut confirmed = false;
            let mut cancelled = false;
            ui.horizontal(|ui| {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    lang.pick(
                        "确认清空全部 DNS 安全事件？",
                        "Clear all DNS security events?",
                    ),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    confirmed = true;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    cancelled = true;
                }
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
        ui.add_space(6.0);

        if let Some(view) = &view {
            ui.strong(lang.pick("已信任 / 学习到的域名", "Trusted / learned domains"));
            if view.trusted.is_empty() {
                ui.label(lang.pick("暂无信任或学习记录。", "No trusted or learned entries yet."));
            } else {
                ui.label(view.trusted.join(", "));
            }
            ui.add_space(6.0);
            ui.strong(lang.pick("DNS 安全事件", "DNS security events"));
            if view.events.is_empty() {
                ui.label(lang.pick("暂无 DNS 安全事件。", "No DNS security events yet."));
            } else {
                lan_events_table(ui, lang, &view.events, None, &mut pending);
            }
            if !view.blocks.is_empty() {
                ui.add_space(6.0);
                ui.strong(lang.pick("DNS 封禁", "DNS blocks"));
                lan_blocks_table(ui, lang, &view.blocks);
            }
        }
        self.flush_actions(pending);
    }

    fn name_resolution_section(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.name_res_view.clone();
        let local_error = self.name_res_error.clone();
        let mut manual_refresh = false;

        ui.horizontal_wrapped(|ui| {
            ui.strong(lang.pick("名称解析安全（P6）", "Name resolution security (P6)"));
            ui.separator();
            if self.scheduler.is_in_flight(RefreshTask::Lan) {
                ui.label(lang.pick("刷新中…", "Refreshing…"));
            } else {
                ui.label(lang.pick("自动刷新（2 秒）", "Auto refresh (2s)"));
            }
            if ui.button(lang.text(Text::Refresh)).clicked() {
                manual_refresh = true;
            }
        });
        if manual_refresh {
            let now = self.now_ms();
            self.request_manual_refresh(now);
        }
        if let Some(err) = &local_error {
            ui.colored_label(
                TRAFFIC_WARN_COLOR,
                format!("{}: {err}", lang.pick("查询失败", "Query failed")),
            );
        }
        if let Some(view) = &view {
            render_security_status(ui, lang, &view.status);
        } else if local_error.is_none() {
            ui.label(lang.pick(
                "正在查询名称解析安全状态…",
                "Loading name resolution security status…",
            ));
        }
        ui.add_space(4.0);

        let mut clear_events = false;
        ui.horizontal(|ui| {
            if ui.button(lang.pick("清空事件…", "Clear events…")).clicked() {
                clear_events = true;
            }
        });
        if clear_events {
            self.nt_confirm_clear = Some("name_resolution");
        }
        if self.nt_confirm_clear == Some("name_resolution") {
            let mut confirmed = false;
            let mut cancelled = false;
            ui.horizontal(|ui| {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    lang.pick(
                        "确认清空全部名称解析安全事件？",
                        "Clear all name resolution security events?",
                    ),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    confirmed = true;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    cancelled = true;
                }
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
        ui.add_space(6.0);

        if let Some(view) = &view {
            ui.strong(lang.pick("已信任 / 学习到的名称", "Trusted / learned names"));
            if view.trusted.is_empty() {
                ui.label(lang.pick("暂无信任或学习记录。", "No trusted or learned entries yet."));
            } else {
                ui.label(view.trusted.join(", "));
            }
            ui.add_space(6.0);
            ui.strong(lang.pick("名称解析事件", "Name resolution events"));
            if view.events.is_empty() {
                ui.label(lang.pick("暂无名称解析安全事件。", "No name resolution events yet."));
            } else {
                lan_events_table(ui, lang, &view.events, None, &mut pending);
            }
            if !view.blocks.is_empty() {
                ui.add_space(6.0);
                ui.strong(lang.pick("名称解析封禁", "Name resolution blocks"));
                lan_blocks_table(ui, lang, &view.blocks);
            }
        }
        self.flush_actions(pending);
    }

    fn logs_page(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.audit_view.clone();
        let local_error = self.audit_error.clone();
        let mut requery = false;

        ui.horizontal(|ui| {
            ui.heading(lang.text(Text::NavLogs));
            ui.separator();
            let total = view.as_ref().map_or(0, |v| v.total);
            ui.label(format!("{} {}", lang.pick("总条数", "Total"), total));
            if let Some(v) = &view {
                ui.separator();
                if v.collecting {
                    ui.colored_label(
                        egui::Color32::from_rgb(0x2e, 0xa0, 0x43),
                        lang.pick("采集中", "Collecting"),
                    );
                } else {
                    ui.colored_label(
                        egui::Color32::from_rgb(0xc9, 0x8b, 0x1f),
                        lang.pick("未采集", "Not collecting"),
                    );
                }
            }
        });
        let last_error = view
            .as_ref()
            .and_then(|v| v.last_error.clone())
            .or(local_error);
        if let Some(err) = &last_error {
            ui.colored_label(
                egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                format!("{}: {err}", lang.pick("最近错误", "Last error")),
            );
        }
        ui.add_space(4.0);

        let dns_retention = view.as_ref().map_or(7, |v| v.settings.dns_retention_days);
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut self.audit_enabled_input,
                lang.pick("启用审计", "Enable audit"),
            );
            ui.checkbox(
                &mut self.audit_domain_lookup_input,
                lang.pick("域名推测", "Domain lookup"),
            );
            ui.label(lang.pick("审计保留期", "Audit retention"));
            let selected = retention_label(self.audit_retention_input, lang);
            egui::ComboBox::from_id_salt("audit_retention")
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    for index in 0..RETENTION_VALUES.len() {
                        let label = retention_label(index, lang);
                        ui.selectable_value(&mut self.audit_retention_input, index, label);
                    }
                });
            if ui.button(lang.pick("应用设置", "Apply settings")).clicked() {
                pending.push(PendingAction {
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
        });
        ui.horizontal(|ui| {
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
            ui.separator();
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.audit_search_input)
                    .hint_text(
                        lang.pick("搜索进程、地址或域名", "Search process, address or domain"),
                    )
                    .desired_width(240.0),
            );
            let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button(lang.pick("查询", "Search")).clicked() || enter {
                self.audit_search = self.audit_search_input.trim().to_string();
                self.audit_page = 1;
                requery = true;
            }
            ui.separator();
            if ui
                .button(lang.pick("清空记录…", "Clear records…"))
                .clicked()
            {
                self.nt_confirm_clear = Some("audit");
            }
        });
        if self.nt_confirm_clear == Some("audit") {
            ui.horizontal(|ui| {
                ui.colored_label(
                    egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                    lang.pick("确认清空全部审计记录？", "Clear all audit records?"),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    pending.push(PendingAction {
                        command: AUDIT_CLEAR,
                        params: Value::Null,
                        label: lang.pick("清空审计记录", "Clear audit records").to_string(),
                    });
                    self.nt_confirm_clear = None;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    self.nt_confirm_clear = None;
                }
            });
        }
        ui.add_space(6.0);

        match &view {
            None => {
                ui.label(lang.pick("暂无审计记录。", "No audit records yet."));
            }
            Some(view) if view.events.is_empty() => {
                ui.label(lang.pick(
                    "没有匹配当前条件的审计记录。",
                    "No audit records match the current filter.",
                ));
            }
            Some(view) => {
                let events = view.events.clone();
                egui_extras::TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(egui_extras::Column::initial(150.0).clip(true))
                    .column(egui_extras::Column::exact(64.0))
                    .column(egui_extras::Column::initial(160.0).clip(true))
                    .column(egui_extras::Column::initial(160.0).clip(true))
                    .column(egui_extras::Column::remainder().clip(true))
                    .header(24.0, |mut header| {
                        for key in [
                            lang.pick("本地时间", "Local time"),
                            lang.pick("类型", "Kind"),
                            lang.pick("进程", "Process"),
                            lang.pick("远端", "Remote"),
                            lang.pick("域名", "Domain"),
                        ] {
                            header.col(|ui| {
                                ui.strong(key);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, events.len(), |mut row| {
                            let event = &events[row.index()];
                            row.col(|ui| {
                                ui.monospace(format_local_time(event.time_unix_ms));
                            });
                            row.col(|ui| {
                                ui.label(audit_kind_label(&event.kind, lang));
                            });
                            row.col(|ui| match display_file_name(&event.process_path) {
                                Some(name) => {
                                    ui.label(name).on_hover_text(event.process_path.as_str());
                                }
                                None => {
                                    ui.label("-");
                                }
                            });
                            row.col(|ui| {
                                let remote = if event.remote_address.trim().is_empty() {
                                    "-".to_string()
                                } else {
                                    format!("{}:{}", event.remote_address, event.remote_port)
                                };
                                ui.monospace(remote.as_str()).on_hover_text(remote.as_str());
                            });
                            row.col(|ui| {
                                let domain = audit_domain_label(
                                    event.domain.as_deref(),
                                    event.domain_is_guess,
                                    lang,
                                );
                                ui.label(domain.as_str()).on_hover_text(domain.as_str());
                            });
                        });
                    });
            }
        }
        if let Some(view) = &view {
            let total = view.total;
            let total_pages = ((total as u64).div_ceil(AUDIT_PAGE_SIZE as u64)).max(1) as u32;
            let current_page = self.audit_page.max(1);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        current_page > 1,
                        egui::Button::new(lang.pick("上一页", "Previous")),
                    )
                    .clicked()
                {
                    self.audit_page = current_page.saturating_sub(1).max(1);
                    requery = true;
                }
                ui.label(format!(
                    "{} {} / {} ({} {})",
                    lang.pick("页码", "Page"),
                    current_page,
                    total_pages,
                    lang.pick("共", "of"),
                    total
                ));
                if ui
                    .add_enabled(
                        current_page < total_pages,
                        egui::Button::new(lang.pick("下一页", "Next")),
                    )
                    .clicked()
                {
                    self.audit_page = current_page + 1;
                    requery = true;
                }
            });
        }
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
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.dns_view.clone();
        let local_error = self.dns_error.clone();
        let mut requery = false;

        ui.horizontal(|ui| {
            ui.heading(lang.text(Text::NavDns));
            ui.separator();
            let total = view.as_ref().map_or(0, |v| v.total);
            ui.label(format!("{} {}", lang.pick("总条数", "Total"), total));
            if let Some(v) = &view {
                ui.separator();
                if v.collecting {
                    ui.colored_label(
                        egui::Color32::from_rgb(0x2e, 0xa0, 0x43),
                        lang.pick("采集中", "Collecting"),
                    );
                } else {
                    ui.colored_label(
                        egui::Color32::from_rgb(0xc9, 0x8b, 0x1f),
                        lang.pick("未采集", "Not collecting"),
                    );
                }
            }
        });
        let last_error = view
            .as_ref()
            .and_then(|v| v.last_error.clone())
            .or(local_error);
        if let Some(err) = &last_error {
            ui.colored_label(
                egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                format!("{}: {err}", lang.pick("最近错误", "Last error")),
            );
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(lang.pick("DNS 保留期", "DNS retention"));
            let selected = retention_label(self.dns_retention_input, lang);
            egui::ComboBox::from_id_salt("dns_retention")
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    for index in 0..RETENTION_VALUES.len() {
                        let label = retention_label(index, lang);
                        ui.selectable_value(&mut self.dns_retention_input, index, label);
                    }
                });
            if ui.button(lang.pick("应用设置", "Apply settings")).clicked() {
                pending.push(PendingAction {
                    command: AUDIT_CONFIGURE,
                    params: json!({
                        "dnsRetentionDays": retention_value(self.dns_retention_input),
                    }),
                    label: lang.pick("应用 DNS 设置", "Apply DNS settings").to_string(),
                });
            }
        });
        ui.horizontal(|ui| {
            ui.label(lang.text(Text::Search));
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.dns_search_input)
                    .hint_text(lang.pick("搜索进程或域名", "Search process or domain"))
                    .desired_width(280.0),
            );
            let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button(lang.pick("查询", "Search")).clicked() || enter {
                self.dns_search = self.dns_search_input.trim().to_string();
                self.dns_offset = 0;
                requery = true;
            }
            ui.separator();
            if ui
                .button(lang.pick("清空 DNS 记录…", "Clear DNS records…"))
                .clicked()
            {
                self.nt_confirm_clear = Some("dns");
            }
        });
        if self.nt_confirm_clear == Some("dns") {
            ui.horizontal(|ui| {
                ui.colored_label(
                    egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                    lang.pick("确认清空全部 DNS 记录？", "Clear all DNS records?"),
                );
                if ui.button(lang.pick("确认清空", "Confirm clear")).clicked() {
                    pending.push(PendingAction {
                        command: CLEAR_DNS,
                        params: Value::Null,
                        label: lang.pick("清空 DNS 记录", "Clear DNS records").to_string(),
                    });
                    self.nt_confirm_clear = None;
                }
                if ui.button(lang.pick("取消", "Cancel")).clicked() {
                    self.nt_confirm_clear = None;
                }
            });
        }
        ui.add_space(6.0);

        match &view {
            None => {
                ui.label(lang.pick("暂无 DNS 记录。", "No DNS records yet."));
            }
            Some(view) if view.records.is_empty() => {
                ui.label(lang.pick(
                    "没有匹配当前条件的 DNS 记录。",
                    "No DNS records match the current filter.",
                ));
            }
            Some(view) => {
                let records = view.records.clone();
                egui_extras::TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(egui_extras::Column::initial(150.0).clip(true))
                    .column(egui_extras::Column::initial(160.0).clip(true))
                    .column(egui_extras::Column::exact(64.0))
                    .column(egui_extras::Column::remainder().clip(true))
                    .column(egui_extras::Column::initial(110.0).clip(true))
                    .header(24.0, |mut header| {
                        for key in [
                            lang.pick("本地时间", "Local time"),
                            lang.pick("进程", "Process"),
                            "PID",
                            lang.pick("查询域名", "Query name"),
                            lang.pick("状态", "Status"),
                        ] {
                            header.col(|ui| {
                                ui.strong(key);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, records.len(), |mut row| {
                            let record = &records[row.index()];
                            row.col(|ui| {
                                ui.monospace(format_local_time(record.time_unix_ms));
                            });
                            row.col(|ui| {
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
                            });
                            row.col(|ui| {
                                ui.monospace(record.pid.to_string());
                            });
                            row.col(|ui| {
                                ui.label(record.query_name.as_str())
                                    .on_hover_text(record.query_name.as_str());
                            });
                            row.col(|ui| {
                                let status = if record.status.trim().is_empty() {
                                    "-"
                                } else {
                                    record.status.as_str()
                                };
                                ui.label(status).on_hover_text(status);
                            });
                        });
                    });
            }
        }
        if let Some(view) = &view {
            let total = view.total;
            let total_pages = ((total as u64).div_ceil(DNS_PAGE_SIZE as u64)).max(1) as u32;
            let current_page = self.dns_offset / DNS_PAGE_SIZE + 1;
            let has_next = self.dns_offset as u64 + (DNS_PAGE_SIZE as u64) < total as u64;
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        self.dns_offset > 0,
                        egui::Button::new(lang.pick("上一页", "Previous")),
                    )
                    .clicked()
                {
                    self.dns_offset = self.dns_offset.saturating_sub(DNS_PAGE_SIZE);
                    requery = true;
                }
                ui.label(format!(
                    "{} {} / {} ({} {})",
                    lang.pick("页码", "Page"),
                    current_page,
                    total_pages,
                    lang.pick("共", "of"),
                    total
                ));
                if ui
                    .add_enabled(has_next, egui::Button::new(lang.pick("下一页", "Next")))
                    .clicked()
                {
                    self.dns_offset = self.dns_offset.saturating_add(DNS_PAGE_SIZE);
                    requery = true;
                }
            });
        }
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
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.traffic_view.clone();
        let local_error = self.traffic_error.clone();
        let mut manual_refresh = false;

        ui.horizontal(|ui| {
            ui.heading(lang.text(Text::NavTraffic));
            ui.separator();
            if self.scheduler.is_in_flight(RefreshTask::Traffic) {
                ui.label(lang.pick("刷新中…", "Refreshing…"));
            } else if self.scheduler.auto_refresh() {
                ui.label(lang.pick("自动刷新（2 秒）", "Auto refresh (2s)"));
            } else {
                ui.label(lang.pick("自动刷新已关闭", "Auto refresh off"));
            }
            ui.separator();
            if ui.button(lang.text(Text::Refresh)).clicked() {
                manual_refresh = true;
            }
        });
        ui.label(
            egui::RichText::new(lang.pick(
                "累计值跨服务重启保留；5 分钟曲线在服务重启或清空后重置；数据来自 Npcap（仅解析 TCP/UDP 头，不含载荷）。",
                "Cumulative totals persist across service restarts; the 5-minute chart resets on service restart or clear; data comes from Npcap (TCP/UDP headers only, no payload).",
            ))
            .small()
            .weak(),
        );
        if manual_refresh {
            let now = self.now_ms();
            self.request_manual_refresh(now);
        }
        ui.add_space(4.0);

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

            ui.horizontal_wrapped(|ui| {
                if !status.collecting {
                    ui.colored_label(TRAFFIC_CAUTION_COLOR, lang.pick("未采集", "Not collecting"));
                } else if status.paused {
                    ui.colored_label(TRAFFIC_CAUTION_COLOR, lang.pick("已暂停", "Paused"));
                } else {
                    ui.colored_label(TRAFFIC_OK_COLOR, lang.pick("采集中", "Collecting"));
                }
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    lang.pick("统计起点", "Since"),
                    format_local_time(status.started_unix_ms)
                ));
                ui.separator();
                ui.label(format!(
                    "{} {}/s",
                    lang.pick("上传", "Upload"),
                    format_bytes(status.rate_out_bps)
                ));
                ui.label(format!(
                    "{} {}/s",
                    lang.pick("下载", "Download"),
                    format_bytes(status.rate_in_bps)
                ));
                ui.separator();
                ui.label(format!("PPS {}", status.pps));
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    lang.pick("丢包", "Dropped"),
                    status.dropped
                ));
                ui.separator();
                let adapter_text = if status.failed_adapter_count > 0 {
                    format!(
                        "{} {} ({} {})",
                        lang.pick("网卡", "Adapters"),
                        status.adapter_count,
                        lang.pick("失败", "failed"),
                        status.failed_adapter_count
                    )
                } else {
                    format!("{} {}", lang.pick("网卡", "Adapters"), status.adapter_count)
                };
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
                let adapter_resp = if status.failed_adapter_count > 0 {
                    ui.colored_label(TRAFFIC_WARN_COLOR, adapter_text)
                } else {
                    ui.label(adapter_text)
                };
                if !hover.is_empty() {
                    adapter_resp.on_hover_text(hover);
                }
            });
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

        ui.horizontal(|ui| {
            ui.label(lang.text(Text::Search));
            ui.add(
                egui::TextEdit::singleline(&mut self.traffic_search)
                    .hint_text(lang.pick(
                        "按程序名、路径或 PID 过滤",
                        "Filter by program, path or PID",
                    ))
                    .desired_width(280.0),
            );
            ui.separator();
            if let Some(view) = &view {
                let paused = view.status.paused;
                let label = if paused {
                    lang.pick("继续采集", "Resume")
                } else {
                    lang.pick("暂停采集", "Pause")
                };
                if ui.button(label).clicked() {
                    pending.push(PendingAction {
                        command: CONFIGURE_TRAFFIC,
                        params: json!({ "paused": !paused }),
                        label: label.to_string(),
                    });
                }
            }
            if ui.button(lang.pick("清空…", "Clear…")).clicked() {
                self.traffic_confirm_clear = true;
            }
        });
        if self.traffic_confirm_clear {
            ui.horizontal(|ui| {
                ui.colored_label(
                    TRAFFIC_WARN_COLOR,
                    lang.pick(
                        "确认清空全部流量统计（累计值清零并重置 5 分钟曲线）？",
                        "Clear all traffic stats (totals reset and 5-minute chart cleared)?",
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

        ui.horizontal(|ui| {
            ui.strong(lang.pick(
                "最近 5 分钟（服务重启或清空后重置）",
                "Last 5 minutes (resets on service restart or clear)",
            ));
            ui.separator();
            ui.colored_label(TRAFFIC_IN_COLOR, lang.pick("下载", "Download"));
            ui.colored_label(TRAFFIC_OUT_COLOR, lang.pick("上传", "Upload"));
        });
        traffic_series_chart(ui, lang, &view.series);
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.strong(lang.pick("程序流量", "Program traffic"));
            ui.separator();
            ui.label(format!(
                "{} {}",
                lang.pick("程序数", "Programs"),
                view.programs.len()
            ));
        });
        if view.programs.is_empty() {
            ui.label(lang.pick(
                "本次服务运行以来还没有统计到任何程序流量",
                "No program traffic has been recorded since the service started",
            ));
        } else {
            let search = self.traffic_search.trim().to_string();
            let filtered = filtered_traffic_programs(&view.programs, &search);
            if filtered.is_empty() {
                ui.label(lang.pick(
                    "没有匹配当前过滤条件的程序流量。",
                    "No program traffic matches the current filter.",
                ));
            } else {
                egui_extras::TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(egui_extras::Column::initial(150.0).clip(true))
                    .column(egui_extras::Column::remainder().clip(true))
                    .column(egui_extras::Column::initial(86.0).clip(true))
                    .column(egui_extras::Column::initial(86.0).clip(true))
                    .column(egui_extras::Column::initial(86.0).clip(true))
                    .column(egui_extras::Column::initial(150.0).clip(true))
                    .header(24.0, |mut header| {
                        for key in [
                            lang.text(Text::ColumnProcess),
                            lang.text(Text::ColumnPath),
                            lang.pick("上传", "Upload"),
                            lang.pick("下载", "Download"),
                            lang.pick("总计", "Total"),
                            lang.pick("最后活动", "Last active"),
                        ] {
                            header.col(|ui| {
                                ui.strong(key);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, filtered.len(), |mut row| {
                            let program = filtered[row.index()];
                            row.col(|ui| {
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
                            });
                            row.col(|ui| {
                                let path = program
                                    .path
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|path| !path.is_empty());
                                match path {
                                    Some(path) if program.is_path_known => {
                                        ui.label(path).on_hover_text(path);
                                    }
                                    Some(path) => {
                                        ui.label(lang.pick("(无法获取)", "(unavailable)"))
                                            .on_hover_text(path);
                                    }
                                    None => {
                                        ui.label(lang.pick("(无法获取)", "(unavailable)"))
                                            .on_hover_text(program.key.as_str());
                                    }
                                }
                            });
                            row.col(|ui| {
                                ui.monospace(format_bytes(program.bytes_out));
                            });
                            row.col(|ui| {
                                ui.monospace(format_bytes(program.bytes_in));
                            });
                            row.col(|ui| {
                                ui.monospace(format_bytes(
                                    program.bytes_in.saturating_add(program.bytes_out),
                                ));
                            });
                            row.col(|ui| {
                                let last = if program.last_seen_unix_ms > 0 {
                                    format_local_time(program.last_seen_unix_ms)
                                } else {
                                    "-".to_string()
                                };
                                ui.monospace(last);
                            });
                        });
                    });
            }
        }
        ui.add_space(8.0);

        let adapters = view.adapters.clone();
        let collapsing = egui::CollapsingHeader::new(lang.pick("网卡统计", "Adapters"))
            .default_open(self.traffic_show_adapters)
            .show(ui, |ui| {
                if adapters.is_empty() {
                    ui.label(lang.pick(
                        "暂无网卡统计（未采集或未找到 Npcap）。",
                        "No adapter stats yet (not collecting or Npcap not found).",
                    ));
                } else {
                    egui_extras::TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(egui_extras::Column::initial(110.0).clip(true))
                        .column(egui_extras::Column::initial(110.0).clip(true))
                        .column(egui_extras::Column::initial(64.0).clip(true))
                        .column(egui_extras::Column::initial(78.0).clip(true))
                        .column(egui_extras::Column::initial(78.0).clip(true))
                        .column(egui_extras::Column::initial(72.0).clip(true))
                        .column(egui_extras::Column::initial(72.0).clip(true))
                        .column(egui_extras::Column::initial(78.0).clip(true))
                        .column(egui_extras::Column::initial(68.0).clip(true))
                        .column(egui_extras::Column::remainder().clip(true))
                        .header(24.0, |mut header| {
                            for key in [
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
                            ] {
                                header.col(|ui| {
                                    ui.strong(key);
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(22.0, adapters.len(), |mut row| {
                                let adapter = &adapters[row.index()];
                                row.col(|ui| {
                                    ui.label(&adapter.device).on_hover_text(&adapter.device);
                                });
                                row.col(|ui| {
                                    ui.label(&adapter.name).on_hover_text(&adapter.name);
                                });
                                row.col(|ui| {
                                    ui.label(&adapter.state).on_hover_text(&adapter.state);
                                });
                                row.col(|ui| {
                                    ui.monospace(format_bytes(adapter.bytes_out));
                                });
                                row.col(|ui| {
                                    ui.monospace(format_bytes(adapter.bytes_in));
                                });
                                row.col(|ui| {
                                    ui.monospace(adapter.tcp_packets.to_string());
                                });
                                row.col(|ui| {
                                    ui.monospace(adapter.udp_packets.to_string());
                                });
                                row.col(|ui| {
                                    ui.monospace(adapter.received.to_string());
                                });
                                row.col(|ui| {
                                    ui.monospace(adapter.dropped.to_string());
                                });
                                row.col(|ui| {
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
                                });
                            });
                        });
                }
            });
        self.traffic_show_adapters = collapsing.openness > 0.0;
        self.flush_actions(pending);
    }

    fn settings_page(&mut self, ui: &mut egui::Ui) {
        let before_lang = self.lang;
        let before_dark = self.dark;

        ui.heading(self.t(Text::NavSettings));
        ui.add_space(8.0);

        let language_label = self.t(Text::Language);
        ui.horizontal(|ui| {
            ui.label(language_label);
            for lang in Lang::ALL {
                ui.radio_value(&mut self.lang, lang, lang.display_name());
            }
        });

        let theme_label = self.t(Text::Theme);
        let dark_label = self.t(Text::ThemeDark);
        let light_label = self.t(Text::ThemeLight);
        ui.horizontal(|ui| {
            ui.label(theme_label);
            ui.radio_value(&mut self.dark, true, dark_label);
            ui.radio_value(&mut self.dark, false, light_label);
        });

        if self.lang != before_lang || self.dark != before_dark {
            theme::apply(ui.ctx(), self.dark);
            self.save_settings();
        }

        ui.add_space(12.0);
        ui.separator();
        let lang = self.lang;
        ui.label(lang.pick("开机自启", "Start with Windows"));
        let mut autostart_enabled = self.autostart_enabled;
        if ui
            .checkbox(
                &mut autostart_enabled,
                if self.autostart_enabled {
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
                    self.autostart_enabled = autostart_enabled;
                    self.autostart_error = None;
                }
                Err(err) => self.autostart_error = Some(err),
            }
        }
        if let Some(err) = &self.autostart_error {
            ui.colored_label(egui::Color32::from_rgb(0xd9, 0x3c, 0x3c), err);
        }
        ui.label(lang.pick(
            "退出界面不会删除已有防火墙规则；规则仍在服务中持续生效。",
            "Closing the UI does not remove firewall rules; they remain enforced by the service.",
        ));

        ui.add_space(12.0);
        ui.separator();
        ui.heading(self.t(Text::DataPaths));
        ui.label(format!(
            "{}: {}",
            self.t(Text::ServiceDataDir),
            self.paths.service_data_dir().display()
        ));
        ui.label(format!(
            "{}: {}",
            self.t(Text::LocalDataDir),
            self.paths.local_data_dir().display()
        ));
        ui.label(format!(
            "{}: {}",
            self.t(Text::SettingsFile),
            self.settings_store.path().display()
        ));

        ui.add_space(12.0);
        ui.separator();
        ui.heading(self.t(Text::About));
        ui.label(format!(
            "ui {} · {} {PROTOCOL_VERSION} · rules rev {}",
            env!("CARGO_PKG_VERSION"),
            self.t(Text::Protocol),
            self.rules_revision
        ));
        ui.label(self.t(Text::AboutBody));
    }
}

impl eframe::App for WagApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if let Some(tray) = &self.tray {
            for action in tray.poll() {
                match action {
                    TrayAction::ShowWindow => {
                        ui.ctx()
                            .send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
                        self.hide_on_first_frame = false;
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
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        if ui.ctx().input(|i| i.viewport().close_requested()) && !self.allow_quit {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        let now_ms = self.now_ms();
        self.poll_background();
        self.pump_auto_blocks();
        self.pump_toasts();
        self.maybe_start_refresh(now_ms);
        ui.ctx().request_repaint_after(Duration::from_millis(200));

        egui::Panel::top("wag_status_bar").show(ui, |ui| self.status_bar(ui));
        egui::Panel::left("wag_nav")
            .resizable(false)
            .exact_size(168.0)
            .show(ui, |ui| self.nav_panel(ui));
        egui::CentralPanel::default().show(ui, |ui| self.central_panel(ui));
    }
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

fn lang_tray_tooltip(lang: Lang, alert: bool) -> &'static str {
    if alert {
        lang.pick(
            "WinAppGuard - 新程序联网提醒",
            "WinAppGuard - New program alert",
        )
    } else {
        "WinAppGuard"
    }
}

fn render_security_status(ui: &mut egui::Ui, lang: Lang, status: &contracts::LanStatusDto) {
    ui.horizontal_wrapped(|ui| {
        ui.strong(lang.pick("状态", "Status"));
        ui.separator();
        if status.enabled {
            ui.colored_label(TRAFFIC_OK_COLOR, lang.pick("已启用", "Enabled"));
        } else {
            ui.colored_label(TRAFFIC_CAUTION_COLOR, lang.pick("未启用", "Disabled"));
        }
        ui.separator();
        if status.collecting {
            ui.colored_label(TRAFFIC_OK_COLOR, lang.pick("采集中", "Collecting"));
        } else {
            ui.colored_label(TRAFFIC_CAUTION_COLOR, lang.pick("未采集", "Not collecting"));
        }
        ui.separator();
        if status.npcap_available {
            ui.label(lang.pick("Npcap 可用", "Npcap available"));
        } else {
            ui.colored_label(
                TRAFFIC_WARN_COLOR,
                lang.pick("Npcap 不可用", "Npcap unavailable"),
            );
        }
        ui.separator();
        ui.label(format!(
            "{} {}",
            lang.pick("事件数", "Events"),
            status.event_count
        ));
        ui.separator();
        ui.label(format!(
            "{} {}",
            lang.pick("信任数", "Trusted"),
            status.trusted_count
        ));
        ui.separator();
        ui.label(format!(
            "{} {}",
            lang.pick("封禁数", "Blocked"),
            status.blocked_count
        ));
    });
    if let Some(err) = status
        .last_error
        .as_deref()
        .map(str::trim)
        .filter(|err| !err.is_empty())
    {
        ui.colored_label(
            TRAFFIC_WARN_COLOR,
            format!("{}: {err}", lang.pick("最近错误", "Last error")),
        );
    }
}

fn lan_events_table(
    ui: &mut egui::Ui,
    lang: Lang,
    events: &[LanEventDto],
    block: Option<(&'static str, &str, u32)>,
    pending: &mut Vec<PendingAction>,
) {
    let show_action = block.is_some();
    let mut builder = egui_extras::TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(egui_extras::Column::initial(150.0).clip(true))
        .column(egui_extras::Column::initial(64.0).clip(true))
        .column(egui_extras::Column::initial(64.0).clip(true))
        .column(egui_extras::Column::initial(150.0).clip(true))
        .column(egui_extras::Column::remainder().clip(true));
    if show_action {
        builder = builder.column(egui_extras::Column::exact(80.0));
    }
    builder
        .header(24.0, |mut header| {
            for key in [
                lang.pick("时间", "Time"),
                lang.pick("类别", "Category"),
                lang.pick("级别", "Severity"),
                lang.pick("来源", "Source"),
                lang.pick("摘要", "Summary"),
            ] {
                header.col(|ui| {
                    ui.strong(key);
                });
            }
            if show_action {
                header.col(|ui| {
                    ui.strong(lang.pick("操作", "Actions"));
                });
            }
        })
        .body(|body| {
            body.rows(22.0, events.len(), |mut row| {
                let event = &events[row.index()];
                row.col(|ui| {
                    ui.monospace(format_local_time(event.time_unix_ms));
                });
                row.col(|ui| {
                    ui.label(&event.category).on_hover_text(&event.category);
                });
                row.col(|ui| {
                    ui.label(&event.severity);
                });
                row.col(|ui| {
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
                });
                row.col(|ui| {
                    ui.label(&event.summary).on_hover_text(&event.summary);
                });
                if let Some((command, fallback_category, minutes)) = block {
                    row.col(|ui| {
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
                    });
                }
            });
        });
}

fn lan_blocks_table(ui: &mut egui::Ui, lang: Lang, blocks: &[LanBlockDto]) {
    egui_extras::TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(egui_extras::Column::initial(150.0).clip(true))
        .column(egui_extras::Column::initial(70.0).clip(true))
        .column(egui_extras::Column::initial(150.0).clip(true))
        .column(egui_extras::Column::initial(150.0).clip(true))
        .column(egui_extras::Column::remainder().clip(true))
        .header(24.0, |mut header| {
            for key in [
                lang.pick("来源", "Source"),
                lang.pick("类别", "Category"),
                lang.pick("创建时间", "Created"),
                lang.pick("到期时间", "Expires"),
                lang.pick("摘要", "Summary"),
            ] {
                header.col(|ui| {
                    ui.strong(key);
                });
            }
        })
        .body(|body| {
            body.rows(22.0, blocks.len(), |mut row| {
                let block = &blocks[row.index()];
                row.col(|ui| {
                    ui.monospace(&block.source_ip)
                        .on_hover_text(&block.source_ip);
                });
                row.col(|ui| {
                    ui.label(&block.category).on_hover_text(&block.category);
                });
                row.col(|ui| {
                    ui.monospace(format_local_time(block.created_unix_ms));
                });
                row.col(|ui| {
                    ui.monospace(format_local_time(block.expires_unix_ms));
                });
                row.col(|ui| {
                    ui.label(&block.summary).on_hover_text(&block.summary);
                });
            });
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

fn rule_state_label(state: RuleState, lang: Lang) -> &'static str {
    match state {
        RuleState::Blocked => lang.pick("已阻止", "Blocked"),
        RuleState::Allowed => lang.pick("已允许", "Allowed"),
        RuleState::None => lang.pick("未放行", "None"),
    }
}

fn connection_actions(
    ui: &mut egui::Ui,
    path: &str,
    state: RuleState,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
) {
    if path.trim().is_empty() {
        ui.label("—");
        return;
    }
    ui.horizontal(|ui| {
        let block_text = if state == RuleState::Blocked {
            lang.pick("解除阻止", "Unblock")
        } else {
            lang.pick("阻止", "Block")
        };
        if ui.small_button(block_text).clicked() {
            let action = if state == RuleState::Blocked {
                RULES_DELETE_FOR_PROGRAM
            } else {
                RULES_ADD_PROGRAM
            };
            pending.push(PendingAction {
                command: action,
                params: json!({"value": path, "action": "block"}),
                label: format!("{block_text} {path}"),
            });
        }
        let allow_text = if state == RuleState::Allowed {
            lang.pick("移出白名单", "Unwhitelist")
        } else {
            lang.pick("加白", "Whitelist")
        };
        if ui.small_button(allow_text).clicked() {
            let action = if state == RuleState::Allowed {
                RULES_DELETE_FOR_PROGRAM
            } else {
                RULES_ADD_PROGRAM
            };
            pending.push(PendingAction {
                command: action,
                params: json!({"value": path, "action": "allow"}),
                label: format!("{allow_text} {path}"),
            });
        }
    });
}

fn connection_action_button_only(
    ui: &mut egui::Ui,
    path: &str,
    state: RuleState,
    lang: Lang,
    pending: &mut Vec<PendingAction>,
) {
    if path.trim().is_empty() {
        ui.label("—");
        return;
    }
    if state == RuleState::Blocked {
        if ui.small_button(lang.pick("解除阻止", "Unblock")).clicked() {
            pending.push(PendingAction {
                command: RULES_DELETE_FOR_PROGRAM,
                params: json!({"value": path, "action": "block"}),
                label: format!("{} {path}", lang.pick("解除阻止", "Unblock")),
            });
        }
    } else if ui.small_button(lang.pick("阻止", "Block")).clicked() {
        pending.push(PendingAction {
            command: RULES_ADD_PROGRAM,
            params: json!({"value": path, "action": "block"}),
            label: format!("{} {path}", lang.pick("阻止", "Block")),
        });
    }
}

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

fn group_matches(group: &str, filter: &str) -> bool {
    match filter {
        GROUP_ALL => true,
        GROUP_UNGROUPED => group.trim().is_empty(),
        other => group.eq_ignore_ascii_case(other),
    }
}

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

fn series_max(bytes_in: &[u64], bytes_out: &[u64]) -> u64 {
    bytes_in
        .iter()
        .chain(bytes_out.iter())
        .copied()
        .max()
        .unwrap_or(0)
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

fn traffic_series_chart(ui: &mut egui::Ui, lang: Lang, series: &TrafficSeriesDto) {
    let max = series_max(&series.bytes_in, &series.bytes_out);
    let (response, painter) = ui.allocate_painter(
        egui::vec2(ui.available_width(), 110.0),
        egui::Sense::hover(),
    );
    let rect = response.rect;
    let visuals = ui.visuals();
    painter.rect_filled(rect, 2.0, visuals.extreme_bg_color);
    if max == 0 {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            lang.pick("暂无可绘制的流量数据", "No traffic data to plot yet"),
            egui::FontId::proportional(13.0),
            visuals.weak_text_color(),
        );
        return;
    }
    let plot = rect.shrink2(egui::vec2(4.0, 6.0));
    let draw_series = |values: &[u64], color: egui::Color32| {
        let count = values.len();
        if count == 0 || plot.width() <= 0.0 || plot.height() <= 0.0 {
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
    painter.text(
        rect.left_top() + egui::vec2(4.0, 2.0),
        egui::Align2::LEFT_TOP,
        format!("{}: {}", lang.pick("峰值", "Peak"), format_bytes(max)),
        egui::FontId::monospace(11.0),
        visuals.weak_text_color(),
    );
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
    fn settings_default_and_serde_roundtrip() {
        let defaults: UiSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults.language, "zh");
        assert!(defaults.dark);
        assert!(!defaults.new_program_mode_enabled);
        assert!(!defaults.new_program_auto_block);

        let legacy: UiSettings = serde_json::from_str(r#"{"language":"en","dark":false}"#).unwrap();
        assert_eq!(legacy.language, "en");
        assert!(!legacy.new_program_mode_enabled);
        assert!(!legacy.new_program_auto_block);

        let custom = UiSettings {
            language: "en".to_string(),
            dark: false,
            new_program_mode_enabled: true,
            new_program_auto_block: true,
        };
        let json = serde_json::to_string(&custom).unwrap();
        let parsed: UiSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.language, "en");
        assert!(!parsed.dark);
        assert!(parsed.new_program_mode_enabled);
        assert!(parsed.new_program_auto_block);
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
            dark: false,
            new_program_mode_enabled: true,
            new_program_auto_block: true,
        };
        store.save(&value).unwrap();
        let loaded = store.load().unwrap().expect("settings file");
        assert_eq!(loaded.value.language, value.language);
        assert_eq!(loaded.value.dark, value.dark);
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
        assert_eq!(UiPage::ALL.len(), 10);
        for lang in Lang::ALL {
            let titles: Vec<&str> = UiPage::ALL.iter().map(|p| p.title(lang)).collect();
            assert!(titles.iter().all(|t| !t.is_empty()));
            let unique: HashSet<&str> = titles.iter().copied().collect();
            assert_eq!(unique.len(), titles.len(), "{lang:?} 页签标题应唯一");
        }
        assert_eq!(UiPage::NewPrograms.title(Lang::Zh), "新程序联网提醒");
        assert_eq!(UiPage::NewPrograms.title(Lang::En), "New Program Alerts");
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
    fn traffic_series_max_and_normalization_are_safe() {
        assert_eq!(series_max(&[], &[]), 0);
        assert_eq!(series_max(&[0, 0], &[0]), 0);
        assert_eq!(series_max(&[7], &[]), 7);
        assert_eq!(series_max(&[10, 40, 20], &[5, 60]), 60);
        assert_eq!(series_max(&[10, 40], &[5, 60, 30]), 60);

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
        assert_eq!(
            series_max(&minimal.series.bytes_in, &minimal.series.bytes_out),
            0
        );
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
}
