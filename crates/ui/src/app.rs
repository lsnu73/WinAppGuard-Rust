use crate::autostart;
use crate::elevation;
use crate::i18n::{Lang, Text};
use crate::p1::{
    expiry_display, filtered_connections, rule_state_for, summarize_connections, ConnectionFilter,
    RuleState, SortColumn,
};
use crate::refresh::{RefreshTask, UiRefreshScheduler};
use crate::theme;
use crate::tray::{TrayAction, TrayHandle};
use chrono::{Local, TimeZone};
use contracts::commands::{
    AUDIT_CLEAR, AUDIT_CONFIGURE, CLEAR_CONFIG_INTEGRITY, CLEAR_DNS, QUERY_AUDIT,
    QUERY_CONFIG_INTEGRITY, QUERY_DNS, REBASELINE_CONFIG_INTEGRITY, RULES_ADD_FOLDER, RULES_ADD_IP,
    RULES_ADD_PROGRAM, RULES_CLEAR_ALL, RULES_CLEAR_BLOCKLIST, RULES_CLEAR_WHITELIST, RULES_DELETE,
    RULES_DELETE_FOR_GROUP, RULES_DELETE_FOR_PROGRAM, RULES_EXPORT, RULES_IMPORT, RULES_LIST,
    RULES_SET_GROUP, STRICT_DISABLE, STRICT_ENABLE, STRICT_LOCKDOWN, STRICT_REFRESH,
};
use contracts::{
    AuditQueryResult, ConfigIntegrityView, DnsQueryResult, ModuleState, PipeClient, RuleDto,
    RuleExportResult, RulesView, ServiceRequest, StatusPayload, PROTOCOL_VERSION,
};
use corelib::{
    verify_authenticode, AppPaths, JsonStateFile, ProcessPathCache, SignatureStatus, TcpConnection,
};
use eframe::egui;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum UiPage {
    Connections,
    Traffic,
    Protection,
    Blocklist,
    StrictWhitelist,
    Logs,
    Dns,
    Ids,
    Settings,
}

impl UiPage {
    const ALL: [UiPage; 9] = [
        UiPage::Connections,
        UiPage::Traffic,
        UiPage::Protection,
        UiPage::Blocklist,
        UiPage::StrictWhitelist,
        UiPage::Logs,
        UiPage::Dns,
        UiPage::Ids,
        UiPage::Settings,
    ];

    fn title(self, lang: Lang) -> &'static str {
        lang.text(match self {
            UiPage::Connections => Text::NavConnections,
            UiPage::Traffic => Text::NavTraffic,
            UiPage::Protection => Text::NavProtection,
            UiPage::Blocklist => Text::NavBlocklist,
            UiPage::StrictWhitelist => Text::NavStrictWhitelist,
            UiPage::Logs => Text::NavLogs,
            UiPage::Dns => Text::NavDns,
            UiPage::Ids => Text::NavIds,
            UiPage::Settings => Text::NavSettings,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct UiSettings {
    language: String,
    dark: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            language: Lang::Zh.code().to_string(),
            dark: true,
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

struct OpMsg {
    success: bool,
    message: String,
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

        theme::install_fonts(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx, dark);

        let (status_tx, status_rx) = mpsc::channel();
        let (conn_tx, conn_rx) = mpsc::channel();
        let (rules_tx, rules_rx) = mpsc::channel();
        let (op_tx, op_rx) = mpsc::channel();
        let (audit_tx, audit_rx) = mpsc::channel();
        let (dns_tx, dns_rx) = mpsc::channel();
        let (config_tx, config_rx) = mpsc::channel();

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
        while let Ok(msg) = self.conn_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Connections);
            self.path_cache = msg.cache;
            self.signature_cache = msg.signatures;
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
            if self.page == UiPage::Connections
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
            if self.page == UiPage::Protection
                && self
                    .scheduler
                    .force_start(RefreshTask::ConfigIntegrity, now)
            {
                self.spawn_config_query();
            }
        }
    }

    fn maybe_start_refresh(&mut self, now_ms: u64) {
        if self.scheduler.try_start(RefreshTask::ServiceStatus, now_ms) {
            self.spawn_status_request();
        }
        if self.scheduler.try_start(RefreshTask::Rules, now_ms) {
            self.spawn_rules_request();
        }
        if self.page == UiPage::Connections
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
        if self.page == UiPage::Protection
            && self
                .scheduler
                .try_start(RefreshTask::ConfigIntegrity, now_ms)
        {
            self.spawn_config_query();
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
        if self.page == UiPage::Connections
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
        if self.page == UiPage::Protection
            && self
                .scheduler
                .force_start(RefreshTask::ConfigIntegrity, now_ms)
        {
            self.spawn_config_query();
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
            }
        }
        ui.add_space(16.0);
        ui.separator();
        ui.label(egui::RichText::new(format!("v{}", env!("CARGO_PKG_VERSION"))).small());
    }

    fn central_panel(&mut self, ui: &mut egui::Ui) {
        match self.page {
            UiPage::Connections => self.connections_page(ui),
            UiPage::Blocklist => self.blocklist_page(ui),
            UiPage::StrictWhitelist => self.whitelist_page(ui),
            UiPage::Logs => self.logs_page(ui),
            UiPage::Dns => self.dns_page(ui),
            UiPage::Protection => self.protection_page(ui),
            UiPage::Settings => self.settings_page(ui),
            other => self.placeholder_page(ui, other),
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

    fn protection_page(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let view = self.config_view.clone();
        let local_error = self.config_error.clone();

        ui.horizontal(|ui| {
            ui.heading(lang.text(Text::NavProtection));
            ui.separator();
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

        let custom = UiSettings {
            language: "en".to_string(),
            dark: false,
        };
        let json = serde_json::to_string(&custom).unwrap();
        let parsed: UiSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.language, "en");
        assert!(!parsed.dark);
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
        };
        store.save(&value).unwrap();
        let loaded = store.load().unwrap().expect("settings file");
        assert_eq!(loaded.value.language, value.language);
        assert_eq!(loaded.value.dark, value.dark);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pages_have_unique_non_empty_titles_in_both_languages() {
        assert_eq!(UiPage::ALL.len(), 9);
        for lang in Lang::ALL {
            let titles: Vec<&str> = UiPage::ALL.iter().map(|p| p.title(lang)).collect();
            assert!(titles.iter().all(|t| !t.is_empty()));
            let unique: HashSet<&str> = titles.iter().copied().collect();
            assert_eq!(unique.len(), titles.len(), "{lang:?} 页签标题应唯一");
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
}
