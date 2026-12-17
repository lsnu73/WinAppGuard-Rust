//! P7 IDS 服务：流/DNS 观察、规则评估、告警持久化与抑制/封禁。

use crate::module::{ServiceModule, ServiceShared};
use crate::network_block::NetworkBlockService;
use contracts::{
    IdsAlertDto, IdsCommandRequest, IdsSettingsDto, IdsStatusDto, IdsSuppressionDto, IdsView,
};
use corelib::{clock, AppPaths, FileLog, JsonStateFile};
use ids::{DnsObservation, FlowObservation, IdsAnalyzer, IdsFinding, ThreatFoxIocStore};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const STATE_SCHEMA: u32 = 1;
const STATE_RELATIVE: &str = "ids/state.json";
const MAX_ALERTS: usize = 1000;
const MAX_SUPPRESSIONS: usize = 500;
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(2);
const SLEEP_CHUNK: Duration = Duration::from_millis(100);

fn default_service_settings() -> IdsSettingsDto {
    // 低内存默认关闭 IDS 采集与规则。
    IdsSettingsDto {
        enabled: false,
        ..IdsSettingsDto::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdsState {
    #[serde(default = "default_service_settings")]
    settings: IdsSettingsDto,
    #[serde(default)]
    alerts: Vec<IdsAlertDto>,
    #[serde(default)]
    suppressions: Vec<IdsSuppressionDto>,
    #[serde(default)]
    seq: u64,
}

impl Default for IdsState {
    fn default() -> Self {
        Self {
            settings: default_service_settings(),
            alerts: Vec::new(),
            suppressions: Vec::new(),
            seq: 0,
        }
    }
}

/// IDS 服务。
pub struct IdsService {
    log: FileLog,
    state_file: JsonStateFile<IdsState>,
    state: Mutex<IdsState>,
    analyzer: Mutex<IdsAnalyzer>,
    ioc: Mutex<ThreatFoxIocStore>,
    threatfox_dir: std::path::PathBuf,
    ioc_path: std::path::PathBuf,
    ioc_error: Mutex<Option<String>>,
    ioc_last_attempt: Mutex<Option<i64>>,
    network_block: Arc<NetworkBlockService>,
    started: AtomicBool,
    stop: AtomicBool,
    maintenance: Mutex<Option<JoinHandle<()>>>,
    last_persisted: Mutex<Option<IdsState>>,
    self_ref: OnceLock<Weak<IdsService>>,
    shared: OnceLock<Weak<ServiceShared>>,
}

impl IdsService {
    pub fn new(paths: &AppPaths, log: FileLog, network_block: Arc<NetworkBlockService>) -> Self {
        let state_file =
            JsonStateFile::new(paths.service_data_dir().join(STATE_RELATIVE), STATE_SCHEMA);
        let mut loaded_from_file = false;
        let mut state = match state_file.load() {
            Ok(Some(outcome)) => {
                loaded_from_file = true;
                outcome.value
            }
            Ok(None) => IdsState::default(),
            Err(err) => {
                log.warn(
                    "WAG-IDS-901",
                    format!("读取 IDS 状态失败，使用默认值: {err}"),
                );
                IdsState::default()
            }
        };
        state.settings = normalize_settings(&state.settings);
        if state.alerts.len() > MAX_ALERTS {
            let excess = state.alerts.len() - MAX_ALERTS;
            state.alerts.drain(..excess);
        }
        let now = clock::now_unix_ms();
        state
            .suppressions
            .retain(|sup| sup.until_unix_ms.map(|t| t > now).unwrap_or(true));
        let mut analyzer = IdsAnalyzer::new();
        analyzer.configure(&state.settings);
        let last_persisted = if loaded_from_file {
            Some(state.clone())
        } else {
            None
        };
        let threatfox_dir = paths.service_data_dir().join("threatfox");
        let ioc_path = threatfox_dir.join("full.csv");
        Self {
            log,
            state_file,
            state: Mutex::new(state),
            analyzer: Mutex::new(analyzer),
            ioc: Mutex::new(ThreatFoxIocStore::new()),
            threatfox_dir,
            ioc_path,
            ioc_error: Mutex::new(None),
            ioc_last_attempt: Mutex::new(None),
            network_block,
            started: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            maintenance: Mutex::new(None),
            last_persisted: Mutex::new(last_persisted),
            self_ref: OnceLock::new(),
            shared: OnceLock::new(),
        }
    }

    pub fn bind_self(&self, this: &Arc<Self>) {
        let _ = self.self_ref.set(Arc::downgrade(this));
    }

    pub fn bind_shared(&self, shared: &Arc<ServiceShared>) {
        let _ = self.shared.set(Arc::downgrade(shared));
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, IdsState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn persist(&self) {
        let state = self.lock_state().clone();
        {
            let last = self
                .last_persisted
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if last.as_ref() == Some(&state) {
                return;
            }
        }
        match self.state_file.save(&state) {
            Ok(()) => {
                *self
                    .last_persisted
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(state);
            }
            Err(err) => self
                .log
                .warn("WAG-IDS-902", format!("保存 IDS 状态失败: {err}")),
        }
    }

    fn set_ioc_error(&self, message: Option<String>) {
        *self.ioc_error.lock().unwrap_or_else(|e| e.into_inner()) = message;
    }

    fn record_ioc_attempt(&self) {
        *self
            .ioc_last_attempt
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(clock::now_unix_ms());
    }

    fn load_ioc(&self, min_confidence: i32) {
        self.record_ioc_attempt();
        if !self.ioc_path.is_file() {
            let message = format!("未找到 ThreatFox IOC 文件: {}", self.ioc_path.display());
            self.set_ioc_error(Some(message));
            return;
        }
        let mut store = self.ioc.lock().unwrap_or_else(|e| e.into_inner());
        match store.load_csv(&self.ioc_path, min_confidence) {
            Ok(count) => {
                self.set_ioc_error(None);
                self.log
                    .info("WAG-IDS-010", format!("已加载 ThreatFox IOC {count} 条"));
            }
            Err(err) => {
                // 加载失败保留旧库。
                let message = format!("加载 ThreatFox IOC 失败（保留旧库）: {err}");
                self.set_ioc_error(Some(message.clone()));
                self.log.warn("WAG-IDS-011", message);
            }
        }
    }

    /// 按已加载的 CSV 文本和新的置信度阈值重新过滤；失败保留旧库与旧阈值。
    fn reload_ioc(&self, min_confidence: i32) {
        self.record_ioc_attempt();
        let mut store = self.ioc.lock().unwrap_or_else(|e| e.into_inner());
        match store.reload(min_confidence) {
            Ok(count) => {
                self.set_ioc_error(None);
                self.log.info(
                    "WAG-IDS-010",
                    format!("已按置信度 {min_confidence} 重新过滤 ThreatFox IOC {count} 条"),
                );
            }
            Err(err) => {
                let message = format!("重新过滤 ThreatFox IOC 失败（保留旧库）: {err}");
                self.set_ioc_error(Some(message.clone()));
                self.log.warn("WAG-IDS-011", message);
            }
        }
    }

    pub fn start(&self) -> Result<String, String> {
        if self.started.swap(true, Ordering::SeqCst) {
            return Ok("IDS 服务已在运行".to_string());
        }
        self.stop.store(false, Ordering::SeqCst);
        let (enabled, min_conf) = {
            let state = self.lock_state();
            (state.settings.enabled, state.settings.ioc_min_confidence)
        };
        if enabled {
            self.load_ioc(min_conf);
        }
        let weak = self.self_ref.get().cloned().unwrap_or_else(Weak::new);
        let log = self.log.clone();
        let handle = thread::Builder::new()
            .name("wag-ids-maint".to_string())
            .spawn(move || {
                while !self_stop_flag(&weak) {
                    let deadline = std::time::Instant::now() + MAINTENANCE_INTERVAL;
                    let mut stopped = false;
                    loop {
                        if self_stop_flag(&weak) {
                            stopped = true;
                            break;
                        }
                        let now = std::time::Instant::now();
                        if now >= deadline {
                            break;
                        }
                        thread::sleep((deadline - now).min(SLEEP_CHUNK));
                    }
                    if stopped {
                        break;
                    }
                    let Some(service) = weak.upgrade() else {
                        break;
                    };
                    service.tick(clock::now_unix_ms());
                }
                log.info("WAG-IDS-012", "IDS 维护线程已退出");
            })
            .map_err(|err| {
                self.started.store(false, Ordering::SeqCst);
                format!("创建 IDS 维护线程失败: {err}")
            })?;
        *self.maintenance.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok(if enabled {
            "IDS 采集已启动".to_string()
        } else {
            "IDS 已加载（默认未启用）".to_string()
        })
    }

    pub fn stop(&self) {
        if !self.started.swap(false, Ordering::SeqCst) {
            return;
        }
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self
            .maintenance
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
        self.persist();
    }

    /// 仅当 IDS 启用时把一次流观察送入分析器。
    pub fn observe_flow(&self, observation: FlowObservation) {
        if !self.lock_state().settings.enabled {
            return;
        }
        let mut analyzer = self.analyzer.lock().unwrap_or_else(|e| e.into_inner());
        analyzer.observe_flow(&observation);
    }

    /// 仅当 IDS 启用时把一次 DNS 观察送入分析器。
    pub fn observe_dns(&self, observation: DnsObservation) {
        if !self.lock_state().settings.enabled {
            return;
        }
        let mut analyzer = self.analyzer.lock().unwrap_or_else(|e| e.into_inner());
        analyzer.observe_dns(&observation);
    }

    fn tick(&self, now_ms: i64) {
        let (enabled, suppressions, retention_days) = {
            let mut state = self.lock_state();
            let before = state.suppressions.len();
            state
                .suppressions
                .retain(|sup| sup.until_unix_ms.map(|t| t > now_ms).unwrap_or(true));
            let suppressions_pruned = state.suppressions.len() != before;
            let enabled = state.settings.enabled;
            let retention = state.settings.retention_days;
            let suppressions = state.suppressions.clone();
            if suppressions_pruned {
                drop(state);
                self.persist();
            }
            (enabled, suppressions, retention)
        };
        if !enabled {
            return;
        }
        let findings = {
            let mut analyzer = self.analyzer.lock().unwrap_or_else(|e| e.into_inner());
            let ioc = self.ioc.lock().unwrap_or_else(|e| e.into_inner());
            analyzer.evaluate(now_ms, &suppressions, Some(&ioc))
        };
        let changed = !findings.is_empty();
        let mut new_alerts: Vec<IdsAlertDto> = Vec::new();
        {
            let mut state = self.lock_state();
            for finding in findings {
                let alert = alert_from_finding(&mut state, finding, now_ms);
                new_alerts.push(alert.clone());
                state.alerts.push(alert);
            }
            trim_alerts(&mut state.alerts, now_ms, retention_days);
        }
        if changed {
            self.persist();
            if let Some(shared) = self.shared.get().and_then(Weak::upgrade) {
                for alert in new_alerts {
                    shared.incidents.publish(incidents::TelemetryEvent::Alert {
                        observed_unix_ms: alert.time_unix_ms,
                        source_time_unix_ms: None,
                        source: "ids".to_string(),
                        identity: incidents::ProcessIdentity {
                            pid: alert.pid,
                            start_unix_ms: 0,
                        },
                        process_name: alert.process_name.clone(),
                        process_path: alert.process_path.clone(),
                        signature_id: alert.rule_id.clone(),
                        category: Some(alert.endpoint_kind.clone()),
                        severity: alert.severity.clone(),
                        score: severity_score(&alert.severity),
                        remote: alert.remote_address.clone(),
                        remote_port: if alert.remote_port > 0 {
                            Some(alert.remote_port)
                        } else {
                            None
                        },
                        domain: if alert.endpoint_kind == "domain" {
                            Some(alert.target.clone())
                        } else {
                            None
                        },
                    });
                }
            }
        }
    }

    pub fn module_status(&self) -> (bool, bool) {
        let enabled = self.lock_state().settings.enabled;
        (enabled, self.started.load(Ordering::SeqCst))
    }

    pub fn query(&self) -> IdsView {
        let now = clock::now_unix_ms();
        let state = self.lock_state();
        let (flow_count, events_seen, events_lost) = {
            let analyzer = self.analyzer.lock().unwrap_or_else(|e| e.into_inner());
            (
                analyzer.flow_count(),
                analyzer.events_seen(),
                analyzer.events_lost(),
            )
        };
        let (ioc_count, ioc_source, ioc_min_confidence, ioc_bad_lines) = {
            let store = self.ioc.lock().unwrap_or_else(|e| e.into_inner());
            let min_conf = if store.is_empty() {
                state.settings.ioc_min_confidence
            } else {
                store.min_confidence()
            };
            (
                store.len(),
                store.source_unix_ms(),
                min_conf,
                store.bad_lines(),
            )
        };
        let ioc_last_attempt = *self
            .ioc_last_attempt
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let manifest = read_dataset_manifest(&self.threatfox_dir.join("datasets.json"));
        let suppressions: Vec<IdsSuppressionDto> = state
            .suppressions
            .iter()
            .filter(|sup| sup.until_unix_ms.map(|t| t > now).unwrap_or(true))
            .cloned()
            .collect();
        let alerts_new = state
            .alerts
            .iter()
            .filter(|alert| alert.status == "new")
            .count();
        let last_alert = state.alerts.iter().map(|a| a.time_unix_ms).max();
        let ioc_matches = state
            .alerts
            .iter()
            .filter(|alert| alert.rule_id == "ioc")
            .count() as u64;
        let settings = state.settings.clone();
        let ioc_error = self
            .ioc_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        IdsView {
            status: IdsStatusDto {
                enabled: settings.enabled,
                collecting: settings.enabled && self.started.load(Ordering::SeqCst),
                sensitivity: settings.sensitivity.clone(),
                flow_count,
                events_seen,
                events_lost,
                alerts_new,
                alerts_total: state.alerts.len(),
                last_alert_unix_ms: last_alert,
                suppression_count: suppressions.len(),
                ioc_enabled: settings.ioc_rule,
                ioc_loaded: ioc_count > 0,
                ioc_count,
                ioc_min_confidence,
                ioc_source_unix_ms: ioc_source,
                ioc_matches,
                ioc_last_error: ioc_error,
                ioc_bad_lines,
                ioc_last_attempt_unix_ms: ioc_last_attempt,
                ioc_dataset_generated_unix_ms: manifest.generated_unix_ms,
                ioc_dataset_ip_count: manifest.ip_count,
                ioc_dataset_domain_count: manifest.domain_count,
                ioc_dataset_min_confidence: manifest.min_confidence,
            },
            settings,
            alerts: state.alerts.clone(),
            suppressions,
        }
    }

    pub fn configure(&self, settings: &IdsSettingsDto) -> IdsView {
        let normalized = normalize_settings(settings);
        let previous_min_confidence = self.lock_state().settings.ioc_min_confidence;
        {
            let mut state = self.lock_state();
            state.settings = normalized.clone();
            let now = clock::now_unix_ms();
            state
                .suppressions
                .retain(|sup| sup.until_unix_ms.map(|t| t > now).unwrap_or(true));
            trim_alerts(&mut state.alerts, now, normalized.retention_days);
        }
        {
            let mut analyzer = self.analyzer.lock().unwrap_or_else(|e| e.into_inner());
            analyzer.configure(&normalized);
        }
        self.persist();
        if normalized.enabled && normalized.ioc_rule {
            let min_changed = normalized.ioc_min_confidence != previous_min_confidence;
            let has_library = !self
                .ioc
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty();
            if min_changed && has_library {
                self.reload_ioc(normalized.ioc_min_confidence);
            } else {
                self.load_ioc(normalized.ioc_min_confidence);
            }
        }
        self.query()
    }

    pub fn ack(&self, alert_id: Option<&str>) -> Result<IdsView, String> {
        {
            let mut state = self.lock_state();
            match alert_id.map(str::trim).filter(|value| !value.is_empty()) {
                Some(id) => {
                    let alert = state
                        .alerts
                        .iter_mut()
                        .find(|alert| alert.id == id)
                        .ok_or_else(|| format!("未找到告警: {id}"))?;
                    alert.status = "ack".to_string();
                }
                None => {
                    for alert in &mut state.alerts {
                        if alert.status == "new" {
                            alert.status = "ack".to_string();
                        }
                    }
                }
            }
        }
        self.persist();
        Ok(self.query())
    }

    pub fn suppress(&self, request: &IdsCommandRequest) -> Result<IdsView, String> {
        let now = clock::now_unix_ms();
        let mut changed = false;
        {
            let mut state = self.lock_state();
            let remove_ids: Vec<String> = request
                .ids_remove_suppression_ids
                .clone()
                .unwrap_or_default()
                .into_iter()
                .map(|id| id.trim().to_string())
                .filter(|id| !id.is_empty())
                .collect();
            let explicit_id = request
                .ids_suppression
                .as_ref()
                .map(|sup| sup.id.trim().to_string())
                .filter(|id| !id.is_empty());
            let removing = request.ids_remove_suppression
                || !remove_ids.is_empty()
                || (request.ids_suppression.is_none() && explicit_id.is_some());
            if removing {
                if !remove_ids.is_empty() {
                    let before = state.suppressions.len();
                    state
                        .suppressions
                        .retain(|sup| !remove_ids.contains(&sup.id));
                    changed = state.suppressions.len() != before;
                } else if let Some(id) = explicit_id {
                    let before = state.suppressions.len();
                    state.suppressions.retain(|sup| sup.id != id);
                    changed = state.suppressions.len() != before;
                } else if request.ids_remove_suppression {
                    // 未指定 id 时清空全部抑制。
                    changed = !state.suppressions.is_empty();
                    state.suppressions.clear();
                }
            } else if let Some(sup) = request.ids_suppression.as_ref() {
                state.seq = state.seq.wrapping_add(1);
                let id = if sup.id.trim().is_empty() {
                    format!("sup-{}", state.seq)
                } else {
                    sup.id.trim().to_string()
                };
                let until = sup.until_unix_ms.or_else(|| {
                    request
                        .ids_suppress_hours
                        .filter(|hours| *hours > 0)
                        .map(|hours| now.saturating_add(i64::from(hours) * 3_600_000))
                });
                let clean = |value: &Option<String>| {
                    value
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(str::to_string)
                };
                let dto = IdsSuppressionDto {
                    id: id.clone(),
                    rule_id: if sup.rule_id.trim().is_empty() {
                        "*".to_string()
                    } else {
                        sup.rule_id.trim().to_string()
                    },
                    process_path: clean(&sup.process_path),
                    process_name: clean(&sup.process_name),
                    target: clean(&sup.target),
                    until_unix_ms: until,
                };
                if let Some(existing) = state.suppressions.iter_mut().find(|item| item.id == id) {
                    *existing = dto;
                } else {
                    state.suppressions.push(dto);
                }
                if state.suppressions.len() > MAX_SUPPRESSIONS {
                    let excess = state.suppressions.len() - MAX_SUPPRESSIONS;
                    state.suppressions.drain(..excess);
                }
                changed = true;
            } else if let Some(alert_id) = request
                .ids_alert_id
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                let alert = state
                    .alerts
                    .iter()
                    .find(|alert| alert.id == alert_id)
                    .cloned()
                    .ok_or_else(|| format!("未找到告警: {alert_id}"))?;
                state.seq = state.seq.wrapping_add(1);
                let new_id = format!("sup-{}", state.seq);
                let until = request
                    .ids_suppress_hours
                    .filter(|hours| *hours > 0)
                    .map(|hours| now.saturating_add(i64::from(hours) * 3_600_000));
                state.suppressions.push(IdsSuppressionDto {
                    id: new_id,
                    rule_id: if alert.rule_id.trim().is_empty() {
                        "*".to_string()
                    } else {
                        alert.rule_id.clone()
                    },
                    process_path: alert.process_path.clone(),
                    process_name: if alert.process_name.trim().is_empty() {
                        None
                    } else {
                        Some(alert.process_name.clone())
                    },
                    target: if alert.target.trim().is_empty() {
                        alert.remote_address.clone()
                    } else {
                        Some(alert.target.clone())
                    },
                    until_unix_ms: until,
                });
                if state.suppressions.len() > MAX_SUPPRESSIONS {
                    let excess = state.suppressions.len() - MAX_SUPPRESSIONS;
                    state.suppressions.drain(..excess);
                }
                changed = true;
            } else {
                return Err("缺少要添加或移除的抑制项。".to_string());
            }
            state
                .suppressions
                .retain(|sup| sup.until_unix_ms.map(|t| t > now).unwrap_or(true));
        }
        if changed {
            self.persist();
        }
        Ok(self.query())
    }

    pub fn clear(&self) -> IdsView {
        {
            let mut state = self.lock_state();
            state.alerts.clear();
        }
        {
            let mut analyzer = self.analyzer.lock().unwrap_or_else(|e| e.into_inner());
            analyzer.reset_alerts();
        }
        self.persist();
        self.query()
    }

    pub fn block_alert(&self, alert_id: &str, minutes: u32) -> Result<IdsView, String> {
        let alert = {
            let state = self.lock_state();
            state
                .alerts
                .iter()
                .find(|alert| alert.id == alert_id)
                .cloned()
                .ok_or_else(|| format!("未找到告警: {alert_id}"))?
        };
        let remote = alert
            .remote_address
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("告警 {alert_id} 没有可封禁的远端地址。"))?;
        let (kind, target) = if alert.remote_port > 0 {
            let host = if remote.contains(':') && !remote.starts_with('[') {
                format!("[{remote}]")
            } else {
                remote.to_string()
            };
            (
                "ip-port".to_string(),
                format!("{host}:{}", alert.remote_port),
            )
        } else {
            ("ip".to_string(), remote.to_string())
        };
        let now = clock::now_unix_ms();
        self.network_block
            .add(&kind, &target, Some(alert_id.to_string()), minutes, now)
            .map_err(|err| format!("封禁失败: {err}"))?;
        {
            let mut state = self.lock_state();
            if let Some(item) = state.alerts.iter_mut().find(|item| item.id == alert_id) {
                item.status = "blocked".to_string();
            }
        }
        self.persist();
        Ok(self.query())
    }
}

impl Drop for IdsService {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn self_stop_flag(weak: &Weak<IdsService>) -> bool {
    match weak.upgrade() {
        Some(service) => service.stop.load(Ordering::SeqCst),
        None => true,
    }
}

fn normalize_settings(settings: &IdsSettingsDto) -> IdsSettingsDto {
    let sensitivity = match settings.sensitivity.trim().to_ascii_lowercase().as_str() {
        "conservative" => "conservative",
        _ => "standard",
    };
    let retention_days = match settings.retention_days {
        1 | 3 | 7 | 30 => settings.retention_days,
        _ => 30,
    };
    let ioc_min_confidence = if settings.ioc_min_confidence <= 0 {
        75
    } else {
        settings.ioc_min_confidence.clamp(1, 100)
    };
    IdsSettingsDto {
        enabled: settings.enabled,
        sensitivity: sensitivity.to_string(),
        retention_days,
        beaconing_rule: settings.beaconing_rule,
        scan_rule: settings.scan_rule,
        lateral_rule: settings.lateral_rule,
        dns_rule: settings.dns_rule,
        ioc_rule: settings.ioc_rule,
        ioc_min_confidence,
    }
}

#[derive(Debug, Clone, Default)]
struct DatasetManifest {
    generated_unix_ms: Option<i64>,
    ip_count: usize,
    domain_count: usize,
    min_confidence: i32,
}

fn read_dataset_manifest(path: &std::path::Path) -> DatasetManifest {
    let Ok(text) = std::fs::read_to_string(path) else {
        return DatasetManifest::default();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return DatasetManifest::default();
    };
    let read_i64 = |name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0)
    };
    let ip_count = usize::try_from(read_i64("ips")).unwrap_or(0);
    let domain_count = usize::try_from(read_i64("domains")).unwrap_or(0);
    let min_confidence = i32::try_from(read_i64("minConfidence")).unwrap_or(0);
    let generated_unix_ms = value
        .get("generatedUtc")
        .and_then(serde_json::Value::as_str)
        .and_then(parse_dataset_time_ms);
    DatasetManifest {
        generated_unix_ms,
        ip_count,
        domain_count,
        min_confidence,
    }
}

fn parse_dataset_time_ms(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp_millis());
    }
    const FORMATS: &[&str] = &[
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
    ];
    for fmt in FORMATS {
        if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(ndt.and_utc().timestamp_millis());
        }
    }
    None
}

fn alert_from_finding(state: &mut IdsState, finding: IdsFinding, now_ms: i64) -> IdsAlertDto {
    state.seq = state.seq.wrapping_add(1);
    IdsAlertDto {
        id: format!("ids-{}", state.seq),
        time_unix_ms: now_ms,
        severity: finding.severity,
        rule_id: finding.rule_id,
        rule_name: finding.rule_name,
        pid: finding.pid,
        process_name: finding.process_name,
        process_path: finding.process_path,
        target: finding.target,
        evidence: finding.evidence,
        status: "new".to_string(),
        remote_address: finding.remote_address,
        remote_port: finding.remote_port,
        local_address: finding.local_address,
        local_port: finding.local_port,
        protocol: finding.protocol,
        endpoint_kind: finding.endpoint_kind,
    }
}

fn trim_alerts(alerts: &mut Vec<IdsAlertDto>, now_ms: i64, retention_days: u32) {
    let retention_days = if retention_days == 0 {
        30
    } else {
        retention_days
    };
    let cutoff = now_ms.saturating_sub(i64::from(retention_days).saturating_mul(86_400_000));
    alerts.retain(|alert| alert.time_unix_ms >= cutoff);
    if alerts.len() > MAX_ALERTS {
        let excess = alerts.len() - MAX_ALERTS;
        alerts.drain(..excess);
    }
}

fn severity_score(severity: &str) -> i32 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" => 100,
        "high" => 80,
        "medium" => 60,
        _ => 40,
    }
}

/// IDS 模块（order 100，不可重启）。
pub struct IdsModule {
    service: Mutex<Option<Arc<IdsService>>>,
}

impl IdsModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for IdsModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for IdsModule {
    fn name(&self) -> &'static str {
        "ids"
    }

    fn order(&self) -> u32 {
        100
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.ids.clone());
        shared.ids.bind_self(&shared.ids);
        shared.ids.start()
    }

    fn stop(&self) {
        let service = self
            .service
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(service) = service {
            service.stop();
        }
    }

    fn runtime_status(
        &self,
        shared: &Arc<ServiceShared>,
    ) -> Option<(contracts::ModuleState, String)> {
        let (enabled, started) = shared.ids.module_status();
        if !enabled {
            return Some((
                contracts::ModuleState::Disabled,
                "IDS 功能已关闭".to_string(),
            ));
        }
        if !started {
            return Some((
                contracts::ModuleState::Stopped,
                "IDS 服务未运行".to_string(),
            ));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    fn setup(
        tag: &str,
    ) -> (
        std::path::PathBuf,
        AppPaths,
        FileLog,
        Arc<NetworkBlockService>,
    ) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-ids-svc-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let block = Arc::new(NetworkBlockService::new(log.clone()));
        (base, paths, log, block)
    }

    #[test]
    fn default_disabled_and_configure_persists_and_reloads() {
        let (base, paths, log, block) = setup("config");
        let service = IdsService::new(&paths, log.clone(), block.clone());
        let view = service.query();
        assert!(!view.status.enabled);
        assert!(!view.settings.enabled);
        assert!(!view.status.collecting);

        let configured = IdsService::new(&paths, log.clone(), block);
        let view2 = configured.query();
        assert!(!view2.settings.enabled);

        let settings = IdsSettingsDto {
            enabled: true,
            sensitivity: "weird".to_string(),
            retention_days: 99,
            ioc_min_confidence: 500,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(view.settings.enabled);
        assert_eq!(view.settings.sensitivity, "standard");
        assert_eq!(view.settings.retention_days, 30);
        assert_eq!(view.settings.ioc_min_confidence, 100);
        assert!(view.status.enabled);

        let reloaded =
            IdsService::new(&paths, log.clone(), Arc::new(NetworkBlockService::new(log)));
        let v = reloaded.query();
        assert!(v.settings.enabled);
        assert_eq!(v.settings.sensitivity, "standard");

        let conservative = IdsSettingsDto {
            sensitivity: "conservative".to_string(),
            retention_days: 7,
            ioc_min_confidence: 50,
            ..IdsSettingsDto::default()
        };
        let v = service.configure(&conservative);
        assert_eq!(v.settings.sensitivity, "conservative");
        assert_eq!(v.settings.retention_days, 7);
        assert_eq!(v.settings.ioc_min_confidence, 50);

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn ack_ack_all_suppress_remove_expiry_and_clear() {
        let (base, paths, log, block) = setup("ack");
        let service = IdsService::new(&paths, log, block);
        let settings = IdsSettingsDto {
            enabled: false,
            ..IdsSettingsDto::default()
        };
        service.configure(&settings);

        // 直接注入告警以测试管理操作
        {
            let mut state = service.lock_state();
            for i in 1..=3 {
                state.alerts.push(IdsAlertDto {
                    id: format!("ids-{i}"),
                    time_unix_ms: 1000 + i,
                    rule_id: "beacon".to_string(),
                    rule_name: "beacon".to_string(),
                    target: "203.0.113.9".to_string(),
                    remote_address: Some("203.0.113.10".to_string()),
                    remote_port: 443,
                    status: "new".to_string(),
                    ..IdsAlertDto::default()
                });
            }
        }
        let view = service.ack(Some("ids-1")).unwrap();
        assert_eq!(
            view.alerts.iter().find(|a| a.id == "ids-1").unwrap().status,
            "ack"
        );
        assert!(service.ack(Some("nope")).unwrap_err().contains("未找到"));
        let view = service.ack(None).unwrap();
        assert_eq!(view.status.alerts_new, 0);
        assert!(view.alerts.iter().all(|a| a.status == "ack"));

        // 从告警构造抑制（限时）
        let req = IdsCommandRequest {
            ids_alert_id: Some("ids-2".to_string()),
            ids_suppress_hours: Some(2),
            ..IdsCommandRequest::default()
        };
        let view = service.suppress(&req).unwrap();
        assert_eq!(view.suppressions.len(), 1);
        let sup = &view.suppressions[0];
        assert!(sup.id.starts_with("sup-"));
        assert_eq!(sup.rule_id, "beacon");
        assert!(sup.until_unix_ms.is_some());
        assert_eq!(view.status.suppression_count, 1);

        // 手动添加永久抑制
        let req = IdsCommandRequest {
            ids_suppression: Some(IdsSuppressionDto {
                id: String::new(),
                rule_id: String::new(),
                process_path: Some("C:\\Apps\\X.exe".to_string()),
                process_name: None,
                target: Some("203.0.113.5".to_string()),
                until_unix_ms: None,
            }),
            ..IdsCommandRequest::default()
        };
        let view = service.suppress(&req).unwrap();
        assert_eq!(view.suppressions.len(), 2);
        assert!(view.suppressions.iter().any(|s| s.rule_id == "*"));
        let manual_id = view
            .suppressions
            .iter()
            .find(|s| s.process_path.is_some())
            .unwrap()
            .id
            .clone();

        // 按 idsRemoveSuppressionIds 删除
        let req = IdsCommandRequest {
            ids_remove_suppression_ids: Some(vec![manual_id]),
            ..IdsCommandRequest::default()
        };
        let view = service.suppress(&req).unwrap();
        assert_eq!(view.suppressions.len(), 1);

        // 空操作报错
        assert!(service
            .suppress(&IdsCommandRequest::default())
            .unwrap_err()
            .contains("缺少"));

        // 清空告警保留抑制
        let view = service.clear();
        assert!(view.alerts.is_empty());
        assert_eq!(view.suppressions.len(), 1);

        // 过期抑制在查询时过滤
        {
            let mut state = service.lock_state();
            state.suppressions.push(IdsSuppressionDto {
                id: "expired".to_string(),
                rule_id: "*".to_string(),
                until_unix_ms: Some(1),
                ..IdsSuppressionDto::default()
            });
        }
        let view = service.query();
        assert!(!view.suppressions.iter().any(|s| s.id == "expired"));

        // 移除全部
        let req = IdsCommandRequest {
            ids_remove_suppression: true,
            ..IdsCommandRequest::default()
        };
        let view = service.suppress(&req).unwrap();
        assert!(view.suppressions.is_empty());

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn injected_flow_and_dns_hits_produce_alerts_through_tick() {
        let (base, paths, log, block) = setup("hit");
        // 准备最小 IOC 文件命中 203.0.113.77
        let ioc_dir = paths.service_data_dir().join("threatfox");
        std::fs::create_dir_all(&ioc_dir).unwrap();
        std::fs::write(
            ioc_dir.join("full.csv"),
            "# ThreatFox\nfirst_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,malware,confidence_level\n2026-11-28 13:05:07 UTC,1,203.0.113.77,ip:port,botnet,cc,90\n",
        )
        .unwrap();
        let service = IdsService::new(&paths, log, block);
        let settings = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 75,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(view.status.ioc_loaded, "IOC 应加载: {:?}", view.status);
        assert!(view.status.ioc_count >= 1);

        service.observe_flow(FlowObservation {
            pid: 4321,
            process_name: "evil.exe".to_string(),
            process_path: Some(r"C:\Apps\evil.exe".to_string()),
            remote_ip: "203.0.113.77".to_string(),
            remote_port: 443,
            local_ip: "192.0.2.10".to_string(),
            local_port: 50000,
            protocol: "TCP".to_string(),
            outbound: true,
            bytes: 100,
            tcp_connect: true,
            timestamp_ms: clock::now_unix_ms(),
        });
        service.tick(clock::now_unix_ms());
        let view = service.query();
        assert!(
            view.alerts.iter().any(|a| a.rule_id == "ioc"),
            "{:?}",
            view.alerts
        );
        assert!(view.status.alerts_new >= 1);
        assert!(view.status.ioc_matches >= 1);
        let alert = view
            .alerts
            .iter()
            .find(|a| a.rule_id == "ioc")
            .unwrap()
            .clone();
        assert_eq!(alert.endpoint_kind, "ip");
        assert!(alert.remote_address.as_deref() == Some("203.0.113.77"));

        // 通过告警封禁（非管理员下 WFP 失败不影响记录）
        let blocked = service.block_alert(&alert.id, 10).unwrap();
        assert_eq!(
            blocked
                .alerts
                .iter()
                .find(|a| a.id == alert.id)
                .unwrap()
                .status,
            "blocked"
        );
        assert_eq!(blocked.status.alerts_new, 0);
        assert!(service
            .block_alert("nope", 5)
            .unwrap_err()
            .contains("未找到"));

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn ioc_missing_does_not_crash_and_retention_trims() {
        let (base, paths, log, block) = setup("missing");
        let service = IdsService::new(&paths, log, block);
        let settings = IdsSettingsDto {
            enabled: true,
            retention_days: 1,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(!view.status.ioc_loaded);
        assert!(view.status.ioc_last_error.is_some());

        // 注入过期告警与当前告警
        let now = clock::now_unix_ms();
        {
            let mut state = service.lock_state();
            state.alerts.push(IdsAlertDto {
                id: "old".to_string(),
                time_unix_ms: now - 3 * 86_400_000,
                ..IdsAlertDto::default()
            });
            state.alerts.push(IdsAlertDto {
                id: "fresh".to_string(),
                time_unix_ms: now,
                ..IdsAlertDto::default()
            });
        }
        service.tick(now);
        let view = service.query();
        assert_eq!(view.alerts.len(), 1);
        assert_eq!(view.alerts[0].id, "fresh");

        // 1050 条上限裁剪
        {
            let mut state = service.lock_state();
            for i in 0..1050 {
                state.alerts.push(IdsAlertDto {
                    id: format!("bulk-{i}"),
                    time_unix_ms: now,
                    ..IdsAlertDto::default()
                });
            }
        }
        service.tick(now);
        assert_eq!(service.query().alerts.len(), MAX_ALERTS);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn module_start_stop_and_reload_persists_alerts() {
        let (base, paths, log, _block) = setup("module");
        let shared = ServiceShared::new(paths.clone(), log.clone());
        let module = IdsModule::new();
        assert_eq!(module.name(), "ids");
        assert_eq!(module.order(), 100);
        let detail = module.start(&shared).expect("ids module start");
        assert!(!detail.is_empty());
        {
            let mut state = shared.ids.lock_state();
            state.alerts.push(IdsAlertDto {
                id: "ids-persist".to_string(),
                time_unix_ms: clock::now_unix_ms(),
                ..IdsAlertDto::default()
            });
        }
        shared.ids.persist();
        module.stop();
        module.stop();
        let reloaded = IdsService::new(
            &paths,
            log,
            Arc::new(NetworkBlockService::new(FileLog::new(
                "test",
                paths.service_logs_dir(),
                1,
            ))),
        );
        assert!(reloaded
            .query()
            .alerts
            .iter()
            .any(|a| a.id == "ids-persist"));
        let _ = std::fs::remove_dir_all(base);
    }

    const CSV_HEADER: &str =
        "first_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,malware,confidence_level";

    fn ioc_csv(lines: &[&str]) -> String {
        let mut all = vec![CSV_HEADER];
        all.extend_from_slice(lines);
        all.join("\n")
    }

    #[test]
    fn ioc_status_reports_ops_fields_and_keeps_old_library_on_failure() {
        let (base, paths, log, block) = setup("iocops");
        let tf = paths.service_data_dir().join("threatfox");
        std::fs::create_dir_all(&tf).unwrap();
        let csv_path = tf.join("full.csv");
        std::fs::write(
            &csv_path,
            ioc_csv(&[
                "# Last updated: 2026-11-28 13:05:07 UTC",
                "2026-11-28 13:05:07 UTC,1,203.0.113.77,ip:port,botnet,cc,90",
                "broken,row",
            ]),
        )
        .unwrap();
        std::fs::write(
            tf.join("datasets.json"),
            r#"{"source":"threatfox/full.csv","minConfidence":75,"ips":12,"domains":34,"generatedUtc":"2026-11-28T13:05:07Z"}"#,
        )
        .unwrap();

        let service = IdsService::new(&paths, log, block);
        let settings = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 75,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(view.status.ioc_loaded, "{:?}", view.status);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_bad_lines, 1);
        assert_eq!(view.status.ioc_source_unix_ms, Some(1_795_871_107_000));
        assert!(view.status.ioc_last_attempt_unix_ms.is_some());
        assert!(view.status.ioc_last_error.is_none());
        assert_eq!(
            view.status.ioc_dataset_generated_unix_ms,
            Some(1_795_871_107_000)
        );
        assert_eq!(view.status.ioc_dataset_ip_count, 12);
        assert_eq!(view.status.ioc_dataset_domain_count, 34);
        assert_eq!(view.status.ioc_dataset_min_confidence, 75);
        let first_attempt = view.status.ioc_last_attempt_unix_ms;

        // 改阈值走 reload（基于已加载文本重新过滤），无错误且保留坏行计数。
        let relaxed = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 50,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&relaxed);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_min_confidence, 50);
        assert_eq!(view.status.ioc_bad_lines, 1);
        assert!(view.status.ioc_last_error.is_none());
        assert!(view.status.ioc_last_attempt_unix_ms >= first_attempt);

        // 磁盘 CSV 变化后再次加载：新库生效，旧匹配消失，坏行数更新。
        std::fs::write(
            &csv_path,
            ioc_csv(&[
                "# Last updated: 2026-11-29 00:00:00 UTC",
                "2026-11-29 00:00:00 UTC,2,evil.example.com,domain,botnet,rat,80",
                "2026-11-29 00:00:00 UTC,3,not-an-ip,ip:port,botnet,rat,90",
                "too,few",
            ]),
        )
        .unwrap();
        let view = service.configure(&relaxed);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_bad_lines, 2);
        assert_eq!(
            view.status.ioc_source_unix_ms,
            Some(1_795_910_400_000),
            "source 应更新为新文件头"
        );
        assert!(view.status.ioc_last_error.is_none());
        {
            let store = service.ioc.lock().unwrap();
            assert!(store.match_ip("203.0.113.77").is_none());
            assert!(store.match_domain("evil.example.com").is_some());
        }

        // 文件损坏：加载失败保留旧库、旧坏行与旧 source，并记录错误。
        std::fs::write(&csv_path, "this,is,not,valid,threatfox\n").unwrap();
        let view = service.configure(&relaxed);
        assert!(view.status.ioc_loaded);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_bad_lines, 2);
        assert_eq!(view.status.ioc_source_unix_ms, Some(1_795_910_400_000));
        let err = view.status.ioc_last_error.expect("应记录加载错误");
        assert!(err.contains("ThreatFox"), "{err}");
        assert!(err.contains("保留旧库"), "{err}");
        assert!(view.status.ioc_last_attempt_unix_ms >= first_attempt);
        {
            let store = service.ioc.lock().unwrap();
            assert!(store.match_domain("evil.example.com").is_some());
        }

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn configure_reload_failure_keeps_old_library_and_threshold() {
        let (base, paths, log, block) = setup("reloadfail");
        let tf = paths.service_data_dir().join("threatfox");
        std::fs::create_dir_all(&tf).unwrap();
        std::fs::write(
            tf.join("full.csv"),
            ioc_csv(&["2026-11-28 13:05:07 UTC,1,203.0.113.88,ip:port,botnet,cc,80"]),
        )
        .unwrap();
        let service = IdsService::new(&paths, log, block);
        let settings = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 75,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_min_confidence, 75);

        // reload 过滤后 0 条 -> 失败，保留旧库与旧阈值并记录错误。
        let strict = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 100,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&strict);
        assert_eq!(view.settings.ioc_min_confidence, 100);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_min_confidence, 75);
        assert!(view.status.ioc_bad_lines == 0);
        let err = view.status.ioc_last_error.expect("应记录 reload 错误");
        assert!(err.contains("重新过滤"), "{err}");
        assert!(view.status.ioc_last_attempt_unix_ms.is_some());
        {
            let store = service.ioc.lock().unwrap();
            assert!(store.match_ip("203.0.113.88").is_some());
            assert_eq!(store.min_confidence(), 75);
        }

        // 放宽阈值后 reload 成功，清除错误。
        let loose = IdsSettingsDto {
            enabled: true,
            ioc_min_confidence: 50,
            ..IdsSettingsDto::default()
        };
        let view = service.configure(&loose);
        assert_eq!(view.status.ioc_count, 1);
        assert_eq!(view.status.ioc_min_confidence, 50);
        assert!(view.status.ioc_last_error.is_none());

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn dataset_manifest_missing_or_corrupt_defaults_and_supports_script_format() {
        let (base, paths, log, block) = setup("dataset");
        let service = IdsService::new(&paths, log, block);
        let view = service.query();
        assert_eq!(view.status.ioc_dataset_generated_unix_ms, None);
        assert_eq!(view.status.ioc_dataset_ip_count, 0);
        assert_eq!(view.status.ioc_dataset_domain_count, 0);
        assert_eq!(view.status.ioc_dataset_min_confidence, 0);
        assert_eq!(view.status.ioc_bad_lines, 0);
        assert_eq!(view.status.ioc_last_attempt_unix_ms, None);

        let tf = paths.service_data_dir().join("threatfox");
        std::fs::create_dir_all(&tf).unwrap();
        let manifest = tf.join("datasets.json");
        std::fs::write(&manifest, "{not json").unwrap();
        let view = service.query();
        assert_eq!(view.status.ioc_dataset_generated_unix_ms, None);
        assert_eq!(view.status.ioc_dataset_ip_count, 0);

        // generate-datasets.ps1 输出 "yyyy-MM-dd HH:mm:ss"（无时区，按 UTC）。
        std::fs::write(
            &manifest,
            r#"{"minConfidence":80,"ips":7,"domains":9,"generatedUtc":"2026-11-28 13:05:07"}"#,
        )
        .unwrap();
        let view = service.query();
        assert_eq!(
            view.status.ioc_dataset_generated_unix_ms,
            Some(1_795_871_107_000)
        );
        assert_eq!(view.status.ioc_dataset_ip_count, 7);
        assert_eq!(view.status.ioc_dataset_domain_count, 9);
        assert_eq!(view.status.ioc_dataset_min_confidence, 80);

        std::fs::write(&manifest, r#"{"generatedUtc":"not-a-time"}"#).unwrap();
        let view = service.query();
        assert_eq!(view.status.ioc_dataset_generated_unix_ms, None);
        assert_eq!(view.status.ioc_dataset_ip_count, 0);
        assert_eq!(view.status.ioc_dataset_min_confidence, 0);

        let _ = std::fs::remove_dir_all(base);
    }
}
