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
            // ThreatFox IOC 文件是可选的本地情报源，缺失时仅视为未加载而非错误。
            self.set_ioc_error(None);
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
                ioc_expected_path: self.ioc_path.display().to_string(),
                ioc_file_exists: self.ioc_path.is_file(),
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

    /// 校验并导入用户选择的 ThreatFox CSV 到固定路径，成功后立即重新加载。
    pub fn import_ioc(&self, source_path: &str) -> Result<IdsView, String> {
        let trimmed = source_path.trim();
        if trimmed.is_empty() {
            return Err("缺少 IOC 文件路径。".to_string());
        }
        let source = std::path::PathBuf::from(trimmed);
        if !source.is_file() {
            return Err(format!("找不到所选 IOC 文件: {}", source.display()));
        }
        let is_csv = source
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"));
        if !is_csv {
            return Err("请选择 .csv 格式的 ThreatFox IOC 文件。".to_string());
        }
        let min_confidence = self.lock_state().settings.ioc_min_confidence;
        let mut probe = ThreatFoxIocStore::new();
        let count = probe
            .load_csv(&source, min_confidence)
            .map_err(|err| format!("IOC 文件解析失败: {err}"))?;
        if count == 0 {
            return Err("IOC 文件没有可用条目。".to_string());
        }
        if let Some(parent) = self.ioc_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("创建 IOC 目录失败: {err}"))?;
        }
        let temp_path = self.ioc_path.with_file_name(format!(
            "full.csv.tmp-{}-{}",
            std::process::id(),
            clock::now_unix_ms()
        ));
        std::fs::copy(&source, &temp_path).map_err(|err| {
            let _ = std::fs::remove_file(&temp_path);
            format!("复制 IOC 文件失败: {err}")
        })?;
        if let Err(err) = std::fs::remove_file(&self.ioc_path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                let _ = std::fs::remove_file(&temp_path);
                return Err(format!("替换旧 IOC 文件失败: {err}"));
            }
        }
        if let Err(err) = std::fs::rename(&temp_path, &self.ioc_path) {
            let _ = std::fs::remove_file(&temp_path);
            return Err(format!("写入 IOC 文件失败: {err}"));
        }
        self.load_ioc(min_confidence);
        let view = self.query();
        if !view.status.ioc_loaded {
            let detail = view
                .status
                .ioc_last_error
                .clone()
                .unwrap_or_else(|| "IOC 文件加载后没有可用条目。".to_string());
            return Err(detail);
        }
        Ok(view)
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
        if !normalized.enabled {
            // 关闭 IDS 时释放数十 MB 的 IOC 库；重新启用会按需重新加载。
            self.ioc
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.set_ioc_error(None);
        }
        self.persist();
        let mut started_by_configure = false;
        if normalized.enabled && !self.started.load(Ordering::SeqCst) {
            match self.start() {
                Ok(_) => started_by_configure = true,
                Err(err) => self
                    .log
                    .warn("WAG-IDS-903", format!("启动 IDS 维护线程失败: {err}")),
            }
        }
        if normalized.enabled && normalized.ioc_rule && !started_by_configure {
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

    fn feature_enabled(&self, shared: &Arc<ServiceShared>) -> Option<bool> {
        Some(shared.ids.module_status().0)
    }
}

#[cfg(test)]
mod tests;
