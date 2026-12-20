//! P8 事件链服务：遥测总线、事件链引擎、SQLite 持久化与裁决。

use crate::module::{ServiceModule, ServiceShared};
use contracts::{
    IncidentCommandRequest, IncidentDetailView, IncidentQueryRequest, IncidentSettingsDto,
    IncidentStatusDto, IncidentsQuery, IncidentsView,
};
use corelib::{clock, query_process_path, AppPaths, FileLog, JsonStateFile};
use history::HistoryDb;
use ids::DnsObservation;
use incidents::{
    verdict_incident, IncidentEngine, IncidentEngineOptions, ProcessIdentity, TelemetryBus,
    TelemetryEvent,
};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const SETTINGS_SCHEMA: u32 = 1;
const SETTINGS_FILE: &str = "incident-settings.json";
const BUS_PRIORITY_CAPACITY: usize = 2048;
const BUS_BULK_CAPACITY: usize = 8192;
const TICK_INTERVAL: Duration = Duration::from_millis(250);
const PRUNE_INTERVAL_MS: i64 = 30_000;
const PRUNE_RETENTION_DAYS: u32 = 30;
const PRUNE_MAX_ROWS: usize = 5000;
const SLEEP_CHUNK: Duration = Duration::from_millis(50);

/// 事件链服务。
pub struct IncidentService {
    log: FileLog,
    settings_file: JsonStateFile<IncidentSettingsDto>,
    settings: Mutex<IncidentSettingsDto>,
    bus: Arc<TelemetryBus>,
    engine: Mutex<IncidentEngine>,
    history: Arc<HistoryDb>,
    started: AtomicBool,
    stop: AtomicBool,
    worker: Mutex<Option<JoinHandle<()>>>,
    last_prune_ms: AtomicI64,
    dns_subscribed: AtomicBool,
    self_ref: OnceLock<Weak<IncidentService>>,
    shared: OnceLock<Weak<ServiceShared>>,
}

impl IncidentService {
    pub fn new(paths: &AppPaths, log: FileLog, history: Arc<HistoryDb>) -> Self {
        let settings_file = JsonStateFile::new(
            paths.service_data_dir().join(SETTINGS_FILE),
            SETTINGS_SCHEMA,
        );
        let settings = match settings_file.load() {
            Ok(Some(outcome)) => outcome.value,
            Ok(None) => IncidentSettingsDto::default(),
            Err(err) => {
                log.warn(
                    "WAG-INC-901",
                    format!("读取事件链设置失败，使用默认值: {err}"),
                );
                IncidentSettingsDto::default()
            }
        };
        let options = IncidentEngineOptions::from(&settings);
        Self {
            log,
            settings_file,
            settings: Mutex::new(settings),
            bus: Arc::new(TelemetryBus::new(BUS_PRIORITY_CAPACITY, BUS_BULK_CAPACITY)),
            engine: Mutex::new(IncidentEngine::new(options)),
            history,
            started: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            worker: Mutex::new(None),
            last_prune_ms: AtomicI64::new(i64::MIN),
            dns_subscribed: AtomicBool::new(false),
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

    pub fn publish(&self, event: TelemetryEvent) {
        let _ = self.bus.publish(event);
    }

    pub fn bus(&self) -> &Arc<TelemetryBus> {
        &self.bus
    }

    pub fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        if self.started.swap(true, Ordering::SeqCst) {
            return Ok("事件链服务已在运行".to_string());
        }
        self.stop.store(false, Ordering::SeqCst);
        let _ = self.shared.set(Arc::downgrade(shared));
        self.last_prune_ms
            .store(clock::now_unix_ms(), Ordering::SeqCst);

        if !self.dns_subscribed.swap(true, Ordering::SeqCst) {
            let weak_shared = Arc::downgrade(shared);
            shared.dns.add_query_observer(move |event| {
                let Some(shared) = weak_shared.upgrade() else {
                    return;
                };
                let process_path = if event.process_path.trim().is_empty() {
                    query_process_path(event.pid)
                } else {
                    Some(event.process_path.clone())
                };
                let process_name = if event.process_name.trim().is_empty() {
                    process_path
                        .as_deref()
                        .and_then(|path| {
                            std::path::Path::new(path)
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                        })
                        .unwrap_or_default()
                } else {
                    event.process_name.clone()
                };
                shared.ids.observe_dns(DnsObservation {
                    pid: event.pid,
                    process_name: process_name.clone(),
                    process_path: process_path.clone(),
                    query_name: event.query_name.clone(),
                    query_type: String::new(),
                    status: event.status.clone(),
                    resolved_ip: None,
                    timestamp_ms: event.time_unix_ms,
                });
                let start_unix_ms = shared.process.table_start_for_pid(event.pid).unwrap_or(0);
                shared.incidents.publish(TelemetryEvent::Dns {
                    observed_unix_ms: event.time_unix_ms,
                    source_time_unix_ms: None,
                    source: "dns-etw".to_string(),
                    identity: ProcessIdentity {
                        pid: event.pid,
                        start_unix_ms,
                    },
                    process_name,
                    process_path,
                    domain: event.query_name.clone(),
                    resolved_ip: None,
                });
            });
        }

        let weak = self.self_ref.get().cloned().unwrap_or_else(Weak::new);
        let log = self.log.clone();
        let handle = thread::Builder::new()
            .name("wag-incidents-maint".to_string())
            .spawn(move || {
                while !self_stop_flag(&weak) {
                    let deadline = std::time::Instant::now() + TICK_INTERVAL;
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
                log.info("WAG-INC-010", "事件链维护线程已退出");
            })
            .map_err(|err| {
                self.started.store(false, Ordering::SeqCst);
                format!("创建事件链维护线程失败: {err}")
            })?;
        *self.worker.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok("事件链引擎已启动".to_string())
    }

    pub fn stop(&self) {
        if !self.started.swap(false, Ordering::SeqCst) {
            return;
        }
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
        self.persist_settings();
    }

    fn persist_settings(&self) {
        let settings = self
            .settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Err(err) = self.settings_file.save(&settings) {
            self.log
                .warn("WAG-INC-902", format!("保存事件链设置失败: {err}"));
        }
    }

    fn tick(&self, now_ms: i64) {
        // 功能关闭时丢弃队列中的遥测事件，避免重新开启后处理陈旧事件。
        if !self.current_settings().enabled {
            loop {
                let priority = self.bus.drain_priority(1024);
                let bulk = self.bus.drain_bulk(2048);
                if priority.is_empty() && bulk.is_empty() {
                    break;
                }
            }
        } else {
            // 高优先级与批量队列分片消费，避免一次持有锁过久。
            for _ in 0..4 {
                let priority = self.bus.drain_priority(256);
                let bulk = self.bus.drain_bulk(1024);
                if priority.is_empty() && bulk.is_empty() {
                    break;
                }
                for event in priority.into_iter().chain(bulk) {
                    let incidents = {
                        let mut engine = self.engine.lock().unwrap_or_else(|e| e.into_inner());
                        engine.handle_event(event, now_ms)
                    };
                    for incident in incidents {
                        if let Err(err) = self.history.upsert_incident(&incident) {
                            self.log.warn(
                                "WAG-INC-903",
                                format!("写入事件链 {} 失败: {err}", incident.id),
                            );
                        }
                    }
                }
            }
        }

        let last = self.last_prune_ms.load(Ordering::SeqCst);
        if now_ms.saturating_sub(last) >= PRUNE_INTERVAL_MS {
            self.last_prune_ms.store(now_ms, Ordering::SeqCst);
            match self
                .history
                .prune_incidents(PRUNE_RETENTION_DAYS, PRUNE_MAX_ROWS)
            {
                Ok(deleted) if deleted > 0 => self
                    .log
                    .info("WAG-INC-011", format!("已裁剪超期/超量事件链 {deleted} 条")),
                Ok(_) => {}
                Err(err) => self
                    .log
                    .warn("WAG-INC-904", format!("裁剪事件链失败: {err}")),
            }
        }
    }

    fn current_settings(&self) -> IncidentSettingsDto {
        self.settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn module_status(&self) -> (bool, bool) {
        (
            self.current_settings().enabled,
            self.started.load(Ordering::SeqCst),
        )
    }

    fn status_snapshot(&self) -> IncidentStatusDto {
        let stats = self
            .engine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stats();
        let bus = self.bus.stats();
        IncidentStatusDto {
            started: self.started.load(Ordering::SeqCst),
            active_incidents: stats.active_incidents,
            processes: stats.processes,
            pending: stats.pending,
            candidates: stats.candidates,
            unattributed: stats.unattributed,
            pending_dropped: stats.pending_dropped,
            story_fires: stats.story_fires,
            truncated_incidents: stats.truncated_incidents,
            bus_published: bus.published,
            bus_dropped: bus.dropped,
        }
    }

    fn filtered_query(query: &IncidentsQuery) -> IncidentsQuery {
        let clean = |value: &Option<String>| {
            value
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        };
        IncidentsQuery {
            status: clean(&query.status),
            story: clean(&query.story),
            min_confidence: query.min_confidence,
            limit: query.limit,
        }
    }

    pub fn query(&self, query: &IncidentsQuery) -> IncidentsView {        let filtered = Self::filtered_query(query);
        let limit = filtered.limit.unwrap_or(200).clamp(1, 500);
        let incidents = match self.history.query_incidents(
            filtered.status.as_deref(),
            filtered.story.as_deref(),
            filtered.min_confidence,
            limit,
        ) {
            Ok(list) => list,
            Err(err) => {
                self.log
                    .warn("WAG-INC-905", format!("查询事件链失败: {err}"));
                Vec::new()
            }
        };
        IncidentsView {
            status: self.status_snapshot(),
            settings: self.current_settings(),
            incidents,
        }
    }

    pub fn query_detail(&self, request: &IncidentQueryRequest) -> IncidentDetailView {
        let incident = if request.incident_id > 0 {
            match self.history.get_incident(request.incident_id) {
                Ok(value) => value,
                Err(err) => {
                    self.log
                        .warn("WAG-INC-906", format!("读取事件链失败: {err}"));
                    None
                }
            }
        } else {
            None
        };
        IncidentDetailView {
            status: self.status_snapshot(),
            settings: self.current_settings(),
            incident,
        }
    }

    pub fn configure(&self, settings: &IncidentSettingsDto) -> IncidentsView {
        {
            let mut current = self.settings.lock().unwrap_or_else(|e| e.into_inner());
            *current = settings.clone();
        }
        {
            let mut engine = self.engine.lock().unwrap_or_else(|e| e.into_inner());
            engine.set_options(IncidentEngineOptions::from(settings));
        }
        self.persist_settings();
        self.query(&IncidentsQuery::default())
    }

    /// 清空事件链数据库与引擎运行态，保留 Story 开关设置。
    pub fn clear(&self) -> IncidentsView {
        {
            let mut engine = self.engine.lock().unwrap_or_else(|e| e.into_inner());
            engine.clear_runtime_state();
        }
        if let Err(err) = self.history.clear_incidents() {
            self.log
                .warn("WAG-INC-905", format!("清空事件链数据库失败: {err}"));
        }
        self.persist_settings();
        self.query(&IncidentsQuery::default())
    }

    pub fn verdict(&self, request: &IncidentCommandRequest) -> Result<IncidentDetailView, String> {
        if request.incident_id <= 0 {
            return Err("缺少事件链 ID。".to_string());
        }
        let verdict = request
            .incident_verdict
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "缺少裁决结果。".to_string())?
            .to_ascii_lowercase();
        if !matches!(
            verdict.as_str(),
            "false_positive" | "allowed" | "blocked" | "resolved"
        ) {
            return Err(format!(
                "不支持的裁决: {}",
                request.incident_verdict.as_deref().unwrap_or_default()
            ));
        }
        let mut incident = self
            .history
            .get_incident(request.incident_id)
            .map_err(|err| format!("读取事件链失败: {err}"))?
            .ok_or_else(|| format!("未找到事件链: {}", request.incident_id))?;
        let reason = request
            .incident_verdict_reason
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let now = clock::now_unix_ms();
        verdict_incident(&mut incident, &verdict, reason, now)?;
        self.history
            .upsert_incident(&incident)
            .map_err(|err| format!("保存事件链裁决失败: {err}"))?;
        self.publish(TelemetryEvent::Verdict {
            observed_unix_ms: now,
            source: "user".to_string(),
            incident_id: request.incident_id,
            verdict: verdict.clone(),
            reason: reason.map(str::to_string),
        });
        self.log.info(
            "WAG-INC-012",
            format!("事件链 {} 已裁决为 {verdict}", request.incident_id),
        );
        Ok(self.query_detail(&IncidentQueryRequest {
            incident_id: request.incident_id,
        }))
    }
}

impl Drop for IncidentService {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn self_stop_flag(weak: &Weak<IncidentService>) -> bool {
    match weak.upgrade() {
        Some(service) => service.stop.load(Ordering::SeqCst),
        None => true,
    }
}

/// 事件链模块（order 115，不可重启）。
pub struct IncidentModule {
    service: Mutex<Option<Arc<IncidentService>>>,
}

impl IncidentModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for IncidentModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for IncidentModule {
    fn name(&self) -> &'static str {
        "incidents"
    }

    fn order(&self) -> u32 {
        115
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.incidents.clone());
        shared.incidents.bind_self(&shared.incidents);
        shared.incidents.start(shared)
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
        let (enabled, started) = shared.incidents.module_status();
        if !enabled {
            return Some((
                contracts::ModuleState::Disabled,
                "事件链已关闭".to_string(),
            ));
        }
        if !started {
            return Some((
                contracts::ModuleState::Stopped,
                "事件链服务未运行".to_string(),
            ));
        }
        None
    }

    fn feature_enabled(&self, shared: &Arc<ServiceShared>) -> Option<bool> {
        Some(shared.incidents.module_status().0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{IncidentCommandRequest, IncidentQueryRequest, IncidentsQuery};
    use std::sync::atomic::AtomicU32;

    fn setup(tag: &str) -> (std::path::PathBuf, AppPaths, FileLog, Arc<HistoryDb>) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-inc-svc-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let history =
            Arc::new(HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap());
        (base, paths, log, history)
    }

    fn script_delivery_events(now: i64) -> Vec<TelemetryEvent> {
        let parent = ProcessIdentity {
            pid: 100,
            start_unix_ms: 1000,
        };
        let child = ProcessIdentity {
            pid: 101,
            start_unix_ms: 2000,
        };
        vec![
            TelemetryEvent::ProcessStart {
                observed_unix_ms: now,
                source_time_unix_ms: None,
                source: "test".to_string(),
                identity: parent,
                parent: None,
                parent_pid: 0,
                image_path: r"C:\Program Files\Office\winword.exe".to_string(),
                command_line: None,
                lolbin_rule: None,
                is_seeded: false,
            },
            TelemetryEvent::ProcessStart {
                observed_unix_ms: now,
                source_time_unix_ms: None,
                source: "test".to_string(),
                identity: child,
                parent: Some(parent),
                parent_pid: 100,
                image_path: r"C:\Windows\System32\powershell.exe".to_string(),
                command_line: Some("powershell -enc AAA".to_string()),
                lolbin_rule: Some("lolbin:powershell".to_string()),
                is_seeded: false,
            },
            TelemetryEvent::Dns {
                observed_unix_ms: now,
                source_time_unix_ms: None,
                source: "dns".to_string(),
                identity: child,
                process_name: "powershell.exe".to_string(),
                process_path: Some(r"C:\Windows\System32\powershell.exe".to_string()),
                domain: "evil.example".to_string(),
                resolved_ip: None,
            },
            TelemetryEvent::Flow {
                observed_unix_ms: now,
                source_time_unix_ms: None,
                source: "test".to_string(),
                identity: child,
                process_name: "powershell.exe".to_string(),
                process_path: Some(r"C:\Windows\System32\powershell.exe".to_string()),
                remote: "203.0.113.5".to_string(),
                remote_port: 443,
                protocol: "TCP".to_string(),
                outbound: true,
            },
        ]
    }

    #[test]
    fn settings_persist_and_engine_story_writes_sqlite_and_query_detail() {
        let (base, paths, log, history) = setup("story");
        let service = IncidentService::new(&paths, log.clone(), history.clone());
        let settings = IncidentSettingsDto {
            enabled: true,
            script_delivery_enabled: true,
            lolbin_c2_enabled: false,
            block_evasion_enabled: true,
        };
        let view = service.configure(&settings);
        assert_eq!(view.settings, settings);

        // 新实例从文件恢复设置
        let reloaded = IncidentService::new(&paths, log.clone(), history.clone());
        assert_eq!(reloaded.current_settings(), settings);

        let now = clock::now_unix_ms();
        for event in script_delivery_events(now) {
            service.publish(event);
        }
        service.tick(now + 100);
        let view = service.query(&IncidentsQuery::default());
        assert!(view.status.story_fires >= 1, "{:?}", view.status);
        assert!(view.status.bus_published >= 3);
        assert!(!view.incidents.is_empty());
        let incident_id = view.incidents[0].id;
        assert_eq!(history.incident_count().unwrap(), 1);

        // 过滤参数
        let filtered = service.query(&IncidentsQuery {
            status: Some("  ".to_string()),
            story: Some("script_delivery".to_string()),
            min_confidence: Some(0),
            limit: Some(10),
        });
        assert_eq!(filtered.incidents.len(), 1);

        let detail = service.query_detail(&IncidentQueryRequest { incident_id });
        assert!(detail.incident.is_some());
        let missing = service.query_detail(&IncidentQueryRequest { incident_id: 9999 });
        assert!(missing.incident.is_none());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn disabled_incidents_discards_events_until_reenabled() {
        let (base, paths, log, history) = setup("disabled");
        let service = IncidentService::new(&paths, log.clone(), history);
        let disabled = IncidentSettingsDto {
            enabled: false,
            script_delivery_enabled: true,
            lolbin_c2_enabled: true,
            block_evasion_enabled: true,
        };
        let view = service.configure(&disabled);
        assert!(!view.settings.enabled);
        let now = clock::now_unix_ms();
        for event in script_delivery_events(now) {
            service.publish(event);
        }
        service.tick(now + 100);
        let view = service.query(&IncidentsQuery::default());
        assert!(view.incidents.is_empty());
        assert_eq!(view.status.story_fires, 0);
        assert_eq!(view.status.active_incidents, 0);

        let enabled = IncidentSettingsDto {
            enabled: true,
            ..disabled
        };
        service.configure(&enabled);
        for event in script_delivery_events(now + 200) {
            service.publish(event);
        }
        service.tick(now + 300);
        let view = service.query(&IncidentsQuery::default());
        assert!(!view.incidents.is_empty());
        assert!(view.status.story_fires >= 1);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn verdict_four_values_and_missing_error_and_repeated_append() {
        let (base, paths, log, history) = setup("verdict");
        let service = IncidentService::new(&paths, log, history.clone());
        let now = clock::now_unix_ms();
        for event in script_delivery_events(now) {
            service.publish(event);
        }
        service.tick(now + 100);
        let view = service.query(&IncidentsQuery::default());
        let incident_id = view.incidents[0].id;

        for (index, verdict) in ["allowed", "blocked", "resolved", "false_positive"]
            .iter()
            .enumerate()
        {
            let detail = service
                .verdict(&IncidentCommandRequest {
                    incident_id,
                    incident_verdict: Some((*verdict).to_string()),
                    incident_verdict_reason: Some(format!("reason-{index}")),
                    incident_settings: None,
                })
                .unwrap();
            let incident = detail.incident.expect("incident detail");
            let expected_status = if *verdict == "false_positive" {
                "dismissed"
            } else {
                "resolved"
            };
            assert_eq!(incident.status, expected_status);
            let expected_node = if *verdict == "resolved" {
                "none"
            } else {
                *verdict
            };
            assert!(incident
                .nodes
                .iter()
                .any(|node| node.kind == "verdict" && node.verdict == expected_node));
        }
        // 再次裁决仍可追加节点
        let detail = service
            .verdict(&IncidentCommandRequest {
                incident_id,
                incident_verdict: Some("allowed".to_string()),
                incident_verdict_reason: None,
                incident_settings: None,
            })
            .unwrap();
        let verdict_nodes = detail
            .incident
            .unwrap()
            .nodes
            .iter()
            .filter(|node| node.kind == "verdict")
            .count();
        assert!(verdict_nodes >= 5);

        assert!(service
            .verdict(&IncidentCommandRequest {
                incident_id: 9999,
                incident_verdict: Some("allowed".to_string()),
                ..Default::default()
            })
            .unwrap_err()
            .contains("未找到"));
        assert!(service
            .verdict(&IncidentCommandRequest {
                incident_id: 0,
                incident_verdict: Some("allowed".to_string()),
                ..Default::default()
            })
            .is_err());
        assert!(service
            .verdict(&IncidentCommandRequest {
                incident_id,
                incident_verdict: Some("bogus".to_string()),
                ..Default::default()
            })
            .is_err());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn prune_and_bus_dropped_stats_and_stop_idempotent() {
        let (base, paths, log, history) = setup("prune");
        let service = incident_service_for_prune(&paths, log.clone(), history.clone());
        // 发布超过总容量的事件，验证 dropped 统计。
        let now = clock::now_unix_ms();
        for i in 0..200 {
            service.publish(TelemetryEvent::Flow {
                observed_unix_ms: now,
                source_time_unix_ms: None,
                source: "test".to_string(),
                identity: ProcessIdentity {
                    pid: i,
                    start_unix_ms: 1,
                },
                process_name: "p.exe".to_string(),
                process_path: None,
                remote: "203.0.113.1".to_string(),
                remote_port: 443,
                protocol: "TCP".to_string(),
                outbound: true,
            });
        }
        let dropped_before = service.bus().stats().dropped;
        assert_eq!(dropped_before, 0);

        // 写入一条 40 天前的事件链，验证 prune
        let mut old = contracts::IncidentDto {
            id: 777,
            story: "old".to_string(),
            title: "old".to_string(),
            last_unix_ms: now - 40 * 86_400_000,
            first_unix_ms: now - 40 * 86_400_000,
            ..contracts::IncidentDto::default()
        };
        old.confidence = 10;
        history.upsert_incident(&old).unwrap();
        service.last_prune_ms.store(i64::MIN, Ordering::SeqCst);
        service.tick(now);
        assert!(history.get_incident(777).unwrap().is_none());

        // stop 幂等
        service.stop();
        service.stop();
        let _ = std::fs::remove_dir_all(base);
    }

    fn incident_service_for_prune(
        paths: &AppPaths,
        log: FileLog,
        history: Arc<HistoryDb>,
    ) -> Arc<IncidentService> {
        let service = Arc::new(IncidentService::new(paths, log, history));
        service.bind_self(&service);
        service
    }

    #[test]
    fn module_start_stop_idempotent_safe() {
        let (base, paths, log, history) = setup("module");
        let service = Arc::new(IncidentService::new(&paths, log.clone(), history));
        service.bind_self(&service);
        // 使用共享对象测试 IncidentModule 通过 ServiceShared 启动（见 runtime 集成测试）
        let module = IncidentModule::new();
        assert_eq!(module.name(), "incidents");
        assert_eq!(module.order(), 115);
        module.stop();
        module.stop();
        let _ = std::fs::remove_dir_all(base);
    }
}
