//! P7 网络被动检测服务：Suricata 规则准备、子进程管理与 eve.json 告警摄入。

use crate::module::{ServiceModule, ServiceShared};
use crate::network_block::NetworkBlockService;
use contracts::{
    NetworkAlertDto, NetworkBlockDto, NetworkDetectionSettingsDto, NetworkDetectionStatusDto,
    NetworkDetectionView,
};
use corelib::{clock, scan_tcp_connections, AppPaths, FileLog, JsonStateFile};
use netdetect::{
    build_rules_plan, normalize_enabled_categories, parse_eve_line, read_eve_new,
    render_suricata_yaml, write_active_rules, EveAlertRecord, RulesPlan,
};
use npcap::{npcap_info, NpcapLibrary};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const STATE_SCHEMA: u32 = 1;
const STATE_RELATIVE: &str = "network-detection/state.json";
const MAX_ALERTS: usize = 1000;
const COOLDOWN_MS: i64 = 60_000;
const SLEEP_CHUNK: Duration = Duration::from_millis(100);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const UNKNOWN_PROCESS: &str = "未知进程";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct NetworkState {
    #[serde(default)]
    settings: NetworkDetectionSettingsDto,
    #[serde(default)]
    alerts: Vec<NetworkAlertDto>,
    #[serde(default)]
    events_seen: u64,
    #[serde(default)]
    events_lost: u64,
    #[serde(default)]
    seq: u64,
}

#[derive(Debug, Clone, Default)]
struct DetectRuntime {
    running: bool,
    preparing: bool,
    collecting: bool,
    suricata_version: Option<String>,
    rules_version: Option<String>,
    rule_count: u32,
    last_error: Option<String>,
    eve_path: Option<String>,
    capture_device_name: Option<String>,
    capture_device_fallback: bool,
    capture_device_note: Option<String>,
    last_alert_unix_ms: Option<i64>,
}

struct RunningSuricata {
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
    child: Child,
}

/// 网络被动检测服务。
pub struct NetworkDetectionService {
    log: FileLog,
    paths: AppPaths,
    state_file: JsonStateFile<NetworkState>,
    state: Mutex<NetworkState>,
    runtime: Mutex<DetectRuntime>,
    process: Mutex<Option<RunningSuricata>>,
    cooldowns: Mutex<HashMap<String, i64>>,
    network_block: Arc<NetworkBlockService>,
    exe_override: Option<PathBuf>,
    last_persisted: Mutex<Option<NetworkState>>,
    self_ref: OnceLock<Weak<NetworkDetectionService>>,
    shared: OnceLock<Weak<ServiceShared>>,
}

impl NetworkDetectionService {
    pub fn new(paths: &AppPaths, log: FileLog, network_block: Arc<NetworkBlockService>) -> Self {
        Self::new_with_exe(paths, log, network_block, None)
    }

    /// 可注入 suricata.exe 路径的构造器（Some 时强制使用该路径，测试用）。
    pub fn new_with_exe(
        paths: &AppPaths,
        log: FileLog,
        network_block: Arc<NetworkBlockService>,
        exe_override: Option<PathBuf>,
    ) -> Self {
        let state_file =
            JsonStateFile::new(paths.service_data_dir().join(STATE_RELATIVE), STATE_SCHEMA);
        let mut loaded_from_file = false;
        let mut state = match state_file.load() {
            Ok(Some(outcome)) => {
                loaded_from_file = true;
                outcome.value
            }
            Ok(None) => NetworkState::default(),
            Err(err) => {
                log.warn(
                    "WAG-NETDET-901",
                    format!("读取网络检测状态失败，使用默认值: {err}"),
                );
                NetworkState::default()
            }
        };
        state.settings = normalize_settings(&state.settings);
        if state.alerts.len() > MAX_ALERTS {
            let excess = state.alerts.len() - MAX_ALERTS;
            state.alerts.drain(..excess);
        }
        let last_persisted = if loaded_from_file {
            Some(state.clone())
        } else {
            None
        };
        Self {
            log,
            paths: paths.clone(),
            state_file,
            state: Mutex::new(state),
            runtime: Mutex::new(DetectRuntime::default()),
            process: Mutex::new(None),
            cooldowns: Mutex::new(HashMap::new()),
            network_block,
            exe_override,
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

    fn lock_state(&self) -> std::sync::MutexGuard<'_, NetworkState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_runtime(&self) -> std::sync::MutexGuard<'_, DetectRuntime> {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner())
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
                .warn("WAG-NETDET-902", format!("保存网络检测状态失败: {err}")),
        }
    }

    fn suricata_dir(&self) -> PathBuf {
        self.paths
            .service_data_dir()
            .join("network-detection")
            .join("suricata")
    }

    fn resolve_exe(&self) -> Option<PathBuf> {
        if let Some(path) = &self.exe_override {
            return path.is_file().then(|| path.clone());
        }
        let candidates = suricata_exe_candidates();
        candidates.into_iter().find(|path| path.is_file())
    }

    fn trusted(&self, value: &str) -> bool {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return false;
        }
        self.shared
            .get()
            .and_then(Weak::upgrade)
            .map(|shared| shared.lan.is_trusted(trimmed))
            .unwrap_or(false)
    }

    /// 模块启动入口：仅当 enabled 时准备并启动 Suricata，任何失败都只记录状态。
    pub fn start(&self) -> Result<String, String> {
        let enabled = self.lock_state().settings.enabled;
        if !enabled {
            self.lock_runtime().last_error = None;
            return Ok("网络检测未启用".to_string());
        }
        match self.start_runtime() {
            Ok(detail) => Ok(detail),
            Err(err) => {
                let message = format!("网络检测准备失败（服务继续运行）: {err}");
                self.log.warn("WAG-NETDET-001", &message);
                Ok(message)
            }
        }
    }

    fn start_runtime(&self) -> Result<String, String> {
        self.stop_runtime();
        let settings = self.lock_state().settings.clone();
        {
            let mut runtime = self.lock_runtime();
            runtime.preparing = true;
            runtime.last_error = None;
            runtime.running = false;
            runtime.collecting = false;
        }
        let Some(exe) = self.resolve_exe() else {
            let message = "未找到 Suricata（suricata.exe）".to_string();
            let mut runtime = self.lock_runtime();
            runtime.preparing = false;
            runtime.last_error = Some(message.clone());
            return Err(message);
        };

        let base = self.suricata_dir();
        let active_rules = base.join("active.rules");
        let yaml_path = base.join("suricata.yaml");
        let eve_path = base.join("eve.json");
        let log_path = base.join("suricata.log");
        if let Err(err) = std::fs::create_dir_all(&base) {
            let message = format!("创建网络检测目录失败: {err}");
            let mut runtime = self.lock_runtime();
            runtime.preparing = false;
            runtime.last_error = Some(message.clone());
            return Err(message);
        }

        let plan = match build_service_rules_plan(&self.paths, &settings) {
            Ok(plan) => plan,
            Err(err) => {
                let message = format!("准备 Suricata 规则失败: {err}");
                let mut runtime = self.lock_runtime();
                runtime.preparing = false;
                runtime.last_error = Some(message.clone());
                return Err(message);
            }
        };
        if let Err(err) = write_active_rules(&active_rules, &plan) {
            let message = format!("写入生效规则失败: {err}");
            let mut runtime = self.lock_runtime();
            runtime.preparing = false;
            runtime.last_error = Some(message.clone());
            return Err(message);
        }

        let (device, fallback, note) = select_capture_device(&settings.capture_device_id);
        let yaml = render_suricata_yaml(&device, &active_rules, &eve_path, &log_path);
        if let Err(err) = std::fs::write(&yaml_path, yaml) {
            let message = format!("写入 suricata.yaml 失败: {err}");
            let mut runtime = self.lock_runtime();
            runtime.preparing = false;
            runtime.last_error = Some(message.clone());
            return Err(message);
        }

        // 清空旧 eve.json，避免重启后重复摄入历史告警。
        let _ = std::fs::remove_file(&eve_path);

        let mut command = Command::new(&exe);
        command
            .arg("-c")
            .arg(&yaml_path)
            .arg("-l")
            .arg(&base)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let child = match command.spawn() {
            Ok(child) => child,
            Err(err) => {
                let message = format!("启动 Suricata 进程失败: {err}");
                let mut runtime = self.lock_runtime();
                runtime.preparing = false;
                runtime.last_error = Some(message.clone());
                return Err(message);
            }
        };

        let stop = Arc::new(AtomicBool::new(false));
        let reader_stop = stop.clone();
        let weak = self.self_ref.get().cloned().unwrap_or_else(Weak::new);
        let reader_eve = eve_path.clone();
        let reader_log = self.log.clone();
        let reader = thread::Builder::new()
            .name("wag-netdet-eve".to_string())
            .spawn(move || {
                let mut offset = 0u64;
                while !reader_stop.load(Ordering::SeqCst) {
                    let deadline = std::time::Instant::now() + Duration::from_secs(1);
                    let mut stopped = false;
                    loop {
                        if reader_stop.load(Ordering::SeqCst) {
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
                    service.poll_eve(&reader_eve, &mut offset, clock::now_unix_ms());
                }
                reader_log.info("WAG-NETDET-005", "eve.json 读取线程已退出");
            })
            .map_err(|err| format!("创建 eve 读取线程失败: {err}"))?;

        *self.process.lock().unwrap_or_else(|e| e.into_inner()) = Some(RunningSuricata {
            stop,
            reader: Some(reader),
            child,
        });
        {
            let mut runtime = self.lock_runtime();
            runtime.running = true;
            runtime.preparing = false;
            runtime.collecting = true;
            runtime.rule_count = plan.rule_count;
            runtime.rules_version = Some(plan.profile.clone());
            runtime.last_error = None;
            runtime.eve_path = Some(eve_path.display().to_string());
            runtime.capture_device_name = Some(device.clone());
            runtime.capture_device_fallback = fallback;
            runtime.capture_device_note = note;
        }
        self.log.info(
            "WAG-NETDET-002",
            format!(
                "Suricata 已启动（设备 {device}，规则 {} 条）",
                plan.rule_count
            ),
        );
        Ok(format!(
            "Suricata 运行中（设备 {device}，规则 {} 条）",
            plan.rule_count
        ))
    }

    fn stop_runtime(&self) {
        let running = self
            .process
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut running) = running {
            running.stop.store(true, Ordering::SeqCst);
            let _ = running.child.kill();
            let _ = running.child.wait();
            if let Some(handle) = running.reader.take() {
                let _ = handle.join();
            }
        }
        let mut runtime = self.lock_runtime();
        runtime.running = false;
        runtime.collecting = false;
        runtime.preparing = false;
        runtime.eve_path = None;
    }

    pub fn stop(&self) {
        self.stop_runtime();
        self.persist();
    }

    fn poll_eve(&self, path: &Path, offset: &mut u64, now_ms: i64) {
        match read_eve_new(path, *offset) {
            Ok(result) => {
                *offset = result.next_offset;
                let mut changed = false;
                if result.events_seen > 0 || result.events_lost > 0 {
                    let mut state = self.lock_state();
                    state.events_seen = state.events_seen.saturating_add(result.events_seen);
                    state.events_lost = state.events_lost.saturating_add(result.events_lost);
                    changed = true;
                }
                for record in result.alerts {
                    if self.ingest_eve_record(&record, now_ms).is_some() {
                        changed = true;
                    }
                }
                if changed {
                    self.persist();
                }
            }
            Err(err) => {
                self.log
                    .warn("WAG-NETDET-003", format!("读取 eve.json 失败: {err}"));
            }
        }
    }

    fn ingest_eve_record(&self, record: &EveAlertRecord, now_ms: i64) -> Option<NetworkAlertDto> {
        if self.trusted(&record.remote_address) || self.trusted(&record.local_address) {
            return None;
        }
        let (pid, process_name, process_path) = resolve_process_for_alert(record);
        if let Some(path) = process_path.as_deref() {
            if self.trusted(path) {
                return None;
            }
        }
        // 冷却：同 signature + remote + pid 在 60 秒内只报一次。
        let key = format!("{}|{}|{}", record.signature_id, record.remote_address, pid);
        {
            let mut cooldowns = self.cooldowns.lock().unwrap_or_else(|e| e.into_inner());
            cooldowns.retain(|_, last| now_ms.saturating_sub(*last) < COOLDOWN_MS);
            if cooldowns.contains_key(&key) {
                return None;
            }
            cooldowns.insert(key, now_ms);
        }

        let time_unix_ms = if record.time_unix_ms > 0 {
            record.time_unix_ms
        } else {
            now_ms
        };
        let mut state = self.lock_state();
        state.seq = state.seq.wrapping_add(1);
        let alert = NetworkAlertDto {
            id: format!("net-{}", state.seq),
            time_unix_ms,
            signature_id: record.signature_id,
            signature: record.signature.clone(),
            severity: record.severity.clone(),
            category: record.category.clone(),
            rule_category: record.rule_category.clone(),
            confidence: record.confidence,
            protocol: record.protocol.clone(),
            app_proto: record.app_proto.clone(),
            local_address: record.local_address.clone(),
            local_port: record.local_port,
            remote_address: record.remote_address.clone(),
            remote_port: record.remote_port,
            pid,
            process_name,
            process_path,
            flow_id: record.flow_id,
            evidence: record.evidence.clone(),
            status: "new".to_string(),
            block_state: "none".to_string(),
        };
        state.alerts.push(alert.clone());
        let retention = state.settings.retention_days;
        let count = state.alerts.len();
        trim_alerts(&mut state.alerts, now_ms, retention);
        drop(state);
        {
            let mut runtime = self.lock_runtime();
            runtime.last_alert_unix_ms = Some(
                runtime
                    .last_alert_unix_ms
                    .map_or(time_unix_ms, |v| v.max(time_unix_ms)),
            );
        }
        self.persist();
        if count > MAX_ALERTS {
            let _ = count;
        }
        self.log.info(
            "WAG-NETDET-004",
            format!(
                "网络告警: {} ({}) -> {}:{}",
                alert.signature, alert.rule_category, alert.remote_address, alert.remote_port
            ),
        );
        Some(alert)
    }

    /// 测试注入：解析并摄入一行 eve.json 告警。
    pub fn ingest_eve_line_for_test(
        &self,
        line: &str,
        now_ms: i64,
    ) -> Result<Option<NetworkAlertDto>, String> {
        let record = parse_eve_line(line).map_err(|e| e.to_string())?;
        Ok(record.and_then(|record| self.ingest_eve_record(&record, now_ms)))
    }

    /// 测试注入：直接摄入一条已解析告警。
    pub fn ingest_eve_record_for_test(
        &self,
        record: &EveAlertRecord,
        now_ms: i64,
    ) -> Option<NetworkAlertDto> {
        self.ingest_eve_record(record, now_ms)
    }

    pub fn module_status(&self) -> (bool, bool, Option<String>) {
        let state = self.lock_state();
        let runtime = self.lock_runtime();
        (
            state.settings.enabled,
            runtime.collecting,
            runtime.last_error.clone(),
        )
    }

    pub fn query(&self) -> NetworkDetectionView {
        let now = clock::now_unix_ms();
        let state = self.lock_state();
        let runtime = self.lock_runtime().clone();
        let blocks = self.network_block.list();
        let retention = state.settings.retention_days;
        let mut alerts = state.alerts.clone();
        // 只读过滤保留期外告警（不修改持久化数据）。
        let cutoff = now.saturating_sub(i64::from(retention.max(1)) * 86_400_000);
        alerts.retain(|alert| alert.time_unix_ms >= cutoff);
        let alerts_new = alerts.iter().filter(|a| a.status == "new").count();
        let last_alert = runtime
            .last_alert_unix_ms
            .or_else(|| alerts.iter().map(|a| a.time_unix_ms).max());
        NetworkDetectionView {
            status: NetworkDetectionStatusDto {
                enabled: state.settings.enabled,
                running: runtime.running,
                preparing: runtime.preparing,
                collecting: runtime.collecting,
                suricata_version: runtime.suricata_version.clone(),
                rules_version: runtime.rules_version.clone(),
                rule_count: runtime.rule_count,
                rule_profile: state.settings.rule_profile.clone(),
                last_error: runtime.last_error.clone(),
                events_seen: state.events_seen,
                events_lost: state.events_lost,
                alerts_new,
                alerts_total: alerts.len(),
                last_alert_unix_ms: last_alert,
                active_blocks: blocks.len(),
                eve_path: runtime.eve_path.clone(),
                capture_device_name: runtime.capture_device_name.clone(),
                capture_device_fallback: runtime.capture_device_fallback,
                capture_device_note: runtime.capture_device_note.clone(),
            },
            settings: state.settings.clone(),
            alerts,
            blocks,
        }
    }

    pub fn configure(&self, settings: &NetworkDetectionSettingsDto) -> NetworkDetectionView {
        let normalized = normalize_settings(settings);
        {
            let mut state = self.lock_state();
            state.settings = normalized.clone();
            let now = clock::now_unix_ms();
            trim_alerts(&mut state.alerts, now, normalized.retention_days);
        }
        self.persist();
        if normalized.enabled {
            if let Err(err) = self.start_runtime() {
                let mut runtime = self.lock_runtime();
                runtime.last_error = Some(err);
            }
        } else {
            self.stop_runtime();
        }
        self.query()
    }

    pub fn ack(&self, alert_id: &str) -> Result<NetworkDetectionView, String> {
        let id = alert_id.trim();
        if id.is_empty() {
            return Err("缺少告警 ID。".to_string());
        }
        {
            let mut state = self.lock_state();
            let alert = state
                .alerts
                .iter_mut()
                .find(|alert| alert.id == id)
                .ok_or_else(|| format!("未找到网络告警: {id}"))?;
            if alert.status == "new" {
                alert.status = "ack".to_string();
            }
        }
        self.persist();
        Ok(self.query())
    }

    pub fn ack_all(&self) -> NetworkDetectionView {
        {
            let mut state = self.lock_state();
            for alert in &mut state.alerts {
                if alert.status == "new" {
                    alert.status = "ack".to_string();
                }
            }
        }
        self.persist();
        self.query()
    }

    pub fn clear_alerts(&self) -> NetworkDetectionView {
        {
            let mut state = self.lock_state();
            state.alerts.clear();
            state.events_seen = 0;
            state.events_lost = 0;
        }
        {
            let mut runtime = self.lock_runtime();
            runtime.last_alert_unix_ms = None;
        }
        self.persist();
        self.query()
    }

    pub fn block_alert(
        &self,
        alert_id: &str,
        kind: Option<&str>,
        target: Option<&str>,
        minutes: u32,
    ) -> Result<NetworkDetectionView, String> {
        let alert = {
            let state = self.lock_state();
            state
                .alerts
                .iter()
                .find(|alert| alert.id == alert_id)
                .cloned()
                .ok_or_else(|| format!("未找到网络告警: {alert_id}"))?
        };
        let remote = alert.remote_address.trim();
        if remote.is_empty() && target.map(str::trim).filter(|t| !t.is_empty()).is_none() {
            return Err(format!("告警 {alert_id} 没有可封禁的远端地址。"));
        }
        let kind_norm = kind
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| {
                if alert.remote_port > 0 {
                    "ip-port".to_string()
                } else {
                    "ip".to_string()
                }
            });
        let target_value = match target.map(str::trim).filter(|v| !v.is_empty()) {
            Some(value) => value.to_string(),
            None => {
                if alert.remote_port > 0 && kind_norm != "ip" {
                    let host = if remote.contains(':') && !remote.starts_with('[') {
                        format!("[{remote}]")
                    } else {
                        remote.to_string()
                    };
                    format!("{host}:{}", alert.remote_port)
                } else {
                    remote.to_string()
                }
            }
        };
        let now = clock::now_unix_ms();
        self.network_block
            .add(
                &kind_norm,
                &target_value,
                Some(alert_id.to_string()),
                minutes,
                now,
            )
            .map_err(|err| format!("封禁失败: {err}"))?;
        {
            let mut state = self.lock_state();
            if let Some(item) = state.alerts.iter_mut().find(|item| item.id == alert_id) {
                item.block_state = "blocked".to_string();
            }
        }
        self.persist();
        Ok(self.query())
    }

    pub fn release_block(&self, block_id: &str) -> NetworkDetectionView {
        let block: Option<NetworkBlockDto> = self
            .network_block
            .list()
            .into_iter()
            .find(|block| block.id == block_id);
        if self.network_block.release(block_id) {
            if let Some(alert_id) = block.and_then(|b| b.alert_id) {
                let mut state = self.lock_state();
                if let Some(alert) = state.alerts.iter_mut().find(|a| a.id == alert_id) {
                    alert.block_state = "none".to_string();
                }
                drop(state);
                self.persist();
            }
        }
        self.query()
    }

    pub fn release_all_blocks(&self) -> NetworkDetectionView {
        let count = self.network_block.release_all();
        if count > 0 {
            let mut state = self.lock_state();
            for alert in &mut state.alerts {
                if alert.block_state == "blocked" {
                    alert.block_state = "none".to_string();
                }
            }
            drop(state);
            self.persist();
        }
        self.query()
    }
}

impl Drop for NetworkDetectionService {
    fn drop(&mut self) {
        self.stop_runtime();
    }
}

fn build_service_rules_plan(
    paths: &AppPaths,
    settings: &NetworkDetectionSettingsDto,
) -> Result<RulesPlan, netdetect::NetDetectError> {
    let rules_dir = paths
        .service_data_dir()
        .join("network-detection")
        .join("suricata")
        .join("rules");
    let plan = build_rules_plan(
        &rules_dir,
        &settings.rule_profile,
        &settings.enabled_rule_categories,
    )?;
    let threatfox_dir = paths.service_data_dir().join("threatfox");
    let ips = threatfox_dir.join("threatfox-ips.txt");
    let domains = threatfox_dir.join("threatfox-domains.b64");
    Ok(plan.with_threatfox_datasets(Some(&ips), Some(&domains)))
}

fn suricata_exe_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(value) = std::env::var("WAG_SURICATA_EXE") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    let program_data =
        std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    candidates.push(
        PathBuf::from(program_data)
            .join("WinAppGuard")
            .join("network-detection")
            .join("suricata")
            .join("suricata.exe"),
    );
    let program_files =
        std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    candidates.push(
        PathBuf::from(program_files)
            .join("Suricata")
            .join("suricata.exe"),
    );
    candidates
}

fn select_capture_device(requested: &str) -> (String, bool, Option<String>) {
    let requested = requested.trim();
    let mut devices = Vec::new();
    if npcap_info().available {
        if let Ok(library) = NpcapLibrary::load() {
            if let Ok(list) = library.list_devices() {
                devices = list;
            }
        }
    }
    if !requested.is_empty() {
        if let Some(found) = devices
            .iter()
            .find(|device| device.name.eq_ignore_ascii_case(requested))
        {
            return (found.name.clone(), false, None);
        }
    }
    let auto = devices
        .iter()
        .find(|device| device.is_active_non_loopback())
        .or_else(|| devices.first());
    match auto {
        Some(device) => {
            let fallback = !requested.is_empty() && !device.name.eq_ignore_ascii_case(requested);
            let note = if fallback {
                Some(format!(
                    "请求的抓包设备 {requested} 不可用，已回退到 {}",
                    device.name
                ))
            } else {
                None
            };
            (device.name.clone(), fallback, note)
        }
        None => {
            let fallback = !requested.is_empty();
            let note = if fallback {
                Some(format!(
                    "请求的抓包设备 {requested} 不可用，且未找到 Npcap 活动设备，使用 auto"
                ))
            } else {
                Some("未找到 Npcap 活动设备，使用 auto".to_string())
            };
            ("auto".to_string(), fallback, note)
        }
    }
}

fn resolve_process_for_alert(record: &EveAlertRecord) -> (u32, String, Option<String>) {
    let connections = scan_tcp_connections().unwrap_or_default();
    let local_port = record.local_port.min(u32::from(u16::MAX)) as u16;
    let remote_port = record.remote_port.min(u32::from(u16::MAX)) as u16;
    let mut best: Option<&corelib::TcpConnection> = None;
    let mut partial: Option<&corelib::TcpConnection> = None;
    for conn in &connections {
        let local_match = u32::from(conn.local.port()) == u32::from(local_port);
        let remote_match = u32::from(conn.remote.port()) == u32::from(remote_port);
        if !(local_match || remote_match) {
            continue;
        }
        let exact_local = local_match && conn.local.ip().to_string() == record.local_address;
        let exact_remote = remote_match && conn.remote.ip().to_string() == record.remote_address;
        if exact_local && exact_remote {
            best = Some(conn);
            break;
        }
        if (local_match && exact_remote) || (remote_match && exact_local) {
            best = best.or(Some(conn));
        } else {
            partial = partial.or(Some(conn));
        }
    }
    let Some(conn) = best.or(partial) else {
        return (0, UNKNOWN_PROCESS.to_string(), None);
    };
    let name = if conn.process.process_name.trim().is_empty() {
        UNKNOWN_PROCESS.to_string()
    } else {
        conn.process.process_name.clone()
    };
    let path = if conn.process.path.trim().is_empty() {
        None
    } else {
        Some(conn.process.path.clone())
    };
    (conn.pid, name, path)
}

fn normalize_settings(settings: &NetworkDetectionSettingsDto) -> NetworkDetectionSettingsDto {
    let rule_profile = match settings.rule_profile.trim().to_ascii_lowercase().as_str() {
        "curated" => "curated",
        "full" => "full",
        _ => "standard",
    };
    let retention_days = match settings.retention_days {
        1 | 3 | 7 | 30 => settings.retention_days,
        _ => 30,
    };
    NetworkDetectionSettingsDto {
        enabled: settings.enabled,
        rule_profile: rule_profile.to_string(),
        notify: settings.notify,
        retention_days,
        enabled_rule_categories: normalize_enabled_categories(&settings.enabled_rule_categories),
        capture_device_id: settings.capture_device_id.trim().to_string(),
    }
}

fn trim_alerts(alerts: &mut Vec<NetworkAlertDto>, now_ms: i64, retention_days: u32) {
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

/// 网络被动检测模块（order 110，不可重启）。
pub struct NetworkDetectionModule {
    service: Mutex<Option<Arc<NetworkDetectionService>>>,
}

impl NetworkDetectionModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for NetworkDetectionModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for NetworkDetectionModule {
    fn name(&self) -> &'static str {
        "network"
    }

    fn order(&self) -> u32 {
        110
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.network.clone());
        shared.network.bind_self(&shared.network);
        shared.network.bind_shared(shared);
        shared.network.start()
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
        let (enabled, collecting, last_error) = shared.network.module_status();
        if !enabled {
            return Some((
                contracts::ModuleState::Disabled,
                "网络检测已关闭".to_string(),
            ));
        }
        if !collecting {
            if let Some(err) = last_error {
                return Some((contracts::ModuleState::Degraded, err));
            }
            return Some((
                contracts::ModuleState::Idle,
                "网络检测已启用但当前未采集".to_string(),
            ));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    fn eve_line(sig_id: i64, sig: &str, remote: &str) -> String {
        format!(
            r#"{{"event_type":"alert","src_ip":"192.0.2.10","src_port":50000,"dest_ip":"{remote}","dest_port":443,"proto":"TCP","app_proto":"tls","timestamp":"2026-11-28T13:05:07Z","flow_id":99,"alert":{{"action":"allowed","gid":1,"signature_id":{sig_id},"rev":1,"signature":"{sig}","category":"Potential Malware","severity":1}}}}"#
        )
    }

    fn service_with_shared(
        tag: &str,
    ) -> (
        std::path::PathBuf,
        Arc<ServiceShared>,
        Arc<NetworkDetectionService>,
    ) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-netdet-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let block = Arc::new(NetworkBlockService::new(log.clone()));
        let network = Arc::new(NetworkDetectionService::new_with_exe(
            &paths,
            log.clone(),
            block.clone(),
            Some(base.join("missing-suricata.exe")),
        ));
        let shared = Arc::new(ServiceShared::test_with_parts(
            paths,
            log,
            block,
            network.clone(),
        ));
        network.bind_self(&network);
        network.bind_shared(&shared);
        (base, shared, network)
    }

    #[test]
    fn default_disabled_and_configure_persists_reloads() {
        let (base, _shared, service) = service_with_shared("config");
        let view = service.query();
        assert!(!view.settings.enabled);
        assert!(!view.status.enabled);
        assert_eq!(view.settings.rule_profile, "curated");
        assert_eq!(view.settings.enabled_rule_categories.len(), 7);

        let settings = NetworkDetectionSettingsDto {
            enabled: true,
            rule_profile: "weird".to_string(),
            notify: false,
            retention_days: 99,
            enabled_rule_categories: vec!["malware".into(), "bogus".into(), "MAIN".into()],
            capture_device_id: "  dev0  ".into(),
        };
        let view = service.configure(&settings);
        assert_eq!(view.settings.rule_profile, "standard");
        assert_eq!(view.settings.retention_days, 30);
        assert_eq!(
            view.settings.enabled_rule_categories,
            vec!["malware".to_string()]
        );
        assert_eq!(view.settings.capture_device_id, "dev0");
        assert!(view.settings.enabled);
        // 没有规则目录：状态记录 last_error 且不崩溃
        assert!(view.status.last_error.is_some(), "{:?}", view.status);
        assert!(!view.status.running);

        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let reloaded = NetworkDetectionService::new_with_exe(
            &paths,
            log.clone(),
            Arc::new(NetworkBlockService::new(log)),
            Some(base.join("missing-suricata.exe")),
        );
        let v = reloaded.query();
        assert!(v.settings.enabled);
        assert_eq!(v.settings.rule_profile, "standard");
        assert_eq!(v.settings.capture_device_id, "dev0");

        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn missing_suricata_reports_clear_last_error() {
        let (base, _shared, service) = service_with_shared("missing");
        let settings = NetworkDetectionSettingsDto {
            enabled: true,
            ..NetworkDetectionSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert!(!view.status.running);
        assert!(!view.status.collecting);
        assert_eq!(
            view.status.last_error.as_deref(),
            Some("未找到 Suricata（suricata.exe）")
        );
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn ingest_eve_line_classifies_cooldown_ack_and_clear() {
        let (base, _shared, service) = service_with_shared("ingest");
        let now = 1_795_871_107_000;
        let line = eve_line(2001, "ET MALWARE CoinMiner CnC Beacon", "203.0.113.50");
        let alert = service
            .ingest_eve_line_for_test(&line, now)
            .unwrap()
            .expect("告警应摄入");
        assert_eq!(alert.id, "net-1");
        assert_eq!(alert.signature_id, 2001);
        assert_eq!(alert.rule_category, "coinminer");
        assert_eq!(alert.severity, "high");
        assert!(alert.confidence > 0);
        assert_eq!(alert.remote_address, "203.0.113.50");
        assert_eq!(alert.remote_port, 443);
        assert_eq!(alert.status, "new");
        assert_eq!(alert.block_state, "none");
        // 缺少匹配 TCP 表时回退未知进程
        assert_eq!(alert.process_name, UNKNOWN_PROCESS);

        // 冷却：相同 signature + remote + pid 60 秒内不再报
        assert!(service
            .ingest_eve_line_for_test(&line, now + 30_000)
            .unwrap()
            .is_none());
        // 超过冷却后再次告警
        let again = service
            .ingest_eve_line_for_test(&line, now + 61_000)
            .unwrap()
            .expect("冷却后可再次告警");
        assert_eq!(again.id, "net-2");

        // 非 alert 行忽略
        let ignored = service
            .ingest_eve_line_for_test(r#"{"event_type":"dns","dns":{}}"#, now)
            .unwrap();
        assert!(ignored.is_none());

        let view = service.query();
        assert_eq!(view.alerts.len(), 2);
        assert_eq!(view.status.alerts_new, 2);
        assert_eq!(view.status.alerts_total, 2);
        assert_eq!(view.status.events_seen, 0, "测试注入不经过 read_eve_new");

        let view = service.ack("net-1").unwrap();
        assert_eq!(
            view.alerts.iter().find(|a| a.id == "net-1").unwrap().status,
            "ack"
        );
        assert!(service.ack("nope").unwrap_err().contains("未找到"));
        let view = service.ack_all();
        assert_eq!(view.status.alerts_new, 0);

        let view = service.clear_alerts();
        assert!(view.alerts.is_empty());
        assert_eq!(view.status.alerts_total, 0);
        assert_eq!(view.status.events_seen, 0);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn trusted_sources_are_filtered() {
        let (base, shared, service) = service_with_shared("trusted");
        shared.lan.trust("203.0.113.77");
        let line = eve_line(3001, "ET MALWARE Suspicious", "203.0.113.77");
        assert!(service
            .ingest_eve_line_for_test(&line, 1_000_000)
            .unwrap()
            .is_none());
        assert!(service.query().alerts.is_empty());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn block_release_release_all_update_alert_block_state() {
        let (base, _shared, service) = service_with_shared("block");
        let now = 1_795_871_107_000;
        let line = eve_line(4001, "ET MALWARE Test", "203.0.113.88");
        let alert = service
            .ingest_eve_line_for_test(&line, now)
            .unwrap()
            .unwrap();
        let view = service
            .block_alert(&alert.id, None, None, 10)
            .expect("block alert");
        assert_eq!(view.blocks.len(), 1);
        let block = &view.blocks[0];
        assert_eq!(block.kind, "ip-port");
        assert_eq!(block.target, "203.0.113.88:443");
        assert_eq!(block.alert_id.as_deref(), Some(alert.id.as_str()));
        assert_eq!(view.status.active_blocks, 1);
        assert_eq!(
            view.alerts
                .iter()
                .find(|a| a.id == alert.id)
                .unwrap()
                .block_state,
            "blocked"
        );

        let block_id = block.id.clone();
        let view = service.release_block(&block_id);
        assert!(view.blocks.is_empty());
        assert_eq!(view.status.active_blocks, 0);
        assert_eq!(
            view.alerts
                .iter()
                .find(|a| a.id == alert.id)
                .unwrap()
                .block_state,
            "none"
        );

        let view = service.block_alert(&alert.id, None, None, 10).unwrap();
        assert_eq!(view.blocks.len(), 1);
        let view = service.release_all_blocks();
        assert!(view.blocks.is_empty());
        assert_eq!(
            view.alerts
                .iter()
                .find(|a| a.id == alert.id)
                .unwrap()
                .block_state,
            "none"
        );

        assert!(service.block_alert("missing", None, None, 5).is_err());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn retention_trims_old_alerts_and_module_restart_keeps_state() {
        let (base, shared, service) = service_with_shared("retention");
        let now = clock::now_unix_ms();
        let old = format!(
            r#"{{"event_type":"alert","timestamp":"{}","src_ip":"192.0.2.10","src_port":50000,"dest_ip":"203.0.113.1","dest_port":80,"proto":"TCP","alert":{{"signature_id":1,"signature":"old","category":"","severity":2}}}}"#,
            "2020-01-01T00:00:00Z"
        );
        service.ingest_eve_line_for_test(&old, now).unwrap();
        let fresh = eve_line(5001, "ET MALWARE Fresh", "203.0.113.2");
        let mut fresh_record = parse_eve_line(&fresh).unwrap().unwrap();
        fresh_record.time_unix_ms = now;
        service.ingest_eve_record_for_test(&fresh_record, now);
        let settings = NetworkDetectionSettingsDto {
            enabled: false,
            retention_days: 3,
            ..NetworkDetectionSettingsDto::default()
        };
        let view = service.configure(&settings);
        assert_eq!(view.alerts.len(), 1);
        assert_eq!(view.alerts[0].signature, "ET MALWARE Fresh");

        let module = NetworkDetectionModule::new();
        assert_eq!(module.name(), "network");
        assert_eq!(module.order(), 110);
        let detail = module.start(&shared).expect("module start Ok");
        assert!(!detail.is_empty());
        module.stop();
        module.stop();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn rules_plan_appends_threatfox_dataset_rules_and_writes_active_rules() {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-netdet-tfds-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let rules_dir = paths
            .service_data_dir()
            .join("network-detection")
            .join("suricata")
            .join("rules")
            .join("standard");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(
            rules_dir.join("malware.rules"),
            "alert tcp any any -> any any (msg:\"m\"; sid:1;)\n",
        )
        .unwrap();
        let threatfox = paths.service_data_dir().join("threatfox");
        std::fs::create_dir_all(&threatfox).unwrap();
        let ips = threatfox.join("threatfox-ips.txt");
        let domains = threatfox.join("threatfox-domains.b64");
        std::fs::write(&ips, "203.0.113.10\n").unwrap();
        let settings = NetworkDetectionSettingsDto {
            enabled: true,
            rule_profile: "standard".to_string(),
            retention_days: 30,
            enabled_rule_categories: vec!["malware".to_string()],
            ..NetworkDetectionSettingsDto::default()
        };

        // 缺少域名数据集：只追加缺失注释，不增加规则数。
        let plan = build_service_rules_plan(&paths, &settings).unwrap();
        assert_eq!(plan.rule_count, 1);
        assert!(plan
            .content
            .contains("# ThreatFox datasets not installed; IOC matching still runs in-process."));
        assert!(!plan.content.contains("sid:9300001"));

        // 两个数据集都存在：追加 3 条规则，rule_count 自动 +3。
        std::fs::write(&domains, "ZXZpbA==\n").unwrap();
        let plan = build_service_rules_plan(&paths, &settings).unwrap();
        assert_eq!(plan.rule_count, 4);
        assert!(plan
            .content
            .contains("# ThreatFox IOC datasets (ipv4 + domains)"));
        let load_line = plan
            .content
            .lines()
            .find(|line| line.contains("sid:9300001"))
            .expect("应生成 IP dataset 规则");
        let normalized_ips = ips.display().to_string().replace('\\', "/");
        assert!(
            load_line.contains(&format!("load {normalized_ips};")),
            "{load_line}"
        );
        for sid in ["sid:9300001", "sid:9300002", "sid:9300003"] {
            assert!(plan.content.contains(sid), "缺少 {sid}: {}", plan.content);
        }
        assert!(!plan.content.contains("# ThreatFox datasets not installed"));

        let active = paths
            .service_data_dir()
            .join("network-detection")
            .join("suricata")
            .join("active.rules");
        write_active_rules(&active, &plan).unwrap();
        let written = std::fs::read_to_string(&active).unwrap();
        assert!(written.contains("sid:9300001"));
        assert!(written.contains("sid:9300002"));
        assert!(written.contains("sid:9300003"));
        let _ = std::fs::remove_dir_all(base);
    }
}
