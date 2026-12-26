//! P7 网络被动检测服务：Suricata 规则准备、子进程管理与 eve.json 告警摄入。

use crate::module::{ServiceModule, ServiceShared};
use crate::network_block::NetworkBlockService;
use contracts::{
    NetworkAlertDto, NetworkBlockDto, NetworkCaptureDeviceDto, NetworkDetectionSettingsDto,
    NetworkDetectionStatusDto, NetworkDetectionView,
};
use corelib::{clock, scan_tcp_connections, AppPaths, FileLog, JsonStateFile};
use netdetect::{
    build_rules_plan, normalize_enabled_categories, parse_eve_line, read_eve_new,
    render_suricata_yaml, write_active_rules, EveAlertRecord, RulesPlan,
};
use npcap::{npcap_info, NpcapLibrary};
use std::collections::HashMap;
use std::net::IpAddr;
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
const MISSING_SURICATA_ERROR: &str = "未找到 Suricata（suricata.exe）";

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
    #[serde(default)]
    suricata_path: Option<String>,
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

    fn rules_dir(&self) -> PathBuf {
        self.suricata_dir().join("rules")
    }

    fn resolve_exe(&self) -> Option<PathBuf> {
        if let Some(path) = &self.exe_override {
            return path.is_file().then(|| path.clone());
        }
        let stored = self
            .lock_state()
            .suricata_path
            .clone()
            .map(PathBuf::from)
            .filter(|path| path.is_file());
        if stored.is_some() {
            return stored;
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
            // Suricata 是可选外部程序，未安装时仅保持未启动，不作为界面错误展示。
            let mut runtime = self.lock_runtime();
            runtime.preparing = false;
            runtime.last_error = None;
            return Err(MISSING_SURICATA_ERROR.to_string());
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
                // 规则缺失属于可补全的组件缺失，由诊断字段与界面提示呈现，不写入 last_error。
                if !is_missing_rules_error(&message) {
                    runtime.last_error = Some(message.clone());
                }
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

        let (device, device_label, fallback, note) =
            select_capture_device(&settings.capture_device_id);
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
            runtime.capture_device_name = Some(device_label);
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
        let mut candidates: Vec<PathBuf> = Vec::new();
        let mut resolved_exe: Option<PathBuf> = None;
        if let Some(path) = &self.exe_override {
            candidates.push(path.clone());
        } else {
            if let Some(path) = state
                .suricata_path
                .as_deref()
                .map(str::trim)
                .filter(|path| !path.is_empty())
            {
                candidates.push(PathBuf::from(path));
            }
            candidates.extend(suricata_exe_candidates());
        }
        for path in &candidates {
            if path.is_file() {
                resolved_exe = Some(path.clone());
                break;
            }
        }
        let rules_dir = self.rules_dir();
        let (rules_ready, missing_rule_files) = rules_availability(&rules_dir, &state.settings);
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
                suricata_path: resolved_exe.as_ref().map(|path| path.display().to_string()),
                suricata_candidates: candidates
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect(),
                rules_dir: rules_dir.display().to_string(),
                missing_rule_files,
                rules_ready,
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
            devices: list_capture_devices(),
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
                if err != MISSING_SURICATA_ERROR && !is_missing_rules_error(&err) {
                    let mut runtime = self.lock_runtime();
                    runtime.last_error = Some(err);
                }
            }
        } else {
            self.stop_runtime();
        }
        self.query()
    }

    /// 导入 ET Open 规则包或单个分类规则文件，随后按需重启引擎。
    pub fn import_rules(&self, source_path: &str) -> Result<NetworkDetectionView, String> {
        let trimmed = source_path.trim();
        if trimmed.is_empty() {
            return Err("缺少规则文件路径。".to_string());
        }
        let source = PathBuf::from(trimmed);
        if !source.is_file() {
            return Err(format!("找不到所选规则文件: {}", source.display()));
        }
        let categories = netdetect::install_rules_source(&source, &self.rules_dir())
            .map_err(|err| format!("导入规则失败: {err}"))?;
        self.log.info(
            "WAG-NETDET-006",
            format!("已导入 Suricata 规则分类: {}", categories.join(",")),
        );
        if self.lock_state().settings.enabled {
            if let Err(err) = self.start_runtime() {
                if err != MISSING_SURICATA_ERROR && !is_missing_rules_error(&err) {
                    let mut runtime = self.lock_runtime();
                    runtime.last_error = Some(err);
                }
            }
        }
        Ok(self.query())
    }

    /// 保存用户手动选择的 Suricata 可执行文件路径并按需重启引擎。
    pub fn set_suricata_exe(&self, source_path: &str) -> Result<NetworkDetectionView, String> {
        let trimmed = source_path.trim();
        if trimmed.is_empty() {
            return Err("缺少 Suricata 可执行文件路径。".to_string());
        }
        let path = PathBuf::from(trimmed);
        if !path.is_file() {
            return Err(format!("找不到 Suricata 可执行文件: {}", path.display()));
        }
        let valid_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("suricata.exe"));
        if !valid_name {
            return Err("请选择名为 suricata.exe 的文件。".to_string());
        }
        {
            let mut state = self.lock_state();
            state.suricata_path = Some(path.display().to_string());
        }
        self.persist();
        self.log.info(
            "WAG-NETDET-007",
            format!("已设置 Suricata 路径: {}", path.display()),
        );
        if self.lock_state().settings.enabled {
            if let Err(err) = self.start_runtime() {
                if err != MISSING_SURICATA_ERROR && !is_missing_rules_error(&err) {
                    let mut runtime = self.lock_runtime();
                    runtime.last_error = Some(err);
                }
            }
        }
        Ok(self.query())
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

/// 规则缺失是可补全的配置状态，不应当作引擎运行错误留在界面最近错误中。
fn is_missing_rules_error(message: &str) -> bool {
    message.contains("missing rules file")
        || message.contains("missing full rules file")
        || message.contains("no rule files")
}

fn rules_availability(
    rules_dir: &Path,
    settings: &NetworkDetectionSettingsDto,
) -> (bool, Vec<String>) {
    let profile = settings.rule_profile.trim().to_ascii_lowercase();
    if profile == "full" {
        let ready = rules_dir.join("all.rules").is_file();
        return (
            ready,
            if ready {
                Vec::new()
            } else {
                vec!["all.rules".to_string()]
            },
        );
    }
    let categories = normalize_enabled_categories(&settings.enabled_rule_categories);
    if categories.is_empty() {
        return (false, Vec::new());
    }
    let mut found = 0usize;
    let mut missing = Vec::new();
    for category in categories {
        let file_name = format!("{category}.rules");
        if rules_dir.join("standard").join(&file_name).is_file()
            || rules_dir.join(&file_name).is_file()
        {
            found += 1;
        } else {
            missing.push(file_name);
        }
    }
    (found > 0, missing)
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

fn list_capture_devices() -> Vec<NetworkCaptureDeviceDto> {
    if !npcap_info().available {
        return Vec::new();
    }
    let Ok(library) = NpcapLibrary::load() else {
        return Vec::new();
    };
    let Ok(devices) = library.list_devices() else {
        return Vec::new();
    };
    devices
        .into_iter()
        .map(|device| NetworkCaptureDeviceDto {
            active: device.is_active_non_loopback(),
            device: device.name,
            name: device.description,
        })
        .collect()
}

fn device_display_name(device: &npcap::NpcapDevice) -> String {
    let description = device.description.trim();
    if description.is_empty() {
        device.name.clone()
    } else {
        description.to_string()
    }
}

fn select_capture_device(requested: &str) -> (String, String, bool, Option<String>) {
    let requested = requested.trim();
    let mut devices = Vec::new();
    if npcap_info().available {
        if let Ok(library) = NpcapLibrary::load() {
            if let Ok(list) = library.list_devices() {
                devices = list;
            }
        }
    }
    let matches_requested = |device: &npcap::NpcapDevice| {
        device.name.eq_ignore_ascii_case(requested) || device.description.eq_ignore_ascii_case(requested)
    };
    if !requested.is_empty() {
        if let Some(found) = devices.iter().find(|device| matches_requested(device)) {
            return (
                found.name.clone(),
                device_display_name(found),
                false,
                None,
            );
        }
    }
    let auto = devices
        .iter()
        .find(|device| device.is_active_non_loopback())
        .or_else(|| devices.first());
    match auto {
        Some(device) => {
            let display = device_display_name(device);
            let fallback = !requested.is_empty() && !matches_requested(device);
            let note = if fallback {
                Some(format!(
                    "请求的抓包设备 {requested} 不可用，已回退到 {display}"
                ))
            } else {
                None
            };
            (device.name.clone(), display, fallback, note)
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
            ("auto".to_string(), "auto".to_string(), fallback, note)
        }
    }
}

fn resolve_process_for_alert(record: &EveAlertRecord) -> (u32, String, Option<String>) {
    let connections = scan_tcp_connections().unwrap_or_default();
    match_process_for_alert(record, &connections)
        .unwrap_or_else(|| (0, UNKNOWN_PROCESS.to_string(), None))
}

/// 在 TCP 连接表中为 eve 告警寻找归属进程。
///
/// 仅当本地与远端端口同时匹配（正向出站或入站反向）且至少一端 IP 匹配时才归属，
/// 避免把碰巧共用端口（如 443）的无关连接误归给告警。
fn match_process_for_alert(
    record: &EveAlertRecord,
    connections: &[corelib::TcpConnection],
) -> Option<(u32, String, Option<String>)> {
    let local_port = record.local_port.min(u32::from(u16::MAX)) as u16;
    let remote_port = record.remote_port.min(u32::from(u16::MAX)) as u16;
    if local_port == 0 || remote_port == 0 {
        return None;
    }
    let mut best: Option<(u8, &corelib::TcpConnection)> = None;
    for conn in connections {
        let outbound_ports = conn.local.port() == local_port && conn.remote.port() == remote_port;
        let inbound_ports = conn.local.port() == remote_port && conn.remote.port() == local_port;
        if !outbound_ports && !inbound_ports {
            continue;
        }
        let (want_local, want_remote) = if outbound_ports {
            (record.local_address.as_str(), record.remote_address.as_str())
        } else {
            (record.remote_address.as_str(), record.local_address.as_str())
        };
        let local_ip_matches = ip_text_matches(conn.local.ip(), want_local);
        let remote_ip_matches = ip_text_matches(conn.remote.ip(), want_remote);
        let score = match (local_ip_matches, remote_ip_matches) {
            (true, true) => 3,
            (false, true) => 2,
            (true, false) => 1,
            (false, false) => continue,
        };
        if best.is_none_or(|(best_score, _)| score > best_score) {
            best = Some((score, conn));
        }
    }
    let (_, conn) = best?;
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
    Some((conn.pid, name, path))
}

fn ip_text_matches(ip: IpAddr, text: &str) -> bool {
    let Ok(want) = text.trim().parse::<IpAddr>() else {
        return false;
    };
    ip.to_canonical() == want.to_canonical()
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

    fn feature_enabled(&self, shared: &Arc<ServiceShared>) -> Option<bool> {
        Some(shared.network.module_status().0)
    }
}

#[cfg(test)]
mod tests;
