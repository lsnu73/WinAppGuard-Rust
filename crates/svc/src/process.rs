//! P7 进程服务：进程表、程序画像、进程生命周期事件与 TCP 流轮询。

use crate::module::{ServiceModule, ServiceShared};
use contracts::{
    FirstRequestPromptView, NetworkPermissionDto, NetworkPermissionsView, ProcessHealthDto,
    ProcessProfileDto, ProcessProfilesView, RuleDto, RulesView,
};
use corelib::{
    clock, scan_tcp_connections_with_cache, AppPaths, FileLog, ProcessPathCache, TcpState,
};
use ids::FlowObservation;
use incidents::{ProcessIdentity, TelemetryEvent};
use processmon::{ProcessEvent, ProcessMonitor, ProcessTable, ProgramProfileStore};
use rules::paths_equal;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const PROFILE_SAVE_INTERVAL_SECS: u64 = 10;
const FLOW_POLL_INTERVAL_SECS: u64 = 2;
const MAX_SEEN_FLOWS: usize = 8192;
const SLEEP_CHUNK: Duration = Duration::from_millis(100);

/// 进程服务：持有进程表、画像存储、进程观察器与流轮询线程。
pub struct ProcessService {
    log: FileLog,
    profile_path: std::path::PathBuf,
    table: Arc<Mutex<ProcessTable>>,
    profiles: Arc<Mutex<ProgramProfileStore>>,
    monitor: Mutex<Option<ProcessMonitor>>,
    stop: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    shared: OnceLock<Weak<ServiceShared>>,
    started: AtomicBool,
    events_seen: Arc<AtomicU64>,
    events_lost: AtomicU64,
    lolbin_matches: Arc<AtomicU64>,
}

impl ProcessService {
    pub fn new(paths: &AppPaths, log: FileLog) -> Self {
        let profile_path = paths.service_data_dir().join("program-profiles.json");
        let profiles = ProgramProfileStore::load(&profile_path);
        let mut table = ProcessTable::new();
        let _ = table.refresh(clock::now_unix_ms());
        Self {
            log,
            profile_path,
            table: Arc::new(Mutex::new(table)),
            profiles: Arc::new(Mutex::new(profiles)),
            monitor: Mutex::new(None),
            stop: Arc::new(AtomicBool::new(false)),
            threads: Mutex::new(Vec::new()),
            shared: OnceLock::new(),
            started: AtomicBool::new(false),
            events_seen: Arc::new(AtomicU64::new(0)),
            events_lost: AtomicU64::new(0),
            lolbin_matches: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn profile_path(&self) -> &std::path::Path {
        &self.profile_path
    }

    fn lock_profiles(&self) -> std::sync::MutexGuard<'_, ProgramProfileStore> {
        self.profiles.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn parent_path(&self, pid: u32) -> Option<String> {
        let table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        table.get(pid).and_then(|info| info.path.clone())
    }

    /// 启动进程观察、进程表刷新、画像保存与 TCP 流轮询。
    pub fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        if self.started.swap(true, Ordering::SeqCst) {
            return Ok("进程服务已在运行".to_string());
        }
        let _ = shared.paths.ensure_service_dirs();
        self.stop.store(false, Ordering::SeqCst);
        let _ = self.shared.set(Arc::downgrade(shared));
        self.events_seen.store(0, Ordering::SeqCst);
        self.events_lost.store(0, Ordering::SeqCst);
        self.lolbin_matches.store(0, Ordering::SeqCst);

        {
            let mut profiles = self.lock_profiles();
            if let Err(err) = profiles.reload() {
                self.log.warn(
                    "WAG-PROC-901",
                    format!("加载程序画像失败（使用空画像继续）: {err}"),
                );
            }
        }
        // 先 seed 本地进程表，随后启动监控。
        {
            let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
            let _ = table.refresh(clock::now_unix_ms());
        }

        let recorder = EventRecorder {
            events_seen: Arc::clone(&self.events_seen),
            lolbin_matches: Arc::clone(&self.lolbin_matches),
        };
        let weak_shared = Arc::downgrade(shared);
        let profiles = self.profiles.clone();
        let mut monitor = ProcessMonitor::new(Duration::from_secs(1));
        monitor
            .start(move |event| {
                recorder.record(&event);
                let Some(shared) = weak_shared.upgrade() else {
                    return;
                };
                handle_process_event(&shared, &profiles, event);
            })
            .map_err(|err| format!("启动进程监控失败: {err}"))?;
        *self.monitor.lock().unwrap_or_else(|e| e.into_inner()) = Some(monitor);

        let mut handles = Vec::new();
        // 维护线程：每秒刷新进程表，周期保存程序画像。
        {
            let stop = self.stop.clone();
            let table = self.table.clone();
            let profiles = self.profiles.clone();
            let log = self.log.clone();
            let handle = thread::Builder::new()
                .name("wag-process-maint".to_string())
                .spawn(move || {
                    let mut last_save = std::time::Instant::now();
                    while !stop.load(Ordering::SeqCst) {
                        if !sleep_interruptible(&stop, Duration::from_secs(1)) {
                            break;
                        }
                        {
                            let mut table = table.lock().unwrap_or_else(|e| e.into_inner());
                            let _ = table.refresh(clock::now_unix_ms());
                        }
                        if last_save.elapsed() >= Duration::from_secs(PROFILE_SAVE_INTERVAL_SECS) {
                            let result = {
                                let store = profiles.lock().unwrap_or_else(|e| e.into_inner());
                                store.save()
                            };
                            if let Err(err) = result {
                                log.warn("WAG-PROC-902", format!("保存程序画像失败: {err}"));
                            }
                            last_save = std::time::Instant::now();
                        }
                    }
                })
                .map_err(|err| format!("创建进程维护线程失败: {err}"))?;
            handles.push(handle);
        }
        // TCP 流轮询线程：发现新连接后送入 IDS 与事件链。
        {
            let stop = self.stop.clone();
            let weak_shared = Arc::downgrade(shared);
            let profiles = self.profiles.clone();
            let log = self.log.clone();
            let handle = thread::Builder::new()
                .name("wag-process-flow".to_string())
                .spawn(move || {
                    flow_poll_loop(stop, weak_shared, profiles, log);
                })
                .map_err(|err| format!("创建进程流轮询线程失败: {err}"))?;
            handles.push(handle);
        }
        *self.threads.lock().unwrap_or_else(|e| e.into_inner()) = handles;
        Ok("进程观察与画像已就绪".to_string())
    }

    /// 停止进程观察、轮询线程并保存程序画像。可重复调用。
    pub fn stop(&self) {
        if !self.started.swap(false, Ordering::SeqCst) {
            return;
        }
        self.stop.store(true, Ordering::SeqCst);
        if let Some(mut monitor) = self
            .monitor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let dropped = monitor.dropped_events();
            if dropped > 0 {
                self.events_lost.fetch_add(dropped, Ordering::Relaxed);
            }
            monitor.stop();
        }
        let handles = std::mem::take(&mut *self.threads.lock().unwrap_or_else(|e| e.into_inner()));
        for handle in handles {
            let _ = handle.join();
        }
        let result = {
            let store = self.lock_profiles();
            store.save()
        };
        if let Err(err) = result {
            self.log
                .warn("WAG-PROC-902", format!("保存程序画像失败: {err}"));
        }
    }

    /// 查询一批 PID 的完整进程路径；`pids` 为空时返回当前进程表中的全部路径。
    pub fn query_process_paths(&self, pids: &[u32]) -> HashMap<u32, String> {
        let table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let targets: Vec<u32> = if pids.is_empty() {
            table.list().iter().map(|info| info.pid).collect()
        } else {
            pids.to_vec()
        };
        let mut result = processmon::query_process_paths(&targets);
        // 对无法打开的 PID 用进程表缓存兜底。
        for pid in targets {
            if result.contains_key(&pid) {
                continue;
            }
            if let Some(info) = table.get(pid) {
                if let Some(path) = &info.path {
                    result.insert(pid, path.clone());
                }
            }
        }
        result
    }

    /// 在进程表中按完整路径查找 PID（大小写不敏感），供首次请求提示使用。
    pub fn find_pid_by_path(&self, path: &str) -> Option<u32> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return None;
        }
        let table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        table
            .list()
            .into_iter()
            .filter_map(|info| info.path.map(|p| (info.pid, p)))
            .find(|(_, candidate)| paths_equal(candidate, trimmed))
            .map(|(pid, _)| pid)
    }

    /// 返回当前进程表快照（测试/诊断用）。
    pub fn table_snapshot(&self) -> Vec<processmon::ProcessInfo> {
        self.table.lock().unwrap_or_else(|e| e.into_inner()).list()
    }

    /// 返回进程表中某 PID 的启动时间（未找到返回 None）。
    pub fn table_start_for_pid(&self, pid: u32) -> Option<i64> {
        if pid == 0 {
            return None;
        }
        let table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        table.get(pid).map(|info| info.start_unix_ms)
    }

    /// 当前程序画像数量（测试/诊断用）。
    pub fn profile_count(&self) -> usize {
        self.lock_profiles().len()
    }

    /// 进程监控健康与统计快照。
    pub fn health(&self) -> ProcessHealthDto {
        let (monitor_running, live_lost) = {
            let guard = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(monitor) => (
                    self.started.load(Ordering::SeqCst) && monitor.is_running(),
                    monitor.dropped_events(),
                ),
                None => (false, 0),
            }
        };
        let table_entries = self
            .table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .list()
            .len();
        let profile_count = self.lock_profiles().len();
        let events_lost = self
            .events_lost
            .load(Ordering::Relaxed)
            .saturating_add(live_lost);
        ProcessHealthDto {
            monitor_running,
            table_entries,
            events_seen: self.events_seen.load(Ordering::Relaxed),
            events_lost,
            lolbin_matches: self.lolbin_matches.load(Ordering::Relaxed),
            profile_count,
        }
    }

    /// 查询全部程序画像（按 last_seen 降序、路径升序确定性排序）。
    pub fn query_profiles(&self) -> ProcessProfilesView {
        let store = self.lock_profiles();
        let profiles: Vec<ProcessProfileDto> = store
            .profiles()
            .into_iter()
            .map(|profile| ProcessProfileDto {
                path: profile.path,
                name: profile.name,
                first_seen_unix_ms: profile.first_seen_unix_ms,
                last_seen_unix_ms: profile.last_seen_unix_ms,
                run_count: profile.run_count,
                child_names: profile.child_names,
                observed_ports: profile.observed_ports,
                domains: profile.domains,
                lolbin_rule: profile.lolbin_rule,
            })
            .collect();
        let total = profiles.len();
        ProcessProfilesView { profiles, total }
    }

    pub fn query_network_permissions(
        &self,
        prompts: &FirstRequestPromptView,
        rules: &RulesView,
    ) -> NetworkPermissionsView {
        let profiles = self.query_profiles();
        build_network_permissions(&profiles.profiles, &rules.rules, prompts)
    }

    /// 清空程序画像并写回空状态文件，供测试后清理数据使用。
    pub fn clear_profiles(&self) -> usize {
        let count = {
            let mut profiles = self.lock_profiles();
            let count = profiles.len();
            profiles.clear();
            if let Err(err) = profiles.save() {
                self.log
                    .warn("WAG-PROC-903", format!("保存空程序画像失败: {err}"));
            }
            count
        };
        count
    }
}

#[derive(Debug, Clone)]
struct PermissionEntry {
    dto: NetworkPermissionDto,
    observed_profile: bool,
    history_seen: bool,
}

fn permission_key(path: &str) -> String {
    let trimmed = path.trim();
    trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn permission_name(path: &str) -> String {
    let trimmed = path.trim();
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    stripped
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(stripped)
        .to_string()
}

fn permission_entry<'a>(
    map: &'a mut HashMap<String, PermissionEntry>,
    path: &str,
    name: &str,
) -> &'a mut PermissionEntry {
    let trimmed = path.trim();
    let key = permission_key(trimmed);
    map.entry(key).or_insert_with(|| PermissionEntry {
        dto: NetworkPermissionDto {
            path: trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed).to_string(),
            name: if name.trim().is_empty() {
                permission_name(trimmed)
            } else {
                name.trim().to_string()
            },
            ..Default::default()
        },
        observed_profile: false,
        history_seen: false,
    })
}

pub(crate) fn build_network_permissions(
    profiles: &[ProcessProfileDto],
    rules: &[RuleDto],
    prompts: &FirstRequestPromptView,
) -> NetworkPermissionsView {
    let mut map: HashMap<String, PermissionEntry> = HashMap::new();
    for profile in profiles {
        if profile.path.trim().is_empty() {
            continue;
        }
        let entry = permission_entry(&mut map, &profile.path, &profile.name);
        entry.observed_profile = true;
        if entry.dto.name.trim().is_empty() {
            entry.dto.name = profile.name.clone();
        }
        entry.dto.first_seen_unix_ms = profile.first_seen_unix_ms;
        entry.dto.last_seen_unix_ms = profile.last_seen_unix_ms;
        entry.dto.run_count = profile.run_count;
        entry.dto.child_names = profile.child_names.clone();
        entry.dto.observed_ports = profile.observed_ports.clone();
        entry.dto.domains = profile.domains.clone();
        entry.dto.lolbin_rule = profile.lolbin_rule.clone();
    }

    for rule in rules {
        if !rule.enabled || !rule.kind.eq_ignore_ascii_case("program") || rule.remote_ip.is_some() {
            continue;
        }
        let action = rule.action.trim().to_ascii_lowercase();
        if action != "allow" && action != "block" {
            continue;
        }
        if rule.value.trim().is_empty() {
            continue;
        }
        let entry = permission_entry(&mut map, &rule.value, "");
        if action == "allow" {
            entry.dto.allowed = true;
            if !rule.group.trim().is_empty() {
                entry.dto.group = rule.group.trim().to_string();
            }
        } else {
            entry.dto.blocked = true;
        }
    }

    for prompt in &prompts.pending {
        if prompt.process_path.trim().is_empty() {
            continue;
        }
        let entry = permission_entry(&mut map, &prompt.process_path, &prompt.process_name);
        entry.dto.pending = true;
        entry.history_seen = true;
        entry.dto.last_attempt_unix_ms = entry.dto.last_attempt_unix_ms.max(prompt.time_unix_ms);
        entry.dto.blocked_count = entry.dto.blocked_count.saturating_add(1);
    }

    for prompt in &prompts.history {
        if prompt.process_path.trim().is_empty() {
            continue;
        }
        let entry = permission_entry(&mut map, &prompt.process_path, &prompt.process_name);
        entry.history_seen = true;
        entry.dto.last_attempt_unix_ms = entry.dto.last_attempt_unix_ms.max(prompt.time_unix_ms);
        let status = prompt.status.trim().to_ascii_lowercase();
        if matches!(
            status.as_str(),
            "blocked" | "blocked_target" | "ignored" | "pending"
        ) {
            entry.dto.blocked_count = entry.dto.blocked_count.saturating_add(1);
        }
    }

    let mut programs: Vec<NetworkPermissionDto> = map
        .into_values()
        .map(|entry| {
            let mut dto = entry.dto;
            if dto.blocked {
                dto.allowed = false;
            }
            dto.state = if dto.allowed {
                "allowed".to_string()
            } else if dto.pending {
                "pending".to_string()
            } else if dto.blocked || entry.history_seen || dto.blocked_count > 0 {
                "blocked".to_string()
            } else if entry.observed_profile {
                "observed".to_string()
            } else {
                "blocked".to_string()
            };
            dto
        })
        .collect();
    programs.sort_by(|a, b| {
        let rank = |state: &str| match state {
            "pending" => 0,
            "blocked" => 1,
            "allowed" => 2,
            _ => 3,
        };
        rank(&a.state)
            .cmp(&rank(&b.state))
            .then(b.last_attempt_unix_ms.cmp(&a.last_attempt_unix_ms))
            .then(b.last_seen_unix_ms.cmp(&a.last_seen_unix_ms))
            .then_with(|| {
                a.path
                    .to_ascii_lowercase()
                    .cmp(&b.path.to_ascii_lowercase())
            })
    });
    let pending_count = programs.iter().filter(|p| p.state == "pending").count();
    let blocked_count = programs
        .iter()
        .filter(|p| p.state == "pending" || p.state == "blocked")
        .count();
    let allowed_count = programs.iter().filter(|p| p.state == "allowed").count();
    NetworkPermissionsView {
        total: programs.len(),
        programs,
        pending_count,
        blocked_count,
        allowed_count,
    }
}

/// 进程事件计数器：只做单调递增，回调线程无锁。
struct EventRecorder {
    events_seen: Arc<AtomicU64>,
    lolbin_matches: Arc<AtomicU64>,
}

impl EventRecorder {
    fn record(&self, event: &ProcessEvent) {
        self.events_seen.fetch_add(1, Ordering::Relaxed);
        if matches!(
            event,
            ProcessEvent::Start {
                lolbin_rule: Some(_),
                ..
            }
        ) {
            self.lolbin_matches.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// 处理单条进程事件：更新程序画像（含 LOLBin 规则）并发布遥测。
fn handle_process_event(
    shared: &ServiceShared,
    profiles: &Arc<Mutex<ProgramProfileStore>>,
    event: ProcessEvent,
) {
    match event {
        ProcessEvent::Start {
            observed_unix_ms,
            pid,
            parent_pid,
            parent_start_unix_ms,
            process_start_unix_ms,
            name,
            path,
            command_line,
            lolbin_rule,
            is_seeded,
        } => {
            let parent_path = if parent_pid > 0 {
                shared.process.parent_path(parent_pid)
            } else {
                None
            };
            {
                let mut store = profiles.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(process_path) = path.as_deref() {
                    store.observe_process(process_path, &name, observed_unix_ms);
                    if let Some(rule) = lolbin_rule.as_deref() {
                        store.set_lolbin_rule(process_path, rule, observed_unix_ms);
                    }
                    if let Some(parent) = parent_path.as_deref() {
                        store.observe_child(parent, &name, observed_unix_ms);
                    }
                }
            }
            let image_path = path.unwrap_or_default();
            if !image_path.trim().is_empty() {
                shared.incidents.publish(TelemetryEvent::ProcessStart {
                    observed_unix_ms,
                    source_time_unix_ms: None,
                    source: "processmon".to_string(),
                    identity: ProcessIdentity {
                        pid,
                        start_unix_ms: process_start_unix_ms,
                    },
                    parent: parent_start_unix_ms.map(|start_unix_ms| ProcessIdentity {
                        pid: parent_pid,
                        start_unix_ms,
                    }),
                    parent_pid,
                    image_path,
                    command_line,
                    lolbin_rule,
                    is_seeded,
                });
            }
        }
        ProcessEvent::Stop {
            observed_unix_ms,
            pid,
            process_start_unix_ms,
            stop_unix_ms,
        } => {
            shared.incidents.publish(TelemetryEvent::ProcessStop {
                observed_unix_ms,
                source: "processmon".to_string(),
                identity: ProcessIdentity {
                    pid,
                    start_unix_ms: process_start_unix_ms,
                },
                stop_unix_ms,
            });
        }
    }
}

fn sleep_interruptible(stop: &AtomicBool, total: Duration) -> bool {
    let deadline = std::time::Instant::now() + total;
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return true;
        }
        thread::sleep((deadline - now).min(SLEEP_CHUNK));
    }
}

fn flow_poll_loop(
    stop: Arc<AtomicBool>,
    weak_shared: Weak<ServiceShared>,
    profiles: Arc<Mutex<ProgramProfileStore>>,
    log: FileLog,
) {
    let mut cache = ProcessPathCache::new();
    let mut seen: HashMap<String, i64> = HashMap::new();
    let mut last_error_log: Option<std::time::Instant> = None;
    while !stop.load(Ordering::SeqCst) {
        if !sleep_interruptible(&stop, Duration::from_secs(FLOW_POLL_INTERVAL_SECS)) {
            break;
        }
        let now = clock::now_unix_ms();
        let connections = match scan_tcp_connections_with_cache(&mut cache) {
            Ok(list) => list,
            Err(err) => {
                let should_log = last_error_log
                    .map(|last| last.elapsed() >= Duration::from_secs(60))
                    .unwrap_or(true);
                if should_log {
                    log.warn("WAG-PROC-FLOW", format!("扫描 TCP 连接失败: {err}"));
                    last_error_log = Some(std::time::Instant::now());
                }
                continue;
            }
        };
        let mut current_keys: HashSet<String> = HashSet::new();
        for conn in &connections {
            if conn.pid == 0 {
                continue;
            }
            if matches!(conn.state, TcpState::Listen) {
                continue;
            }
            let remote_ip = conn.remote.ip();
            if remote_ip.is_unspecified() || remote_ip.is_loopback() {
                continue;
            }
            let remote_port = conn.remote.port();
            let local_port = conn.local.port();
            if remote_port == 0 || local_port == 0 {
                continue;
            }
            let key = format!(
                "{}|{}|{}|{}|TCP",
                conn.pid, remote_ip, remote_port, local_port
            );
            current_keys.insert(key.clone());
            if seen.insert(key.clone(), now).is_some() {
                continue;
            }
            let Some(shared) = weak_shared.upgrade() else {
                return;
            };
            let process_name = conn.process.process_name.clone();
            let process_path = if conn.process.path.trim().is_empty() {
                None
            } else {
                Some(conn.process.path.clone())
            };
            let outbound = true;
            let tcp_connect = matches!(
                conn.state,
                TcpState::SynSent | TcpState::SynReceived | TcpState::Established
            );
            shared.ids.observe_flow(FlowObservation {
                pid: conn.pid,
                process_name: process_name.clone(),
                process_path: process_path.clone(),
                remote_ip: remote_ip.to_string(),
                remote_port,
                local_ip: conn.local.ip().to_string(),
                local_port,
                protocol: "TCP".to_string(),
                outbound,
                bytes: 0,
                tcp_connect,
                timestamp_ms: now,
            });
            if let Some(path) = process_path.as_deref() {
                let mut store = profiles.lock().unwrap_or_else(|e| e.into_inner());
                store.observe_network(path, now, Some(remote_port), None);
            }
            let identity = {
                let table = shared
                    .process
                    .table
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                table
                    .get(conn.pid)
                    .map(|info| ProcessIdentity {
                        pid: conn.pid,
                        start_unix_ms: info.start_unix_ms,
                    })
                    .unwrap_or(ProcessIdentity {
                        pid: conn.pid,
                        start_unix_ms: 0,
                    })
            };
            shared.incidents.publish(TelemetryEvent::Flow {
                observed_unix_ms: now,
                source_time_unix_ms: None,
                source: "flowpoller".to_string(),
                identity,
                process_name,
                process_path,
                remote: remote_ip.to_string(),
                remote_port: u32::from(remote_port),
                protocol: "TCP".to_string(),
                outbound,
            });
        }
        // 有界清理：移除已消失连接；极端情况下清空重新计数。
        seen.retain(|key, _| current_keys.contains(key));
        if seen.len() > MAX_SEEN_FLOWS {
            seen.clear();
        }
    }
}

/// 进程服务模块（order 15，不可重启）。
pub struct ProcessModule {
    service: Mutex<Option<Arc<ProcessService>>>,
}

impl ProcessModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for ProcessModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for ProcessModule {
    fn name(&self) -> &'static str {
        "process"
    }

    fn order(&self) -> u32 {
        15
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.process.clone());
        shared.process.start(shared)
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_paths(tag: &str) -> (std::path::PathBuf, AppPaths, FileLog) {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-process-svc-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        (base, paths, log)
    }

    #[test]
    fn profile_save_and_reload_roundtrip() {
        let (base, paths, log) = temp_paths("profile");
        let service = ProcessService::new(&paths, log.clone());
        {
            let mut store = service.lock_profiles();
            store.observe_process(r"C:\Apps\Demo.exe", "Demo.exe", 1000);
            store.save().unwrap();
        }
        let reloaded = ProcessService::new(&paths, log);
        assert!(reloaded.profile_count() >= 1);
        let store = reloaded.lock_profiles();
        assert!(store.get(r"C:\Apps\Demo.exe").is_some());
        drop(store);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn query_process_paths_returns_current_process() {
        let (base, paths, log) = temp_paths("query");
        let service = ProcessService::new(&paths, log);
        let pid = std::process::id();
        let map = service.query_process_paths(&[pid]);
        assert!(map.contains_key(&pid), "应能查询到当前进程路径: {map:?}");
        let all = service.query_process_paths(&[]);
        assert!(!all.is_empty());
        let _ = std::fs::remove_dir_all(base);
    }

    fn start_event(path: &str, name: &str, lolbin_rule: Option<&str>) -> ProcessEvent {
        ProcessEvent::Start {
            observed_unix_ms: 5000,
            pid: 4321,
            parent_pid: 0,
            parent_start_unix_ms: None,
            process_start_unix_ms: 4000,
            name: name.to_string(),
            path: Some(path.to_string()),
            command_line: None,
            lolbin_rule: lolbin_rule.map(str::to_string),
            is_seeded: false,
        }
    }

    fn stop_event() -> ProcessEvent {
        ProcessEvent::Stop {
            observed_unix_ms: 6000,
            pid: 4321,
            process_start_unix_ms: 4000,
            stop_unix_ms: 6000,
        }
    }

    #[test]
    fn health_reflects_profiles_and_event_counters() {
        let (base, paths, log) = temp_paths("health");
        let service = ProcessService::new(&paths, log);
        let initial = service.health();
        assert!(!initial.monitor_running);
        assert_eq!(initial.events_seen, 0);
        assert_eq!(initial.events_lost, 0);
        assert_eq!(initial.lolbin_matches, 0);
        assert_eq!(initial.profile_count, 0);
        assert_eq!(initial.table_entries, service.table_snapshot().len());

        {
            let mut store = service.lock_profiles();
            store.observe_process(r"C:\Apps\Shell.exe", "Shell.exe", 1000);
            store.set_lolbin_rule(r"C:\Apps\Shell.exe", "lolbin:cmd", 1000);
        }
        let recorder = EventRecorder {
            events_seen: service.events_seen.clone(),
            lolbin_matches: service.lolbin_matches.clone(),
        };
        recorder.record(&start_event(
            r"C:\Apps\Shell.exe",
            "Shell.exe",
            Some("lolbin:cmd"),
        ));
        recorder.record(&start_event(r"C:\Apps\Plain.exe", "Plain.exe", None));
        recorder.record(&stop_event());

        let health = service.health();
        assert!(!health.monitor_running);
        assert_eq!(health.events_seen, 3);
        assert_eq!(health.events_lost, 0);
        assert_eq!(health.lolbin_matches, 1);
        assert_eq!(health.profile_count, 1);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn query_profiles_maps_fields_and_sorts_deterministically() {
        let (base, paths, log) = temp_paths("profiles");
        let service = ProcessService::new(&paths, log);
        {
            let mut store = service.lock_profiles();
            store.observe_process(r"C:\C\Old.exe", "Old.exe", 1000);
            store.observe_process(r"C:\B\App.exe", "App.exe", 2000);
            store.observe_process(r"C:\A\Tool.exe", "Tool.exe", 2000);
            store.observe_child(r"C:\B\App.exe", "cmd.exe", 2100);
            store.observe_network(r"C:\B\App.exe", 2200, Some(443), Some("example.com"));
            store.set_lolbin_rule(r"C:\B\App.exe", "lolbin:cmd", 2200);
        }
        let view = service.query_profiles();
        assert_eq!(view.total, 3);
        assert_eq!(view.profiles.len(), 3);
        let order: Vec<&str> = view.profiles.iter().map(|p| p.path.as_str()).collect();
        assert_eq!(
            order,
            vec![r"C:\B\App.exe", r"C:\A\Tool.exe", r"C:\C\Old.exe"]
        );
        let app = &view.profiles[0];
        assert_eq!(app.name, "App.exe");
        assert_eq!(app.first_seen_unix_ms, 2000);
        assert_eq!(app.last_seen_unix_ms, 2200);
        assert_eq!(app.run_count, 1);
        assert_eq!(app.child_names, vec!["cmd.exe".to_string()]);
        assert_eq!(app.observed_ports, vec![443]);
        assert_eq!(app.domains, vec!["example.com".to_string()]);
        assert_eq!(app.lolbin_rule.as_deref(), Some("lolbin:cmd"));
        assert_eq!(view.profiles[1].lolbin_rule, None);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn network_permissions_merge_profiles_rules_and_prompts() {
        let profile = ProcessProfileDto {
            path: r"C:\Apps\Blocked.exe".to_string(),
            name: "Blocked.exe".to_string(),
            last_seen_unix_ms: 1000,
            domains: vec!["example.com".to_string()],
            ..Default::default()
        };
        let allowed_profile = ProcessProfileDto {
            path: r"C:\Apps\Allowed.exe".to_string(),
            name: "Allowed.exe".to_string(),
            ..Default::default()
        };
        let observed_profile = ProcessProfileDto {
            path: r"C:\Apps\Observed.exe".to_string(),
            name: "Observed.exe".to_string(),
            ..Default::default()
        };
        let rules = vec![
            RuleDto {
                name: "allow-1".to_string(),
                kind: "program".to_string(),
                value: r"C:\Apps\Allowed.exe".to_string(),
                action: "allow".to_string(),
                expiry: "permanent".to_string(),
                scope: "all".to_string(),
                group: "Work".to_string(),
                enabled: true,
                remote_ip: None,
            },
            RuleDto {
                name: "block-rule".to_string(),
                kind: "program".to_string(),
                value: r"C:\Apps\ExplicitBlock.exe".to_string(),
                action: "block".to_string(),
                expiry: "permanent".to_string(),
                scope: "all".to_string(),
                group: String::new(),
                enabled: true,
                remote_ip: None,
            },
        ];
        let prompts = FirstRequestPromptView {
            pending: vec![contracts::FirstRequestPromptDto {
                process_path: r"C:\Apps\Pending.exe".to_string(),
                process_name: "Pending.exe".to_string(),
                time_unix_ms: 3000,
                status: "pending".to_string(),
                ..Default::default()
            }],
            history: vec![contracts::FirstRequestPromptDto {
                process_path: r"C:\Apps\Blocked.exe".to_string(),
                process_name: "Blocked.exe".to_string(),
                time_unix_ms: 2000,
                status: "blocked".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let view = build_network_permissions(
            &[profile, allowed_profile, observed_profile],
            &rules,
            &prompts,
        );
        assert_eq!(view.pending_count, 1);
        assert_eq!(view.allowed_count, 1);
        let find = |path: &str| {
            view.programs
                .iter()
                .find(|program| program.path == path)
                .unwrap_or_else(|| panic!("missing {path}"))
        };
        assert_eq!(find(r"C:\Apps\Blocked.exe").state, "blocked");
        assert_eq!(find(r"C:\Apps\Blocked.exe").blocked_count, 1);
        assert_eq!(find(r"C:\Apps\Pending.exe").state, "pending");
        assert_eq!(find(r"C:\Apps\Allowed.exe").state, "allowed");
        assert_eq!(find(r"C:\Apps\Allowed.exe").group, "Work");
        assert_eq!(find(r"C:\Apps\ExplicitBlock.exe").state, "blocked");
        assert_eq!(find(r"C:\Apps\Observed.exe").state, "observed");
    }

    #[test]
    fn network_permissions_prefer_block_over_stale_allow() {
        let rules = vec![
            RuleDto {
                name: "allow-stale".to_string(),
                kind: "program".to_string(),
                value: r"C:\Apps\Revoked.exe".to_string(),
                action: "allow".to_string(),
                expiry: "permanent".to_string(),
                scope: "all".to_string(),
                group: String::new(),
                enabled: true,
                remote_ip: None,
            },
            RuleDto {
                name: "block-revoked".to_string(),
                kind: "program".to_string(),
                value: r"C:\Apps\Revoked.exe".to_string(),
                action: "block".to_string(),
                expiry: "permanent".to_string(),
                scope: "all".to_string(),
                group: String::new(),
                enabled: true,
                remote_ip: None,
            },
        ];
        let view = build_network_permissions(&[], &rules, &FirstRequestPromptView::default());
        let revoked = view
            .programs
            .iter()
            .find(|program| program.path == r"C:\Apps\Revoked.exe")
            .unwrap();
        assert_eq!(revoked.state, "blocked");
        assert!(revoked.blocked);
        assert!(!revoked.allowed);
        assert_eq!(view.blocked_count, 1);
        assert_eq!(view.allowed_count, 0);
    }

    #[test]
    fn process_start_event_records_lolbin_rule_on_profile() {
        let (base, paths, log) = temp_paths("event");
        let shared = ServiceShared::new(paths, log);
        let profiles = shared.process.profiles.clone();
        handle_process_event(
            &shared,
            &profiles,
            start_event(
                r"C:\Windows\System32\cmd.exe",
                "cmd.exe",
                Some("lolbin:cmd"),
            ),
        );
        handle_process_event(
            &shared,
            &profiles,
            start_event(r"C:\Windows\notepad.exe", "notepad.exe", None),
        );
        let view = shared.process.query_profiles();
        assert_eq!(view.total, 2);
        let cmd = view
            .profiles
            .iter()
            .find(|profile| profile.path == r"C:\Windows\System32\cmd.exe")
            .expect("cmd profile");
        assert_eq!(cmd.lolbin_rule.as_deref(), Some("lolbin:cmd"));
        assert_eq!(cmd.run_count, 1);
        let notepad = view
            .profiles
            .iter()
            .find(|profile| profile.path == r"C:\Windows\notepad.exe")
            .expect("notepad profile");
        assert_eq!(notepad.lolbin_rule, None);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn health_reports_monitor_lifecycle_start_and_stop() {
        let (base, paths, log) = temp_paths("health-monitor");
        let shared = ServiceShared::new(paths, log);
        assert!(!shared.process.health().monitor_running);
        shared.process.start(&shared).expect("process start");
        let running = shared.process.health();
        assert!(running.monitor_running);
        assert!(running.table_entries > 0);
        assert_eq!(running.events_lost, 0);
        shared.process.stop();
        let stopped = shared.process.health();
        assert!(!stopped.monitor_running);
        assert_eq!(stopped.events_lost, 0);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn module_start_stop_is_idempotent_and_non_admin_safe() {
        let (base, paths, log) = temp_paths("module");
        let shared = ServiceShared::new(paths, log);
        let module = ProcessModule::new();
        let detail = module.start(&shared).expect("process start");
        assert!(!detail.is_empty());
        // 重复 start 幂等
        let detail_again = module.start(&shared).expect("process start again");
        assert!(!detail_again.is_empty());
        std::thread::sleep(Duration::from_millis(120));
        module.stop();
        module.stop();
        // 重启后再停止
        let _ = module.start(&shared).expect("restart");
        module.stop();
        let _ = std::fs::remove_dir_all(base);
    }
}
