//! 首次联网拦截询问：WFP 首次请求守卫会话、待处理提示与用户决策。

use crate::module::{ServiceModule, ServiceShared};
use crate::rules::RuleManager;
use contracts::{
    FirstRequestPromptConfigureRequest, FirstRequestPromptDecisionRequest, FirstRequestPromptDto,
    FirstRequestPromptView,
};
use corelib::{clock, AppPaths, FileLog, JsonStateFile, TcpConnection, TcpState};
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use wfp::{
    is_lan_address, normalize_process_path, subscribe_block_events, BlockEvent, BlockSubscription,
    FirstRequestSession,
};

const STATE_SCHEMA: u32 = 1;
const STATE_FILE_NAME: &str = "first-request-prompts.json";
const MAX_PENDING: usize = 64;
const MAX_HISTORY: usize = 200;

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PromptState {
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    allow_lan: bool,
    /// 旧版本自动基线字段，仅保留兼容旧状态文件，不再作为放行依据。
    #[serde(default)]
    baseline_paths: Vec<String>,
    #[serde(default)]
    pending: Vec<FirstRequestPromptDto>,
    #[serde(default)]
    history: Vec<FirstRequestPromptDto>,
    #[serde(default)]
    seq: u64,
}

impl Default for PromptState {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_lan: false,
            baseline_paths: Vec::new(),
            pending: Vec::new(),
            history: Vec::new(),
            seq: 0,
        }
    }
}

struct WorkerHandle {
    stop: Arc<AtomicBool>,
    join: JoinHandle<()>,
}

/// 首次请求守卫服务。
pub struct FirstRequestGuardService {
    log: FileLog,
    state_file: JsonStateFile<PromptState>,
    state: Mutex<PromptState>,
    active: AtomicBool,
    last_error: Mutex<Option<String>>,
    session: Mutex<Option<FirstRequestSession>>,
    subscription: Mutex<Option<BlockSubscription>>,
    worker: Mutex<Option<WorkerHandle>>,
    rules: Arc<RuleManager>,
    shared: OnceLock<Weak<ServiceShared>>,
    self_ref: OnceLock<Weak<FirstRequestGuardService>>,
}

impl FirstRequestGuardService {
    pub fn new(paths: &AppPaths, log: FileLog, rules: Arc<RuleManager>) -> Self {
        let state_file =
            JsonStateFile::new(paths.service_state_file(STATE_FILE_NAME), STATE_SCHEMA);
        let mut state = match state_file.load() {
            Ok(Some(outcome)) => outcome.value,
            Ok(None) => PromptState::default(),
            Err(err) => {
                log.warn(
                    "WAG-FIRSTREQ-901",
                    format!("读取首次请求提示状态失败，使用默认值: {err}"),
                );
                PromptState::default()
            }
        };
        if state.pending.len() > MAX_PENDING {
            let excess = state.pending.len() - MAX_PENDING;
            state.pending.drain(..excess);
        }
        if state.history.len() > MAX_HISTORY {
            let excess = state.history.len() - MAX_HISTORY;
            state.history.drain(..excess);
        }
        state.baseline_paths = dedup_paths(state.baseline_paths);
        for prompt in state.pending.iter_mut().chain(state.history.iter_mut()) {
            if !prompt.process_path.trim().is_empty() {
                prompt.process_path = normalize_process_path(&prompt.process_path);
            }
        }
        state
            .pending
            .retain(|prompt| is_promptable_process_path(&prompt.process_path));
        state
            .history
            .retain(|prompt| is_promptable_process_path(&prompt.process_path));
        Self {
            log,
            state_file,
            state: Mutex::new(state),
            active: AtomicBool::new(false),
            last_error: Mutex::new(None),
            session: Mutex::new(None),
            subscription: Mutex::new(None),
            worker: Mutex::new(None),
            rules,
            shared: OnceLock::new(),
            self_ref: OnceLock::new(),
        }
    }

    pub fn bind_self(&self, this: &Arc<Self>) {
        let _ = self.self_ref.set(Arc::downgrade(this));
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, PromptState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn persist(&self) {
        let state = self.lock_state().clone();
        if let Err(err) = self.state_file.save(&state) {
            self.log.warn(
                "WAG-FIRSTREQ-902",
                format!("保存首次请求提示状态失败: {err}"),
            );
        }
    }

    fn set_last_error(&self, message: Option<String>) {
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = message;
    }

    fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 系统/自身放行扩展列表（仅包含实际存在的文件）。
    fn extras() -> Vec<String> {
        let mut extras = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            extras.push(exe.to_string_lossy().into_owned());
            if let Some(dir) = exe.parent() {
                let ui = dir.join("ui.exe");
                if ui.is_file() {
                    extras.push(ui.to_string_lossy().into_owned());
                }
            }
        }
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        for name in [
            "svchost.exe",
            "lsass.exe",
            "services.exe",
            "wininit.exe",
            "csrss.exe",
            "smss.exe",
            "winlogon.exe",
            "explorer.exe",
            "spoolsv.exe",
            "dwm.exe",
        ] {
            let candidate = format!(r"{root}\System32\{name}");
            if Path::new(&candidate).is_file() {
                extras.push(candidate);
            }
        }
        extras
    }

    fn allowed_paths(&self) -> Vec<String> {
        dedup_paths(Self::extras())
    }

    fn refresh_session(&self) -> Result<(), String> {
        let allowed = self.allowed_paths();
        let allow_lan = self.lock_state().allow_lan;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = guard.as_mut() {
            session
                .refresh(&allowed, allow_lan)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn terminate_lan_connections(&self) -> usize {
        let allowed = self.allowed_paths();
        let rules = self.rules.clone();
        corelib::close_tcp_connections_matching(|conn| {
            if !is_lan_connection_candidate(conn) {
                return false;
            }
            let path = conn.process.path.as_str();
            if allowed
                .iter()
                .any(|candidate| rules::paths_equal(candidate, path))
            {
                return false;
            }
            !rules.allows_program_any(path)
        })
    }

    fn stop_runtime(&self) {
        self.active.store(false, Ordering::SeqCst);
        self.rules.set_firewall_active(false);
        // 先取消订阅，回调与发送端随之释放；再停会话与线程。
        let subscription = self
            .subscription
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        drop(subscription);
        let session = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(session) = session {
            session.stop();
        }
        if let Some(worker) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            worker.stop.store(true, Ordering::SeqCst);
            let _ = worker.join.join();
        }
    }

    fn start_runtime(&self, shared: Option<&Arc<ServiceShared>>) -> String {
        self.stop_runtime();
        let allowed = self.allowed_paths();
        let allow_lan = self.lock_state().allow_lan;
        let (tx, rx) = mpsc::channel::<BlockEvent>();
        let subscription = match subscribe_block_events(move |event| {
            let _ = tx.send(event);
        }) {
            Ok(sub) => sub,
            Err(err) => {
                let message = format!("订阅 WFP 拦截事件失败: {err}");
                self.set_last_error(Some(message.clone()));
                self.log.warn("WAG-FIRSTREQ-001", &message);
                return format!("白名单防火墙未激活：{message}");
            }
        };
        let session = match FirstRequestSession::start(&allowed, allow_lan) {
            Ok(session) => session,
            Err(err) => {
                drop(subscription);
                let message = format!("启动白名单防火墙 WFP 会话失败: {err}");
                self.set_last_error(Some(message.clone()));
                self.log.warn("WAG-FIRSTREQ-002", &message);
                return format!("白名单防火墙未激活：{message}");
            }
        };
        *self.subscription.lock().unwrap_or_else(|e| e.into_inner()) = Some(subscription);
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = Some(session);
        self.set_last_error(None);
        self.active.store(true, Ordering::SeqCst);
        self.rules.set_firewall_active(true);
        let closed = self.rules.terminate_blocked_connections();
        if closed > 0 {
            self.log.info(
                "WAG-FIRSTREQ-008",
                format!("防火墙启用时已断开已禁止程序的现有连接 {closed} 条"),
            );
        }
        if !allow_lan {
            let closed_lan = self.terminate_lan_connections();
            if closed_lan > 0 {
                self.log.info(
                    "WAG-FIRSTREQ-009",
                    format!("未允许局域网流量时已断开现有局域网连接 {closed_lan} 条"),
                );
            }
        }

        let weak = self.self_ref.get().cloned().unwrap_or_else(Weak::new);
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let log = self.log.clone();
        match thread::Builder::new()
            .name("wag-first-request".to_string())
            .spawn(move || {
                while !worker_stop.load(Ordering::SeqCst) {
                    match rx.recv_timeout(Duration::from_millis(200)) {
                        Ok(event) => {
                            let Some(service) = weak.upgrade() else {
                                break;
                            };
                            service.handle_block_event(event, clock::now_unix_ms());
                        }
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
                log.info("WAG-FIRSTREQ-005", "首次请求处理线程已退出");
            }) {
            Ok(join) => {
                *self.worker.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(WorkerHandle { stop, join });
            }
            Err(err) => {
                let message = format!("创建首次请求处理线程失败: {err}");
                self.set_last_error(Some(message.clone()));
                self.active.store(false, Ordering::SeqCst);
                self.log.error("WAG-FIRSTREQ-003", &message);
            }
        }
        let _ = shared;
        format!(
            "白名单防火墙运行中（内置放行 {} 个程序，局域网放行 {}）",
            allowed.len(),
            allow_lan
        )
    }

    /// 启动白名单防火墙：加载状态、订阅 WFP 拦截事件并启动默认阻止会话。
    pub fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        let _ = self.shared.set(Arc::downgrade(shared));
        let enabled = self.lock_state().enabled;
        if !enabled {
            self.active.store(false, Ordering::SeqCst);
            return Ok("白名单防火墙未启用".to_string());
        }
        let detail = self.start_runtime(Some(shared));
        Ok(detail)
    }

    /// 停止线程/订阅/会话并保存状态（不清 pending）。
    pub fn stop(&self) {
        self.stop_runtime();
        self.persist();
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    pub fn module_status(&self) -> (bool, bool, Option<String>) {
        let enabled = self.lock_state().enabled;
        (
            enabled,
            self.active.load(Ordering::SeqCst),
            self.last_error(),
        )
    }

    pub fn query(&self) -> FirstRequestPromptView {
        let state = self.lock_state();
        FirstRequestPromptView {
            enabled: state.enabled,
            active: self.active.load(Ordering::SeqCst),
            allow_lan: state.allow_lan,
            pending: state.pending.clone(),
            history: state.history.clone(),
            baseline_count: 0,
            last_error: self.last_error(),
        }
    }

    pub fn configure(
        &self,
        request: &FirstRequestPromptConfigureRequest,
    ) -> FirstRequestPromptView {
        let shared = self.shared.get().and_then(Weak::upgrade);
        let mut changed = false;
        let mut need_start = false;
        let mut need_stop = false;
        let mut need_refresh = false;
        let mut lan_disabled = false;
        {
            let mut state = self.lock_state();
            if let Some(enabled) = request.enabled {
                if state.enabled != enabled {
                    state.enabled = enabled;
                    changed = true;
                    if enabled {
                        need_start = true;
                    } else {
                        need_stop = true;
                        // 关闭防火墙时清空待处理提示（不追加历史）。
                        state.pending.clear();
                    }
                }
            }
            if let Some(allow_lan) = request.allow_lan {
                if state.allow_lan != allow_lan {
                    state.allow_lan = allow_lan;
                    changed = true;
                    need_refresh = true;
                    if !allow_lan {
                        lan_disabled = true;
                    }
                }
            }
            if request.reset_baseline == Some(true) {
                state.baseline_paths.clear();
                changed = true;
            }
        }
        if need_stop {
            self.stop_runtime();
        }
        if changed {
            self.persist();
        }
        if need_start {
            let _ = self.start_runtime(shared.as_ref());
        } else if need_refresh && self.active.load(Ordering::SeqCst) {
            if let Err(err) = self.refresh_session() {
                self.set_last_error(Some(format!("刷新白名单防火墙会话失败: {err}")));
            }
        }
        if lan_disabled && !need_start && self.active.load(Ordering::SeqCst) {
            let closed_lan = self.terminate_lan_connections();
            if closed_lan > 0 {
                self.log.info(
                    "WAG-FIRSTREQ-009",
                    format!("关闭局域网放行后已断开现有局域网连接 {closed_lan} 条"),
                );
            }
        }
        self.persist();
        self.query()
    }

    /// 清空首次联网提示的待处理、历史和旧基线数据，保留防火墙开关。
    pub fn clear_data(&self) -> FirstRequestPromptView {
        {
            let mut state = self.lock_state();
            state.pending.clear();
            state.history.clear();
            state.baseline_paths.clear();
        }
        self.persist();
        self.query()
    }

    /// 应用用户对一条待处理提示的决策。
    pub fn decide(
        &self,
        request: &FirstRequestPromptDecisionRequest,
    ) -> Result<FirstRequestPromptView, String> {
        let action = request.action.trim().to_ascii_lowercase();
        if !matches!(
            action.as_str(),
            "allow" | "block" | "allow_target" | "block_target" | "ignore"
        ) {
            return Err(format!("不支持的决策动作: {}", request.action));
        }
        let prompt = {
            let state = self.lock_state();
            state
                .pending
                .iter()
                .find(|item| item.id == request.prompt_id)
                .cloned()
                .ok_or_else(|| format!("未找到待处理提示: {}", request.prompt_id))?
        };
        let target = request
            .target_ip
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .or_else(|| {
                if prompt.remote_address.trim().is_empty() {
                    None
                } else {
                    Some(prompt.remote_address.trim().to_string())
                }
            });
        let is_target_action = matches!(action.as_str(), "allow_target" | "block_target");
        if is_target_action && target.as_deref().is_none() {
            return Err(format!("动作 {action} 需要目标 IP。"));
        }
        if action != "ignore" {
            self.rules
                .apply_first_request_decision(&prompt.process_path, &action, target.as_deref())
                .map_err(|err| err.to_string())?;
        }
        let decided_unix_ms = clock::now_unix_ms();
        let status = match action.as_str() {
            "allow" => "allowed",
            "block" => "blocked",
            "allow_target" => "allowed_target",
            "block_target" => "blocked_target",
            _ => "ignored",
        };
        let mut record = prompt.clone();
        record.status = status.to_string();
        record.decision_target = if is_target_action {
            target.clone()
        } else {
            None
        };
        record.decided_unix_ms = Some(decided_unix_ms);

        {
            let mut state = self.lock_state();
            state.pending.retain(|item| item.id != prompt.id);
            state.history.push(record);
            if state.history.len() > MAX_HISTORY {
                let excess = state.history.len() - MAX_HISTORY;
                state.history.drain(..excess);
            }
        }
        self.persist();
        self.log.info(
            "WAG-FIRSTREQ-004",
            format!(
                "首次请求决策 {}: {} -> {status}",
                prompt.id, prompt.process_path
            ),
        );
        Ok(self.query())
    }

    fn handle_block_event_inner(&self, event: BlockEvent, now_ms: i64, require_filter: bool) {
        if require_filter {
            if !self.active.load(Ordering::SeqCst) {
                return;
            }
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let Some(session) = guard.as_ref() else {
                return;
            };
            if !session.is_block_filter(event.filter_id) {
                return;
            }
        }
        let raw_path = normalize_process_path(event.process_path.trim());
        if raw_path.is_empty() || !Path::new(&raw_path).is_absolute() {
            return;
        }
        let normalized = std::path::absolute(Path::new(&raw_path))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| raw_path.clone());
        if !Path::new(&normalized)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            return;
        }
        let (allowed, allow_lan) = {
            let state = self.lock_state();
            (self.allowed_paths(), state.allow_lan)
        };
        if allow_lan && is_lan_address(&event.remote_address) {
            return;
        }
        if allowed
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(&normalized))
        {
            return;
        }
        if self.rules.allows_program_any(&normalized) {
            return;
        }
        if self.rules.blocks_program_any(&normalized) {
            return;
        }
        // 兼容旧状态：历史中最近一次明确拒绝联网的程序也不再弹窗。
        let history_blocked = {
            let state = self.lock_state();
            state
                .history
                .iter()
                .rev()
                .find(|item| {
                    !item.process_path.trim().is_empty()
                        && rules::paths_equal(&item.process_path, &normalized)
                })
                .map(|item| {
                    matches!(
                        item.status.trim().to_ascii_lowercase().as_str(),
                        "blocked" | "blocked_target"
                    )
                })
                .unwrap_or(false)
        };
        if history_blocked {
            return;
        }
        // 若已有规则覆盖该路径且当前会话已放行，也跳过。
        if let Ok(session) = self.session.lock() {
            if let Some(session) = session.as_ref() {
                if session
                    .permitted()
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(&normalized))
                {
                    return;
                }
            }
        }
        let pid = self
            .shared
            .get()
            .and_then(Weak::upgrade)
            .and_then(|shared| shared.process.find_pid_by_path(&normalized))
            .unwrap_or(0);
        let process_name = Path::new(&normalized)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let protocol = match event.protocol {
            6 => "TCP".to_string(),
            17 => "UDP".to_string(),
            other => other.to_string(),
        };
        let time_unix_ms = if event.time_unix_ms > 0 {
            event.time_unix_ms
        } else {
            now_ms
        };
        let mut dropped_full = false;
        {
            let mut state = self.lock_state();
            if state
                .pending
                .iter()
                .any(|item| item.process_path.eq_ignore_ascii_case(&normalized))
            {
                return;
            }
            if state.pending.len() >= MAX_PENDING {
                dropped_full = true;
            } else {
                state.seq = state.seq.wrapping_add(1);
                let seq = state.seq;
                state.pending.push(FirstRequestPromptDto {
                    id: format!("fr-{seq}"),
                    time_unix_ms,
                    pid,
                    process_name,
                    process_path: normalized.clone(),
                    remote_address: event.remote_address.clone(),
                    remote_port: u32::from(event.remote_port),
                    protocol,
                    status: "pending".to_string(),
                    decision_target: None,
                    decided_unix_ms: None,
                });
            }
        }
        if dropped_full {
            self.log.warn(
                "WAG-FIRSTREQ-006",
                format!("待处理提示已满（{MAX_PENDING}），丢弃: {normalized}"),
            );
            return;
        }
        self.persist();
        self.log.info(
            "WAG-FIRSTREQ-007",
            format!(
                "新程序首次联网拦截: {} -> {}:{}",
                normalized, event.remote_address, event.remote_port
            ),
        );
    }

    /// 处理一条 WFP 拦截事件（仅当属于首次请求会话的阻止过滤器）。
    pub fn handle_block_event(&self, event: BlockEvent, now_ms: i64) {
        self.handle_block_event_inner(event, now_ms, true);
    }

    /// 测试注入：绕过真实 WFP 会话与过滤器判断。
    pub fn ingest_block_event_for_test(&self, event: BlockEvent, now_ms: i64) {
        self.handle_block_event_inner(event, now_ms, false);
    }
}

fn normalize_key(path: &str) -> String {
    path.trim().to_ascii_lowercase()
}

fn is_promptable_process_path(path: &str) -> bool {
    let trimmed = path.trim();
    Path::new(trimmed).is_absolute()
        && Path::new(trimmed)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
}

fn is_lan_connection_candidate(conn: &TcpConnection) -> bool {
    !conn.ipv6
        && !matches!(conn.state, TcpState::Listen | TcpState::Closed)
        && !conn.process.path.trim().is_empty()
        && is_lan_address(&conn.remote.ip().to_string())
}

fn dedup_paths(paths: Vec<String>) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut result = Vec::new();
    for path in paths {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(normalize_key(trimmed)) {
            result.push(trimmed.to_string());
        }
    }
    result
}

/// 首次请求守卫模块（order 97，不可重启）。
pub struct FirstRequestGuardModule {
    service: Mutex<Option<Arc<FirstRequestGuardService>>>,
}

impl FirstRequestGuardModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for FirstRequestGuardModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for FirstRequestGuardModule {
    fn name(&self) -> &'static str {
        "first-request-guard"
    }

    fn order(&self) -> u32 {
        97
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(shared.first_request.clone());
        shared.first_request.bind_self(&shared.first_request);
        shared.first_request.start(shared)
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
        let (enabled, active, last_error) = shared.first_request.module_status();
        if !enabled {
            return Some((
                contracts::ModuleState::Disabled,
                "白名单防火墙已关闭".to_string(),
            ));
        }
        if !active {
            if let Some(err) = last_error {
                return Some((contracts::ModuleState::Degraded, err));
            }
            return Some((
                contracts::ModuleState::Idle,
                "白名单防火墙已启用但当前未激活".to_string(),
            ));
        }
        None
    }

    fn feature_enabled(&self, shared: &Arc<ServiceShared>) -> Option<bool> {
        Some(shared.first_request.module_status().0)
    }
}

#[cfg(test)]
mod tests;
