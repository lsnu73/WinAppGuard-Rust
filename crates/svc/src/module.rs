use crate::antiscan::AntiScanService;
use crate::config_integrity::ConfigIntegrityService;
use crate::dns_monitor::DnsMonitorService;
use crate::first_request::FirstRequestGuardService;
use crate::ids_service::IdsService;
use crate::incident_service::IncidentService;
use crate::lan::LanService;
use crate::network_block::NetworkBlockService;
use crate::network_detect::NetworkDetectionService;
use crate::new_programs::NewProgramGuardService;
use crate::process::ProcessService;
use crate::protected_mode::{AuthNonceStore, ProtectedRuntime};
use crate::records::{AuditService, DnsService, SettingsStore};
use crate::rules::RuleManager;
use crate::traffic::TrafficService;
use contracts::{ModuleState, ModuleStatus};
use corelib::{AppPaths, FileLog};
use history::HistoryDb;
use protected::ProtectedStore;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// 运行时共享上下文：模块通过它访问路径、日志、规则管理器与宿主状态快照。
pub struct ServiceShared {
    pub paths: AppPaths,
    pub log: FileLog,
    pub rules: Arc<RuleManager>,
    pub history: Arc<HistoryDb>,
    pub settings: Arc<SettingsStore>,
    pub audit: Arc<AuditService>,
    pub dns: Arc<DnsService>,
    pub dns_monitor: Arc<DnsMonitorService>,
    pub config: Arc<ConfigIntegrityService>,
    pub traffic: Arc<TrafficService>,
    pub new_program_guard: Arc<NewProgramGuardService>,
    pub antiscan: Arc<AntiScanService>,
    pub lan: Arc<LanService>,
    pub process: Arc<ProcessService>,
    pub network_block: Arc<NetworkBlockService>,
    pub first_request: Arc<FirstRequestGuardService>,
    pub ids: Arc<IdsService>,
    pub network: Arc<NetworkDetectionService>,
    pub incidents: Arc<IncidentService>,
    pub protected: Option<Arc<ProtectedRuntime>>,
    pub protected_error: Option<String>,
    pub nonces: Arc<AuthNonceStore>,
    pub started_unix_ms: i64,
    pub started_at: Instant,
    host: OnceLock<Weak<ModuleHost>>,
}

impl ServiceShared {
    pub fn new(paths: AppPaths, log: FileLog) -> Arc<Self> {
        let rules = Arc::new(RuleManager::new_with_wfp(&paths, log.clone()));
        Self::with_rules(paths, log, rules)
    }

    pub fn with_rules(paths: AppPaths, log: FileLog, rules: Arc<RuleManager>) -> Arc<Self> {
        let db_path = paths.service_state_file("winappguard.db");
        let history = match HistoryDb::open(&db_path) {
            Ok(db) => Arc::new(db),
            Err(err) => {
                log.warn(
                    "WAG-HIST-001",
                    format!("打开历史数据库失败，退回内存库: {err}"),
                );
                Arc::new(HistoryDb::open_in_memory().expect("初始化内存历史数据库失败"))
            }
        };
        let settings = Arc::new(SettingsStore::new(&paths, log.clone()));
        let audit = Arc::new(AuditService::new_with_audit_dirs(
            history.clone(),
            settings.clone(),
            log.clone(),
            Duration::from_secs(3),
            paths.service_data_dir().join("audit"),
            paths.service_data_dir().join("audit").join("backup"),
        ));
        let dns = Arc::new(DnsService::new(
            history.clone(),
            settings.clone(),
            log.clone(),
            crate::records::new_dns_monitor(),
            Duration::from_secs(30),
        ));
        let dns_monitor = Arc::new(DnsMonitorService::new(&paths, log.clone()));
        let config = Arc::new(ConfigIntegrityService::new(
            &paths,
            log.clone(),
            Duration::from_secs(30),
        ));
        let traffic = Arc::new(TrafficService::new(&paths, log.clone(), history.clone()));
        let new_program_guard = Arc::new(NewProgramGuardService::new());
        let antiscan = Arc::new(AntiScanService::new(&paths, log.clone()));
        let lan = Arc::new(LanService::new(&paths, log.clone()));
        let (protected, protected_error) =
            match ProtectedStore::from_data_dir(paths.service_data_dir()).load_config() {
                Ok(Some(config)) => {
                    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
                    (Some(Arc::new(ProtectedRuntime::new(store, config))), None)
                }
                Ok(None) => (None, None),
                Err(err) => {
                    let message = err.to_string();
                    log.error(
                        "WAG-PROT-001",
                        format!("读取受保护模式配置失败（失败关闭）: {message}"),
                    );
                    (None, Some(message))
                }
            };
        let nonces = Arc::new(AuthNonceStore::new());
        let incidents = Arc::new(IncidentService::new(&paths, log.clone(), history.clone()));
        let process = Arc::new(ProcessService::new(&paths, log.clone()));
        let network_block = Arc::new(NetworkBlockService::new(log.clone()));
        let first_request = Arc::new(FirstRequestGuardService::new(
            &paths,
            log.clone(),
            rules.clone(),
        ));
        let ids = Arc::new(IdsService::new(&paths, log.clone(), network_block.clone()));
        let network = Arc::new(NetworkDetectionService::new(
            &paths,
            log.clone(),
            network_block.clone(),
        ));
        let shared = Arc::new(Self {
            paths,
            log,
            rules,
            history,
            settings,
            audit,
            dns,
            dns_monitor,
            config,
            traffic,
            new_program_guard,
            antiscan,
            lan,
            process,
            network_block,
            first_request,
            ids,
            network,
            incidents,
            protected,
            protected_error,
            nonces,
            started_unix_ms: corelib::clock::now_unix_ms(),
            started_at: Instant::now(),
            host: OnceLock::new(),
        });
        shared.network_block.bind_shared(&shared);
        shared.network_block.bind_self(&shared.network_block);
        shared.first_request.bind_self(&shared.first_request);
        shared.ids.bind_self(&shared.ids);
        shared.ids.bind_shared(&shared);
        shared.network.bind_self(&shared.network);
        shared.network.bind_shared(&shared);
        shared.incidents.bind_self(&shared.incidents);
        shared.incidents.bind_shared(&shared);
        shared
    }

    pub fn is_protected(&self) -> bool {
        self.protected.is_some()
    }

    /// 受保护模式相关状态字段：(protected_mode, owner_sid, key_fingerprint, auth_rejections)。
    pub fn status_protected_fields(&self) -> (bool, Option<String>, Option<String>, u64) {
        match &self.protected {
            Some(runtime) => (
                true,
                Some(runtime.config.owner_sid.clone()),
                Some(runtime.config.key_fingerprint.clone()),
                runtime.rejection_count(),
            ),
            None => (false, None, None, self.nonces.len() as u64),
        }
    }

    /// 测试辅助：用指定的封禁与网络检测服务组装共享上下文。
    #[cfg(test)]
    pub(crate) fn test_with_parts(
        paths: AppPaths,
        log: FileLog,
        network_block: Arc<NetworkBlockService>,
        network: Arc<NetworkDetectionService>,
    ) -> Self {
        let rules = Arc::new(RuleManager::new_with_wfp(&paths, log.clone()));
        let base = Self::with_rules(paths, log, rules);
        Self {
            rules: base.rules.clone(),
            history: base.history.clone(),
            settings: base.settings.clone(),
            audit: base.audit.clone(),
            dns: base.dns.clone(),
            dns_monitor: base.dns_monitor.clone(),
            config: base.config.clone(),
            traffic: base.traffic.clone(),
            new_program_guard: base.new_program_guard.clone(),
            antiscan: base.antiscan.clone(),
            lan: base.lan.clone(),
            process: base.process.clone(),
            first_request: base.first_request.clone(),
            ids: base.ids.clone(),
            incidents: base.incidents.clone(),
            protected: base.protected.clone(),
            protected_error: base.protected_error.clone(),
            nonces: base.nonces.clone(),
            started_unix_ms: base.started_unix_ms,
            started_at: base.started_at,
            paths: base.paths.clone(),
            log: base.log.clone(),
            network_block,
            network,
            host: OnceLock::new(),
        }
    }

    pub fn bind_host(&self, host: &Arc<ModuleHost>) {
        let _ = self.host.set(Arc::downgrade(host));
    }

    pub fn modules_snapshot(&self) -> Vec<ModuleStatus> {
        self.host
            .get()
            .and_then(Weak::upgrade)
            .map(|host| host.snapshot())
            .unwrap_or_default()
    }

    pub fn uptime_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis().min(u64::MAX as u128) as u64
    }
}

/// 服务模块契约。`start` 返回展示用的 detail 文本；`stop` 必须幂等且不应阻塞过久。
pub trait ServiceModule: Send + Sync {
    fn name(&self) -> &'static str;
    fn order(&self) -> u32;
    fn restartable(&self) -> bool {
        false
    }
    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String>;
    fn stop(&self);
    /// 功能开关导致的运行状态覆盖；仅在宿主状态为 Running 时生效。
    fn runtime_status(&self, _shared: &Arc<ServiceShared>) -> Option<(ModuleState, String)> {
        None
    }

    /// 功能开关当前值；返回 `None` 表示该模块不支持在健康度页切换。
    fn feature_enabled(&self, _shared: &Arc<ServiceShared>) -> Option<bool> {
        None
    }
}

#[derive(Debug, Clone, Copy)]
pub struct HostConfig {
    pub max_restarts: u32,
    pub retry_interval: Duration,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            max_restarts: 3,
            retry_interval: Duration::from_secs(30),
        }
    }
}

struct EntryState {
    state: ModuleState,
    detail: String,
    restarts: u32,
}

struct Entry {
    module: Arc<dyn ServiceModule>,
    runtime: Mutex<EntryState>,
}

impl Entry {
    fn lock_runtime(&self) -> std::sync::MutexGuard<'_, EntryState> {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub struct ModuleHost {
    shared: Arc<ServiceShared>,
    entries: Vec<Arc<Entry>>,
    config: HostConfig,
    stop_flag: AtomicBool,
    started: AtomicBool,
    supervisor: Mutex<Option<JoinHandle<()>>>,
}

impl ModuleHost {
    pub fn new(
        modules: Vec<Arc<dyn ServiceModule>>,
        shared: Arc<ServiceShared>,
        config: HostConfig,
    ) -> Self {
        let mut entries: Vec<Arc<Entry>> = modules
            .into_iter()
            .map(|module| {
                Arc::new(Entry {
                    module,
                    runtime: Mutex::new(EntryState {
                        state: ModuleState::Stopped,
                        detail: String::new(),
                        restarts: 0,
                    }),
                })
            })
            .collect();
        entries.sort_by_key(|entry| entry.module.order());
        Self {
            shared,
            entries,
            config,
            stop_flag: AtomicBool::new(false),
            started: AtomicBool::new(false),
            supervisor: Mutex::new(None),
        }
    }

    /// 按 order 正序启动全部模块：单个模块失败或 panic 只标记该模块 Failed，不阻塞其余模块。
    pub fn start(self: &Arc<Self>) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        self.stop_flag.store(false, Ordering::SeqCst);
        for entry in &self.entries {
            self.start_entry(entry);
        }

        let weak = Arc::downgrade(self);
        let interval = self.config.retry_interval;
        let handle = thread::Builder::new()
            .name("wag-module-supervisor".to_string())
            .spawn(move || supervisor_loop(weak, interval))
            .ok();
        *self.supervisor.lock().unwrap_or_else(|e| e.into_inner()) = handle;
    }

    fn start_entry(&self, entry: &Arc<Entry>) {
        let module = &entry.module;
        let name = module.name();
        {
            let mut runtime = entry.lock_runtime();
            runtime.state = ModuleState::Starting;
            runtime.detail = "启动中".to_string();
        }

        let outcome = catch_unwind(AssertUnwindSafe(|| module.start(&self.shared)));
        match outcome {
            Ok(Ok(detail)) => {
                let mut runtime = entry.lock_runtime();
                runtime.state = ModuleState::Running;
                runtime.detail = detail.clone();
                drop(runtime);
                self.shared
                    .log
                    .info("WAG-MOD-001", format!("模块 {name} 已启动: {detail}"));
            }
            Ok(Err(err)) => {
                {
                    let mut runtime = entry.lock_runtime();
                    runtime.state = ModuleState::Failed;
                    runtime.detail = err.clone();
                }
                self.shared.log.error(
                    "WAG-MOD-002",
                    format!("模块 {name} 启动失败（已隔离）: {err}"),
                );
            }
            Err(_) => {
                {
                    let mut runtime = entry.lock_runtime();
                    runtime.state = ModuleState::Failed;
                    runtime.detail = "模块启动时发生 panic".to_string();
                }
                self.shared.log.error(
                    "WAG-MOD-002",
                    format!("模块 {name} 启动时发生 panic（已隔离）"),
                );
            }
        }
    }

    /// 按 order 正序返回各模块状态快照。
    pub fn snapshot(&self) -> Vec<ModuleStatus> {
        self.entries
            .iter()
            .map(|entry| {
                let (mut state, mut detail, restarts) = {
                    let runtime = entry.lock_runtime();
                    (runtime.state, runtime.detail.clone(), runtime.restarts)
                };
                if state == ModuleState::Running {
                    if let Some((override_state, override_detail)) =
                        entry.module.runtime_status(&self.shared)
                    {
                        state = override_state;
                        detail = override_detail;
                    }
                }
                ModuleStatus {
                    name: entry.module.name().to_string(),
                    state,
                    detail,
                    restarts,
                    enabled: entry.module.feature_enabled(&self.shared),
                }
            })
            .collect()
    }

    /// 停止监管线程，并按 order 反序停止所有模块。可重复调用。
    pub fn stop_all(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self
            .supervisor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }

        for entry in self.entries.iter().rev() {
            let module = &entry.module;
            let name = module.name();
            let was_stopped = {
                let runtime = entry.lock_runtime();
                runtime.state == ModuleState::Stopped
            };
            if was_stopped {
                continue;
            }
            let outcome = catch_unwind(AssertUnwindSafe(|| module.stop()));
            match outcome {
                Ok(()) => self
                    .shared
                    .log
                    .info("WAG-MOD-003", format!("模块 {name} 已停止")),
                Err(_) => self
                    .shared
                    .log
                    .error("WAG-MOD-004", format!("模块 {name} 停止时发生 panic")),
            }
            let mut runtime = entry.lock_runtime();
            runtime.state = ModuleState::Stopped;
            runtime.detail = "已停止".to_string();
        }
    }
}

fn supervisor_loop(host: Weak<ModuleHost>, interval: Duration) {
    let chunk = interval
        .min(Duration::from_millis(25))
        .max(Duration::from_millis(1));
    let mut elapsed = Duration::ZERO;

    loop {
        let Some(strong) = host.upgrade() else {
            break;
        };
        if strong.stop_flag.load(Ordering::SeqCst) {
            break;
        }
        if elapsed < interval {
            drop(strong);
            thread::sleep(chunk);
            elapsed += chunk;
            continue;
        }

        elapsed = Duration::ZERO;
        for entry in &strong.entries {
            if strong.stop_flag.load(Ordering::SeqCst) {
                break;
            }
            if !entry.module.restartable() {
                continue;
            }
            let attempt = {
                let mut runtime = entry.lock_runtime();
                if runtime.state == ModuleState::Failed
                    && runtime.restarts < strong.config.max_restarts
                {
                    runtime.restarts += 1;
                    runtime.state = ModuleState::Starting;
                    runtime.detail = format!("第 {} 次重启中", runtime.restarts);
                    Some(runtime.restarts)
                } else {
                    None
                }
            };
            if let Some(attempt) = attempt {
                strong.shared.log.warn(
                    "WAG-MOD-005",
                    format!(
                        "模块 {} 第 {attempt}/{} 次有限重启",
                        entry.module.name(),
                        strong.config.max_restarts
                    ),
                );
                strong.start_entry(entry);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct FakeModule {
        name: &'static str,
        order: u32,
        restartable: bool,
        fail: AtomicBool,
        starts: AtomicUsize,
        stops: AtomicUsize,
        events: Arc<Mutex<Vec<String>>>,
    }

    impl FakeModule {
        fn new(
            name: &'static str,
            order: u32,
            restartable: bool,
            events: Arc<Mutex<Vec<String>>>,
        ) -> Arc<Self> {
            Arc::new(Self {
                name,
                order,
                restartable,
                fail: AtomicBool::new(false),
                starts: AtomicUsize::new(0),
                stops: AtomicUsize::new(0),
                events,
            })
        }
    }

    impl ServiceModule for FakeModule {
        fn name(&self) -> &'static str {
            self.name
        }
        fn order(&self) -> u32 {
            self.order
        }
        fn restartable(&self) -> bool {
            self.restartable
        }
        fn start(&self, _shared: &Arc<ServiceShared>) -> Result<String, String> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            self.events
                .lock()
                .unwrap()
                .push(format!("start:{}", self.name));
            if self.fail.load(Ordering::SeqCst) {
                Err(format!("{} 故意失败", self.name))
            } else {
                Ok(format!("{} ok", self.name))
            }
        }
        fn stop(&self) {
            self.stops.fetch_add(1, Ordering::SeqCst);
            self.events
                .lock()
                .unwrap()
                .push(format!("stop:{}", self.name));
        }
    }

    fn test_shared() -> (Arc<ServiceShared>, std::path::PathBuf) {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let tag = format!(
            "module-host-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        );
        let base = std::env::temp_dir().join(tag);
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        (ServiceShared::new(paths, log), base)
    }

    fn host_with(
        modules: Vec<Arc<dyn ServiceModule>>,
        config: HostConfig,
    ) -> (Arc<ModuleHost>, Arc<ServiceShared>, std::path::PathBuf) {
        let (shared, base) = test_shared();
        let host = Arc::new(ModuleHost::new(modules, shared.clone(), config));
        shared.bind_host(&host);
        (host, shared, base)
    }

    #[test]
    fn starts_in_order_and_stops_in_reverse_order() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let a = FakeModule::new("a", 30, false, events.clone());
        let b = FakeModule::new("b", 10, false, events.clone());
        let c = FakeModule::new("c", 20, false, events.clone());
        let (host, _shared, base) = host_with(
            vec![a.clone(), b.clone(), c.clone()],
            HostConfig {
                max_restarts: 0,
                retry_interval: Duration::from_millis(5),
            },
        );

        host.start();
        let snapshot = host.snapshot();
        assert_eq!(
            snapshot.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
            vec!["b", "c", "a"]
        );
        assert!(snapshot.iter().all(|m| m.state == ModuleState::Running));

        host.stop_all();
        let log = events.lock().unwrap().clone();
        assert_eq!(
            log,
            vec!["start:b", "start:c", "start:a", "stop:a", "stop:c", "stop:b"]
        );
        assert_eq!(a.stops.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn failing_module_is_isolated() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let ok1 = FakeModule::new("ok1", 1, false, events.clone());
        let bad = FakeModule::new("bad", 2, false, events.clone());
        bad.fail.store(true, Ordering::SeqCst);
        let ok2 = FakeModule::new("ok2", 3, false, events.clone());
        let (host, _shared, base) = host_with(
            vec![ok1.clone(), bad.clone(), ok2.clone()],
            HostConfig {
                max_restarts: 0,
                retry_interval: Duration::from_millis(5),
            },
        );

        host.start();
        let snapshot = host.snapshot();
        assert_eq!(snapshot[0].state, ModuleState::Running);
        assert_eq!(snapshot[1].state, ModuleState::Failed);
        assert!(snapshot[1].detail.contains("故意失败"));
        assert_eq!(snapshot[1].restarts, 0);
        assert_eq!(snapshot[2].state, ModuleState::Running);
        assert_eq!(ok2.starts.load(Ordering::SeqCst), 1);
        assert_eq!(bad.starts.load(Ordering::SeqCst), 1);

        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn restartable_module_restarts_are_bounded() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let flaky = FakeModule::new("flaky", 1, true, events.clone());
        flaky.fail.store(true, Ordering::SeqCst);
        let (host, _shared, base) = host_with(
            vec![flaky.clone()],
            HostConfig {
                max_restarts: 3,
                retry_interval: Duration::from_millis(10),
            },
        );

        host.start();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let snapshot = host.snapshot();
            if snapshot[0].restarts >= 3 && snapshot[0].state == ModuleState::Failed {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "等待有限重启超时: {:?}",
                snapshot[0]
            );
            thread::sleep(Duration::from_millis(5));
        }
        // 再等几个周期，确认不会超过 max_restarts
        thread::sleep(Duration::from_millis(80));
        let snapshot = host.snapshot();
        assert_eq!(snapshot[0].restarts, 3);
        assert_eq!(flaky.starts.load(Ordering::SeqCst), 4); // 初始 1 次 + 重启 3 次
        assert_eq!(snapshot[0].state, ModuleState::Failed);

        host.stop_all();
        thread::sleep(Duration::from_millis(30));
        assert_eq!(flaky.starts.load(Ordering::SeqCst), 4);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn restartable_module_recovers_after_transient_failure() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let recovers = FakeModule::new("recovers", 1, true, events.clone());
        recovers.fail.store(true, Ordering::SeqCst);
        let (host, _shared, base) = host_with(
            vec![recovers.clone()],
            HostConfig {
                max_restarts: 2,
                retry_interval: Duration::from_millis(10),
            },
        );

        host.start();
        assert_eq!(host.snapshot()[0].state, ModuleState::Failed);
        recovers.fail.store(false, Ordering::SeqCst);

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let snapshot = host.snapshot();
            if snapshot[0].state == ModuleState::Running && snapshot[0].restarts == 1 {
                break;
            }
            assert!(Instant::now() < deadline, "等待恢复超时: {:?}", snapshot[0]);
            thread::sleep(Duration::from_millis(5));
        }
        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }

    struct PanicModule;
    impl ServiceModule for PanicModule {
        fn name(&self) -> &'static str {
            "panics"
        }
        fn order(&self) -> u32 {
            5
        }
        fn start(&self, _shared: &Arc<ServiceShared>) -> Result<String, String> {
            panic!("boom");
        }
        fn stop(&self) {}
    }

    #[test]
    fn panicking_module_is_isolated() {
        let (host, _shared, base) = host_with(
            vec![
                Arc::new(PanicModule) as Arc<dyn ServiceModule>,
                FakeModule::new("fine", 10, false, Arc::new(Mutex::new(Vec::new())))
                    as Arc<dyn ServiceModule>,
            ],
            HostConfig {
                max_restarts: 0,
                retry_interval: Duration::from_millis(5),
            },
        );
        host.start();
        let snapshot = host.snapshot();
        assert_eq!(snapshot[0].state, ModuleState::Failed);
        assert!(snapshot[0].detail.contains("panic"));
        assert_eq!(snapshot[1].state, ModuleState::Running);
        host.stop_all();
        let _ = std::fs::remove_dir_all(base);
    }
}
