use crate::control_plane::ControlPlaneServer;
pub use crate::dns_monitor::DnsMonitorModule;
pub use crate::first_request::FirstRequestGuardModule;
pub use crate::ids_service::IdsModule;
pub use crate::incident_service::IncidentModule;
use crate::module::{ServiceModule, ServiceShared};
pub use crate::network_block::NetworkBlockModule;
pub use crate::network_detect::NetworkDetectionModule;
pub use crate::process::ProcessModule;
use crate::router::CommandRouter;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use wfp::{format_guid_braced, WfpEngine};

/// 基础目录准备（order 1，不可重启）。
pub struct StorageModule;

impl StorageModule {
    pub fn new() -> Self {
        Self
    }
}

impl Default for StorageModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for StorageModule {
    fn name(&self) -> &'static str {
        "storage"
    }

    fn order(&self) -> u32 {
        1
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        shared
            .paths
            .ensure_service_dirs()
            .map_err(|e| format!("创建服务数据目录失败: {e}"))?;
        let _ = shared.paths.ensure_local_dirs();
        Ok(format!(
            "服务数据目录 {}",
            shared.paths.service_data_dir().display()
        ))
    }

    fn stop(&self) {}
}

/// WFP 引擎与子层保活（order 10，不可重启；失败仅标记 Failed，不阻塞控制面）。
pub struct WfpModule {
    engine: Mutex<Option<WfpEngine>>,
}

impl WfpModule {
    pub fn new() -> Self {
        Self {
            engine: Mutex::new(None),
        }
    }
}

impl Default for WfpModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for WfpModule {
    fn name(&self) -> &'static str {
        "wfp"
    }

    fn order(&self) -> u32 {
        10
    }

    fn start(&self, _shared: &Arc<ServiceShared>) -> Result<String, String> {
        let engine = WfpEngine::open(false).map_err(|err| {
            if err.is_access_denied() {
                format!("{err}（当前身份无 WFP 管理权限，其他模块继续运行）")
            } else {
                format!("打开 WFP 引擎失败: {err}")
            }
        })?;
        let info = engine
            .ensure_sublayer(true)
            .map_err(|err| format!("创建/校验 WFP 子层失败: {err}"))?;
        let detail = format!(
            "子层就绪: key={} weight=0x{:04X}",
            format_guid_braced(&info.key),
            info.weight
        );
        *self.engine.lock().unwrap_or_else(|e| e.into_inner()) = Some(engine);
        Ok(detail)
    }

    fn stop(&self) {
        // 关闭引擎会话；持久子层与持久过滤器保留，非持久对象随会话消失。
        let _ = self.engine.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

/// 规则权威状态同步与到期/锁网定时维护（order 20，不可重启）。
pub struct RulesModule {
    stop: Arc<AtomicBool>,
    timer: Mutex<Option<JoinHandle<()>>>,
}

impl RulesModule {
    pub fn new() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            timer: Mutex::new(None),
        }
    }
}

impl Default for RulesModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for RulesModule {
    fn name(&self) -> &'static str {
        "rules"
    }

    fn order(&self) -> u32 {
        20
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        let detail = shared.rules.load_and_apply();
        let stop = self.stop.clone();
        let rules = shared.rules.clone();
        let handle = thread::Builder::new()
            .name("wag-rules-timer".to_string())
            .spawn(move || {
                let mut next_tamper = Instant::now() + Duration::from_secs(10);
                while !stop.load(Ordering::SeqCst) {
                    let now = corelib::clock::now_unix_ms();
                    let boot = corelib::clock::boot_time_unix_ms();
                    rules.tick_at(now, boot);
                    if Instant::now() >= next_tamper {
                        rules.check_tamper();
                        next_tamper = Instant::now() + Duration::from_secs(10);
                    }
                    // 分片睡眠以便 stop 及时响应
                    for _ in 0..10 {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            })
            .map_err(|e| format!("创建规则维护线程失败: {e}"))?;
        *self.timer.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok(detail)
    }

    fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let handle = self.timer.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

/// 审计采集与保留期维护（order 30，不可重启）。
pub struct AuditModule {
    service: Mutex<Option<Arc<crate::records::AuditService>>>,
}

impl AuditModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for AuditModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for AuditModule {
    fn name(&self) -> &'static str {
        "audit"
    }

    fn order(&self) -> u32 {
        30
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.audit.clone());
        shared.audit.start()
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
        if !shared.settings.current().enabled {
            return Some((
                contracts::ModuleState::Disabled,
                "审计已关闭".to_string(),
            ));
        }
        None
    }

    fn feature_enabled(&self, shared: &Arc<ServiceShared>) -> Option<bool> {
        Some(shared.settings.current().enabled)
    }
}

/// DNS ETW 采集与看门狗（order 40，不可重启）。
pub struct DnsModule {
    service: Mutex<Option<Arc<crate::records::DnsService>>>,
}

impl DnsModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for DnsModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for DnsModule {
    fn name(&self) -> &'static str {
        "dns"
    }

    fn order(&self) -> u32 {
        40
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.dns.clone());
        shared.dns.start()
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
        if !shared.settings.current().dns_enabled {
            return Some((
                contracts::ModuleState::Disabled,
                "DNS 记录已关闭".to_string(),
            ));
        }
        None
    }

    fn feature_enabled(&self, shared: &Arc<ServiceShared>) -> Option<bool> {
        Some(shared.settings.current().dns_enabled)
    }
}

/// 本机配置完整性基线检查（order 50，不可重启）。
pub struct ConfigIntegrityModule {
    service: Mutex<Option<Arc<crate::config_integrity::ConfigIntegrityService>>>,
}

impl ConfigIntegrityModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for ConfigIntegrityModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for ConfigIntegrityModule {
    fn name(&self) -> &'static str {
        "config-integrity"
    }

    fn order(&self) -> u32 {
        50
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.config.clone());
        shared.config.start()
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

/// 服务端流量统计（order 60，不可重启）。
pub struct TrafficModule {
    service: Mutex<Option<Arc<crate::traffic::TrafficService>>>,
}

impl TrafficModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for TrafficModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for TrafficModule {
    fn name(&self) -> &'static str {
        "traffic"
    }

    fn order(&self) -> u32 {
        60
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.traffic.clone());
        shared.traffic.start()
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
        let (paused, collecting, last_error) = shared.traffic.module_status();
        if paused {
            return Some((
                contracts::ModuleState::Disabled,
                "流量统计已关闭".to_string(),
            ));
        }
        if !collecting {
            if let Some(err) = last_error {
                return Some((contracts::ModuleState::Degraded, err));
            }
            return Some((
                contracts::ModuleState::Idle,
                "流量统计已启用但当前未采集".to_string(),
            ));
        }
        None
    }

    fn feature_enabled(&self, shared: &Arc<ServiceShared>) -> Option<bool> {
        let (paused, _, _) = shared.traffic.module_status();
        Some(!paused)
    }
}

/// 新程序临时阻止（order 70，不可重启）：按需使用动态 WFP 会话。
pub struct NewProgramGuardModule {
    service: Mutex<Option<Arc<crate::new_programs::NewProgramGuardService>>>,
}

impl NewProgramGuardModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for NewProgramGuardModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for NewProgramGuardModule {
    fn name(&self) -> &'static str {
        "new-program-guard"
    }

    fn order(&self) -> u32 {
        70
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(shared.new_program_guard.clone());
        Ok("新程序隔离就绪（动态 WFP 会话按需创建）".to_string())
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

/// 反扫描服务（order 80，不可重启）。
pub struct AntiScanModule {
    service: Mutex<Option<Arc<crate::antiscan::AntiScanService>>>,
}

impl AntiScanModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for AntiScanModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for AntiScanModule {
    fn name(&self) -> &'static str {
        "antiscan"
    }

    fn order(&self) -> u32 {
        80
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.antiscan.clone());
        shared.antiscan.start()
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
        let (enabled, collecting, last_error) = shared.antiscan.module_status();
        if !enabled {
            return Some((contracts::ModuleState::Disabled, "反扫描已关闭".to_string()));
        }
        if !collecting {
            if let Some(err) = last_error {
                return Some((contracts::ModuleState::Degraded, err));
            }
            return Some((
                contracts::ModuleState::Idle,
                "反扫描已启用但当前未采集".to_string(),
            ));
        }
        None
    }

    fn feature_enabled(&self, shared: &Arc<ServiceShared>) -> Option<bool> {
        Some(shared.antiscan.module_status().0)
    }
}

/// 局域网安全服务（order 90，不可重启）。
pub struct LanModule {
    service: Mutex<Option<Arc<crate::lan::LanService>>>,
}

impl LanModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for LanModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for LanModule {
    fn name(&self) -> &'static str {
        "lan"
    }

    fn order(&self) -> u32 {
        90
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.lan.clone());
        shared.lan.start()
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
        let (enabled, collecting, last_error) = shared.lan.module_status();
        if !enabled {
            return Some((
                contracts::ModuleState::Disabled,
                "局域网安全已关闭".to_string(),
            ));
        }
        if !collecting {
            if let Some(err) = last_error {
                return Some((contracts::ModuleState::Degraded, err));
            }
            return Some((
                contracts::ModuleState::Idle,
                "局域网安全已启用但当前未采集".to_string(),
            ));
        }
        None
    }

    fn feature_enabled(&self, shared: &Arc<ServiceShared>) -> Option<bool> {
        Some(shared.lan.module_status().0)
    }
}

/// 控制面命名管道（order 120，最后启动、最先停止，不可重启）。
pub struct ControlPlaneModule {
    pipe_name: String,
    router: Arc<CommandRouter>,
    server: Mutex<Option<ControlPlaneServer>>,
}

impl ControlPlaneModule {
    pub fn new(pipe_name: impl Into<String>, router: Arc<CommandRouter>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            router,
            server: Mutex::new(None),
        }
    }
}

impl ServiceModule for ControlPlaneModule {
    fn name(&self) -> &'static str {
        "control-plane"
    }

    fn order(&self) -> u32 {
        120
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        // 受保护模式配置损坏时必须失败关闭，不创建控制面管道。
        if let Some(err) = &shared.protected_error {
            return Err(format!("受保护模式配置无效，控制面拒绝启动: {err}"));
        }
        let protected = shared
            .protected
            .as_ref()
            .map(|runtime| runtime.config.clone());
        let server = ControlPlaneServer::start_protected(
            self.pipe_name.clone(),
            self.router.clone(),
            shared.log.clone(),
            shared.clone(),
            protected,
        )?;
        let detail = if shared.protected.is_some() {
            format!("监听 {}（受保护模式）", self.pipe_name)
        } else {
            format!("监听 {}", self.pipe_name)
        };
        *self.server.lock().unwrap_or_else(|e| e.into_inner()) = Some(server);
        Ok(detail)
    }

    fn stop(&self) {
        let server = self.server.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(server) = server {
            server.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module::HostConfig;
    use crate::module::ModuleHost;
    use corelib::{AppPaths, FileLog};
    use std::time::Duration;

    fn temp_base(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "wag-builtin-{tag}-{}-{}",
            std::process::id(),
            corelib::clock::compact_timestamp()
        ))
    }

    #[test]
    fn storage_module_prepares_directories_and_reports_detail() {
        let base = temp_base("storage");
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let shared = ServiceShared::new(paths.clone(), log);
        let module = StorageModule::new();

        assert_eq!(module.name(), "storage");
        assert_eq!(module.order(), 1);
        let detail = module.start(&shared).expect("storage start");
        assert!(detail.contains("服务数据目录"));
        assert!(paths.service_data_dir().is_dir());
        assert!(paths.service_logs_dir().is_dir());
        assert!(paths.local_data_dir().is_dir());
        module.stop();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn builtin_modules_expose_expected_names_and_orders() {
        let base = temp_base("meta");
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let shared = ServiceShared::new(paths, log.clone());
        let host = Arc::new(ModuleHost::new(
            vec![],
            shared.clone(),
            HostConfig {
                max_restarts: 0,
                retry_interval: Duration::from_millis(5),
            },
        ));
        shared.bind_host(&host);
        let router = Arc::new(CommandRouter::new(shared).expect("router"));
        let control = ControlPlaneModule::new(r"\\.\pipe\WagBuiltinMetaTest", router);
        let wfp = WfpModule::new();
        let rules = RulesModule::new();
        let audit = AuditModule::new();
        let dns = DnsModule::new();
        let dns_monitor = DnsMonitorModule::new();
        let config = ConfigIntegrityModule::new();
        let traffic = TrafficModule::new();
        let guard = NewProgramGuardModule::new();
        let antiscan = AntiScanModule::new();
        let lan = LanModule::new();
        let process = ProcessModule::new();
        let network_block = NetworkBlockModule::new();
        let first_request = FirstRequestGuardModule::new();
        let ids = IdsModule::new();
        let network = NetworkDetectionModule::new();
        let incidents = IncidentModule::new();
        assert_eq!(process.name(), "process");
        assert_eq!(process.order(), 15);
        assert_eq!(network_block.name(), "network-block");
        assert_eq!(network_block.order(), 95);
        assert_eq!(first_request.name(), "first-request-guard");
        assert_eq!(first_request.order(), 97);
        assert_eq!(ids.name(), "ids");
        assert_eq!(ids.order(), 100);
        assert_eq!(network.name(), "network");
        assert_eq!(network.order(), 110);
        assert_eq!(incidents.name(), "incidents");
        assert_eq!(incidents.order(), 115);
        assert_eq!(wfp.name(), "wfp");
        assert_eq!(wfp.order(), 10);
        assert_eq!(rules.name(), "rules");
        assert_eq!(rules.order(), 20);
        assert_eq!(audit.name(), "audit");
        assert_eq!(audit.order(), 30);
        assert_eq!(dns.name(), "dns");
        assert_eq!(dns.order(), 40);
        assert_eq!(dns_monitor.name(), "dns-monitor");
        assert_eq!(dns_monitor.order(), 45);
        assert_eq!(config.name(), "config-integrity");
        assert_eq!(config.order(), 50);
        assert_eq!(traffic.name(), "traffic");
        assert_eq!(traffic.order(), 60);
        assert_eq!(guard.name(), "new-program-guard");
        assert_eq!(guard.order(), 70);
        assert_eq!(antiscan.name(), "antiscan");
        assert_eq!(antiscan.order(), 80);
        assert_eq!(lan.name(), "lan");
        assert_eq!(lan.order(), 90);
        assert_eq!(control.name(), "control-plane");
        assert_eq!(control.order(), 120);
        assert!(StorageModule::new().order() < wfp.order());
        assert!(wfp.order() < process.order());
        assert!(process.order() < rules.order());
        assert!(rules.order() < audit.order());
        assert!(audit.order() < dns.order());
        assert!(dns.order() < dns_monitor.order());
        assert!(dns_monitor.order() < config.order());
        assert!(config.order() < traffic.order());
        assert!(traffic.order() < guard.order());
        assert!(guard.order() < antiscan.order());
        assert!(antiscan.order() < lan.order());
        assert!(lan.order() < network_block.order());
        assert!(network_block.order() < first_request.order());
        assert!(first_request.order() < ids.order());
        assert!(ids.order() < network.order());
        assert!(network.order() < incidents.order());
        assert!(incidents.order() < control.order());

        // 未启动时 stop 应为安全的空操作
        wfp.stop();
        process.stop();
        rules.stop();
        audit.stop();
        dns.stop();
        dns_monitor.stop();
        config.stop();
        traffic.stop();
        guard.stop();
        antiscan.stop();
        lan.stop();
        network_block.stop();
        first_request.stop();
        ids.stop();
        network.stop();
        incidents.stop();
        control.stop();
        let _ = std::fs::remove_dir_all(base);
    }
}
