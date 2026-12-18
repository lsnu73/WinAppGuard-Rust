//! 独立可选 DNS 监控服务（默认关闭）：DNS 绕过计数 + DNS 响应 TTL 追踪。
//!
//! 设计约束（与流量统计完全独立）：
//! - 独立状态文件 `dns-monitor/state.json`（schema 1），只持久化开关 `enabled`（默认 false）；
//! - 独立 Npcap 抓包会话（活跃非回环网卡，BPF 仅抓 53/853 的 UDP/TCP），不挂 WFP 过滤器；
//! - 不保存原始报文或负载；绕过只留计数 + 最近一条 `远端:端口/协议` 摘要，
//!   TTL 只在内存中按域名聚合（最多 512 个域名、30 分钟窗口，定期清理过期项）；
//! - 未启用时不启动任何线程；Npcap 不可用时 `npcap_available=false / collecting=false /
//!   last_error`，查询仍可用且不 panic。

use crate::module::{ServiceModule, ServiceShared};
use contracts::{
    DnsMonitorConfigureRequest, DnsMonitorSettingsDto, DnsMonitorStatusDto, DnsMonitorView,
};
use corelib::{AppPaths, FileLog, JsonStateFile};
use dnsmon::{BypassDetector, TransportProtocol, TtlTracker};
use npcap::{npcap_info, NpcapLibrary, NpcapSession};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const STATE_SCHEMA: u32 = 1;
const STATE_RELATIVE: &str = "dns-monitor/state.json";
const CAPTURE_SNAPLEN: i32 = 1024;
const CAPTURE_TIMEOUT_MS: i32 = 100;
const CAPTURE_FILTER: &str = "(udp and (port 53 or port 853)) or (tcp and (port 53 or port 853))";
const LOCAL_IP_REFRESH: Duration = Duration::from_secs(30);
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(1);
const SLEEP_CHUNK: Duration = Duration::from_millis(100);
const NPCAP_MISSING_MESSAGE: &str = "未找到 Npcap（wpcap.dll），无法进行 DNS 监控采集";
const WORKER_EXITED_MESSAGE: &str = "DNS 监控抓包线程已全部退出";

/// `dns-monitor/state.json`（schema 1）持久化内容：只保存开关设置。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DnsMonitorState {
    #[serde(default)]
    settings: DnsMonitorSettingsDto,
}

struct DnsMonitorRuntime {
    settings: DnsMonitorSettingsDto,
    npcap_available: bool,
    collecting: bool,
    last_error: Option<String>,
}

struct ThreadGroup {
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

struct MaintenanceHandle {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

struct DnsMonitorInner {
    log: FileLog,
    state_file: JsonStateFile<DnsMonitorState>,
    runtime: Mutex<DnsMonitorRuntime>,
    /// 绕过计数器（内部自带锁；只保留计数与最近摘要，与流量统计无关）。
    bypass: BypassDetector,
    /// TTL 聚合器（仅内存；不落盘）。
    ttl: Mutex<TtlTracker>,
    capture: Mutex<Option<ThreadGroup>>,
    maintenance: Mutex<Option<MaintenanceHandle>>,
    workers_alive: AtomicUsize,
    activated: AtomicBool,
    maintenance_interval: Duration,
}

struct WorkerGuard {
    inner: Arc<DnsMonitorInner>,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.inner.workers_alive.fetch_sub(1, Ordering::SeqCst);
    }
}

fn sleep_interruptible(stop: &AtomicBool, total: Duration) -> bool {
    let deadline = Instant::now() + total;
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        thread::sleep((deadline - now).min(SLEEP_CHUNK));
    }
}

impl DnsMonitorInner {
    fn lock(&self) -> MutexGuard<'_, DnsMonitorRuntime> {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_ttl(&self) -> MutexGuard<'_, TtlTracker> {
        self.ttl.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn snapshot_state(&self) -> DnsMonitorState {
        let runtime = self.lock();
        DnsMonitorState {
            settings: runtime.settings.clone(),
        }
    }

    fn persist(&self) {
        let state = self.snapshot_state();
        if let Err(err) = self.state_file.save(&state) {
            self.log
                .warn("WAG-DNSMON-901", format!("保存 DNS 监控设置失败: {err}"));
        }
    }

    /// 解析单帧并送入绕过检测/TTL 聚合（不保存原始报文）。
    fn ingest_frame(&self, frame: &[u8], now_ms: i64, local_ips: &[IpAddr]) {
        let mut ttl = self.lock_ttl();
        let _ = dnsmon::observe_frame(frame, now_ms, local_ips, &self.bypass, &mut ttl);
    }

    fn prune_ttl(&self, now_ms: i64) -> usize {
        self.lock_ttl().prune(now_ms)
    }

    fn stop_capture(&self) {
        let group = self
            .capture
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(group) = group {
            group.stop.store(true, Ordering::SeqCst);
            for handle in group.handles {
                let _ = handle.join();
            }
        }
    }

    fn stop_maintenance(&self) {
        if let Some(maintenance) = self
            .maintenance
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            maintenance.stop.store(true, Ordering::SeqCst);
            let _ = maintenance.handle.join();
        }
    }

    fn spawn_maintenance(self: &Arc<Self>) {
        if self
            .maintenance
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let inner = self.clone();
        let flag = stop.clone();
        match thread::Builder::new()
            .name("wag-dnsmon-maintenance".to_string())
            .spawn(move || maintenance_loop(inner, flag))
        {
            Ok(handle) => {
                *self.maintenance.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(MaintenanceHandle { stop, handle });
            }
            Err(err) => self.log.warn(
                "WAG-DNSMON-106",
                format!("创建 DNS 监控维护线程失败（抓包继续运行）: {err}"),
            ),
        }
    }

    fn start_capture(self: &Arc<Self>) -> Result<String, String> {
        self.stop_capture();
        let enabled = self.lock().settings.enabled;
        if !enabled {
            let mut runtime = self.lock();
            runtime.collecting = false;
            runtime.last_error = None;
            return Ok("DNS 监控未启用".to_string());
        }

        let info = npcap_info();
        if !info.available {
            let message = info
                .error
                .clone()
                .unwrap_or_else(|| NPCAP_MISSING_MESSAGE.to_string());
            let mut runtime = self.lock();
            runtime.npcap_available = false;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            drop(runtime);
            self.log.warn("WAG-DNSMON-107", &message);
            return Ok(message);
        }

        let library = match NpcapLibrary::load() {
            Ok(library) => Arc::new(library),
            Err(err) => {
                let message = format!("加载 Npcap 失败，无法进行 DNS 监控采集: {err}");
                let mut runtime = self.lock();
                runtime.npcap_available = true;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.log.warn("WAG-DNSMON-108", &message);
                return Ok(message);
            }
        };

        let devices = match library.list_devices() {
            Ok(devices) => devices,
            Err(err) => {
                let message = format!("枚举抓包设备失败，无法进行 DNS 监控采集: {err}");
                let mut runtime = self.lock();
                runtime.npcap_available = true;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.log.warn("WAG-DNSMON-109", &message);
                return Ok(message);
            }
        };
        let selected: Vec<_> = devices
            .into_iter()
            .filter(|device| device.is_active_non_loopback())
            .collect();
        if selected.is_empty() {
            let message = "未找到可用的活动非回环网卡，无法进行 DNS 监控采集".to_string();
            let mut runtime = self.lock();
            runtime.npcap_available = true;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            drop(runtime);
            self.log.warn("WAG-DNSMON-110", &message);
            return Ok(message);
        }

        let mut opened = Vec::new();
        let mut failed_messages = Vec::new();
        for device in selected {
            match NpcapSession::open(
                library.clone(),
                &device,
                CAPTURE_SNAPLEN,
                CAPTURE_TIMEOUT_MS,
                Some(CAPTURE_FILTER),
            ) {
                Ok(session) => opened.push(session),
                Err(err) => {
                    let message = format!(
                        "打开网卡 {} 失败: {err}",
                        if device.description.trim().is_empty() {
                            device.name.as_str()
                        } else {
                            device.description.as_str()
                        }
                    );
                    self.log.warn("WAG-DNSMON-111", &message);
                    failed_messages.push(message);
                }
            }
        }
        if opened.is_empty() {
            let message = failed_messages
                .first()
                .cloned()
                .unwrap_or_else(|| "所有抓包网卡打开失败".to_string());
            let mut runtime = self.lock();
            runtime.npcap_available = true;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            drop(runtime);
            return Ok(message);
        }

        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        let mut opened_count = 0usize;
        for session in opened {
            let inner = self.clone();
            let worker_stop = stop.clone();
            self.workers_alive.fetch_add(1, Ordering::SeqCst);
            match thread::Builder::new()
                .name(format!("wag-dnsmon-capture-{opened_count}"))
                .spawn(move || {
                    let guard = WorkerGuard {
                        inner: inner.clone(),
                    };
                    capture_loop(inner, session, worker_stop);
                    drop(guard);
                }) {
                Ok(handle) => {
                    opened_count += 1;
                    handles.push(handle);
                }
                Err(err) => {
                    self.workers_alive.fetch_sub(1, Ordering::SeqCst);
                    let message = format!("创建 DNS 监控抓包线程失败: {err}");
                    self.log.error("WAG-DNSMON-112", &message);
                    failed_messages.push(message);
                }
            }
        }
        if handles.is_empty() {
            let message = failed_messages
                .first()
                .cloned()
                .unwrap_or_else(|| "抓包线程创建失败".to_string());
            let mut runtime = self.lock();
            runtime.npcap_available = true;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            return Ok(message);
        }

        *self.capture.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(ThreadGroup { stop, handles });
        let mut runtime = self.lock();
        runtime.npcap_available = true;
        runtime.collecting = true;
        runtime.last_error = None;
        drop(runtime);
        self.spawn_maintenance();

        let detail = format!("DNS 监控采集已启动（{opened_count} 张网卡）");
        self.log.info("WAG-DNSMON-001", &detail);
        Ok(detail)
    }
}

fn capture_loop(inner: Arc<DnsMonitorInner>, mut session: NpcapSession, stop: Arc<AtomicBool>) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut local_ips: Vec<IpAddr> = antiscan::local_ip_addresses();
    let mut last_refresh = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        match session.next_packet(&mut buffer) {
            Ok(Some(captured)) => {
                let cap_len = (captured.cap_len as usize).min(buffer.len());
                let now_ms = if captured.timestamp_ms > 0 {
                    captured.timestamp_ms
                } else {
                    corelib::clock::now_unix_ms()
                };
                inner.ingest_frame(&buffer[..cap_len], now_ms, &local_ips);
            }
            Ok(None) => {}
            Err(err) => {
                inner
                    .log
                    .warn("WAG-DNSMON-113", format!("DNS 监控抓包会话异常退出: {err}"));
                break;
            }
        }
        if last_refresh.elapsed() >= LOCAL_IP_REFRESH {
            last_refresh = Instant::now();
            local_ips = antiscan::local_ip_addresses();
        }
    }
}

fn maintenance_loop(inner: Arc<DnsMonitorInner>, stop: Arc<AtomicBool>) {
    while sleep_interruptible(&stop, inner.maintenance_interval) {
        let now_ms = corelib::clock::now_unix_ms();
        // 清理超过 30 分钟窗口的 TTL 聚合项；状态只在内存，不落盘。
        inner.prune_ttl(now_ms);
        {
            let mut runtime = inner.lock();
            if runtime.collecting && inner.workers_alive.load(Ordering::SeqCst) == 0 {
                runtime.collecting = false;
                if runtime.last_error.is_none() {
                    runtime.last_error = Some(WORKER_EXITED_MESSAGE.to_string());
                }
            }
        }
    }
}

/// 独立可选 DNS 监控服务。
pub struct DnsMonitorService {
    inner: Arc<DnsMonitorInner>,
}

impl DnsMonitorService {
    pub fn new(paths: &AppPaths, log: FileLog) -> Self {
        Self::new_with_maintenance_interval(paths, log, MAINTENANCE_INTERVAL)
    }

    /// 可注入维护间隔的构造器（单测用）。
    pub fn new_with_maintenance_interval(
        paths: &AppPaths,
        log: FileLog,
        maintenance_interval: Duration,
    ) -> Self {
        let state_file =
            JsonStateFile::new(paths.service_data_dir().join(STATE_RELATIVE), STATE_SCHEMA);
        let mut need_save = false;
        let state = match state_file.load() {
            Ok(Some(outcome)) => {
                if outcome.needs_rewrite {
                    need_save = true;
                }
                outcome.value
            }
            Ok(None) => {
                need_save = true;
                DnsMonitorState::default()
            }
            Err(err) => {
                log.warn(
                    "WAG-DNSMON-902",
                    format!("读取 DNS 监控状态失败，使用默认值: {err}"),
                );
                DnsMonitorState::default()
            }
        };
        let settings = state.settings;
        let npcap_available = npcap_info().available;
        let service = Self {
            inner: Arc::new(DnsMonitorInner {
                log,
                state_file,
                runtime: Mutex::new(DnsMonitorRuntime {
                    settings,
                    npcap_available,
                    collecting: false,
                    last_error: None,
                }),
                bypass: BypassDetector::new(),
                ttl: Mutex::new(TtlTracker::new()),
                capture: Mutex::new(None),
                maintenance: Mutex::new(None),
                workers_alive: AtomicUsize::new(0),
                activated: AtomicBool::new(false),
                maintenance_interval,
            }),
        };
        if need_save {
            service.inner.persist();
        }
        service
    }

    /// 启动服务：仅当 `settings.enabled` 时启动维护与抓包线程；
    /// 未启用时保持 `collecting=false` 且不启动任何线程。
    pub fn start(&self) -> Result<String, String> {
        if self.inner.activated.swap(true, Ordering::SeqCst) {
            return Ok("DNS 监控服务已在运行".to_string());
        }
        let enabled = self.inner.lock().settings.enabled;
        if !enabled {
            let mut runtime = self.inner.lock();
            runtime.collecting = false;
            runtime.last_error = None;
            return Ok("DNS 监控未启用".to_string());
        }
        self.inner.spawn_maintenance();
        self.inner.start_capture()
    }

    /// 停止抓包/维护线程并保存设置。可重复调用。
    pub fn stop(&self) {
        self.inner.activated.store(false, Ordering::SeqCst);
        self.inner.stop_capture();
        self.inner.stop_maintenance();
        {
            let mut runtime = self.inner.lock();
            runtime.collecting = false;
        }
        self.inner.persist();
    }

    pub fn query(&self) -> DnsMonitorView {
        let (settings, collecting, npcap_available, last_error) = {
            let runtime = self.inner.lock();
            (
                runtime.settings.clone(),
                runtime.collecting,
                runtime.npcap_available,
                runtime.last_error.clone(),
            )
        };
        // 先取绕过快照（内部锁已释放）再取 TTL 快照，避免锁顺序交叉。
        let bypass = self.inner.bypass.snapshot();
        let ttl = self.inner.lock_ttl().snapshot();
        let status = DnsMonitorStatusDto {
            enabled: settings.enabled,
            collecting,
            npcap_available,
            bypass_count: bypass.count,
            bypass_last_remote: bypass.last_remote,
            bypass_last_unix_ms: bypass.last_unix_ms,
            ttl_domains: ttl.domains,
            ttl_short_domains: ttl.short_ttl_domains,
            ttl_suspicious_domains: ttl.suspicious_domains,
            last_error,
        };
        DnsMonitorView { status, settings }
    }

    /// 仅返回状态部分（供状态栏/StatusPayload 构建使用）。
    pub fn status(&self) -> DnsMonitorStatusDto {
        self.query().status
    }

    /// 更新设置并持久化；若已激活且启用状态改变则启动/停止抓包。
    pub fn configure(&self, request: &DnsMonitorConfigureRequest) -> DnsMonitorView {
        let (enabled_changed, enabled_now) = {
            let mut runtime = self.inner.lock();
            let old_enabled = runtime.settings.enabled;
            if let Some(enabled) = request.enabled {
                runtime.settings.enabled = enabled;
            }
            (
                old_enabled != runtime.settings.enabled,
                runtime.settings.enabled,
            )
        };
        self.inner.persist();

        if self.inner.activated.load(Ordering::SeqCst) && enabled_changed {
            if enabled_now {
                self.inner.spawn_maintenance();
                let _ = self.inner.start_capture();
            } else {
                self.inner.stop_capture();
                let mut runtime = self.inner.lock();
                runtime.collecting = false;
                runtime.last_error = None;
            }
        }
        self.query()
    }

    /// 清空 DNS 绕过计数和 TTL 聚合内存数据，保留启用设置。
    pub fn clear_data(&self) {
        self.inner.bypass.reset_counters();
        self.inner.lock_ttl().clear();
    }

    // -------- 单测入口（不启动线程、不依赖 Npcap） --------

    /// 注入一帧并处理（方向按端口角色推断，适合合成帧测试）。
    pub fn ingest_frame_for_test(&self, frame: &[u8], now_ms: i64) {
        self.inner.ingest_frame(frame, now_ms, &[]);
    }

    /// 注入一帧并显式提供本机地址集合用于方向判定。
    pub fn ingest_frame_with_local_ips_for_test(
        &self,
        frame: &[u8],
        now_ms: i64,
        local_ips: &[IpAddr],
    ) {
        self.inner.ingest_frame(frame, now_ms, local_ips);
    }

    /// 直接注入一条流元数据观察（跳过帧解析）。
    pub fn observe_bypass_for_test(
        &self,
        remote_ip: &str,
        remote_port: u16,
        protocol: &str,
        outbound: bool,
        now_ms: i64,
    ) -> bool {
        let Ok(ip) = remote_ip.trim().parse::<IpAddr>() else {
            return false;
        };
        let Some(protocol) = TransportProtocol::parse(protocol) else {
            return false;
        };
        self.inner
            .bypass
            .observe_at(ip, remote_port, protocol, outbound, now_ms)
    }

    /// 注入系统 DNS 服务器列表（规范化比较，禁用自动刷新）。
    pub fn set_system_dns_for_test<S: AsRef<str>>(&self, servers: &[S]) {
        self.inner
            .bypass
            .set_system_servers(servers.iter().map(|s| s.as_ref()));
    }

    /// 清空系统 DNS 白名单（所有 53/853 出站都按绕过计）。
    pub fn clear_system_dns_for_test(&self) {
        self.inner.bypass.clear_system_servers();
    }

    /// 立即清理过期 TTL 聚合项（等价维护线程的一次巡检）。
    pub fn prune_ttl_for_test(&self, now_ms: i64) -> usize {
        self.inner.prune_ttl(now_ms)
    }

    /// 立即保存设置。
    pub fn persist_now(&self) {
        self.inner.persist();
    }
}

impl Drop for DnsMonitorService {
    fn drop(&mut self) {
        self.stop();
    }
}

/// DNS 监控服务模块（order 45，不可重启）。
///
/// 集成方式（二选一）：
/// 1. 主程序创建 `Arc<DnsMonitorService>` 并 `DnsMonitorModule::with_service(service.clone())`，
///    控制面/状态构建持有同一个 `Arc`；
/// 2. 直接 `DnsMonitorModule::new()` 交给模块宿主，首次 `start` 时用
///    `shared.paths`/`shared.log` 懒创建服务，随后通过 [`DnsMonitorModule::service`] 或
///    [`DnsMonitorModule::service_or_init`] 取得同一实例。
pub struct DnsMonitorModule {
    service: Mutex<Option<Arc<DnsMonitorService>>>,
}

impl DnsMonitorModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }

    pub fn with_service(service: Arc<DnsMonitorService>) -> Self {
        Self {
            service: Mutex::new(Some(service)),
        }
    }

    /// 返回模块当前持有的服务实例（未启动且未注入时为 `None`）。
    pub fn service(&self) -> Option<Arc<DnsMonitorService>> {
        self.service
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 获取服务实例；若尚未初始化则用共享路径/日志创建并缓存。
    pub fn service_or_init(&self, shared: &Arc<ServiceShared>) -> Arc<DnsMonitorService> {
        let mut guard = self.service.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(service) = guard.as_ref() {
            return service.clone();
        }
        let service = Arc::new(DnsMonitorService::new(&shared.paths, shared.log.clone()));
        *guard = Some(service.clone());
        service
    }
}

impl Default for DnsMonitorModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for DnsMonitorModule {
    fn name(&self) -> &'static str {
        "dns-monitor"
    }

    fn order(&self) -> u32 {
        45
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        let service = self.service_or_init(shared);
        service.start()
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
        let status = shared.dns_monitor.status();
        if !status.enabled {
            return Some((
                contracts::ModuleState::Disabled,
                "独立 DNS 监控已关闭".to_string(),
            ));
        }
        if !status.collecting {
            if let Some(err) = status.last_error {
                return Some((contracts::ModuleState::Degraded, err));
            }
            return Some((
                contracts::ModuleState::Idle,
                "独立 DNS 监控已启用但当前未采集".to_string(),
            ));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;

    const BASE_MS: i64 = 1_700_000_000_000;
    const MIN_MS: i64 = 60_000;

    fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-svc-dnsmon-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
        (paths, base)
    }

    fn new_service(paths: &AppPaths) -> DnsMonitorService {
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        DnsMonitorService::new_with_maintenance_interval(paths, log, Duration::from_millis(20))
    }

    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty() {
                continue;
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// 构造 DNS 响应负载：单个问题 + 单个 A 记录（答案名用压缩指针指向问题名）。
    fn dns_a_response(qname: &str, ttl: u32, ip: [u8; 4]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1 标准响应
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        out.extend_from_slice(&encode_name(qname));
        out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
        out.extend_from_slice(&[0xC0, 0x0C]); // 压缩指针 -> 问题名
        out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        out.extend_from_slice(&ip);
        out
    }

    fn ethernet_header(ethertype: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 14];
        frame[0..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame[6..12].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
        frame[12..14].copy_from_slice(&ethertype.to_be_bytes());
        frame
    }

    fn ipv4_frame(src: [u8; 4], dst: [u8; 4], protocol: u8, l4: &[u8]) -> Vec<u8> {
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
        ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF，非分片
        ip[8] = 64;
        ip[9] = protocol;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        let mut frame = ethernet_header(0x0800);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(l4);
        frame
    }

    fn udp_frame(
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut udp = Vec::new();
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(payload);
        ipv4_frame(src, dst, 17, &udp)
    }

    fn tcp_frame(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02; // SYN
        ipv4_frame(src, dst, 6, &tcp)
    }

    #[test]
    fn default_disabled_query_is_lightweight() {
        let (paths, base) = temp_paths("disabled");
        let service = new_service(&paths);
        let view = service.query();
        assert!(!view.settings.enabled);
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);
        assert_eq!(view.status.bypass_count, 0);
        assert!(view.status.bypass_last_remote.is_none());
        assert!(view.status.bypass_last_unix_ms.is_none());
        assert_eq!(view.status.ttl_domains, 0);
        assert_eq!(view.status.ttl_short_domains, 0);
        assert_eq!(view.status.ttl_suspicious_domains, 0);
        assert!(view.status.last_error.is_none());
        assert_eq!(service.status(), view.status);

        // 初始状态文件已写入 schema 1 且默认关闭
        let raw = fs::read_to_string(paths.service_data_dir().join(STATE_RELATIVE)).unwrap();
        assert!(raw.contains("\"schema\": 1"), "{raw}");
        assert!(raw.contains("\"enabled\": false"), "{raw}");

        // 未启用时 start 返回“未启用”且不启动线程
        let detail = service.start().expect("start ok");
        assert!(detail.contains("未启用"), "{detail}");
        let view = service.query();
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);
        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn configure_enable_disable_persists_and_reloads() {
        let (paths, base) = temp_paths("persist");
        let state_path = paths.service_data_dir().join(STATE_RELATIVE);
        let service = new_service(&paths);

        let view = service.configure(&DnsMonitorConfigureRequest {
            enabled: Some(true),
        });
        assert!(view.settings.enabled);
        assert!(view.status.enabled);
        // 服务未激活（未调用 start）时不应开始采集
        assert!(!view.status.collecting);
        let raw = fs::read_to_string(&state_path).unwrap();
        assert!(raw.contains("\"schema\": 1"), "{raw}");
        assert!(raw.contains("\"enabled\": true"), "{raw}");

        // None 不改变现有设置
        let view = service.configure(&DnsMonitorConfigureRequest { enabled: None });
        assert!(view.settings.enabled);
        drop(service);

        let reloaded = new_service(&paths);
        let view = reloaded.query();
        assert!(view.settings.enabled);
        assert!(view.status.enabled);
        assert!(!view.status.collecting);

        let view = reloaded.configure(&DnsMonitorConfigureRequest {
            enabled: Some(false),
        });
        assert!(!view.settings.enabled);
        assert!(!view.status.enabled);
        drop(reloaded);

        let reloaded_again = new_service(&paths);
        assert!(!reloaded_again.query().settings.enabled);
        let raw = fs::read_to_string(&state_path).unwrap();
        assert!(raw.contains("\"enabled\": false"), "{raw}");
        drop(reloaded_again);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn synthetic_dns_response_frame_updates_ttl_counts() {
        let (paths, base) = temp_paths("ttl");
        let service = new_service(&paths);

        // 入站 DNS 响应：源端口 53，TTL=30（短 TTL），单应答
        let response = dns_a_response("cdn.example", 30, [203, 0, 113, 5]);
        let frame = udp_frame([10, 0, 0, 53], [192, 0, 2, 10], 53, 53000, &response);
        service.ingest_frame_for_test(&frame, BASE_MS);
        let status = service.query().status;
        assert_eq!(status.ttl_domains, 1);
        assert_eq!(status.ttl_short_domains, 1);
        assert_eq!(status.ttl_suspicious_domains, 0);
        // 入站响应不应计入 DNS 绕过
        assert_eq!(status.bypass_count, 0);

        // 长 TTL 域名：仅计入域名数
        let long = dns_a_response("static.example", 300, [192, 0, 2, 8]);
        let frame = udp_frame([10, 0, 0, 53], [192, 0, 2, 10], 53, 53000, &long);
        service.ingest_frame_for_test(&frame, BASE_MS);
        let status = service.query().status;
        assert_eq!(status.ttl_domains, 2);
        assert_eq!(status.ttl_short_domains, 1);
        assert_eq!(status.ttl_suspicious_domains, 0);

        // 同域名短 TTL 且应答 IP 变化：变为可疑
        let response2 = dns_a_response("cdn.example", 30, [203, 0, 113, 6]);
        let frame = udp_frame([10, 0, 0, 53], [192, 0, 2, 10], 53, 53000, &response2);
        service.ingest_frame_for_test(&frame, BASE_MS + 1_000);
        let status = service.query().status;
        assert_eq!(status.ttl_domains, 2);
        assert_eq!(status.ttl_short_domains, 1);
        assert_eq!(status.ttl_suspicious_domains, 1);

        // 窗口清理：超过 30 分钟后全部过期
        let removed = service.prune_ttl_for_test(BASE_MS + 1_000 + 30 * MIN_MS + 1);
        assert_eq!(removed, 2);
        let status = service.query().status;
        assert_eq!(status.ttl_domains, 0);
        assert_eq!(status.ttl_short_domains, 0);
        assert_eq!(status.ttl_suspicious_domains, 0);

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn bypass_detection_with_injected_system_dns() {
        let (paths, base) = temp_paths("bypass");
        let service = new_service(&paths);
        service.set_system_dns_for_test(&["10.0.0.53", "2001:0DB8::0053"]);

        // 出站到系统 DNS：不计数
        let system_query = udp_frame([192, 0, 2, 10], [10, 0, 0, 53], 53000, 53, &[]);
        service.ingest_frame_for_test(&system_query, BASE_MS);
        assert_eq!(service.query().status.bypass_count, 0);

        // 出站 UDP 53 到非系统 DNS：计数 + 摘要
        let bypass_query = udp_frame([192, 0, 2, 10], [203, 0, 113, 99], 53001, 53, &[]);
        service.ingest_frame_for_test(&bypass_query, BASE_MS + 10);
        let status = service.query().status;
        assert_eq!(status.bypass_count, 1);
        assert_eq!(
            status.bypass_last_remote.as_deref(),
            Some("203.0.113.99:53/UDP")
        );
        assert_eq!(status.bypass_last_unix_ms, Some(BASE_MS + 10));

        // 出站 TCP 853（DoT）到非系统 DNS：计数
        let dot = tcp_frame([192, 0, 2, 10], [203, 0, 113, 99], 53002, 853);
        service.ingest_frame_for_test(&dot, BASE_MS + 20);
        let status = service.query().status;
        assert_eq!(status.bypass_count, 2);
        assert_eq!(
            status.bypass_last_remote.as_deref(),
            Some("203.0.113.99:853/TCP")
        );
        assert_eq!(status.bypass_last_unix_ms, Some(BASE_MS + 20));

        // 入站响应（源端口 53）不计数
        let inbound = udp_frame([203, 0, 113, 99], [192, 0, 2, 10], 53, 53001, &[]);
        service.ingest_frame_for_test(&inbound, BASE_MS + 30);
        assert_eq!(service.query().status.bypass_count, 2);

        // 直接注入流：IPv6 系统 DNS 规范化后命中；非系统命中
        assert!(!service.observe_bypass_for_test("2001:db8::53", 53, "UDP", true, BASE_MS + 40));
        assert!(service.observe_bypass_for_test("2001:db8::54", 853, "TCP", true, BASE_MS + 50));
        let status = service.query().status;
        assert_eq!(status.bypass_count, 3);
        assert_eq!(
            status.bypass_last_remote.as_deref(),
            Some("2001:db8::54:853/TCP")
        );

        // 非出站/非 53/853/非法输入均忽略
        assert!(!service.observe_bypass_for_test("203.0.113.99", 53, "UDP", false, BASE_MS + 60));
        assert!(!service.observe_bypass_for_test("203.0.113.99", 80, "TCP", true, BASE_MS + 61));
        assert!(!service.observe_bypass_for_test("203.0.113.99", 443, "TCP", true, BASE_MS + 62));
        assert!(!service.observe_bypass_for_test("not-an-ip", 53, "UDP", true, BASE_MS + 63));
        assert!(!service.observe_bypass_for_test("203.0.113.99", 53, "ICMP", true, BASE_MS + 64));
        assert_eq!(service.query().status.bypass_count, 3);

        // 清空白名单后系统 DNS 地址也会按绕过计
        service.clear_system_dns_for_test();
        assert!(service.observe_bypass_for_test("10.0.0.53", 53, "UDP", true, BASE_MS + 70));
        assert_eq!(service.query().status.bypass_count, 4);

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn malformed_frames_are_ignored_without_panics() {
        let (paths, base) = temp_paths("malformed");
        let service = new_service(&paths);
        service.clear_system_dns_for_test();

        // 随机/截断/非法帧
        service.ingest_frame_for_test(&[], BASE_MS);
        service.ingest_frame_for_test(&[0xFF; 64], BASE_MS);
        service.ingest_frame_for_test(&[0x00; 64], BASE_MS);
        let good = udp_frame(
            [10, 0, 0, 53],
            [192, 0, 2, 10],
            53,
            53000,
            &dns_a_response("ok.example", 30, [203, 0, 113, 5]),
        );
        for cut in 0..good.len() {
            service.ingest_frame_for_test(&good[..cut], BASE_MS);
        }

        // 合法 UDP/53 但 DNS 负载畸形（问题名压缩指针自环）
        let mut looping = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
        ];
        looping.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        looping.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4,
        ]);
        let bad_dns = udp_frame([10, 0, 0, 53], [192, 0, 2, 10], 53, 53000, &looping);
        service.ingest_frame_for_test(&bad_dns, BASE_MS);

        // 只含 CNAME（无 A/AAAA）的响应不产生 TTL 记录
        let mut cname_only = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        cname_only.extend_from_slice(&encode_name("alias.example"));
        cname_only.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        cname_only.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 3, b'x', b'y', b'z',
        ]);
        let cname_frame = udp_frame([10, 0, 0, 53], [192, 0, 2, 10], 53, 53000, &cname_only);
        service.ingest_frame_for_test(&cname_frame, BASE_MS);

        let status = service.query().status;
        assert_eq!(status.bypass_count, 0);
        assert!(status.bypass_last_remote.is_none());
        assert!(status.bypass_last_unix_ms.is_none());
        assert_eq!(status.ttl_domains, 0);
        assert_eq!(status.ttl_short_domains, 0);
        assert_eq!(status.ttl_suspicious_domains, 0);

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn explicit_local_ips_control_direction() {
        let (paths, base) = temp_paths("direction");
        let service = new_service(&paths);
        service.clear_system_dns_for_test();

        // 帧源地址是本机 -> 出站 -> 命中绕过
        let outbound = udp_frame([192, 0, 2, 10], [203, 0, 113, 7], 53000, 53, &[]);
        service.ingest_frame_with_local_ips_for_test(
            &outbound,
            BASE_MS,
            &["192.0.2.10".parse().unwrap()],
        );
        assert_eq!(service.query().status.bypass_count, 1);

        // 同一帧仅把远端视为本机 -> 入站 -> 不计数（但端口启发式会判出站，因此必须靠本机地址集合）
        let inbound = udp_frame([203, 0, 113, 7], [192, 0, 2, 10], 53, 53000, &[]);
        service.ingest_frame_with_local_ips_for_test(
            &inbound,
            BASE_MS + 1,
            &["192.0.2.10".parse().unwrap()],
        );
        assert_eq!(service.query().status.bypass_count, 1);

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn module_exposes_name_order_and_lazy_service() {
        let (paths, base) = temp_paths("module-shared");
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let shared = ServiceShared::new(paths.clone(), log);
        let module = DnsMonitorModule::new();
        assert_eq!(module.name(), "dns-monitor");
        assert_eq!(module.order(), 45);
        assert!(module.service().is_none());

        // 默认关闭：start 懒创建服务并返回“未启用”，不启动线程
        let detail = module.start(&shared).expect("module start ok");
        assert!(detail.contains("未启用"), "{detail}");
        let service = module.service().expect("service lazily initialized");
        let view = service.query();
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);

        // 未启动过抓包时 stop 安全
        module.stop();
        assert!(module.service().is_none());
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn module_with_service_shares_instance() {
        let (paths, base) = temp_paths("module-injected");
        let service = Arc::new(new_service(&paths));
        let module = DnsMonitorModule::with_service(service.clone());
        assert!(module.service().is_some());
        assert_eq!(module.name(), "dns-monitor");
        assert_eq!(module.order(), 45);
        let view = service.query();
        assert_eq!(service.status(), view.status);
        module.stop();
        // 模块 stop 会停止服务但持有的外部 Arc 仍有效
        assert!(!service.query().status.collecting);
        drop(service);
        let _ = fs::remove_dir_all(base);
    }
}
