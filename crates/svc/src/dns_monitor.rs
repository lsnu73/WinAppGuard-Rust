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
    clamp_dns_monitor_max_records, DnsMonitorConfigureRequest, DnsMonitorSettingsDto,
    DnsMonitorStatusDto, DnsMonitorView,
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
        let mut settings = state.settings;
        let max_records = clamp_dns_monitor_max_records(settings.max_records) as usize;
        if settings.max_records as usize != max_records {
            settings.max_records = max_records as u32;
            need_save = true;
        }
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
                ttl: Mutex::new(TtlTracker::with_max_domains(max_records)),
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
        let mut max_records_update: Option<usize> = None;
        let (enabled_changed, enabled_now) = {
            let mut runtime = self.inner.lock();
            let old_enabled = runtime.settings.enabled;
            if let Some(enabled) = request.enabled {
                runtime.settings.enabled = enabled;
            }
            if let Some(value) = request.max_records {
                let normalized = clamp_dns_monitor_max_records(value);
                if runtime.settings.max_records != normalized {
                    runtime.settings.max_records = normalized;
                    max_records_update = Some(normalized as usize);
                }
            }
            (
                old_enabled != runtime.settings.enabled,
                runtime.settings.enabled,
            )
        };
        if let Some(limit) = max_records_update {
            self.inner.lock_ttl().set_max_domains(limit);
        }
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

    fn feature_enabled(&self, shared: &Arc<ServiceShared>) -> Option<bool> {
        Some(shared.dns_monitor.status().enabled)
    }
}

#[cfg(test)]
mod tests;
