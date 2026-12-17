//! 流量统计服务：Npcap 多网卡抓包、端口归属解析、内存聚合、周期持久化与 IPC 查询。

use contracts::{
    TrafficClearResult, TrafficConfigRequest, TrafficDeviceDto, TrafficSeriesDto, TrafficStatusDto,
    TrafficView,
};
use corelib::{AppPaths, FileLog, JsonStateFile};
use history::HistoryDb;
use npcap::packet::{parse_packet, ParsedPacket, TransportProtocol};
use npcap::{npcap_info, NpcapDevice, NpcapInfo, NpcapLibrary, NpcapSession, PcapStats};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use traffic::{resolve_endpoint, PortOwner, PortOwnerTable, TrafficAggregator, TransportKind};

const SETTINGS_SCHEMA: u32 = 1;
const SETTINGS_FILE_NAME: &str = "traffic-settings.json";
const CAPTURE_SNAPLEN: i32 = 192;
const CAPTURE_TIMEOUT_MS: i32 = 100;
const CAPTURE_FILTER: &str = "tcp or udp";
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(1);
const PERSIST_INTERVAL: Duration = Duration::from_secs(5);
const SLEEP_CHUNK: Duration = Duration::from_millis(100);
const NPCAP_MISSING_MESSAGE: &str = "未找到 Npcap（wpcap.dll），无法统计流量";

/// 高 PPS 采样阈值（与旧 C# 4.1/6.5 一致）：超过该包速率才启用 1/N 采样。
pub(crate) const SAMPLE_THRESHOLD_PPS: u64 = 200_000;

/// 根据每秒线速包数计算采样倍数（1 = 不采样）。
pub(crate) fn sample_factor_for_pps(pps: u64) -> u32 {
    if pps > SAMPLE_THRESHOLD_PPS * 8 {
        16
    } else if pps > SAMPLE_THRESHOLD_PPS * 4 {
        8
    } else if pps > SAMPLE_THRESHOLD_PPS * 2 {
        4
    } else if pps > SAMPLE_THRESHOLD_PPS {
        2
    } else {
        1
    }
}

/// 由两次统计之间的线速包增量与时间间隔换算 pps；间隔接近 1 秒时直接使用增量。
fn wire_pps_from_delta(delta: u64, elapsed: Duration) -> u64 {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 {
        return 0;
    }
    if (secs - 1.0).abs() <= 0.1 {
        delta
    } else {
        ((delta as f64) / secs).round() as u64
    }
}

/// 流量统计持久化设置：`traffic-settings.json`（schema 1）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSettingsState {
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub default_route_only: bool,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub started_unix_ms: i64,
}

#[derive(Debug, Clone, Default)]
struct NpcapSnapshot {
    available: bool,
    version: Option<String>,
    wpcap_path: Option<String>,
}

impl NpcapSnapshot {
    fn from_info(info: &NpcapInfo) -> Self {
        Self {
            available: info.available,
            version: info.version.clone(),
            wpcap_path: info.wpcap_path.clone(),
        }
    }
}

struct TrafficRuntime {
    aggregator: TrafficAggregator,
    owners: PortOwnerTable,
    settings: TrafficSettingsState,
    npcap: NpcapSnapshot,
    devices: Vec<TrafficDeviceDto>,
    collecting: bool,
    activated: bool,
    last_error: Option<String>,
}

fn list_devices_info() -> Vec<TrafficDeviceDto> {
    let Ok(library) = NpcapLibrary::load() else {
        return Vec::new();
    };
    let Ok(devices) = library.list_devices() else {
        return Vec::new();
    };
    devices
        .into_iter()
        .map(|device| TrafficDeviceDto {
            active: device.is_active_non_loopback(),
            device: device.name,
            name: device.description,
        })
        .collect()
}

struct CaptureGroup {
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

struct MaintenanceHandle {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

struct TrafficInner {
    history: Arc<HistoryDb>,
    log: FileLog,
    settings_file: JsonStateFile<TrafficSettingsState>,
    runtime: Mutex<TrafficRuntime>,
    capture: Mutex<Option<CaptureGroup>>,
    maintenance: Mutex<Option<MaintenanceHandle>>,
    workers_alive: AtomicUsize,
    /// 当前采样倍数（1 = 不采样）；抓包线程读取，维护线程更新。
    sample_factor: AtomicU32,
    /// 所有从 Npcap 返回的包计数（采样前递增），用于维护线程估算真实 pps。
    wire_packets: AtomicU64,
    /// 最近一次维护线程计算的线速 pps。
    wire_pps: AtomicU64,
}

impl TrafficInner {
    fn lock(&self) -> MutexGuard<'_, TrafficRuntime> {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 复位采样状态（启动/停止/清空时调用）。
    fn reset_sampling(&self) {
        self.sample_factor.store(1, Ordering::SeqCst);
        self.wire_packets.store(0, Ordering::SeqCst);
        self.wire_pps.store(0, Ordering::SeqCst);
    }

    fn observe_parsed(&self, device: &str, packet: &ParsedPacket, wire_len: u32, now_ms: i64) {
        let mut runtime = self.lock();
        let (direction, owner) = resolve_endpoint(
            &runtime.owners,
            packet.protocol,
            packet.src_port,
            packet.dst_port,
        );
        let kind: TransportKind = packet.protocol.into();
        runtime
            .aggregator
            .observe(device, kind, wire_len, direction, owner.as_ref(), now_ms);
    }

    fn set_adapter_state(&self, device: &str, name: &str, state: &str, last_error: Option<&str>) {
        let mut runtime = self.lock();
        runtime
            .aggregator
            .set_adapter_state(device, name, state, last_error);
        if state == "failed" {
            if let Some(err) = last_error {
                runtime.last_error = Some(err.to_string());
            }
        }
    }

    fn add_adapter_dropped(&self, device: &str, dropped: u64) {
        if dropped == 0 {
            return;
        }
        let mut runtime = self.lock();
        runtime.aggregator.add_adapter_dropped(device, dropped);
    }

    fn persist_now_at(&self, now_ms: i64) -> Result<(), String> {
        let (programs, adapters) = {
            let runtime = self.lock();
            (
                runtime.aggregator.programs_sorted(now_ms),
                runtime.aggregator.adapters(),
            )
        };
        self.history
            .save_traffic_programs(&programs)
            .map_err(|e| format!("保存流量程序累计失败: {e}"))?;
        self.history
            .save_traffic_adapters(&adapters)
            .map_err(|e| format!("保存流量网卡累计失败: {e}"))?;
        Ok(())
    }
}

struct WorkerGuard {
    inner: Arc<TrafficInner>,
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

/// 服务端流量统计服务。
pub struct TrafficService {
    inner: Arc<TrafficInner>,
}

impl TrafficService {
    pub fn new(paths: &AppPaths, log: FileLog, history: Arc<HistoryDb>) -> Self {
        let settings_file = JsonStateFile::new(
            paths.service_state_file(SETTINGS_FILE_NAME),
            SETTINGS_SCHEMA,
        );
        let mut need_save = false;
        let mut settings = match settings_file.load() {
            Ok(Some(outcome)) => outcome.value,
            Ok(None) => {
                need_save = true;
                TrafficSettingsState::default()
            }
            Err(err) => {
                log.warn(
                    "WAG-TRAFFIC-901",
                    format!("读取流量统计设置失败，使用默认值: {err}"),
                );
                TrafficSettingsState::default()
            }
        };
        if settings.started_unix_ms <= 0 {
            settings.started_unix_ms = corelib::clock::now_unix_ms();
            need_save = true;
        }
        if need_save {
            if let Err(err) = settings_file.save(&settings) {
                log.warn(
                    "WAG-TRAFFIC-902",
                    format!("保存初始流量统计设置失败: {err}"),
                );
            }
        }

        let mut aggregator = TrafficAggregator::new();
        match history.load_traffic_programs() {
            Ok(programs) => aggregator.load_programs(&programs),
            Err(err) => log.warn(
                "WAG-TRAFFIC-903",
                format!("读取流量程序累计失败，忽略历史数据: {err}"),
            ),
        }
        match history.load_traffic_adapters() {
            Ok(adapters) => aggregator.load_adapters(&adapters),
            Err(err) => log.warn(
                "WAG-TRAFFIC-904",
                format!("读取流量网卡累计失败，忽略历史数据: {err}"),
            ),
        }

        let npcap = NpcapSnapshot::from_info(&npcap_info());
        let devices = list_devices_info();
        Self {
            inner: Arc::new(TrafficInner {
                history,
                log,
                settings_file,
                runtime: Mutex::new(TrafficRuntime {
                    aggregator,
                    owners: PortOwnerTable::new(),
                    settings,
                    npcap,
                    devices,
                    collecting: false,
                    activated: false,
                    last_error: None,
                }),
                capture: Mutex::new(None),
                maintenance: Mutex::new(None),
                workers_alive: AtomicUsize::new(0),
                sample_factor: AtomicU32::new(1),
                wire_packets: AtomicU64::new(0),
                wire_pps: AtomicU64::new(0),
            }),
        }
    }

    /// 启动抓包。幂等：已运行时直接返回成功；暂停或 Npcap 不可用时返回 Ok 并记录状态。
    pub fn start(&self) -> Result<String, String> {
        let (paused, device_name, default_route_only) = {
            let mut runtime = self.inner.lock();
            runtime.activated = true;
            (
                runtime.settings.paused,
                runtime.settings.device_name.clone(),
                runtime.settings.default_route_only,
            )
        };

        {
            let capture = self.inner.capture.lock().unwrap_or_else(|e| e.into_inner());
            if capture
                .as_ref()
                .is_some_and(|group| !group.stop.load(Ordering::SeqCst))
            {
                return Ok("流量统计已在运行".to_string());
            }
        }

        if paused {
            let mut runtime = self.inner.lock();
            runtime.collecting = false;
            runtime.last_error = None;
            return Ok("流量统计已暂停".to_string());
        }

        let info = npcap_info();
        let snapshot = NpcapSnapshot::from_info(&info);
        if !info.available {
            let message = info
                .error
                .clone()
                .unwrap_or_else(|| NPCAP_MISSING_MESSAGE.to_string());
            let mut runtime = self.inner.lock();
            runtime.npcap = snapshot;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            drop(runtime);
            self.inner.log.warn("WAG-TRAFFIC-101", &message);
            return Ok(message);
        }

        let library = match NpcapLibrary::load() {
            Ok(library) => Arc::new(library),
            Err(err) => {
                let message = format!("加载 Npcap 失败，无法统计流量: {err}");
                let mut runtime = self.inner.lock();
                runtime.npcap = snapshot;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.inner.log.warn("WAG-TRAFFIC-102", &message);
                return Ok(message);
            }
        };

        let devices = match library.list_devices() {
            Ok(devices) => devices,
            Err(err) => {
                let message = format!("枚举抓包设备失败，无法统计流量: {err}");
                let mut runtime = self.inner.lock();
                runtime.npcap = snapshot;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.inner.log.warn("WAG-TRAFFIC-103", &message);
                return Ok(message);
            }
        };

        let device_info: Vec<TrafficDeviceDto> = devices
            .iter()
            .map(|device| TrafficDeviceDto {
                active: device.is_active_non_loopback(),
                device: device.name.clone(),
                name: device.description.clone(),
            })
            .collect();
        self.inner.lock().devices = device_info;
        let selected = select_devices(&devices, device_name.as_str(), default_route_only);
        if selected.is_empty() {
            let message = if device_name.trim().is_empty() {
                "未找到可用的活动非回环网卡，无法统计流量".to_string()
            } else {
                format!("未找到匹配的抓包设备: {device_name}")
            };
            let mut runtime = self.inner.lock();
            runtime.npcap = snapshot;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            drop(runtime);
            self.inner.log.warn("WAG-TRAFFIC-104", &message);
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
                Ok(session) => {
                    self.inner.set_adapter_state(
                        &device.name,
                        &device.description,
                        "running",
                        None,
                    );
                    opened.push((session, device));
                }
                Err(err) => {
                    let message = format!(
                        "打开网卡 {} 失败: {err}",
                        if device.description.trim().is_empty() {
                            device.name.as_str()
                        } else {
                            device.description.as_str()
                        }
                    );
                    self.inner.log.warn("WAG-TRAFFIC-105", &message);
                    self.inner.set_adapter_state(
                        &device.name,
                        &device.description,
                        "failed",
                        Some(&err),
                    );
                    failed_messages.push(message);
                }
            }
        }

        if opened.is_empty() {
            let message = failed_messages
                .first()
                .cloned()
                .unwrap_or_else(|| "所有抓包网卡打开失败".to_string());
            let mut runtime = self.inner.lock();
            runtime.npcap = snapshot;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            return Ok(message);
        }

        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        let mut opened_count = 0usize;
        // 新一轮抓包从精确统计开始。
        self.inner.reset_sampling();
        for (session, device) in opened {
            let inner = self.inner.clone();
            let worker_stop = stop.clone();
            let device_name = device.name.clone();
            let description = device.description.clone();
            let thread_device = device_name.clone();
            let thread_description = description.clone();
            self.inner.workers_alive.fetch_add(1, Ordering::SeqCst);
            match thread::Builder::new()
                .name(format!("wag-traffic-capture-{opened_count}"))
                .spawn(move || {
                    let guard = WorkerGuard {
                        inner: inner.clone(),
                    };
                    capture_loop(
                        inner,
                        session,
                        thread_device,
                        thread_description,
                        worker_stop,
                    );
                    drop(guard);
                }) {
                Ok(handle) => {
                    opened_count += 1;
                    handles.push(handle);
                }
                Err(err) => {
                    self.inner.workers_alive.fetch_sub(1, Ordering::SeqCst);
                    let message = format!(
                        "创建抓包线程失败（{}）: {err}",
                        if description.trim().is_empty() {
                            device_name.as_str()
                        } else {
                            description.as_str()
                        }
                    );
                    self.inner.log.error("WAG-TRAFFIC-106", &message);
                    self.inner.set_adapter_state(
                        &device_name,
                        &description,
                        "failed",
                        Some(&message),
                    );
                    failed_messages.push(message);
                }
            }
        }

        if handles.is_empty() {
            let message = failed_messages
                .first()
                .cloned()
                .unwrap_or_else(|| "抓包线程创建失败".to_string());
            let mut runtime = self.inner.lock();
            runtime.npcap = snapshot;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            return Ok(message);
        }

        *self.inner.capture.lock().unwrap_or_else(|e| e.into_inner()) = Some(CaptureGroup {
            stop: stop.clone(),
            handles,
        });

        let maintenance_stop = Arc::new(AtomicBool::new(false));
        let inner = self.inner.clone();
        let maint_flag = maintenance_stop.clone();
        match thread::Builder::new()
            .name("wag-traffic-maintenance".to_string())
            .spawn(move || maintenance_loop(inner, maint_flag))
        {
            Ok(handle) => {
                *self
                    .inner
                    .maintenance
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(MaintenanceHandle {
                    stop: maintenance_stop,
                    handle,
                });
            }
            Err(err) => {
                self.inner.log.warn(
                    "WAG-TRAFFIC-107",
                    format!("创建流量维护线程失败（抓包继续运行）: {err}"),
                );
            }
        }

        let mut runtime = self.inner.lock();
        runtime.npcap = snapshot;
        runtime.collecting = true;
        runtime.last_error = None;
        drop(runtime);
        let detail = format!("流量统计已启动（{opened_count} 张网卡）");
        self.inner.log.info("WAG-TRAFFIC-001", &detail);
        Ok(detail)
    }

    /// 停止所有抓包/维护线程并保存累计。可重复调用。
    pub fn stop(&self) {
        let maintenance = self
            .inner
            .maintenance
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let capture = self
            .inner
            .capture
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();

        if let Some(maintenance) = maintenance {
            maintenance.stop.store(true, Ordering::SeqCst);
            let _ = maintenance.handle.join();
        }
        if let Some(capture) = capture {
            capture.stop.store(true, Ordering::SeqCst);
            for handle in capture.handles {
                let _ = handle.join();
            }
        }

        {
            let mut runtime = self.inner.lock();
            runtime.collecting = false;
        }
        self.inner.reset_sampling();
        if let Err(err) = self.persist_now() {
            self.inner
                .log
                .warn("WAG-TRAFFIC-905", format!("停止时保存流量累计失败: {err}"));
        }
    }

    /// 立即把聚合器累计写入历史数据库。
    pub fn persist_now(&self) -> Result<(), String> {
        self.inner.persist_now_at(corelib::clock::now_unix_ms())
    }

    pub fn query(&self) -> TrafficView {
        self.query_at(corelib::clock::now_unix_ms())
    }

    pub fn module_status(&self) -> (bool, bool, Option<String>) {
        let runtime = self.inner.lock();
        (
            runtime.settings.paused,
            runtime.collecting,
            runtime.last_error.clone(),
        )
    }

    /// 以指定时间构建视图（便于确定性单测）。
    pub fn query_at(&self, now_ms: i64) -> TrafficView {
        if self.inner.lock().devices.is_empty() {
            let devices = list_devices_info();
            if !devices.is_empty() {
                self.inner.lock().devices = devices;
            }
        }
        let runtime = self.inner.lock();
        let programs = runtime.aggregator.programs_sorted(now_ms);
        let adapters = runtime.aggregator.adapters();
        let rates = runtime.aggregator.rates(now_ms);
        let series: TrafficSeriesDto = runtime.aggregator.series(now_ms);
        let dropped = adapters
            .iter()
            .fold(0u64, |acc, a| acc.saturating_add(a.dropped));
        let failed_adapter_count = adapters.iter().filter(|a| a.state == "failed").count();
        let adapter_count = adapters.len();
        let factor = self.inner.sample_factor.load(Ordering::SeqCst);
        let wire_pps = self.inner.wire_pps.load(Ordering::SeqCst);
        // 有真实线速 pps 时优先展示（采样开启后 aggregator 计数仅为 1/N 采样值）。
        let pps = if wire_pps > 0 { wire_pps } else { rates.pps };
        let status = TrafficStatusDto {
            collecting: runtime.collecting,
            paused: runtime.settings.paused,
            npcap_available: runtime.npcap.available,
            npcap_version: runtime.npcap.version.clone(),
            wpcap_path: runtime.npcap.wpcap_path.clone(),
            default_route_only: runtime.settings.default_route_only,
            device_name: if runtime.settings.device_name.trim().is_empty() {
                None
            } else {
                Some(runtime.settings.device_name.clone())
            },
            started_unix_ms: runtime.settings.started_unix_ms,
            adapter_count,
            failed_adapter_count,
            rate_in_bps: rates.rate_in_bps,
            rate_out_bps: rates.rate_out_bps,
            pps,
            sampled: factor > 1,
            dropped,
            last_error: runtime.last_error.clone(),
        };
        TrafficView {
            programs,
            status,
            series,
            adapters,
            devices: runtime.devices.clone(),
        }
    }

    /// 清空聚合器与数据库流量累计，重置曲线起点与统计开始时间。
    pub fn clear(&self) -> TrafficClearResult {
        let now_ms = corelib::clock::now_unix_ms();
        let (memory_deleted, settings_snapshot) = {
            let mut runtime = self.inner.lock();
            let deleted = runtime.aggregator.program_count();
            runtime.aggregator.clear();
            self.inner.reset_sampling();
            runtime.settings.started_unix_ms = now_ms;
            (deleted, runtime.settings.clone())
        };

        let db_deleted = match self.inner.history.clear_traffic() {
            Ok(deleted) => deleted,
            Err(err) => {
                let message = format!("清空流量累计数据库失败: {err}");
                self.inner.log.error("WAG-TRAFFIC-906", &message);
                self.inner.lock().last_error = Some(message);
                0
            }
        };
        if let Err(err) = self.inner.settings_file.save(&settings_snapshot) {
            let message = format!("保存流量统计开始时间失败: {err}");
            self.inner.log.warn("WAG-TRAFFIC-907", &message);
            self.inner.lock().last_error = Some(message);
        }

        let view = self.query_at(now_ms);
        TrafficClearResult {
            deleted_programs: memory_deleted.max(db_deleted),
            view,
        }
    }

    /// 更新设置并保存；若运行中且暂停/设备设置变化则重启 capture。
    pub fn configure(&self, request: TrafficConfigRequest) -> TrafficView {
        let now_ms = corelib::clock::now_unix_ms();
        let (settings_snapshot, was_paused, was_collecting, device_changed) = {
            let mut runtime = self.inner.lock();
            let old = runtime.settings.clone();
            if let Some(paused) = request.paused {
                runtime.settings.paused = paused;
            }
            if let Some(default_route_only) = request.default_route_only {
                runtime.settings.default_route_only = default_route_only;
            }
            if let Some(device_name) = request.device_name {
                let trimmed = device_name.trim();
                runtime.settings.device_name = if trimmed.is_empty() {
                    String::new()
                } else {
                    trimmed.to_string()
                };
            }
            let device_changed = old.device_name != runtime.settings.device_name
                || old.default_route_only != runtime.settings.default_route_only;
            (
                runtime.settings.clone(),
                old.paused,
                runtime.collecting,
                device_changed,
            )
        };

        if let Err(err) = self.inner.settings_file.save(&settings_snapshot) {
            let message = format!("保存流量统计设置失败: {err}");
            self.inner.log.warn("WAG-TRAFFIC-908", &message);
            self.inner.lock().last_error = Some(message);
        }

        let now_paused = settings_snapshot.paused;
        let activated = self.inner.lock().activated;
        if was_paused && !now_paused && activated {
            // 从暂停恢复：先清理再启动。
            self.stop();
            let _ = self.start();
        } else if was_collecting && (now_paused || device_changed) {
            self.stop();
            if !now_paused {
                let _ = self.start();
            }
        } else if activated && !was_collecting && !was_paused && !now_paused && device_changed {
            // 已激活但上次未能采集（例如设备打开失败），设置变化后重试。
            let _ = self.start();
        }

        self.query_at(now_ms)
    }

    /// 单测入口：注入已解析的数据包；方向优先按归属表判定，表未命中时使用给定 owner
    /// 并默认按出站处理。
    pub fn ingest_for_test(
        &self,
        device: &str,
        packet: &ParsedPacket,
        wire_len: u32,
        owner: Option<&PortOwner>,
        now_ms: i64,
    ) {
        let mut runtime = self.inner.lock();
        let (direction, resolved) = resolve_endpoint(
            &runtime.owners,
            packet.protocol,
            packet.src_port,
            packet.dst_port,
        );
        let (direction, owner) = if resolved.is_some() {
            (direction, owner.cloned().or(resolved))
        } else if let Some(owner) = owner {
            (traffic::TrafficDirection::Outbound, Some(owner.clone()))
        } else {
            (direction, None)
        };
        let kind: TransportKind = packet.protocol.into();
        runtime
            .aggregator
            .observe(device, kind, wire_len, direction, owner.as_ref(), now_ms);
    }

    /// 单测入口：显式指定方向注入数据包。
    pub fn ingest_with_direction_for_test(
        &self,
        device: &str,
        packet: &ParsedPacket,
        wire_len: u32,
        direction: traffic::TrafficDirection,
        owner: Option<&PortOwner>,
        now_ms: i64,
    ) {
        let mut runtime = self.inner.lock();
        let kind: TransportKind = packet.protocol.into();
        runtime
            .aggregator
            .observe(device, kind, wire_len, direction, owner, now_ms);
    }

    /// 单测入口：按给定线速 pps 更新采样状态（模拟维护线程判定）。
    pub fn update_sampling_for_test(&self, pps: u64) {
        update_sampling_for_pps(&self.inner, pps);
    }

    /// 单测入口：模拟抓包采样路径——计时线速包并按 factor 放大字节数（包计数 +1）。
    pub fn observe_wire_packet_for_test(
        &self,
        device: &str,
        packet: &ParsedPacket,
        wire_len: u32,
        now_ms: i64,
        factor: u32,
    ) {
        self.inner.wire_packets.fetch_add(1, Ordering::SeqCst);
        let scaled = wire_len.saturating_mul(factor.max(1));
        self.ingest_for_test(device, packet, scaled, None, now_ms);
    }

    /// 单测入口：向归属表写入端口归属。
    pub fn register_owner_for_test(
        &self,
        protocol: TransportProtocol,
        local_port: u16,
        owner: PortOwner,
    ) {
        let mut runtime = self.inner.lock();
        runtime.owners.upsert(protocol, local_port, owner);
    }
}

impl Drop for TrafficService {
    fn drop(&mut self) {
        self.stop();
    }
}

fn select_devices(
    devices: &[NpcapDevice],
    device_name: &str,
    default_route_only: bool,
) -> Vec<NpcapDevice> {
    let wanted = device_name.trim();
    if !wanted.is_empty() {
        return devices
            .iter()
            .filter(|device| {
                device.name.eq_ignore_ascii_case(wanted)
                    || device.description.eq_ignore_ascii_case(wanted)
            })
            .cloned()
            .collect();
    }
    let mut active: Vec<NpcapDevice> = devices
        .iter()
        .filter(|device| device.is_active_non_loopback())
        .cloned()
        .collect();
    if default_route_only {
        active.truncate(1);
    }
    active
}

fn capture_loop(
    inner: Arc<TrafficInner>,
    mut session: NpcapSession,
    device: String,
    description: String,
    stop: Arc<AtomicBool>,
) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut last_poll = Instant::now();
    let mut last_dropped = 0u64;
    let mut last_error: Option<String> = None;
    let mut packet_index: u64 = 0;

    while !stop.load(Ordering::SeqCst) {
        match session.next_packet(&mut buffer) {
            Ok(Some(captured)) => {
                packet_index = packet_index.saturating_add(1);
                inner.wire_packets.fetch_add(1, Ordering::SeqCst);
                let factor = inner.sample_factor.load(Ordering::SeqCst).max(1);
                // 高 PPS 采样：只解析 1/factor 的包，字节数按 factor 放大（包计数不放大）。
                if factor <= 1 || packet_index.is_multiple_of(u64::from(factor)) {
                    let cap_len = (captured.cap_len as usize).min(buffer.len());
                    if let Some(parsed) = parse_packet(&buffer[..cap_len], 1) {
                        let now_ms = if captured.timestamp_ms > 0 {
                            captured.timestamp_ms
                        } else {
                            corelib::clock::now_unix_ms()
                        };
                        let wire_len = if captured.wire_len > 0 {
                            captured.wire_len
                        } else {
                            captured.cap_len
                        };
                        let scaled_wire_len = wire_len.saturating_mul(factor);
                        inner.observe_parsed(&device, &parsed, scaled_wire_len, now_ms);
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                last_error = Some(err);
                break;
            }
        }

        if last_poll.elapsed() >= Duration::from_secs(1) {
            last_poll = Instant::now();
            if let Some(stats) = session.stats() {
                update_dropped(&inner, &device, &mut last_dropped, stats);
            }
        }
    }

    if let Some(stats) = session.stats() {
        update_dropped(&inner, &device, &mut last_dropped, stats);
    }
    drop(session);

    if stop.load(Ordering::SeqCst) {
        inner.set_adapter_state(&device, &description, "stopped", None);
    } else {
        let message = last_error.unwrap_or_else(|| "抓包线程意外退出".to_string());
        inner.log.warn(
            "WAG-TRAFFIC-108",
            format!("网卡抓包失败（{device}）: {message}"),
        );
        inner.set_adapter_state(&device, &description, "failed", Some(&message));
    }
}

fn update_dropped(inner: &TrafficInner, device: &str, last_dropped: &mut u64, stats: PcapStats) {
    // pcap_stats 为会话累计值：只把新增丢包累加到适配器累计。
    let total = stats.dropped.saturating_add(stats.if_dropped);
    if total > *last_dropped {
        let delta = total - *last_dropped;
        *last_dropped = total;
        inner.add_adapter_dropped(device, delta);
    }
}

/// 根据线速 pps 更新采样倍数与状态；变化时记录日志。
fn update_sampling_for_pps(inner: &TrafficInner, pps: u64) {
    inner.wire_pps.store(pps, Ordering::SeqCst);
    let new_factor = sample_factor_for_pps(pps);
    let old_factor = inner.sample_factor.load(Ordering::SeqCst);
    if new_factor != old_factor {
        inner.sample_factor.store(new_factor, Ordering::SeqCst);
        if new_factor > 1 {
            inner.log.info(
                "WAG-TRAFFIC-015",
                format!("流量采样已启用 1/{new_factor}（pps={pps}），数值为估算"),
            );
        } else {
            inner
                .log
                .info("WAG-TRAFFIC-016", "流量采样已关闭，数值恢复精确");
        }
    }
}

fn maintenance_loop(inner: Arc<TrafficInner>, stop: Arc<AtomicBool>) {
    let mut last_persist = Instant::now();
    let mut last_pps_at = Instant::now();
    let mut last_wire_packets = inner.wire_packets.load(Ordering::SeqCst);
    while sleep_interruptible(&stop, MAINTENANCE_INTERVAL) {
        let mut owners = PortOwnerTable::new();
        owners.refresh();
        let now_ms = corelib::clock::now_unix_ms();
        {
            let mut runtime = inner.lock();
            runtime.owners = owners;
            runtime.aggregator.tick(now_ms);
            if runtime.collecting
                && !runtime.settings.paused
                && inner.workers_alive.load(Ordering::SeqCst) == 0
            {
                runtime.collecting = false;
                if runtime.last_error.is_none() {
                    runtime.last_error = Some("抓包线程已全部退出".to_string());
                }
            }
        }
        let now = Instant::now();
        let wire_total = inner.wire_packets.load(Ordering::SeqCst);
        let delta = wire_total.saturating_sub(last_wire_packets);
        let pps = wire_pps_from_delta(delta, now.saturating_duration_since(last_pps_at));
        last_wire_packets = wire_total;
        last_pps_at = now;
        update_sampling_for_pps(&inner, pps);
        if last_persist.elapsed() >= PERSIST_INTERVAL {
            if let Err(err) = inner.persist_now_at(now_ms) {
                inner
                    .log
                    .warn("WAG-TRAFFIC-909", format!("定期保存流量累计失败: {err}"));
            }
            last_persist = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corelib::JsonStateFile;
    use npcap::packet::ParsedPacket;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;

    const BASE_SEC: i64 = 1_700_000_000;
    const BASE_MS: i64 = BASE_SEC * 1000;

    fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-svc-traffic-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
        (paths, base)
    }

    fn open_history(paths: &AppPaths) -> Arc<HistoryDb> {
        Arc::new(HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap())
    }

    fn new_service(paths: &AppPaths, history: Arc<HistoryDb>) -> TrafficService {
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        TrafficService::new(paths, log, history)
    }

    fn tcp_packet(src_port: u16, dst_port: u16) -> ParsedPacket {
        ParsedPacket {
            protocol: TransportProtocol::Tcp,
            src_ip: "192.0.2.1".parse().unwrap(),
            dst_ip: "198.51.100.2".parse().unwrap(),
            src_port,
            dst_port,
        }
    }

    fn udp_packet(src_port: u16, dst_port: u16) -> ParsedPacket {
        ParsedPacket {
            protocol: TransportProtocol::Udp,
            src_ip: "192.0.2.1".parse().unwrap(),
            dst_ip: "198.51.100.2".parse().unwrap(),
            src_port,
            dst_port,
        }
    }

    fn cleanup(service: TrafficService, base: PathBuf) {
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn ingest_tcp_upload_download_udp_and_unknown_owner() {
        let (paths, base) = temp_paths("ingest");
        let history = open_history(&paths);
        let service = new_service(&paths, history);

        let browser = PortOwner::new(100, r"C:\Apps\Browser.exe");
        let dns = PortOwner::new(200, r"C:\Apps\Dns.exe");
        service.register_owner_for_test(TransportProtocol::Tcp, 51515, browser.clone());
        service.register_owner_for_test(TransportProtocol::Tcp, 443, browser.clone());
        service.register_owner_for_test(TransportProtocol::Udp, 5353, dns.clone());

        // TCP 上传：源端口命中本地归属
        service.ingest_for_test(
            "dev0",
            &tcp_packet(51515, 443),
            1000,
            Some(&browser),
            BASE_MS + 100,
        );
        // TCP 下载：目的端口命中本地归属（owner 由归属表解析）
        service.ingest_for_test("dev0", &tcp_packet(80, 51515), 2500, None, BASE_MS + 200);
        // UDP 上传/下载
        service.ingest_with_direction_for_test(
            "dev0",
            &udp_packet(5353, 53),
            300,
            traffic::TrafficDirection::Outbound,
            Some(&dns),
            BASE_MS + 250,
        );
        service.ingest_with_direction_for_test(
            "dev0",
            &udp_packet(53, 5353),
            700,
            traffic::TrafficDirection::Inbound,
            Some(&dns),
            BASE_MS + 260,
        );
        // 未知归属
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(40000, 50000),
            90,
            traffic::TrafficDirection::Unattributed,
            None,
            BASE_MS + 270,
        );

        let view = service.query_at(BASE_MS + 300);
        assert!(!view.status.collecting);
        assert!(!view.status.paused);
        assert_eq!(view.programs.len(), 3);
        let keys: Vec<&str> = view.programs.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![r"c:\apps\browser.exe", r"c:\apps\dns.exe", "unattributed"]
        );

        let browser_view = &view.programs[0];
        assert_eq!(browser_view.name, "Browser.exe");
        assert_eq!(browser_view.pids, vec![100]);
        assert!(browser_view.is_path_known);
        assert_eq!(browser_view.bytes_in, 2500);
        assert_eq!(browser_view.bytes_out, 1000);
        assert_eq!(browser_view.tcp_bytes_in, 2500);
        assert_eq!(browser_view.tcp_bytes_out, 1000);
        assert_eq!(browser_view.udp_bytes_in, 0);
        assert_eq!(browser_view.packets_in, 1);
        assert_eq!(browser_view.packets_out, 1);

        let dns_view = &view.programs[1];
        assert_eq!(dns_view.bytes_in, 700);
        assert_eq!(dns_view.bytes_out, 300);
        assert_eq!(dns_view.udp_bytes_in, 700);
        assert_eq!(dns_view.udp_bytes_out, 300);
        assert_eq!(dns_view.tcp_bytes_in, 0);
        assert_eq!(dns_view.tcp_bytes_out, 0);

        let unknown = &view.programs[2];
        assert_eq!(unknown.key, "unattributed");
        assert_eq!(unknown.name, "未知程序");
        assert!(unknown.path.is_none());
        assert!(!unknown.is_path_known);
        assert_eq!(unknown.bytes_in, 90);
        assert_eq!(unknown.packets_in, 1);

        assert_eq!(view.adapters.len(), 1);
        let adapter = &view.adapters[0];
        assert_eq!(adapter.device, "dev0");
        assert_eq!(adapter.state, "running");
        assert_eq!(adapter.bytes_in, 3290);
        assert_eq!(adapter.bytes_out, 1300);
        assert_eq!(adapter.tcp_bytes_in, 2590);
        assert_eq!(adapter.tcp_bytes_out, 1000);
        assert_eq!(adapter.udp_bytes_in, 700);
        assert_eq!(adapter.udp_bytes_out, 300);
        assert_eq!(adapter.tcp_packets, 3);
        assert_eq!(adapter.udp_packets, 2);
        assert_eq!(adapter.received, 5);

        assert_eq!(view.status.adapter_count, 1);
        assert_eq!(view.status.failed_adapter_count, 0);
        assert_eq!(view.status.rate_in_bps, 3290 / 3);
        assert_eq!(view.status.rate_out_bps, 1300 / 3);
        assert_eq!(view.status.pps, 5);
        assert_eq!(view.status.dropped, 0);
        assert_eq!(view.series.bytes_in.len(), traffic::SERIES_POINTS);
        assert_eq!(view.series.bytes_out.len(), traffic::SERIES_POINTS);
        assert_eq!(*view.series.bytes_in.last().unwrap(), 3290);
        assert_eq!(*view.series.bytes_out.last().unwrap(), 1300);
        assert_eq!(
            view.series.start_unix_ms,
            (BASE_SEC - (traffic::SERIES_POINTS as i64 - 1)) * 1000
        );

        cleanup(service, base);
    }

    #[test]
    fn persist_and_reload_across_service_instances() {
        let (paths, base) = temp_paths("persist");
        let history = open_history(&paths);
        let service = new_service(&paths, history.clone());
        let browser = PortOwner::new(100, r"C:\Apps\Browser.exe");
        let dns = PortOwner::new(200, r"C:\Apps\Dns.exe");
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(51515, 443),
            1500,
            traffic::TrafficDirection::Outbound,
            Some(&browser),
            BASE_MS + 100,
        );
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(80, 51515),
            3500,
            traffic::TrafficDirection::Inbound,
            Some(&browser),
            BASE_MS + 200,
        );
        service.ingest_with_direction_for_test(
            "dev0",
            &udp_packet(5353, 53),
            400,
            traffic::TrafficDirection::Outbound,
            Some(&dns),
            BASE_MS + 300,
        );
        let before = service.query_at(BASE_MS + 400);
        service.persist_now().unwrap();

        let persisted_programs: Vec<_> = history.load_traffic_programs().unwrap();
        let persisted_adapters: Vec<_> = history.load_traffic_adapters().unwrap();
        assert_eq!(persisted_programs.len(), 2);
        assert_eq!(persisted_adapters.len(), 1);
        drop(service);

        let reloaded = new_service(&paths, history);
        let view = reloaded.query_at(BASE_MS + 500);
        assert_eq!(view.programs.len(), before.programs.len());
        let browser_view = view
            .programs
            .iter()
            .find(|p| p.key == r"c:\apps\browser.exe")
            .unwrap();
        assert_eq!(browser_view.bytes_in, 3500);
        assert_eq!(browser_view.bytes_out, 1500);
        assert_eq!(browser_view.tcp_bytes_in, 3500);
        assert_eq!(browser_view.tcp_bytes_out, 1500);
        let dns_view = view
            .programs
            .iter()
            .find(|p| p.key == r"c:\apps\dns.exe")
            .unwrap();
        assert_eq!(dns_view.udp_bytes_out, 400);
        assert_eq!(dns_view.bytes_out, 400);
        assert_eq!(view.adapters.len(), 1);
        assert_eq!(view.adapters[0].bytes_in, 3500);
        assert_eq!(view.adapters[0].bytes_out, 1900);

        cleanup(reloaded, base);
    }

    #[test]
    fn clear_resets_db_aggregator_curve_and_started_time() {
        let (paths, base) = temp_paths("clear");
        let settings_path = paths.service_state_file(SETTINGS_FILE_NAME);
        let settings_file = JsonStateFile::new(&settings_path, SETTINGS_SCHEMA);
        let initial = TrafficSettingsState {
            paused: false,
            default_route_only: false,
            device_name: String::new(),
            started_unix_ms: 1234,
        };
        settings_file.save(&initial).unwrap();

        let history = open_history(&paths);
        let service = new_service(&paths, history.clone());
        assert_eq!(service.query_at(BASE_MS).status.started_unix_ms, 1234);

        let browser = PortOwner::new(100, r"C:\Apps\Browser.exe");
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(51515, 443),
            500,
            traffic::TrafficDirection::Outbound,
            Some(&browser),
            BASE_MS + 100,
        );
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(80, 51515),
            900,
            traffic::TrafficDirection::Inbound,
            Some(&browser),
            BASE_MS + 200,
        );
        service.persist_now().unwrap();
        assert_eq!(history.load_traffic_programs().unwrap().len(), 1);
        assert_eq!(history.load_traffic_adapters().unwrap().len(), 1);

        let cleared = service.clear();
        assert_eq!(cleared.deleted_programs, 1);
        assert!(cleared.view.programs.is_empty());
        assert!(cleared.view.adapters.is_empty());
        assert!(cleared.view.series.bytes_in.iter().all(|v| *v == 0));
        assert!(cleared.view.series.bytes_out.iter().all(|v| *v == 0));
        assert!(cleared.view.status.started_unix_ms > 1234);
        assert_eq!(
            cleared.view.status.started_unix_ms,
            cleared
                .view
                .status
                .started_unix_ms
                .max(corelib::clock::now_unix_ms() - 5000)
        );
        assert!(history.load_traffic_programs().unwrap().is_empty());
        assert!(history.load_traffic_adapters().unwrap().is_empty());
        assert_eq!(cleared.view.status.rate_in_bps, 0);
        assert_eq!(cleared.view.status.pps, 0);

        let saved_started = cleared.view.status.started_unix_ms;
        drop(service);
        let reloaded = new_service(&paths, history);
        let view = reloaded.query_at(BASE_MS + 10_000);
        assert!(view.programs.is_empty());
        assert_eq!(view.status.started_unix_ms, saved_started);

        cleanup(reloaded, base);
    }

    #[test]
    fn configure_persists_pause_and_device_settings() {
        let (paths, base) = temp_paths("configure");
        let history = open_history(&paths);
        let service = new_service(&paths, history.clone());

        let view = service.configure(TrafficConfigRequest {
            paused: Some(true),
            default_route_only: Some(true),
            device_name: Some("Ethernet".to_string()),
        });
        assert!(view.status.paused);
        assert!(view.status.default_route_only);
        assert_eq!(view.status.device_name.as_deref(), Some("Ethernet"));
        assert!(!view.status.collecting);

        let raw = fs::read_to_string(paths.service_state_file(SETTINGS_FILE_NAME)).unwrap();
        assert!(raw.contains("\"paused\": true"), "{raw}");
        assert!(raw.contains("\"defaultRouteOnly\": true"), "{raw}");
        assert!(raw.contains("\"deviceName\": \"Ethernet\""), "{raw}");

        // None 不改动，Some("") 清空
        let view = service.configure(TrafficConfigRequest {
            paused: None,
            default_route_only: None,
            device_name: Some("".to_string()),
        });
        assert!(view.status.paused);
        assert!(view.status.default_route_only);
        assert!(view.status.device_name.is_none());

        let view = service.configure(TrafficConfigRequest {
            paused: Some(false),
            default_route_only: None,
            device_name: Some("  Wi-Fi  ".to_string()),
        });
        assert!(!view.status.paused);
        assert_eq!(view.status.device_name.as_deref(), Some("Wi-Fi"));

        drop(service);
        let reloaded = new_service(&paths, history);
        let view = reloaded.query_at(BASE_MS);
        assert!(view.status.default_route_only);
        assert_eq!(view.status.device_name.as_deref(), Some("Wi-Fi"));
        assert!(!view.status.paused);

        // 暂停时 start 应直接返回成功且不进入采集
        let view = reloaded.configure(TrafficConfigRequest {
            paused: Some(true),
            default_route_only: None,
            device_name: None,
        });
        assert!(view.status.paused);
        let detail = reloaded.start().expect("paused start should be ok");
        assert!(detail.contains("暂停"), "{detail}");
        let view = reloaded.query_at(BASE_MS);
        assert!(!view.status.collecting);
        assert!(view.status.paused);
        assert!(view.status.last_error.is_none());

        cleanup(reloaded, base);
    }

    #[test]
    fn stop_is_idempotent_without_threads_and_persists() {
        let (paths, base) = temp_paths("stop");
        let history = open_history(&paths);
        let service = new_service(&paths, history.clone());
        let browser = PortOwner::new(100, r"C:\Apps\Browser.exe");
        service.ingest_with_direction_for_test(
            "dev0",
            &tcp_packet(51515, 443),
            700,
            traffic::TrafficDirection::Outbound,
            Some(&browser),
            BASE_MS + 100,
        );
        service.stop();
        service.stop();
        let programs = history.load_traffic_programs().unwrap();
        assert_eq!(programs.len(), 1);
        assert_eq!(programs[0].bytes_out, 700);

        cleanup(service, base);
    }

    #[test]
    fn sample_factor_thresholds_match_legacy() {
        assert_eq!(sample_factor_for_pps(0), 1);
        assert_eq!(sample_factor_for_pps(199_999), 1);
        assert_eq!(sample_factor_for_pps(200_000), 1);
        assert_eq!(sample_factor_for_pps(200_001), 2);
        assert_eq!(sample_factor_for_pps(400_000), 2);
        assert_eq!(sample_factor_for_pps(400_001), 4);
        assert_eq!(sample_factor_for_pps(800_000), 4);
        assert_eq!(sample_factor_for_pps(800_001), 8);
        assert_eq!(sample_factor_for_pps(1_600_000), 8);
        assert_eq!(sample_factor_for_pps(1_600_001), 16);
        assert_eq!(sample_factor_for_pps(u64::MAX), 16);
    }

    #[test]
    fn wire_pps_from_delta_handles_one_second_and_slower_ticks() {
        assert_eq!(wire_pps_from_delta(0, Duration::from_secs(1)), 0);
        assert_eq!(
            wire_pps_from_delta(200_001, Duration::from_secs(1)),
            200_001
        );
        assert_eq!(
            wire_pps_from_delta(200_001, Duration::from_millis(1000)),
            200_001
        );
        assert_eq!(wire_pps_from_delta(4000, Duration::from_secs(2)), 2000);
        assert_eq!(wire_pps_from_delta(500, Duration::ZERO), 0);
    }

    #[test]
    fn high_pps_sampling_marks_status_scales_bytes_and_clear_resets() {
        let (paths, base) = temp_paths("sampling");
        let history = open_history(&paths);
        let service = new_service(&paths, history);

        let browser = PortOwner::new(100, r"C:\Apps\Browser.exe");
        service.register_owner_for_test(TransportProtocol::Tcp, 51515, browser.clone());

        // 初始为精确统计
        let view = service.query_at(BASE_MS);
        assert!(!view.status.sampled);
        assert_eq!(view.status.pps, 0);

        // 等于阈值不采样
        service.update_sampling_for_test(SAMPLE_THRESHOLD_PPS);
        let view = service.query_at(BASE_MS);
        assert!(!view.status.sampled);
        assert_eq!(view.status.pps, SAMPLE_THRESHOLD_PPS);

        // 超过阈值启用 1/4 采样（400001 -> factor 4）
        service.update_sampling_for_test(SAMPLE_THRESHOLD_PPS * 2 + 1);
        assert_eq!(service.inner.sample_factor.load(Ordering::SeqCst), 4);
        let view = service.query_at(BASE_MS + 100);
        assert!(view.status.sampled);
        assert_eq!(view.status.pps, 400_001);

        // 模拟抓包命中采样包：wire_len 500 放大 4 倍 = 2000，包计数仍为 1
        service.observe_wire_packet_for_test(
            "dev0",
            &tcp_packet(51515, 443),
            500,
            BASE_MS + 200,
            4,
        );
        let view = service.query_at(BASE_MS + 300);
        let program = &view.programs[0];
        assert_eq!(program.key, r"c:\apps\browser.exe");
        assert_eq!(program.bytes_out, 2000);
        assert_eq!(program.packets_out, 1);
        assert!(view.status.sampled);
        assert_eq!(view.status.pps, 400_001);
        assert_eq!(service.inner.wire_packets.load(Ordering::SeqCst), 1);

        // 速率回落：关闭采样，恢复精确展示
        service.update_sampling_for_test(SAMPLE_THRESHOLD_PPS);
        let view = service.query_at(BASE_MS + 400);
        assert!(!view.status.sampled);
        assert_eq!(service.inner.sample_factor.load(Ordering::SeqCst), 1);
        assert_eq!(view.status.pps, SAMPLE_THRESHOLD_PPS);

        // 重新进入采样后 clear 复位采样状态
        service.update_sampling_for_test(SAMPLE_THRESHOLD_PPS * 8 + 1);
        assert!(service.query_at(BASE_MS + 500).status.sampled);
        assert_eq!(service.inner.sample_factor.load(Ordering::SeqCst), 16);
        let cleared = service.clear();
        assert!(!cleared.view.status.sampled);
        assert_eq!(cleared.view.status.pps, 0);
        assert_eq!(service.inner.sample_factor.load(Ordering::SeqCst), 1);
        assert_eq!(service.inner.wire_packets.load(Ordering::SeqCst), 0);
        assert_eq!(service.inner.wire_pps.load(Ordering::SeqCst), 0);

        cleanup(service, base);
    }
}
