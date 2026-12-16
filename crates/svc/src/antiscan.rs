//! 反扫描服务（P5）：Npcap SYN 抓包、端口扫描分析、自动临时封禁与状态持久化。

use antiscan::{Alert, AntiScanAnalyzer, Sensitivity};
use contracts::{
    AntiScanBlockDto, AntiScanConfigureRequest, AntiScanEventDto, AntiScanSettingsDto,
    AntiScanStatusDto, AntiScanView,
};
use corelib::{AppPaths, FileLog, JsonStateFile};
use npcap::{npcap_info, NpcapLibrary, NpcapSession};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use wfp::{inbound_ip_filter_key, WfpEngine, WfpError, INBOUND_LAYERS, WEIGHT_BLOCK};

const STATE_SCHEMA: u32 = 1;
const STATE_RELATIVE: &str = "antiscan/state.json";
const MAX_EVENTS: usize = 1000;
const MAX_BLOCKS: usize = 32;
const FEATURE: &str = "AntiScan";
const CAPTURE_SNAPLEN: i32 = 128;
const CAPTURE_TIMEOUT_MS: i32 = 100;
const CAPTURE_FILTER: &str =
    "tcp and (tcp[tcpflags] & tcp-syn) != 0 and (tcp[tcpflags] & tcp-ack) == 0";
const LOCAL_IP_REFRESH: Duration = Duration::from_secs(30);
const SLEEP_CHUNK: Duration = Duration::from_millis(100);
const NPCAP_MISSING_MESSAGE: &str = "未找到 Npcap（wpcap.dll），无法进行反扫描检测";
const DEFAULT_TTL_MINUTES: u32 = 10;

/// `antiscan/state.json`（schema 1）持久化内容。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AntiScanState {
    #[serde(default)]
    settings: AntiScanSettingsDto,
    #[serde(default)]
    events: Vec<AntiScanEventDto>,
    #[serde(default)]
    blocks: Vec<AntiScanBlockDto>,
}

struct AntiScanRuntime {
    settings: AntiScanSettingsDto,
    events: Vec<AntiScanEventDto>,
    blocks: Vec<AntiScanBlockDto>,
    analyzer: AntiScanAnalyzer,
    npcap_available: bool,
    collecting: bool,
    last_error: Option<String>,
    event_seq: u64,
}

struct ThreadGroup {
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

struct MaintenanceHandle {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

struct AntiScanInner {
    log: FileLog,
    state_file: JsonStateFile<AntiScanState>,
    runtime: Mutex<AntiScanRuntime>,
    engine: Mutex<Option<WfpEngine>>,
    capture: Mutex<Option<ThreadGroup>>,
    maintenance: Mutex<Option<MaintenanceHandle>>,
    workers_alive: AtomicUsize,
    activated: AtomicBool,
    maintenance_interval: Duration,
    persist_interval: Duration,
}

struct WorkerGuard {
    inner: Arc<AntiScanInner>,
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

fn normalize_sensitivity(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "conservative" => "conservative".to_string(),
        _ => "standard".to_string(),
    }
}

fn parse_sensitivity(raw: &str) -> Sensitivity {
    match normalize_sensitivity(raw).as_str() {
        "conservative" => Sensitivity::Conservative,
        _ => Sensitivity::Standard,
    }
}

fn normalize_ttl(raw: u32) -> u32 {
    if raw == 0 {
        DEFAULT_TTL_MINUTES
    } else {
        raw.clamp(1, 1440)
    }
}

fn normalize_allow_list(list: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for item in list {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed
            .parse::<IpAddr>()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|_| trimmed.to_ascii_lowercase());
        if seen.insert(key) {
            result.push(trimmed.to_string());
        }
    }
    result
}

fn normalize_settings(mut settings: AntiScanSettingsDto) -> AntiScanSettingsDto {
    settings.sensitivity = normalize_sensitivity(&settings.sensitivity);
    settings.block_ttl_minutes = normalize_ttl(settings.block_ttl_minutes);
    settings.allow_list = normalize_allow_list(&settings.allow_list);
    settings
}

fn allow_list_contains(list: &[String], ip: IpAddr) -> bool {
    let canonical = ip.to_string();
    list.iter().any(|entry| {
        let trimmed = entry.trim();
        match trimmed.parse::<IpAddr>() {
            Ok(parsed) => parsed == ip,
            Err(_) => trimmed.eq_ignore_ascii_case(&canonical),
        }
    })
}

fn ip_matches_str(raw: &str, ip: IpAddr) -> bool {
    match raw.trim().parse::<IpAddr>() {
        Ok(parsed) => parsed == ip,
        Err(_) => raw.trim().eq_ignore_ascii_case(&ip.to_string()),
    }
}

fn inbound_layer_for(ip: IpAddr) -> windows_sys::core::GUID {
    if ip.is_ipv4() {
        INBOUND_LAYERS[0]
    } else {
        INBOUND_LAYERS[1]
    }
}

fn trim_events(events: &mut Vec<AntiScanEventDto>) {
    if events.len() > MAX_EVENTS {
        let excess = events.len() - MAX_EVENTS;
        events.drain(..excess);
    }
}

impl AntiScanInner {
    fn lock(&self) -> MutexGuard<'_, AntiScanRuntime> {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn snapshot_state(&self) -> AntiScanState {
        let runtime = self.lock();
        AntiScanState {
            settings: runtime.settings.clone(),
            events: runtime.events.clone(),
            blocks: runtime.blocks.clone(),
        }
    }

    fn persist(&self) {
        let state = self.snapshot_state();
        if let Err(err) = self.state_file.save(&state) {
            self.log
                .warn("WAG-ANTISCAN-901", format!("保存反扫描状态失败: {err}"));
        }
    }

    fn engine_guard(&self) -> Result<MutexGuard<'_, Option<WfpEngine>>, WfpError> {
        let mut guard = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let engine = WfpEngine::open(true)?;
            engine.ensure_sublayer(false)?;
            *guard = Some(engine);
        }
        Ok(guard)
    }

    fn add_inbound_filter(&self, ip: IpAddr, summary: &str) {
        match self.engine_guard() {
            Ok(guard) => {
                let engine = guard.as_ref().expect("动态 WFP 会话已初始化");
                match engine.add_inbound_ip_block(FEATURE, ip, WEIGHT_BLOCK, summary) {
                    Ok(id) => self.log.info(
                        "WAG-ANTISCAN-101",
                        format!("已写入反扫描入站封禁过滤器: {ip} (id={id})"),
                    ),
                    Err(err) => self.log.warn(
                        "WAG-ANTISCAN-102",
                        format!("写入反扫描入站封禁过滤器失败（仅保留封禁记录）: {err}"),
                    ),
                }
            }
            Err(err) => self.log.warn(
                "WAG-ANTISCAN-102",
                format!("打开动态 WFP 会话失败（仅保留封禁记录）: {err}"),
            ),
        }
    }

    fn remove_inbound_filter(&self, ip: IpAddr) {
        let guard = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        let Some(engine) = guard.as_ref() else {
            return;
        };
        let layer = inbound_layer_for(ip);
        let ip_text = ip.to_string();
        let key = inbound_ip_filter_key(FEATURE, &ip_text, &layer);
        match engine.delete_filter_by_key(&key) {
            Ok(true) => self.log.info(
                "WAG-ANTISCAN-202",
                format!("已删除反扫描入站封禁过滤器: {ip}"),
            ),
            Ok(false) => {}
            Err(WfpError::NotFound { .. }) => {}
            Err(err) => self.log.warn(
                "WAG-ANTISCAN-203",
                format!("删除反扫描入站封禁过滤器失败（{ip}）: {err}"),
            ),
        }
    }

    fn restore_blocks(&self, now_ms: i64) {
        let mut expired = Vec::new();
        let active: Vec<(IpAddr, String)> = {
            let mut runtime = self.lock();
            runtime.blocks.retain(|block| {
                if block.expires_unix_ms <= now_ms {
                    expired.push(block.source_ip.clone());
                    false
                } else {
                    true
                }
            });
            runtime
                .blocks
                .iter()
                .filter_map(|block| {
                    block
                        .source_ip
                        .trim()
                        .parse::<IpAddr>()
                        .ok()
                        .map(|ip| (ip, block.summary.clone()))
                })
                .collect()
        };
        if !expired.is_empty() {
            for ip in &expired {
                self.log.info(
                    "WAG-ANTISCAN-204",
                    format!("启动清理已过期的反扫描封禁: {ip}"),
                );
            }
            self.persist();
        }
        if active.is_empty() {
            return;
        }
        match self.engine_guard() {
            Ok(guard) => {
                let engine = guard.as_ref().expect("动态 WFP 会话已初始化");
                for (ip, summary) in active {
                    match engine.add_inbound_ip_block(FEATURE, ip, WEIGHT_BLOCK, &summary) {
                        Ok(id) => self.log.info(
                            "WAG-ANTISCAN-101",
                            format!("已恢复反扫描入站封禁过滤器: {ip} (id={id})"),
                        ),
                        Err(err) => self.log.warn(
                            "WAG-ANTISCAN-102",
                            format!("恢复反扫描入站封禁过滤器失败（{ip}，保留记录）: {err}"),
                        ),
                    }
                }
            }
            Err(err) => self.log.warn(
                "WAG-ANTISCAN-105",
                format!("启动恢复反扫描封禁失败（保留封禁记录）: {err}"),
            ),
        }
    }

    fn observe(&self, source_ip: IpAddr, local_ip: IpAddr, local_port: u16, now_ms: i64) {
        let alert = {
            let mut runtime = self.lock();
            if allow_list_contains(&runtime.settings.allow_list, source_ip) {
                return;
            }
            runtime
                .analyzer
                .observe(source_ip, local_ip, local_port, now_ms)
        };
        if let Some(alert) = alert {
            self.handle_alert(alert, now_ms);
        }
    }

    fn handle_alert(&self, alert: Alert, now_ms: i64) {
        let Alert {
            source_ip,
            severity,
            unique_ports,
            unique_local_ips,
            summary,
        } = alert;
        let source_parsed = source_ip.trim().parse::<IpAddr>().ok();
        let mut auto_block: Option<(IpAddr, String)> = None;
        let changed = true;
        {
            let mut runtime = self.lock();
            runtime.event_seq = runtime.event_seq.wrapping_add(1);
            let event = AntiScanEventDto {
                id: format!("as-{}-{}", now_ms, runtime.event_seq),
                time_unix_ms: now_ms,
                source_ip: source_ip.clone(),
                severity: severity.clone(),
                unique_ports: unique_ports.min(u32::MAX as usize) as u32,
                unique_local_ips: unique_local_ips.min(u32::MAX as usize) as u32,
                summary: summary.clone(),
            };
            runtime.events.push(event);
            trim_events(&mut runtime.events);

            if runtime.settings.auto_block && severity == "high" {
                if let Some(ip) = source_parsed {
                    if !allow_list_contains(&runtime.settings.allow_list, ip) {
                        let existing = runtime
                            .blocks
                            .iter()
                            .position(|block| ip_matches_str(&block.source_ip, ip));
                        let already_active = existing
                            .is_some_and(|idx| runtime.blocks[idx].expires_unix_ms > now_ms);
                        if !already_active
                            && (existing.is_some() || runtime.blocks.len() < MAX_BLOCKS)
                        {
                            let ttl = normalize_ttl(runtime.settings.block_ttl_minutes);
                            let expires = now_ms.saturating_add(i64::from(ttl) * 60_000);
                            let block_summary =
                                format!("自动封禁扫描源 {ip}（{ttl} 分钟）: {summary}");
                            let block = AntiScanBlockDto {
                                source_ip: ip.to_string(),
                                created_unix_ms: now_ms,
                                expires_unix_ms: expires,
                                summary: block_summary.clone(),
                            };
                            if let Some(idx) = existing {
                                runtime.blocks[idx] = block;
                            } else {
                                runtime.blocks.push(block);
                            }
                            auto_block = Some((ip, block_summary));
                        }
                    }
                }
            }
        }
        if changed {
            self.persist();
        }
        if let Some((ip, block_summary)) = auto_block {
            self.log.warn(
                "WAG-ANTISCAN-201",
                format!("自动封禁扫描源 {ip}: {block_summary}"),
            );
            self.add_inbound_filter(ip, &block_summary);
        }
    }

    fn release_expired_at(&self, now_ms: i64) -> usize {
        let mut removed = Vec::new();
        {
            let mut runtime = self.lock();
            runtime.blocks.retain(|block| {
                if block.expires_unix_ms <= now_ms {
                    removed.push(block.source_ip.clone());
                    false
                } else {
                    true
                }
            });
            for raw in &removed {
                if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                    runtime.analyzer.reset_source(ip);
                }
            }
        }
        if removed.is_empty() {
            return 0;
        }
        let mut seen = HashSet::new();
        for raw in &removed {
            self.log
                .info("WAG-ANTISCAN-205", format!("反扫描封禁到期已解除: {raw}"));
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                if seen.insert(ip) {
                    self.remove_inbound_filter(ip);
                }
            }
        }
        self.persist();
        removed.len()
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
            .name("wag-antiscan-maintenance".to_string())
            .spawn(move || maintenance_loop(inner, flag))
        {
            Ok(handle) => {
                *self.maintenance.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(MaintenanceHandle { stop, handle });
            }
            Err(err) => self.log.warn(
                "WAG-ANTISCAN-106",
                format!("创建反扫描维护线程失败（抓包继续运行）: {err}"),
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
            return Ok("反扫描未启用（enabled=false）".to_string());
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
            self.log.warn("WAG-ANTISCAN-107", &message);
            return Ok(message);
        }

        let library = match NpcapLibrary::load() {
            Ok(library) => Arc::new(library),
            Err(err) => {
                let message = format!("加载 Npcap 失败，无法进行反扫描检测: {err}");
                let mut runtime = self.lock();
                runtime.npcap_available = true;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.log.warn("WAG-ANTISCAN-108", &message);
                return Ok(message);
            }
        };

        let devices = match library.list_devices() {
            Ok(devices) => devices,
            Err(err) => {
                let message = format!("枚举抓包设备失败，无法进行反扫描检测: {err}");
                let mut runtime = self.lock();
                runtime.npcap_available = true;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.log.warn("WAG-ANTISCAN-109", &message);
                return Ok(message);
            }
        };
        let selected: Vec<_> = devices
            .into_iter()
            .filter(|device| device.is_active_non_loopback())
            .collect();
        if selected.is_empty() {
            let message = "未找到可用的活动非回环网卡，无法进行反扫描检测".to_string();
            let mut runtime = self.lock();
            runtime.npcap_available = true;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            drop(runtime);
            self.log.warn("WAG-ANTISCAN-110", &message);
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
                    self.log.warn("WAG-ANTISCAN-111", &message);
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
                .name(format!("wag-antiscan-capture-{opened_count}"))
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
                    let message = format!("创建反扫描抓包线程失败: {err}");
                    self.log.error("WAG-ANTISCAN-112", &message);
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

        let detail = format!("反扫描采集已启动（{opened_count} 张网卡）");
        self.log.info("WAG-ANTISCAN-001", &detail);
        Ok(detail)
    }
}

fn capture_loop(inner: Arc<AntiScanInner>, mut session: NpcapSession, stop: Arc<AtomicBool>) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut local_ips: HashSet<IpAddr> = antiscan::local_ip_addresses().into_iter().collect();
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
                if let Some(syn) = antiscan::parse_syn_packet(&buffer[..cap_len]) {
                    if local_ips.contains(&syn.local_ip) && !local_ips.contains(&syn.source_ip) {
                        inner.observe(syn.source_ip, syn.local_ip, syn.local_port, now_ms);
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                inner
                    .log
                    .warn("WAG-ANTISCAN-113", format!("反扫描抓包会话异常退出: {err}"));
                break;
            }
        }
        if last_refresh.elapsed() >= LOCAL_IP_REFRESH {
            last_refresh = Instant::now();
            local_ips = antiscan::local_ip_addresses().into_iter().collect();
        }
    }
}

fn maintenance_loop(inner: Arc<AntiScanInner>, stop: Arc<AtomicBool>) {
    let mut last_persist = Instant::now();
    while sleep_interruptible(&stop, inner.maintenance_interval) {
        let now_ms = corelib::clock::now_unix_ms();
        inner.release_expired_at(now_ms);
        if inner.collecting_check_workers() {
            let mut runtime = inner.lock();
            runtime.collecting = false;
            if runtime.last_error.is_none() {
                runtime.last_error = Some("反扫描抓包线程已全部退出".to_string());
            }
        }
        if last_persist.elapsed() >= inner.persist_interval {
            inner.persist();
            last_persist = Instant::now();
        }
    }
}

impl AntiScanInner {
    fn collecting_check_workers(&self) -> bool {
        if self.workers_alive.load(Ordering::SeqCst) != 0 {
            return false;
        }
        self.lock().collecting
    }
}

/// 反扫描服务。
pub struct AntiScanService {
    inner: Arc<AntiScanInner>,
}

impl AntiScanService {
    pub fn new(paths: &AppPaths, log: FileLog) -> Self {
        Self::new_with_intervals(paths, log, Duration::from_secs(1), Duration::from_secs(5))
    }

    /// 可注入维护/持久化间隔的构造器（单测用）。
    pub fn new_with_intervals(
        paths: &AppPaths,
        log: FileLog,
        maintenance_interval: Duration,
        persist_interval: Duration,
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
                AntiScanState::default()
            }
            Err(err) => {
                log.warn(
                    "WAG-ANTISCAN-902",
                    format!("读取反扫描状态失败，使用默认值: {err}"),
                );
                AntiScanState::default()
            }
        };
        let settings = normalize_settings(state.settings);
        let mut events = state.events;
        let blocks = state.blocks;
        trim_events(&mut events);
        let event_seq = events.len() as u64;
        let mut analyzer = AntiScanAnalyzer::new();
        analyzer.set_sensitivity(parse_sensitivity(&settings.sensitivity));
        let npcap_available = npcap_info().available;
        let service = Self {
            inner: Arc::new(AntiScanInner {
                log,
                state_file,
                runtime: Mutex::new(AntiScanRuntime {
                    settings,
                    events,
                    blocks,
                    analyzer,
                    npcap_available,
                    collecting: false,
                    last_error: None,
                    event_seq,
                }),
                engine: Mutex::new(None),
                capture: Mutex::new(None),
                maintenance: Mutex::new(None),
                workers_alive: AtomicUsize::new(0),
                activated: AtomicBool::new(false),
                maintenance_interval,
                persist_interval,
            }),
        };
        if need_save {
            service.inner.persist();
        }
        service
    }

    /// 启动服务：仅当 `settings.enabled` 时恢复未到期封禁、启动维护与抓包线程；
    /// 未启用时保持 `collecting=false` 且不启动任何线程。
    pub fn start(&self) -> Result<String, String> {
        if self.inner.activated.swap(true, Ordering::SeqCst) {
            return Ok("反扫描服务已在运行".to_string());
        }
        let enabled = self.inner.lock().settings.enabled;
        if !enabled {
            let mut runtime = self.inner.lock();
            runtime.collecting = false;
            runtime.last_error = None;
            return Ok("反扫描未启用（enabled=false）".to_string());
        }
        self.inner.restore_blocks(corelib::clock::now_unix_ms());
        self.inner.spawn_maintenance();
        self.inner.start_capture()
    }

    /// 停止抓包/维护线程、关闭动态 WFP 会话并保存状态。可重复调用。
    pub fn stop(&self) {
        self.inner.activated.store(false, Ordering::SeqCst);
        self.inner.stop_capture();
        self.inner.stop_maintenance();
        {
            let mut runtime = self.inner.lock();
            runtime.collecting = false;
        }
        let _ = self
            .inner
            .engine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.inner.persist();
    }

    pub fn query(&self) -> AntiScanView {
        let runtime = self.inner.lock();
        let status = AntiScanStatusDto {
            enabled: runtime.settings.enabled,
            collecting: runtime.collecting,
            npcap_available: runtime.npcap_available,
            blocked_count: runtime.blocks.len(),
            event_count: runtime.events.len(),
            last_error: runtime.last_error.clone(),
        };
        AntiScanView {
            status,
            settings: runtime.settings.clone(),
            events: runtime.events.clone(),
            blocks: runtime.blocks.clone(),
        }
    }

    /// 更新设置并持久化；若启用状态、灵敏度或白名单改变则重启抓包线程。
    pub fn configure(&self, request: &AntiScanConfigureRequest) -> AntiScanView {
        let (sensitivity_changed, allow_changed, enabled_changed, enabled_now) = {
            let mut runtime = self.inner.lock();
            let old = runtime.settings.clone();
            if let Some(enabled) = request.enabled {
                runtime.settings.enabled = enabled;
            }
            if let Some(sensitivity) = request.sensitivity.as_deref() {
                runtime.settings.sensitivity = normalize_sensitivity(sensitivity);
            }
            if let Some(auto_block) = request.auto_block {
                runtime.settings.auto_block = auto_block;
            }
            if let Some(ttl) = request.block_ttl_minutes {
                runtime.settings.block_ttl_minutes = normalize_ttl(ttl);
            }
            if let Some(allow_list) = request.allow_list.as_ref() {
                runtime.settings.allow_list = normalize_allow_list(allow_list);
            }
            let sensitivity_changed = old.sensitivity != runtime.settings.sensitivity;
            let allow_changed = old.allow_list != runtime.settings.allow_list;
            let enabled_changed = old.enabled != runtime.settings.enabled;
            if sensitivity_changed {
                let sensitivity = parse_sensitivity(&runtime.settings.sensitivity);
                runtime.analyzer.set_sensitivity(sensitivity);
            }
            (
                sensitivity_changed,
                allow_changed,
                enabled_changed,
                runtime.settings.enabled,
            )
        };
        self.inner.persist();

        if self.inner.activated.load(Ordering::SeqCst)
            && (enabled_changed || sensitivity_changed || allow_changed)
        {
            if enabled_now {
                if enabled_changed {
                    self.inner.restore_blocks(corelib::clock::now_unix_ms());
                }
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

    /// 释放封禁：`None`/空串释放全部；否则按 IP 释放指定源。
    pub fn release(&self, value: Option<&str>) -> AntiScanView {
        let target = value
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string);
        let mut removed_ips: Vec<IpAddr> = Vec::new();
        let removed_any;
        {
            let mut runtime = self.inner.lock();
            match target.as_deref() {
                None => {
                    let drained = std::mem::take(&mut runtime.blocks);
                    removed_any = !drained.is_empty();
                    for block in drained {
                        if let Ok(ip) = block.source_ip.trim().parse::<IpAddr>() {
                            if !removed_ips.contains(&ip) {
                                removed_ips.push(ip);
                            }
                        }
                    }
                }
                Some(raw) => {
                    let parsed = raw.parse::<IpAddr>().ok();
                    let before = runtime.blocks.len();
                    runtime.blocks.retain(|block| {
                        let matches = match parsed {
                            Some(ip) => ip_matches_str(&block.source_ip, ip),
                            None => block.source_ip.eq_ignore_ascii_case(raw),
                        };
                        if matches {
                            if let Some(ip) = parsed {
                                if !removed_ips.contains(&ip) {
                                    removed_ips.push(ip);
                                }
                            }
                            false
                        } else {
                            true
                        }
                    });
                    removed_any = runtime.blocks.len() != before;
                }
            }
            for ip in &removed_ips {
                runtime.analyzer.reset_source(*ip);
            }
        }
        if removed_any {
            for ip in &removed_ips {
                self.inner.remove_inbound_filter(*ip);
                self.inner
                    .log
                    .info("WAG-ANTISCAN-206", format!("已手动解除反扫描封禁: {ip}"));
            }
            self.inner.persist();
        }
        self.query()
    }

    /// 清空事件并释放全部封禁。
    pub fn clear(&self) -> AntiScanView {
        let mut removed_ips: Vec<IpAddr> = Vec::new();
        {
            let mut runtime = self.inner.lock();
            runtime.events.clear();
            for block in runtime.blocks.drain(..) {
                if let Ok(ip) = block.source_ip.trim().parse::<IpAddr>() {
                    if !removed_ips.contains(&ip) {
                        removed_ips.push(ip);
                    }
                }
            }
            runtime.analyzer.reset();
        }
        for ip in &removed_ips {
            self.inner.remove_inbound_filter(*ip);
        }
        self.inner.persist();
        self.query()
    }

    // -------- 单测入口（不启动线程、不依赖 Npcap） --------

    pub fn ingest_syn_for_test(
        &self,
        source_ip: IpAddr,
        local_ip: IpAddr,
        local_port: u16,
        now_ms: i64,
    ) {
        self.inner.observe(source_ip, local_ip, local_port, now_ms);
    }

    pub fn observe_alert_for_test(&self, alert: Alert, now_ms: i64) {
        self.inner.handle_alert(alert, now_ms);
    }

    pub fn release_expired_for_test(&self, now_ms: i64) -> usize {
        self.inner.release_expired_at(now_ms)
    }

    pub fn persist_now(&self) {
        self.inner.persist();
    }
}

impl Drop for AntiScanService {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::AntiScanConfigureRequest;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;

    const BASE_SEC: i64 = 1_700_000_000;
    const BASE_MS: i64 = BASE_SEC * 1000;

    fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-svc-antiscan-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
        (paths, base)
    }

    fn new_service(paths: &AppPaths) -> AntiScanService {
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        AntiScanService::new_with_intervals(
            paths,
            log,
            Duration::from_millis(20),
            Duration::from_millis(50),
        )
    }

    fn alert(source: &str, severity: &str) -> Alert {
        Alert {
            source_ip: source.to_string(),
            severity: severity.to_string(),
            unique_ports: 24,
            unique_local_ips: 1,
            summary: format!("{source} 端口扫描"),
        }
    }

    #[test]
    fn default_disabled_query_is_lightweight() {
        let (paths, base) = temp_paths("disabled");
        let service = new_service(&paths);
        let view = service.query();
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);
        assert_eq!(view.status.blocked_count, 0);
        assert_eq!(view.status.event_count, 0);
        assert!(view.status.last_error.is_none());
        assert_eq!(view.settings.sensitivity, "standard");
        assert_eq!(view.settings.block_ttl_minutes, 10);
        // 启动后保持未启用状态且不启动抓包线程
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
    fn analyzer_integration_produces_events() {
        let (paths, base) = temp_paths("analyzer");
        let service = new_service(&paths);
        let source: IpAddr = "203.0.113.9".parse().unwrap();
        let local: IpAddr = "192.168.1.10".parse().unwrap();
        for port in 1..=2000u16 {
            service.ingest_syn_for_test(source, local, port, BASE_MS + i64::from(port));
            if !service.query().events.is_empty() {
                break;
            }
        }
        let view = service.query();
        assert!(!view.events.is_empty(), "扫描应产生反扫描事件");
        assert_eq!(view.events[0].source_ip, "203.0.113.9");
        assert!(view.events[0].id.starts_with("as-"));
        assert!(view.events[0].unique_ports > 0);
        assert!(view.status.event_count >= 1);
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn auto_block_respects_conditions_allow_list_and_cap() {
        let (paths, base) = temp_paths("autoblock");
        let service = new_service(&paths);
        service.configure(&AntiScanConfigureRequest {
            enabled: Some(false),
            sensitivity: None,
            auto_block: Some(true),
            block_ttl_minutes: Some(5),
            allow_list: Some(vec![" 198.51.100.7 ".to_string(), "".to_string()]),
        });

        // 中危不封禁只记事件
        service.observe_alert_for_test(alert("203.0.113.1", "medium"), BASE_MS);
        let view = service.query();
        assert_eq!(view.events.len(), 1);
        assert!(view.blocks.is_empty());

        // 高危封禁
        service.observe_alert_for_test(alert("203.0.113.2", "high"), BASE_MS + 1000);
        let view = service.query();
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.blocks[0].source_ip, "203.0.113.2");
        assert_eq!(view.blocks[0].expires_unix_ms, BASE_MS + 1000 + 5 * 60_000);
        assert_eq!(view.status.blocked_count, 1);

        // 重复高危同源不重复封禁（仍记录告警事件）
        service.observe_alert_for_test(alert("203.0.113.2", "high"), BASE_MS + 2000);
        let view = service.query();
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.events.len(), 3);

        // 白名单源通过 analyzer 入口不产生事件
        let allow_source: IpAddr = "198.51.100.7".parse().unwrap();
        let local: IpAddr = "192.168.1.10".parse().unwrap();
        for port in 1..=100u16 {
            service.ingest_syn_for_test(allow_source, local, port, BASE_MS + 3000);
        }
        assert_eq!(service.query().events.len(), 3);

        // 白名单源直接 alert 也不封禁（事件仍记录）
        service.observe_alert_for_test(alert("198.51.100.7", "high"), BASE_MS + 4000);
        let view = service.query();
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.events.len(), 4);

        // 上限 32：已有 1 个，再补 40 个源，总数不超过 32
        for i in 0..40u16 {
            let source = format!("203.0.113.{}", 10 + i);
            service.observe_alert_for_test(alert(&source, "high"), BASE_MS + 5000 + i64::from(i));
        }
        let view = service.query();
        assert_eq!(view.blocks.len(), 32);
        assert_eq!(view.status.blocked_count, 32);
        assert!(view.blocks.iter().all(|b| b.source_ip != "198.51.100.7"));

        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn expired_blocks_are_released_and_events_trimmed() {
        let (paths, base) = temp_paths("expire");
        let service = new_service(&paths);
        service.configure(&AntiScanConfigureRequest {
            enabled: Some(false),
            sensitivity: None,
            auto_block: Some(true),
            block_ttl_minutes: Some(1),
            allow_list: None,
        });
        service.observe_alert_for_test(alert("203.0.113.20", "high"), BASE_MS);
        assert_eq!(service.query().blocks.len(), 1);
        let removed = service.release_expired_for_test(BASE_MS + 60_000);
        assert_eq!(removed, 1);
        let view = service.query();
        assert!(view.blocks.is_empty());
        assert_eq!(view.status.blocked_count, 0);

        // 事件上限 1000
        for i in 0..1100u16 {
            service.observe_alert_for_test(
                alert(&format!("203.0.114.{}", 1 + i % 200), "medium"),
                BASE_MS + 100_000 + i64::from(i),
            );
        }
        assert_eq!(service.query().events.len(), 1000);
        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn configure_persists_and_reloads_with_restored_blocks() {
        let (paths, base) = temp_paths("persist");
        let service = new_service(&paths);
        let view = service.configure(&AntiScanConfigureRequest {
            enabled: Some(false),
            sensitivity: Some("Conservative".to_string()),
            auto_block: Some(true),
            block_ttl_minutes: Some(30),
            allow_list: Some(vec![
                " 192.0.2.1 ".to_string(),
                "192.0.2.1".to_string(),
                "".to_string(),
                "192.0.2.2".to_string(),
            ]),
        });
        assert_eq!(view.settings.sensitivity, "conservative");
        assert_eq!(view.settings.block_ttl_minutes, 30);
        assert_eq!(view.settings.allow_list, vec!["192.0.2.1", "192.0.2.2"]);

        let alert_now = corelib::clock::now_unix_ms();
        service.observe_alert_for_test(alert("203.0.113.30", "high"), alert_now);
        assert_eq!(service.query().blocks.len(), 1);
        assert_eq!(service.query().events.len(), 1);

        // 非法 sensitivity 回落 standard，ttl 0 回落默认 10
        let view = service.configure(&AntiScanConfigureRequest {
            enabled: None,
            sensitivity: Some("aggressive".to_string()),
            auto_block: None,
            block_ttl_minutes: Some(0),
            allow_list: None,
        });
        assert_eq!(view.settings.sensitivity, "standard");
        assert_eq!(view.settings.block_ttl_minutes, 10);
        // 恢复 conservative/30 供重载断言
        service.configure(&AntiScanConfigureRequest {
            enabled: None,
            sensitivity: Some("conservative".to_string()),
            auto_block: None,
            block_ttl_minutes: Some(30),
            allow_list: None,
        });
        service.persist_now();
        drop(service);

        let reloaded = new_service(&paths);
        let view = reloaded.query();
        assert_eq!(view.settings.sensitivity, "conservative");
        assert_eq!(view.settings.block_ttl_minutes, 30);
        assert!(view.settings.auto_block);
        assert_eq!(view.settings.allow_list, vec!["192.0.2.1", "192.0.2.2"]);
        assert_eq!(view.events.len(), 1);
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.blocks[0].source_ip, "203.0.113.30");

        let raw = fs::read_to_string(paths.service_data_dir().join(STATE_RELATIVE)).unwrap();
        assert!(raw.contains("\"schema\": 1"), "{raw}");
        assert!(raw.contains("\"conservative\""), "{raw}");

        // 启动恢复：未过期封禁保留（WFP 不可用时也保留记录）
        let _ = reloaded.start();
        let view = reloaded.query();
        assert_eq!(view.blocks.len(), 1);
        reloaded.stop();
        drop(reloaded);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn release_and_clear_update_state_and_persist() {
        let (paths, base) = temp_paths("release");
        let service = new_service(&paths);
        service.configure(&AntiScanConfigureRequest {
            enabled: Some(false),
            sensitivity: None,
            auto_block: Some(true),
            block_ttl_minutes: Some(10),
            allow_list: None,
        });
        service.observe_alert_for_test(alert("203.0.113.41", "high"), BASE_MS);
        service.observe_alert_for_test(alert("203.0.113.42", "high"), BASE_MS + 10);

        let view = service.release(Some("203.0.113.41"));
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.blocks[0].source_ip, "203.0.113.42");
        assert_eq!(view.events.len(), 2);

        let view = service.release(Some("203.0.113.41"));
        assert_eq!(view.blocks.len(), 1);

        let view = service.release(None);
        assert!(view.blocks.is_empty());
        assert_eq!(view.events.len(), 2);

        let view = service.clear();
        assert!(view.blocks.is_empty());
        assert!(view.events.is_empty());
        assert_eq!(view.status.event_count, 0);

        drop(service);
        let reloaded = new_service(&paths);
        let view = reloaded.query();
        assert!(view.blocks.is_empty());
        assert!(view.events.is_empty());
        assert!(view.settings.auto_block);
        drop(reloaded);
        let _ = fs::remove_dir_all(base);
    }
}
