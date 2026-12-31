//! 局域网安全服务（P6）：ARP/DHCP/IPv6/DNS/名称解析抓包、设备发现、异常事件与自动封禁。

use contracts::{
    ClearResult, LanBlockDto, LanBlockRequest, LanConfigureRequest, LanDeviceDto, LanDhcpServerDto,
    LanEventDto, LanGatewayDto, LanSettingsDto, LanStatusDto, LanView, SecurityView,
};
use corelib::{AppPaths, FileLog, JsonStateFile};
use lan::{DhcpServerInfo, GatewayInfo, LanAnalyzer, LanDevice, ScanDevice};
use npcap::{npcap_info, NpcapLibrary, NpcapSession};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use wfp::{
    description_prefix, inbound_ip_filter_key, WfpEngine, WfpError, INBOUND_LAYERS, WEIGHT_BLOCK,
};

const STATE_SCHEMA: u32 = 1;
const STATE_RELATIVE: &str = "lan/state.json";
const MAX_EVENTS: usize = 1000;
const MAX_BLOCKS: usize = 32;
const FEATURE: &str = "LanBlock";
const CAPTURE_SNAPLEN: i32 = 256;
const CAPTURE_TIMEOUT_MS: i32 = 100;
const CAPTURE_FILTER: &str = "arp or icmp6 or (udp and (port 53 or port 67 or port 68 or port 137 or port 138 or port 546 or port 547 or port 5353 or port 5355))";
const AUTO_BLOCK_MINUTES: u32 = 10;
const SLEEP_CHUNK: Duration = Duration::from_millis(100);
const RUNTIME_PRUNE_INTERVAL: Duration = Duration::from_secs(60);
const ENV_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
#[cfg(not(test))]
const SCAN_TIMEOUT: Duration = Duration::from_millis(1200);
const NPCAP_MISSING_MESSAGE: &str = "未找到 Npcap（wpcap.dll），无法进行局域网安全检测";

/// `lan/state.json`（schema 1）持久化内容。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LanState {
    #[serde(default)]
    settings: LanSettingsDto,
    #[serde(default)]
    trusted: Vec<String>,
    #[serde(default)]
    events: Vec<LanEventDto>,
    #[serde(default)]
    blocks: Vec<LanBlockDto>,
    #[serde(default)]
    devices: Vec<LanDeviceDto>,
}

struct LanRuntime {
    analyzer: LanAnalyzer,
    settings: LanSettingsDto,
    trusted: Vec<String>,
    events: Vec<LanEventDto>,
    blocks: Vec<LanBlockDto>,
    gateways: Vec<GatewayInfo>,
    dhcp_servers: Vec<DhcpServerInfo>,
    npcap_available: bool,
    collecting: bool,
    last_error: Option<String>,
    event_seq: u64,
    scanning: bool,
}

/// 一次主动扫描的合并结果（纯数据，可注入用于单测）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LanScanOutcome {
    pub devices: Vec<ScanDevice>,
    pub gateways: Vec<GatewayInfo>,
    pub dhcp_servers: Vec<DhcpServerInfo>,
}

type ScanProvider = Arc<dyn Fn(&AtomicBool) -> LanScanOutcome + Send + Sync>;

struct ScanHandle {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    generation: u64,
}

struct ThreadGroup {
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

struct MaintenanceHandle {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

struct LanInner {
    log: FileLog,
    state_file: JsonStateFile<LanState>,
    runtime: Mutex<LanRuntime>,
    engine: Mutex<Option<WfpEngine>>,
    capture: Mutex<Option<ThreadGroup>>,
    maintenance: Mutex<Option<MaintenanceHandle>>,
    scan: Mutex<Option<ScanHandle>>,
    scan_seq: AtomicU64,
    scan_provider: Mutex<Option<ScanProvider>>,
    workers_alive: AtomicUsize,
    activated: AtomicBool,
    maintenance_interval: Duration,
    persist_interval: Duration,
    last_persisted: Mutex<Option<LanState>>,
}

struct WorkerGuard {
    inner: Arc<LanInner>,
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

fn normalize_retention_days(raw: u32) -> u32 {
    match raw {
        1 | 3 | 7 | 30 => raw,
        _ => 7,
    }
}

fn normalize_trusted_list(list: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for item in list {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(entry_key(trimmed)) {
            result.push(trimmed.to_string());
        }
    }
    result
}

fn entry_key(raw: &str) -> String {
    lan::canonical_trust_token(raw).unwrap_or_else(|| raw.trim().to_ascii_lowercase())
}

fn trusted_matches(list: &[String], raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let key = entry_key(trimmed);
    list.iter().any(|entry| entry_key(entry) == key)
}

fn ip_matches_str(raw: &str, ip: IpAddr) -> bool {
    match raw.trim().parse::<IpAddr>() {
        Ok(parsed) => parsed == ip,
        Err(_) => raw.trim().eq_ignore_ascii_case(&ip.to_string()),
    }
}

fn canonical_category(category: &str) -> String {
    match category.trim().to_ascii_lowercase().as_str() {
        "dns" | "dns-security" => "dns".to_string(),
        "ipv6" | "ipv6-security" => "ipv6".to_string(),
        "name" | "name-resolution" => "name".to_string(),
        other => other.to_string(),
    }
}

fn inbound_layer_for(ip: IpAddr) -> windows_sys::core::GUID {
    if ip.is_ipv4() {
        INBOUND_LAYERS[0]
    } else {
        INBOUND_LAYERS[1]
    }
}

fn device_to_dto(device: &LanDevice, trusted: &[String]) -> LanDeviceDto {
    LanDeviceDto {
        mac: device.mac.clone(),
        ip: device.ip.clone(),
        hostname: device.hostname.clone(),
        vendor: device.vendor.clone(),
        trusted: trusted_matches(trusted, &device.mac) || trusted_matches(trusted, &device.ip),
        first_seen_unix_ms: device.first_seen_unix_ms,
        last_seen_unix_ms: device.last_seen_unix_ms,
    }
}

fn gateway_to_dto(gateway: &GatewayInfo, trusted: &[String]) -> LanGatewayDto {
    LanGatewayDto {
        ip: gateway.ip.clone(),
        mac: gateway.mac.clone(),
        adapter: gateway.adapter.clone(),
        trusted: trusted_matches(trusted, &gateway.ip) || trusted_matches(trusted, &gateway.mac),
    }
}

fn dhcp_to_dto(server: &DhcpServerInfo, trusted: &[String]) -> LanDhcpServerDto {
    LanDhcpServerDto {
        server_ip: server.server_ip.clone(),
        mac: server.mac.clone(),
        gateway: server.gateway.clone(),
        dns: server.dns.clone(),
        lease_seconds: server.lease_seconds,
        trusted: trusted_matches(trusted, &server.server_ip)
            || trusted_matches(trusted, &server.mac),
    }
}

#[cfg(test)]
fn current_environment_snapshot() -> (Vec<GatewayInfo>, Vec<DhcpServerInfo>) {
    (Vec::new(), Vec::new())
}

#[cfg(not(test))]
fn current_environment_snapshot() -> (Vec<GatewayInfo>, Vec<DhcpServerInfo>) {
    lan::snapshot_environment()
}

#[cfg(test)]
fn default_scan_provider(_stop: &AtomicBool) -> LanScanOutcome {
    LanScanOutcome::default()
}

#[cfg(not(test))]
fn default_scan_provider(stop: &AtomicBool) -> LanScanOutcome {
    if stop.load(Ordering::SeqCst) {
        return LanScanOutcome::default();
    }
    let adapters = lan::scan_adapters();
    let devices = lan::scan_lan(&adapters, SCAN_TIMEOUT, stop);
    if stop.load(Ordering::SeqCst) {
        return LanScanOutcome::default();
    }
    let (gateways, dhcp_servers) = lan::snapshot_environment();
    LanScanOutcome {
        devices,
        gateways,
        dhcp_servers,
    }
}

fn dto_to_device(dto: &LanDeviceDto) -> LanDevice {
    LanDevice {
        mac: dto.mac.clone(),
        ip: dto.ip.clone(),
        hostname: dto.hostname.clone(),
        vendor: dto.vendor.clone(),
        first_seen_unix_ms: dto.first_seen_unix_ms,
        last_seen_unix_ms: dto.last_seen_unix_ms,
    }
}

fn trim_events(events: &mut Vec<LanEventDto>, retention_days: u32, now_ms: i64) {
    let days = i64::from(normalize_retention_days(retention_days));
    let cutoff = now_ms.saturating_sub(days * 24 * 60 * 60 * 1000);
    events.retain(|event| event.time_unix_ms >= cutoff);
    if events.len() > MAX_EVENTS {
        let excess = events.len() - MAX_EVENTS;
        events.drain(..excess);
    }
}

mod capture;
mod legacy;
use self::legacy::load_legacy_csharp_state;

/// 局域网安全服务。
pub struct LanService {
    inner: Arc<LanInner>,
}

impl LanService {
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
        let mut loaded_from_file = false;
        let state = if let Some(legacy) = load_legacy_csharp_state(state_file.path()) {
            loaded_from_file = true;
            legacy
        } else {
            match state_file.load() {
                Ok(Some(outcome)) => {
                    loaded_from_file = true;
                    outcome.value
                }
                Ok(None) => {
                    need_save = true;
                    LanState::default()
                }
                Err(err) => {
                    log.warn(
                        "WAG-LAN-902",
                        format!("读取局域网安全状态失败，使用默认值: {err}"),
                    );
                    LanState::default()
                }
            }
        };
        let mut settings = state.settings;
        settings.retention_days = normalize_retention_days(settings.retention_days);
        let trusted = normalize_trusted_list(&state.trusted);
        let mut events = state.events;
        if events.len() > MAX_EVENTS {
            let excess = events.len() - MAX_EVENTS;
            events.drain(..excess);
        }
        for event in &mut events {
            if canonical_category(&event.category) == "dns" {
                event.summary = lan::normalize_legacy_dns_summary(&event.summary);
            }
        }
        let blocks = state.blocks;
        let devices: Vec<LanDevice> = state.devices.iter().map(dto_to_device).collect();
        let last_persisted = if loaded_from_file {
            Some(LanState {
                settings: settings.clone(),
                trusted: trusted.clone(),
                events: events.clone(),
                blocks: blocks.clone(),
                devices: devices
                    .iter()
                    .map(|device| device_to_dto(device, &trusted))
                    .collect(),
            })
        } else {
            None
        };

        let mut analyzer = LanAnalyzer::new();
        analyzer.load_devices(&devices);
        analyzer.set_trusted(&trusted);

        let event_seq = events.len() as u64;
        let npcap_available = npcap_info().available;
        let service = Self {
            inner: Arc::new(LanInner {
                log,
                state_file,
                runtime: Mutex::new(LanRuntime {
                    analyzer,
                    settings,
                    trusted,
                    events,
                    blocks,
                    gateways: Vec::new(),
                    dhcp_servers: Vec::new(),
                    npcap_available,
                    collecting: false,
                    last_error: None,
                    event_seq,
                    scanning: false,
                }),
                engine: Mutex::new(None),
                capture: Mutex::new(None),
                maintenance: Mutex::new(None),
                scan: Mutex::new(None),
                scan_seq: AtomicU64::new(0),
                scan_provider: Mutex::new(None),
                workers_alive: AtomicUsize::new(0),
                activated: AtomicBool::new(false),
                maintenance_interval,
                persist_interval,
                last_persisted: Mutex::new(last_persisted),
            }),
        };
        service.inner.refresh_environment();
        if need_save {
            service.inner.persist();
        }
        service
    }

    /// 启动服务：仅当 `settings.enabled` 时恢复未到期封禁、启动维护与抓包线程；
    /// 未启用时保持 `collecting=false` 且不启动任何线程。
    pub fn start(&self) -> Result<String, String> {
        if self.inner.activated.swap(true, Ordering::SeqCst) {
            return Ok("局域网安全服务已在运行".to_string());
        }
        self.inner.refresh_environment();
        let enabled = self.inner.lock().settings.enabled;
        if !enabled {
            let mut runtime = self.inner.lock();
            runtime.collecting = false;
            runtime.last_error = None;
            return Ok("局域网安全未启用".to_string());
        }
        self.inner.restore_blocks(corelib::clock::now_unix_ms());
        self.inner.spawn_maintenance();
        self.inner.start_capture()
    }

    /// 停止抓包/维护线程、关闭动态 WFP 会话并保存状态。可重复调用。
    pub fn stop(&self) {
        self.inner.activated.store(false, Ordering::SeqCst);
        self.inner.stop_scan();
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

    fn status_for(
        runtime: &LanRuntime,
        event_count: usize,
        trusted_count: usize,
        blocked_count: usize,
        device_count: usize,
    ) -> LanStatusDto {
        LanStatusDto {
            enabled: runtime.settings.enabled,
            collecting: runtime.collecting,
            npcap_available: runtime.npcap_available,
            device_count,
            event_count,
            trusted_count,
            blocked_count,
            last_error: runtime.last_error.clone(),
        }
    }

    pub fn module_status(&self) -> (bool, bool, Option<String>) {
        let runtime = self.inner.lock();
        (
            runtime.settings.enabled,
            runtime.collecting,
            runtime.last_error.clone(),
        )
    }

    pub fn query(&self) -> LanView {
        let runtime = self.inner.lock();
        let devices: Vec<LanDeviceDto> = runtime
            .analyzer
            .devices()
            .iter()
            .map(|device| device_to_dto(device, &runtime.trusted))
            .collect();
        let gateways: Vec<LanGatewayDto> = runtime
            .gateways
            .iter()
            .map(|gateway| gateway_to_dto(gateway, &runtime.trusted))
            .collect();
        let dhcp_servers: Vec<LanDhcpServerDto> = runtime
            .dhcp_servers
            .iter()
            .map(|server| dhcp_to_dto(server, &runtime.trusted))
            .collect();
        let device_count = devices.len();
        let status = Self::status_for(
            &runtime,
            runtime.events.len(),
            runtime.trusted.len(),
            runtime.blocks.len(),
            device_count,
        );
        LanView {
            status,
            settings: runtime.settings.clone(),
            devices,
            events: runtime.events.clone(),
            trusted: runtime.trusted.clone(),
            gateways,
            dhcp_servers,
            scanning: runtime.scanning,
        }
    }

    /// 判断某个地址/值是否在信任列表中（大小写不敏感，或分析器学习到的可信来源）。
    pub fn is_trusted(&self, value: &str) -> bool {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return false;
        }
        let runtime = self.inner.lock();
        if trusted_matches(&runtime.trusted, trimmed) {
            return true;
        }
        runtime.analyzer.is_trusted(trimmed)
    }

    /// 更新设置并持久化；`enabled` 变化时启动/停止抓包。
    pub fn configure(&self, request: &LanConfigureRequest) -> LanView {
        let (enabled_changed, enabled_now) = {
            let mut runtime = self.inner.lock();
            let old_enabled = runtime.settings.enabled;
            if let Some(enabled) = request.enabled {
                runtime.settings.enabled = enabled;
            }
            if let Some(auto_block_dhcp) = request.auto_block_dhcp {
                runtime.settings.auto_block_dhcp = auto_block_dhcp;
            }
            if let Some(retention_days) = request.retention_days {
                runtime.settings.retention_days = normalize_retention_days(retention_days);
            }
            (
                old_enabled != runtime.settings.enabled,
                runtime.settings.enabled,
            )
        };
        self.inner.persist();

        if self.inner.activated.load(Ordering::SeqCst) && enabled_changed {
            if enabled_now {
                self.inner.restore_blocks(corelib::clock::now_unix_ms());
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

    /// 清空事件并保存。
    pub fn clear(&self) -> LanView {
        {
            let mut runtime = self.inner.lock();
            runtime.events.clear();
        }
        self.inner.persist();
        self.query()
    }

    /// 将地址加入信任列表（trim 去重），同步给分析器并持久化。
    pub fn trust(&self, value: &str) -> LanView {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return self.query();
        }
        let changed = {
            let mut runtime = self.inner.lock();
            if trusted_matches(&runtime.trusted, trimmed) {
                false
            } else {
                runtime.trusted.push(trimmed.to_string());
                let list = runtime.trusted.clone();
                runtime.analyzer.set_trusted(&list);
                true
            }
        };
        if changed {
            self.inner.persist();
        }
        self.query()
    }

    /// 将地址移出信任列表并持久化。
    pub fn untrust(&self, value: &str) -> LanView {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return self.query();
        }
        let changed = {
            let mut runtime = self.inner.lock();
            let before = runtime.trusted.len();
            let key = entry_key(trimmed);
            runtime.trusted.retain(|entry| entry_key(entry) != key);
            if runtime.trusted.len() != before {
                let list = runtime.trusted.clone();
                runtime.analyzer.set_trusted(&list);
                true
            } else {
                false
            }
        };
        if changed {
            self.inner.persist();
        }
        self.query()
    }

    /// 手动创建/更新入站封禁并尝试写入动态 WFP 过滤器。
    pub fn block(&self, request: &LanBlockRequest) -> Result<LanView, String> {
        let raw_ip = request.source_ip.trim();
        if raw_ip.is_empty() {
            return Err("缺少 sourceIp 参数。".to_string());
        }
        let ip: IpAddr = raw_ip
            .parse()
            .map_err(|_| format!("无效的 IP 地址: {raw_ip}"))?;
        let category = {
            let trimmed = request.category.trim();
            if trimmed.is_empty() {
                "dhcp".to_string()
            } else {
                trimmed.to_string()
            }
        };
        let minutes = request.minutes.unwrap_or(10).clamp(1, 1440);
        let now_ms = corelib::clock::now_unix_ms();
        let expires_unix_ms = now_ms.saturating_add(i64::from(minutes) * 60_000);
        let summary = format!("手动封禁 {ip}（{category} {minutes} 分钟）");
        {
            let mut runtime = self.inner.lock();
            let block = LanBlockDto {
                source_ip: ip.to_string(),
                category: category.clone(),
                created_unix_ms: now_ms,
                expires_unix_ms,
                summary: summary.clone(),
            };
            if let Some(idx) = runtime
                .blocks
                .iter()
                .position(|existing| ip_matches_str(&existing.source_ip, ip))
            {
                runtime.blocks[idx] = block;
            } else {
                runtime.blocks.push(block);
            }
        }
        self.inner.persist();
        self.inner.add_inbound_filter(ip, &summary);
        Ok(self.query())
    }

    /// 解除指定 IP 的封禁并删除对应动态 WFP 过滤器。
    pub fn release_block(&self, source_ip: &str) -> LanView {
        let raw = source_ip.trim();
        if raw.is_empty() {
            return self.query();
        }
        let parsed = raw.parse::<IpAddr>().ok();
        let mut removed_ips: Vec<IpAddr> = Vec::new();
        let removed_any = {
            let mut runtime = self.inner.lock();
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
            runtime.blocks.len() != before
        };
        if removed_any {
            for ip in &removed_ips {
                self.inner.remove_inbound_filter(*ip);
                self.inner
                    .log
                    .info("WAG-LAN-206", format!("已手动解除局域网封禁: {ip}"));
            }
            self.inner.persist();
        }
        self.query()
    }

    /// 重置分析器基线并保存。
    pub fn reset_baseline(&self) -> LanView {
        {
            let mut runtime = self.inner.lock();
            runtime.analyzer.reset_baseline();
        }
        self.inner.persist();
        self.query()
    }

    /// 启动后台主动扫描并立即返回当前视图（`scanning=true`）；已有扫描时不重复启动。
    pub fn scan(&self) -> LanView {
        let _ = self.inner.start_scan();
        self.query()
    }

    /// 停止后台扫描：发出停止信号、等待工作线程退出后返回当前视图。
    pub fn scan_stop(&self) -> LanView {
        self.inner.stop_scan();
        self.query()
    }

    /// 按类别构建安全页面视图（dns / ipv6 / name 等）。
    pub fn security_view(&self, category: &str) -> SecurityView {
        let target = canonical_category(category);
        let runtime = self.inner.lock();
        let events: Vec<LanEventDto> = runtime
            .events
            .iter()
            .filter(|event| canonical_category(&event.category) == target)
            .cloned()
            .collect();
        let blocks: Vec<LanBlockDto> = runtime
            .blocks
            .iter()
            .filter(|block| canonical_category(&block.category) == target)
            .cloned()
            .collect();
        let mut trusted = runtime.trusted.clone();
        let mut seen: HashSet<String> = trusted.iter().map(|entry| entry_key(entry)).collect();
        for server in runtime.analyzer.learned_servers() {
            let trimmed = server.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen.insert(entry_key(trimmed)) {
                trusted.push(trimmed.to_string());
            }
        }
        let device_count = runtime.analyzer.devices().len();
        let status = Self::status_for(
            &runtime,
            events.len(),
            trusted.len(),
            blocks.len(),
            device_count,
        );
        SecurityView {
            status,
            events,
            trusted,
            blocks,
        }
    }

    /// 清空指定类别的事件与封禁（释放对应 WFP 过滤器）。
    pub fn clear_category(&self, category: &str) -> ClearResult {
        let target = canonical_category(category);
        let mut removed_ips: Vec<IpAddr> = Vec::new();
        let deleted = {
            let mut runtime = self.inner.lock();
            let before = runtime.events.len();
            runtime
                .events
                .retain(|event| canonical_category(&event.category) != target);
            let deleted = before - runtime.events.len();
            runtime.blocks.retain(|block| {
                if canonical_category(&block.category) == target {
                    if let Ok(ip) = block.source_ip.trim().parse::<IpAddr>() {
                        if !removed_ips.contains(&ip) {
                            removed_ips.push(ip);
                        }
                    }
                    false
                } else {
                    true
                }
            });
            deleted
        };
        for ip in &removed_ips {
            self.inner.remove_inbound_filter(*ip);
        }
        self.inner.persist();
        ClearResult { deleted }
    }

    pub fn trust_ipv6(&self, value: &str) -> SecurityView {
        let _ = self.trust(value);
        self.security_view("ipv6")
    }

    pub fn reset_ipv6_baseline(&self) -> SecurityView {
        let _ = self.reset_baseline();
        self.security_view("ipv6")
    }

    pub fn block_ipv6(&self, request: &LanBlockRequest) -> Result<SecurityView, String> {
        let mut adjusted = request.clone();
        if adjusted.category.trim().is_empty() {
            adjusted.category = "ipv6".to_string();
        }
        let _ = self.block(&adjusted)?;
        Ok(self.security_view("ipv6"))
    }

    // -------- 单测入口（不启动线程、不依赖 Npcap） --------

    pub fn ingest_frame_for_test(&self, frame: &[u8], now_ms: i64) {
        self.inner.observe_frame(frame, now_ms);
    }

    pub fn release_expired_for_test(&self, now_ms: i64) -> usize {
        self.inner.release_expired_at(now_ms)
    }

    pub fn add_device_for_test(&self, ip: &str, mac: &str, hostname: &str, now_ms: i64) {
        {
            let mut runtime = self.inner.lock();
            runtime.analyzer.add_device(ip, mac, hostname, now_ms);
        }
        self.inner.persist();
    }

    pub fn persist_now(&self) {
        self.inner.persist();
    }

    pub fn prune_runtime_for_test(&self, now_ms: i64) -> usize {
        self.inner.prune_runtime_at(now_ms)
    }

    /// 单测注入扫描提供者（避免真实网络调用，并验证合并与生命周期）。
    pub fn set_scan_provider_for_test<F>(&self, provider: F)
    where
        F: Fn(&AtomicBool) -> LanScanOutcome + Send + Sync + 'static,
    {
        *self
            .inner
            .scan_provider
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(provider));
    }

    /// 单测注入环境快照（网关 / DHCP 服务器）。
    pub fn set_environment_for_test(
        &self,
        gateways: Vec<GatewayInfo>,
        dhcp_servers: Vec<DhcpServerInfo>,
    ) {
        let mut runtime = self.inner.lock();
        runtime.gateways = gateways;
        runtime.dhcp_servers = dhcp_servers;
    }
}

impl Drop for LanService {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests;
