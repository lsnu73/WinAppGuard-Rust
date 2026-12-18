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

impl LanInner {
    fn lock(&self) -> MutexGuard<'_, LanRuntime> {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn snapshot_state(&self) -> LanState {
        let runtime = self.lock();
        let devices = runtime
            .analyzer
            .devices()
            .iter()
            .map(|device| device_to_dto(device, &runtime.trusted))
            .collect();
        LanState {
            settings: runtime.settings.clone(),
            trusted: runtime.trusted.clone(),
            events: runtime.events.clone(),
            blocks: runtime.blocks.clone(),
            devices,
        }
    }

    fn persist(&self) {
        let state = self.snapshot_state();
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
                .warn("WAG-LAN-901", format!("保存局域网安全状态失败: {err}")),
        }
    }

    fn engine_guard(&self) -> Result<MutexGuard<'_, Option<WfpEngine>>, WfpError> {
        let mut guard = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let engine = WfpEngine::open(true)?;
            engine.ensure_sublayer(false)?;
            // 新建动态会话时清理可能残留的 LanBlock 前缀过滤器（通常为空，满足前缀清理语义）。
            let _ = engine.remove_filters_with_prefix(&description_prefix(FEATURE));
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
                        "WAG-LAN-101",
                        format!("已写入局域网入站封禁过滤器: {ip} (id={id})"),
                    ),
                    Err(err) => self.log.warn(
                        "WAG-LAN-102",
                        format!("写入局域网入站封禁过滤器失败（仅保留封禁记录）: {err}"),
                    ),
                }
            }
            Err(err) => self.log.warn(
                "WAG-LAN-102",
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
            Ok(true) => self
                .log
                .info("WAG-LAN-202", format!("已删除局域网入站封禁过滤器: {ip}")),
            Ok(false) => {}
            Err(WfpError::NotFound { .. }) => {}
            Err(err) => self.log.warn(
                "WAG-LAN-203",
                format!("删除局域网入站封禁过滤器失败（{ip}）: {err}"),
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
                self.log
                    .info("WAG-LAN-204", format!("启动清理已过期的局域网封禁: {ip}"));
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
                            "WAG-LAN-101",
                            format!("已恢复局域网入站封禁过滤器: {ip} (id={id})"),
                        ),
                        Err(err) => self.log.warn(
                            "WAG-LAN-102",
                            format!("恢复局域网入站封禁过滤器失败（{ip}，保留记录）: {err}"),
                        ),
                    }
                }
            }
            Err(err) => self.log.warn(
                "WAG-LAN-105",
                format!("启动恢复局域网封禁失败（保留封禁记录）: {err}"),
            ),
        }
    }

    fn observe_frame(&self, frame: &[u8], now_ms: i64) {
        let mut auto_blocks: Vec<(IpAddr, String)> = Vec::new();
        let changed;
        {
            let mut runtime = self.lock();
            let drafts = runtime.analyzer.observe_frame(frame, now_ms);
            let mut new_events: Vec<LanEventDto> = Vec::new();
            for draft in drafts {
                runtime.event_seq = runtime.event_seq.wrapping_add(1);
                let event = LanEventDto {
                    id: format!("lan-{}-{}", now_ms, runtime.event_seq),
                    time_unix_ms: now_ms,
                    category: draft.category,
                    severity: draft.severity,
                    source_ip: draft.source_ip,
                    source_mac: draft.source_mac,
                    summary: draft.summary,
                };
                runtime.events.push(event.clone());
                new_events.push(event);
            }
            let retention_days = runtime.settings.retention_days;
            trim_events(&mut runtime.events, retention_days, now_ms);

            if runtime.settings.auto_block_dhcp {
                for event in &new_events {
                    if !event.category.eq_ignore_ascii_case("dhcp") {
                        continue;
                    }
                    let source_raw = event.source_ip.trim();
                    if source_raw.is_empty() {
                        continue;
                    }
                    if trusted_matches(&runtime.trusted, source_raw)
                        || runtime.analyzer.is_trusted(source_raw)
                        || trusted_matches(&runtime.trusted, &event.source_mac)
                        || runtime.analyzer.is_trusted(&event.source_mac)
                    {
                        continue;
                    }
                    let Ok(ip) = source_raw.parse::<IpAddr>() else {
                        continue;
                    };
                    let existing = runtime
                        .blocks
                        .iter()
                        .position(|block| ip_matches_str(&block.source_ip, ip));
                    let already_active =
                        existing.is_some_and(|idx| runtime.blocks[idx].expires_unix_ms > now_ms);
                    if already_active {
                        continue;
                    }
                    if existing.is_none() && runtime.blocks.len() >= MAX_BLOCKS {
                        continue;
                    }
                    let expires = now_ms.saturating_add(i64::from(AUTO_BLOCK_MINUTES) * 60_000);
                    let summary = if event.summary.trim().is_empty() {
                        format!("自动封禁 DHCP 异常源 {ip}")
                    } else {
                        format!("自动封禁 DHCP 异常源 {ip}: {}", event.summary)
                    };
                    let block = LanBlockDto {
                        source_ip: ip.to_string(),
                        category: "dhcp".to_string(),
                        created_unix_ms: now_ms,
                        expires_unix_ms: expires,
                        summary: summary.clone(),
                    };
                    if let Some(idx) = existing {
                        runtime.blocks[idx] = block;
                    } else {
                        runtime.blocks.push(block);
                    }
                    if !auto_blocks
                        .iter()
                        .any(|(existing_ip, _)| *existing_ip == ip)
                    {
                        auto_blocks.push((ip, summary));
                    }
                }
            }
            changed = !new_events.is_empty() || !auto_blocks.is_empty();
        }
        if changed {
            self.persist();
            for (ip, summary) in auto_blocks {
                self.log.warn(
                    "WAG-LAN-201",
                    format!("自动封禁 DHCP 异常源 {ip}: {summary}"),
                );
                self.add_inbound_filter(ip, &summary);
            }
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
        }
        if removed.is_empty() {
            return 0;
        }
        let mut seen = HashSet::new();
        for raw in &removed {
            self.log
                .info("WAG-LAN-205", format!("局域网封禁到期已解除: {raw}"));
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                if seen.insert(ip) {
                    self.remove_inbound_filter(ip);
                }
            }
        }
        self.persist();
        removed.len()
    }

    fn trim_events_at(&self, now_ms: i64) {
        let mut runtime = self.lock();
        let retention_days = runtime.settings.retention_days;
        trim_events(&mut runtime.events, retention_days, now_ms);
    }

    fn prune_runtime_at(&self, now_ms: i64) -> usize {
        let removed = {
            let mut runtime = self.lock();
            runtime.analyzer.prune_runtime_state(now_ms)
        };
        if removed > 0 {
            self.log.info(
                "WAG-LAN-207",
                format!("已清理局域网运行时观察状态条目: {removed}"),
            );
        }
        removed
    }

    fn refresh_environment(&self) {
        let (gateways, dhcp_servers) = current_environment_snapshot();
        let mut runtime = self.lock();
        runtime.gateways = gateways;
        runtime.dhcp_servers = dhcp_servers;
    }

    fn scan_provider(&self) -> ScanProvider {
        if let Some(provider) = self
            .scan_provider
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return provider;
        }
        Arc::new(default_scan_provider)
    }

    /// 启动后台主动扫描；已有扫描进行中时返回 false（同一时间仅允许一个扫描）。
    fn start_scan(self: &Arc<Self>) -> bool {
        let mut runtime = self.lock();
        if runtime.scanning {
            return false;
        }
        runtime.scanning = true;
        let stop = Arc::new(AtomicBool::new(false));
        let generation = self.scan_seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        let provider = self.scan_provider();
        let inner = self.clone();
        let worker_stop = stop.clone();
        let spawned = thread::Builder::new()
            .name("wag-lan-scan".to_string())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    provider(&worker_stop)
                }))
                .unwrap_or_default();
                inner.complete_scan(generation, &worker_stop, outcome);
            });
        match spawned {
            Ok(handle) => {
                *self.scan.lock().unwrap_or_else(|e| e.into_inner()) = Some(ScanHandle {
                    stop,
                    handle: Some(handle),
                    generation,
                });
                drop(runtime);
                self.log.info("WAG-LAN-120", "已开始局域网主动扫描");
                true
            }
            Err(err) => {
                runtime.scanning = false;
                drop(runtime);
                self.log
                    .warn("WAG-LAN-121", format!("创建局域网扫描线程失败: {err}"));
                false
            }
        }
    }

    fn complete_scan(&self, generation: u64, stop: &AtomicBool, outcome: LanScanOutcome) {
        let canceled = stop.load(Ordering::SeqCst);
        let now_ms = corelib::clock::now_unix_ms();
        let mut merged = 0usize;
        {
            let mut runtime = self.lock();
            if !canceled {
                for device in outcome.devices {
                    let ip = device.ip.trim();
                    let mac = device.mac.trim();
                    if ip.is_empty() || mac.is_empty() || ip.parse::<IpAddr>().is_err() {
                        continue;
                    }
                    let hostname = device.hostname.trim();
                    runtime.analyzer.add_device(ip, mac, hostname, now_ms);
                    merged += 1;
                }
                runtime.gateways = outcome.gateways;
                runtime.dhcp_servers = outcome.dhcp_servers;
            }
            runtime.scanning = false;
        }
        {
            let mut slot = self.scan.lock().unwrap_or_else(|e| e.into_inner());
            if slot
                .as_ref()
                .is_some_and(|active| active.generation == generation)
            {
                *slot = None;
            }
        }
        if !canceled {
            self.persist();
        }
        if canceled {
            self.log.info("WAG-LAN-122", "局域网主动扫描已停止");
        } else {
            self.log.info(
                "WAG-LAN-049",
                format!("局域网主动扫描完成，合并设备 {merged} 台"),
            );
        }
    }

    fn stop_scan(&self) {
        let active = {
            let _runtime = self.lock();
            let active = self.scan.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(handle) = &active {
                handle.stop.store(true, Ordering::SeqCst);
            }
            active
        };
        if let Some(active) = active {
            if let Some(handle) = active.handle {
                let _ = handle.join();
            }
        }
        let mut runtime = self.lock();
        runtime.scanning = false;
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
            .name("wag-lan-maintenance".to_string())
            .spawn(move || maintenance_loop(inner, flag))
        {
            Ok(handle) => {
                *self.maintenance.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(MaintenanceHandle { stop, handle });
            }
            Err(err) => self.log.warn(
                "WAG-LAN-106",
                format!("创建局域网安全维护线程失败（抓包继续运行）: {err}"),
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
            return Ok("局域网安全未启用".to_string());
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
            self.log.warn("WAG-LAN-107", &message);
            return Ok(message);
        }

        let library = match NpcapLibrary::load() {
            Ok(library) => Arc::new(library),
            Err(err) => {
                let message = format!("加载 Npcap 失败，无法进行局域网安全检测: {err}");
                let mut runtime = self.lock();
                runtime.npcap_available = true;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.log.warn("WAG-LAN-108", &message);
                return Ok(message);
            }
        };

        let devices = match library.list_devices() {
            Ok(devices) => devices,
            Err(err) => {
                let message = format!("枚举抓包设备失败，无法进行局域网安全检测: {err}");
                let mut runtime = self.lock();
                runtime.npcap_available = true;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.log.warn("WAG-LAN-109", &message);
                return Ok(message);
            }
        };
        let selected: Vec<_> = devices
            .into_iter()
            .filter(|device| {
                device.is_active_non_loopback()
                    && !lan::is_virtual_adapter(&device.name, &device.description)
            })
            .collect();
        if selected.is_empty() {
            let message = "未找到可用的活动非回环网卡，无法进行局域网安全检测".to_string();
            let mut runtime = self.lock();
            runtime.npcap_available = true;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            drop(runtime);
            self.log.warn("WAG-LAN-110", &message);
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
                    self.log.warn("WAG-LAN-111", &message);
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
                .name(format!("wag-lan-capture-{opened_count}"))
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
                    let message = format!("创建局域网抓包线程失败: {err}");
                    self.log.error("WAG-LAN-112", &message);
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

        let detail = format!("局域网安全采集已启动（{opened_count} 张网卡）");
        self.log.info("WAG-LAN-001", &detail);
        Ok(detail)
    }
}

fn capture_loop(inner: Arc<LanInner>, mut session: NpcapSession, stop: Arc<AtomicBool>) {
    let mut buffer: Vec<u8> = Vec::new();
    while !stop.load(Ordering::SeqCst) {
        match session.next_packet(&mut buffer) {
            Ok(Some(captured)) => {
                let cap_len = (captured.cap_len as usize).min(buffer.len());
                let now_ms = if captured.timestamp_ms > 0 {
                    captured.timestamp_ms
                } else {
                    corelib::clock::now_unix_ms()
                };
                inner.observe_frame(&buffer[..cap_len], now_ms);
            }
            Ok(None) => {}
            Err(err) => {
                inner
                    .log
                    .warn("WAG-LAN-113", format!("局域网抓包会话异常退出: {err}"));
                break;
            }
        }
    }
}

fn maintenance_loop(inner: Arc<LanInner>, stop: Arc<AtomicBool>) {
    let mut last_persist = Instant::now();
    let mut last_prune = Instant::now();
    let mut last_env_refresh = Instant::now();
    while sleep_interruptible(&stop, inner.maintenance_interval) {
        let now_ms = corelib::clock::now_unix_ms();
        inner.release_expired_at(now_ms);
        inner.trim_events_at(now_ms);
        if last_prune.elapsed() >= RUNTIME_PRUNE_INTERVAL {
            inner.prune_runtime_at(now_ms);
            last_prune = Instant::now();
        }
        if last_env_refresh.elapsed() >= ENV_REFRESH_INTERVAL {
            inner.refresh_environment();
            last_env_refresh = Instant::now();
        }
        {
            let mut runtime = inner.lock();
            if runtime.collecting && inner.workers_alive.load(Ordering::SeqCst) == 0 {
                runtime.collecting = false;
                if runtime.last_error.is_none() {
                    runtime.last_error = Some("局域网抓包线程已全部退出".to_string());
                }
            }
        }
        if last_persist.elapsed() >= inner.persist_interval {
            inner.persist();
            last_persist = Instant::now();
        }
    }
}

fn parse_iso8601_ms(raw: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(raw.trim())
        .ok()
        .map(|dt| dt.timestamp_millis())
}

fn json_string_array(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// 读取 C# 4.x/6.x 写入的 schema/data 局域网状态（设备/信任/封禁字段不同）。
fn load_legacy_csharp_state(path: &std::path::Path) -> Option<LanState> {
    let raw = std::fs::read_to_string(path).ok()?;
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw.as_str());
    let root: serde_json::Value = serde_json::from_str(raw).ok()?;
    let data = root.get("data")?.as_object()?;
    let settings = data.get("settings").and_then(|v| v.as_object());
    let legacy_markers = data.contains_key("trustedDevices")
        || data.contains_key("trustedDnsServers")
        || data.contains_key("dhcpServers")
        || data.contains_key("gateways")
        || data.contains_key("baselineReadyUtc")
        || data.contains_key("dnsBaselineReadyUtc")
        || settings.is_some_and(|obj| obj.contains_key("dhcpBlockEnabled"));
    if !legacy_markers {
        return None;
    }
    let retention_days = settings
        .and_then(|obj| obj.get("retentionDays"))
        .and_then(|v| v.as_u64())
        .unwrap_or(7) as u32;
    let auto_block_dhcp = settings
        .and_then(|obj| obj.get("dhcpBlockEnabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let enabled = settings
        .and_then(|obj| obj.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut trusted = json_string_array(data.get("trusted"));
    trusted.extend(json_string_array(data.get("trustedDevices")));
    trusted.extend(json_string_array(data.get("trustedDnsServers")));
    let mut blocks = Vec::new();
    if let Some(items) = data.get("blocks").and_then(|v| v.as_array()) {
        for item in items {
            if let Ok(block) = serde_json::from_value::<LanBlockDto>(item.clone()) {
                blocks.push(block);
                continue;
            }
            let Some(server_ip) = item
                .get("serverIp")
                .or_else(|| item.get("sourceIp"))
                .and_then(|v| v.as_str())
            else {
                continue;
            };
            if server_ip.trim().is_empty() {
                continue;
            }
            let expires = item
                .get("untilUtc")
                .or_else(|| item.get("expiresUtc"))
                .and_then(|v| v.as_str())
                .and_then(parse_iso8601_ms)
                .unwrap_or(0);
            let summary = item
                .get("reason")
                .or_else(|| item.get("summary"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            blocks.push(LanBlockDto {
                source_ip: server_ip.trim().to_string(),
                category: "dhcp".to_string(),
                created_unix_ms: 0,
                expires_unix_ms: expires,
                summary,
            });
        }
    }
    let mut devices = Vec::new();
    if let Some(items) = data.get("devices").and_then(|v| v.as_array()) {
        for item in items {
            if let Ok(device) = serde_json::from_value::<LanDeviceDto>(item.clone()) {
                devices.push(device);
                continue;
            }
            let mac = item
                .get("mac")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if mac.is_empty() {
                continue;
            }
            let ip = item
                .get("ip")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let hostname = item
                .get("name")
                .or_else(|| item.get("hostname"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let vendor = item
                .get("vendor")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let first = item
                .get("firstSeenUtc")
                .and_then(|v| v.as_str())
                .and_then(parse_iso8601_ms)
                .unwrap_or(0);
            let last = item
                .get("lastSeenUtc")
                .and_then(|v| v.as_str())
                .and_then(parse_iso8601_ms)
                .unwrap_or(first);
            devices.push(LanDeviceDto {
                mac,
                ip,
                hostname,
                vendor,
                trusted: false,
                first_seen_unix_ms: first,
                last_seen_unix_ms: last,
            });
        }
    }
    Some(LanState {
        settings: LanSettingsDto {
            enabled,
            auto_block_dhcp,
            retention_days,
        },
        trusted,
        events: Vec::new(),
        blocks,
        devices,
    })
}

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
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;

    const BASE_SEC: i64 = 1_700_000_000;
    const BASE_MS: i64 = BASE_SEC * 1000;

    fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-svc-lan-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
        (paths, base)
    }

    fn new_service(paths: &AppPaths) -> LanService {
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        LanService::new_with_intervals(
            paths,
            log,
            Duration::from_millis(20),
            Duration::from_millis(50),
        )
    }

    fn wait_scan_done(service: &LanService, timeout: Duration) -> LanView {
        let deadline = Instant::now() + timeout;
        loop {
            let view = service.query();
            if !view.scanning || Instant::now() >= deadline {
                return view;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn mac_bytes(mac: &str) -> [u8; 6] {
        let parts: Vec<u8> = mac
            .split([':', '-'])
            .map(|part| u8::from_str_radix(part, 16).unwrap())
            .collect();
        [parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]]
    }

    fn ethernet_header(dst: [u8; 6], src: [u8; 6], ether_type: u16) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&ether_type.to_be_bytes());
        frame
    }

    fn arp_reply_frame(sender_mac: &str, sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
        let src = mac_bytes(sender_mac);
        let mut frame = ethernet_header([0xff; 6], src, 0x0806);
        // ARP: htype=1, ptype=0x0800, hlen=6, plen=4, oper=2 (reply)
        frame.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&sender_ip);
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        frame.extend_from_slice(&target_ip);
        frame
    }

    #[allow(clippy::too_many_arguments)]
    fn dhcp_offer_frame(
        server_mac: &str,
        server_ip: [u8; 4],
        client_mac: &str,
        xid: [u8; 4],
        server_id: [u8; 4],
        gateway: [u8; 4],
    ) -> Vec<u8> {
        let src = mac_bytes(server_mac);
        let client = mac_bytes(client_mac);
        let mut dhcp = vec![2, 1, 6, 0]; // op reply, htype ethernet, hlen, hops
        dhcp.extend_from_slice(&xid);
        dhcp.extend_from_slice(&[0, 0, 0x80, 0]); // secs + broadcast flag
        dhcp.extend_from_slice(&[0; 4]); // ciaddr
        dhcp.extend_from_slice(&[198, 51, 100, 100]); // yiaddr
        dhcp.extend_from_slice(&server_id); // siaddr
        dhcp.extend_from_slice(&[0; 4]); // giaddr
        dhcp.extend_from_slice(&client); // chaddr[0..6]
        dhcp.extend_from_slice(&[0; 10]); // chaddr[6..16]
        dhcp.extend_from_slice(&[0; 64]); // sname
        dhcp.extend_from_slice(&[0; 128]); // file
        dhcp.extend_from_slice(&[99, 130, 83, 99]); // magic cookie
        dhcp.extend_from_slice(&[53, 1, 2]); // DHCPOFFER
        dhcp.push(54);
        dhcp.push(4);
        dhcp.extend_from_slice(&server_id);
        dhcp.push(3);
        dhcp.push(4);
        dhcp.extend_from_slice(&gateway);
        dhcp.extend_from_slice(&[1, 4, 255, 255, 255, 0]); // subnet mask
        dhcp.push(255);

        let mut frame = ethernet_header([0xff; 6], src, 0x0800);
        let udp_len = 8 + dhcp.len();
        let ip_total = 20 + udp_len;
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&(ip_total as u16).to_be_bytes());
        frame.extend_from_slice(&[0; 4]);
        frame.push(64);
        frame.push(17);
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&server_ip);
        frame.extend_from_slice(&[255, 255, 255, 255]);
        // UDP 67 -> 68
        frame.extend_from_slice(&67u16.to_be_bytes());
        frame.extend_from_slice(&68u16.to_be_bytes());
        frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&dhcp);
        frame
    }

    #[allow(clippy::too_many_arguments)]
    fn dns_response_frame(
        src_mac: &str,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        qname: &str,
        answer_ip: [u8; 4],
    ) -> Vec<u8> {
        let src = mac_bytes(src_mac);
        let mut dns = Vec::new();
        dns.extend_from_slice(&[0x12, 0x34]); // id
        dns.extend_from_slice(&[0x81, 0x80]); // response, no error
        dns.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]); // qd=1 an=1
        for label in qname.split('.') {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&[0, 1, 0, 1]); // A / IN
        dns.extend_from_slice(&[0xc0, 0x0c]); // pointer to qname
        dns.extend_from_slice(&[0, 1, 0, 1]); // A / IN
        dns.extend_from_slice(&[0, 0, 0, 60]); // TTL
        dns.extend_from_slice(&[0, 4]); // RDLENGTH
        dns.extend_from_slice(&answer_ip);

        let mut frame = ethernet_header([0x02, 0x00, 0x00, 0x00, 0x00, 0x02], src, 0x0800);
        let udp_len = 8 + dns.len();
        let ip_total = 20 + udp_len;
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&(ip_total as u16).to_be_bytes());
        frame.extend_from_slice(&[0; 4]);
        frame.push(64);
        frame.push(17);
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&dns);
        frame
    }

    fn ipv6_icmp_ra_frame(src_mac: &str, src_ipv6: [u8; 16]) -> Vec<u8> {
        let src = mac_bytes(src_mac);
        let mut icmp = Vec::new();
        icmp.push(134); // Router Advertisement
        icmp.push(0); // code
        icmp.extend_from_slice(&[0, 0]); // checksum
        icmp.push(64); // cur hop limit
        icmp.push(0); // flags
        icmp.extend_from_slice(&1800u16.to_be_bytes()); // router lifetime
        icmp.extend_from_slice(&[0; 4]); // reachable time
        icmp.extend_from_slice(&[0; 4]); // retrans timer
                                         // source link-layer address option (type 1, len 1)
        icmp.extend_from_slice(&[1, 1]);
        icmp.extend_from_slice(&src);
        // prefix information option (type 3, len 4)
        icmp.extend_from_slice(&[3, 4, 64, 0]);
        icmp.extend_from_slice(&[0; 4]);
        icmp.extend_from_slice(&[0; 4]);
        icmp.extend_from_slice(&[0; 4]);
        icmp.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        let mut frame = ethernet_header([0x33; 6], src, 0x86dd);
        frame.push(0x60);
        frame.extend_from_slice(&[0, 0, 0]);
        frame.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
        frame.push(58); // ICMPv6
        frame.push(255);
        frame.extend_from_slice(&src_ipv6);
        // ff02::1
        frame.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&icmp);
        frame
    }

    #[test]
    fn disabled_by_default_and_query_is_lightweight() {
        let (paths, base) = temp_paths("disabled");
        let service = new_service(&paths);
        let view = service.query();
        assert!(!view.status.enabled);
        assert!(!view.status.collecting);
        assert_eq!(view.status.device_count, 0);
        assert_eq!(view.status.event_count, 0);
        assert_eq!(view.status.trusted_count, 0);
        assert_eq!(view.status.blocked_count, 0);
        assert!(!view.scanning);
        let detail = service.start().expect("start ok");
        assert!(detail.contains("未启用"), "{detail}");
        assert!(!service.query().status.collecting);
        service.stop();
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    fn ipv6_doc(last: u8) -> [u8; 16] {
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[2] = 0x0d;
        addr[3] = 0xb8;
        addr[15] = last;
        addr
    }

    #[test]
    fn frames_produce_arp_ipv6_dns_and_name_events() {
        let (paths, base) = temp_paths("frames");
        let service = new_service(&paths);
        service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(false),
            retention_days: Some(7),
        });

        // ARP：同一来源 IP 的 MAC 变化 → arp 高危事件
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:11", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS,
        );
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:12", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS + 1000,
        );

        // IPv6 RA：新路由器 → ipv6 高危事件
        service.ingest_frame_for_test(
            &ipv6_icmp_ra_frame("02:00:00:00:00:33", ipv6_doc(0x22)),
            BASE_MS + 2000,
        );
        service.ingest_frame_for_test(
            &ipv6_icmp_ra_frame("02:00:00:00:00:44", ipv6_doc(0x33)),
            BASE_MS + 3000,
        );

        // DNS：第二个未信任 DNS 服务器应答 → dns 高危事件
        service.ingest_frame_for_test(
            &dns_response_frame(
                "02:00:00:00:00:61",
                [198, 51, 100, 1],
                [198, 51, 100, 9],
                53,
                12345,
                "example.com",
                [93, 184, 216, 34],
            ),
            BASE_MS + 4000,
        );
        service.ingest_frame_for_test(
            &dns_response_frame(
                "02:00:00:00:00:62",
                [198, 51, 100, 2],
                [198, 51, 100, 9],
                53,
                12345,
                "example.com",
                [93, 184, 216, 34],
            ),
            BASE_MS + 5000,
        );

        // 名称解析：LLMNR 同名不同 IP → name 高危事件
        service.ingest_frame_for_test(
            &dns_response_frame(
                "02:00:00:00:00:71",
                [198, 51, 100, 9],
                [198, 51, 100, 255],
                5355,
                5355,
                "printer.local",
                [198, 51, 100, 50],
            ),
            BASE_MS + 6000,
        );
        service.ingest_frame_for_test(
            &dns_response_frame(
                "02:00:00:00:00:72",
                [198, 51, 100, 9],
                [198, 51, 100, 255],
                5355,
                5355,
                "printer.local",
                [198, 51, 100, 51],
            ),
            BASE_MS + 7000,
        );

        let view = service.query();
        let categories: Vec<&str> = view.events.iter().map(|e| e.category.as_str()).collect();
        for expected in ["arp", "ipv6", "dns", "name"] {
            assert!(
                categories.contains(&expected),
                "缺少 {expected} 事件: {categories:?}"
            );
        }
        assert!(view.events.iter().any(|e| e.category == "arp"
            && e.source_ip == "203.0.113.5"
            && e.source_mac == "02:00:00:00:00:12"));
        assert!(view
            .events
            .iter()
            .any(|e| e.category == "ipv6" && e.source_ip == "2001:db8::33"));
        assert!(view
            .events
            .iter()
            .any(|e| e.category == "dns" && e.source_ip == "198.51.100.2"));
        assert!(view
            .events
            .iter()
            .any(|e| e.category == "name" && e.source_ip == "198.51.100.9"));
        assert!(!view.devices.is_empty(), "应记录局域网设备");
        assert_eq!(view.status.event_count, view.events.len());

        let dns_view = service.security_view("dns");
        assert!(dns_view.events.iter().all(|e| e.category == "dns"));
        assert!(!dns_view.events.is_empty());
        assert!(dns_view.trusted.iter().any(|t| t == "198.51.100.1"));
        let cleared = service.clear_category("dns");
        assert!(cleared.deleted >= 1);
        assert!(service.security_view("dns").events.is_empty());

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn dhcp_offer_detection_auto_block_and_trust_suppression() {
        let (paths, base) = temp_paths("dhcp");
        let service = new_service(&paths);
        service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(true),
            retention_days: None,
        });
        // 第一台 DHCP 服务器建立基线
        service.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:aa",
                [198, 51, 100, 1],
                "02:00:00:00:00:22",
                [1, 2, 3, 4],
                [198, 51, 100, 1],
                [198, 51, 100, 1],
            ),
            BASE_MS,
        );
        assert!(service.query().events.is_empty(), "基线 DHCP 不应告警");

        // 第二台非预期 DHCP 服务器 → 事件 + 自动封禁
        service.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:bb",
                [198, 51, 100, 66],
                "02:00:00:00:00:22",
                [1, 2, 3, 4],
                [198, 51, 100, 66],
                [198, 51, 100, 66],
            ),
            BASE_MS + 1000,
        );
        let view = service.query();
        assert!(view.events.iter().any(|e| e.category == "dhcp"
            && e.severity == "high"
            && e.source_ip == "198.51.100.66"));
        assert_eq!(view.status.blocked_count, 1);
        let blocks = service.security_view("dhcp").blocks;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].source_ip, "198.51.100.66");
        assert_eq!(blocks[0].category, "dhcp");
        assert_eq!(blocks[0].expires_unix_ms, BASE_MS + 1000 + 10 * 60_000);
        assert!(view.events.iter().any(|e| e.id.starts_with("lan-")));

        // clear 清空事件但保留封禁
        let view = service.clear();
        assert!(view.events.is_empty());
        assert_eq!(service.security_view("dhcp").blocks.len(), 1);
        drop(service);

        // 信任列表抑制：信任非预期服务器后不告警也不自动封禁
        let service2 = new_service(&paths);
        let _ = service2.clear();
        let _ = service2.release_block("198.51.100.66");
        service2.trust("198.51.100.88");
        service2.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:aa",
                [198, 51, 100, 1],
                "02:00:00:00:00:22",
                [5, 6, 7, 8],
                [198, 51, 100, 1],
                [198, 51, 100, 1],
            ),
            BASE_MS + 10_000,
        );
        service2.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:cc",
                [198, 51, 100, 88],
                "02:00:00:00:00:22",
                [5, 6, 7, 8],
                [198, 51, 100, 88],
                [198, 51, 100, 88],
            ),
            BASE_MS + 11_000,
        );
        let view = service2.query();
        assert!(
            view.events.iter().all(|e| e.category != "dhcp"),
            "受信任 DHCP 服务器不应告警: {:?}",
            view.events
        );
        assert!(service2.security_view("dhcp").blocks.is_empty());

        // 取消信任后同样帧触发告警与自动封禁
        let _ = service2.untrust("198.51.100.88");
        service2.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:cc",
                [198, 51, 100, 88],
                "02:00:00:00:00:22",
                [5, 6, 7, 8],
                [198, 51, 100, 88],
                [198, 51, 100, 88],
            ),
            BASE_MS + 12_000,
        );
        let view = service2.query();
        assert!(view
            .events
            .iter()
            .any(|e| e.category == "dhcp" && e.source_ip == "198.51.100.88"));
        assert!(service2
            .security_view("dhcp")
            .blocks
            .iter()
            .any(|b| b.source_ip == "198.51.100.88"));

        drop(service2);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn trust_untrust_block_release_and_security_views() {
        let (paths, base) = temp_paths("security");
        let service = new_service(&paths);

        let view = service.trust(" 192.168.1.20 ");
        assert_eq!(view.trusted, vec!["192.168.1.20"]);
        let view = service.trust("192.168.1.20");
        assert_eq!(view.trusted.len(), 1);
        let view = service.trust("");
        assert_eq!(view.trusted.len(), 1);
        let view = service.untrust("192.168.1.20");
        assert!(view.trusted.is_empty());

        // block validation
        assert!(service
            .block(&LanBlockRequest {
                source_ip: "".to_string(),
                category: String::new(),
                minutes: None,
            })
            .is_err());
        assert!(service
            .block(&LanBlockRequest {
                source_ip: "not-an-ip".to_string(),
                category: String::new(),
                minutes: None,
            })
            .is_err());

        let _view = service
            .block(&LanBlockRequest {
                source_ip: "192.168.1.50".to_string(),
                category: String::new(),
                minutes: Some(0),
            })
            .unwrap();
        let blocks = service.security_view("dhcp").blocks;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].category, "dhcp");
        assert_eq!(blocks[0].source_ip, "192.168.1.50");
        assert_eq!(
            blocks[0].expires_unix_ms - blocks[0].created_unix_ms,
            60_000
        );

        let view = service.release_block("192.168.1.50");
        assert_eq!(view.status.blocked_count, 0);
        assert!(service.security_view("dhcp").blocks.is_empty());

        // ipv6 security block/trust/reset
        let sec = service
            .block_ipv6(&LanBlockRequest {
                source_ip: "2001:db8::5".to_string(),
                category: String::new(),
                minutes: Some(30),
            })
            .unwrap();
        assert_eq!(sec.blocks.len(), 1);
        assert_eq!(sec.blocks[0].category, "ipv6");
        let sec = service.trust_ipv6(" 2001:db8::9 ");
        assert!(sec.trusted.contains(&"2001:db8::9".to_string()));
        let sec = service.reset_ipv6_baseline();
        assert_eq!(sec.status.event_count, 0);

        let cleared = service.clear_category("ipv6");
        assert_eq!(cleared.deleted, 0);
        let sec = service.security_view("ipv6");
        assert!(sec.blocks.is_empty());

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn configure_persists_and_reloads() {
        let (paths, base) = temp_paths("persist");
        let service = new_service(&paths);
        let _ = service.trust("   192.168.1.30  ");
        let view = service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(true),
            retention_days: Some(120),
        });
        assert_eq!(view.settings.retention_days, 7);
        let view = service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(true),
            retention_days: Some(30),
        });
        assert_eq!(view.settings.retention_days, 30);

        service.add_device_for_test("192.168.1.40", "02:00:00:00:00:40", "host", BASE_MS);
        service
            .block(&LanBlockRequest {
                source_ip: "192.168.1.41".to_string(),
                category: "dhcp".to_string(),
                minutes: Some(10),
            })
            .unwrap();
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:11", [203, 0, 113, 5], [198, 51, 100, 1]),
            BASE_MS,
        );
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:12", [203, 0, 113, 5], [198, 51, 100, 1]),
            BASE_MS + 1000,
        );
        service.persist_now();
        drop(service);

        let reloaded = new_service(&paths);
        let view = reloaded.query();
        assert!(view.settings.auto_block_dhcp);
        assert_eq!(view.settings.retention_days, 30);
        assert_eq!(view.trusted, vec!["192.168.1.30"]);
        assert!(view
            .devices
            .iter()
            .any(|d| d.mac == "02:00:00:00:00:40" && d.ip == "192.168.1.40"));
        assert!(!view.events.is_empty(), "事件应随状态持久化");
        assert!(view.events.iter().any(|e| e.category == "arp"));
        assert_eq!(view.status.blocked_count, 1);
        assert_eq!(
            reloaded.security_view("dhcp").blocks[0].source_ip,
            "192.168.1.41"
        );

        let raw = fs::read_to_string(paths.service_data_dir().join(STATE_RELATIVE)).unwrap();
        assert!(raw.contains("\"schema\": 1"), "{raw}");

        let _ = reloaded.start();
        assert_eq!(reloaded.security_view("dhcp").blocks.len(), 1);
        reloaded.stop();
        drop(reloaded);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn retention_trim_and_event_cap_are_applied() {
        let (paths, base) = temp_paths("trim");
        let service = new_service(&paths);
        service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(false),
            retention_days: Some(1),
        });

        // 第一天产生 ARP 事件
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:11", [203, 0, 113, 5], [198, 51, 100, 1]),
            BASE_MS,
        );
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:12", [203, 0, 113, 5], [198, 51, 100, 1]),
            BASE_MS + 1000,
        );
        assert_eq!(service.query().events.len(), 1);

        // 两天后的事件触发 1 天保留期裁剪
        let day = 24 * 60 * 60 * 1000i64;
        let later = BASE_MS + 2 * day;
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:01:11", [203, 0, 1, 5], [198, 51, 100, 1]),
            later,
        );
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:01:12", [203, 0, 1, 5], [198, 51, 100, 1]),
            later + 1000,
        );
        let view = service.query();
        assert_eq!(view.events.len(), 1);
        assert_eq!(view.events[0].source_ip, "203.0.1.5");

        // 事件上限 1000
        let base_later = later + 10_000;
        for i in 0..1005u32 {
            let ip = [203, 0, (i >> 8) as u8, (i & 0xff) as u8];
            service.ingest_frame_for_test(
                &arp_reply_frame("02:00:00:00:02:11", ip, [198, 51, 100, 1]),
                base_later + i64::from(i) * 2,
            );
            service.ingest_frame_for_test(
                &arp_reply_frame("02:00:00:00:02:12", ip, [198, 51, 100, 1]),
                base_later + i64::from(i) * 2 + 1,
            );
        }
        let view = service.query();
        assert_eq!(view.events.len(), 1000);
        assert_eq!(view.status.event_count, 1000);

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn runtime_prune_clears_observation_state_but_keeps_devices_and_events() {
        let (paths, base) = temp_paths("prune");
        let service = new_service(&paths);
        service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(false),
            retention_days: Some(7),
        });
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:11", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS,
        );
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:12", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS + 1000,
        );
        let before = service.query();
        assert_eq!(before.events.len(), 1);
        assert!(before.devices.iter().any(|d| d.ip == "203.0.113.5"));

        let later = BASE_MS + 31 * 60_000;
        let removed = service.prune_runtime_for_test(later);
        assert!(removed >= 2, "应清理 ARP 绑定与冷却等运行状态: {removed}");
        assert_eq!(service.prune_runtime_for_test(later), 0);

        let after = service.query();
        assert_eq!(after.events.len(), 1);
        assert!(after.devices.iter().any(|d| d.ip == "203.0.113.5"));

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn expiry_trimming_and_scan_are_safe() {
        let (paths, base) = temp_paths("expiry");
        let service = new_service(&paths);
        service
            .block(&LanBlockRequest {
                source_ip: "192.168.1.60".to_string(),
                category: "dhcp".to_string(),
                minutes: Some(1),
            })
            .unwrap();
        let _view = service.query();
        let expires = service.security_view("dhcp").blocks[0].expires_unix_ms;
        assert_eq!(service.release_expired_for_test(expires + 1), 1);
        assert!(service.security_view("dhcp").blocks.is_empty());

        // 扫描不依赖真实网络且不 panic（测试构建默认空提供者，轮询等待后台线程结束）
        let _ = service.scan();
        let view = wait_scan_done(&service, Duration::from_secs(2));
        assert!(!view.scanning);
        let view = service.scan_stop();
        assert!(!view.scanning);

        // 事件裁剪：注入大量事件（通过 add_device 不产生事件，直接验证 retention + max）
        service.add_device_for_test("192.168.1.70", "02:00:00:00:00:70", "p", BASE_MS);
        assert!(service
            .query()
            .devices
            .iter()
            .any(|d| d.ip == "192.168.1.70"));

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn scan_runs_in_background_merges_results_and_is_single_flight() {
        let (paths, base) = temp_paths("scan-bg");
        let service = new_service(&paths);
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(AtomicBool::new(false));
        let calls_clone = calls.clone();
        let release_clone = release.clone();
        let scan_device = ScanDevice {
            mac: "00:50:56:00:00:81".to_string(),
            ip: "192.168.1.81".to_string(),
            hostname: "printer".to_string(),
            vendor: "VMware".to_string(),
            adapter: "Ethernet".to_string(),
        };
        service.set_scan_provider_for_test(move |stop| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            while !release_clone.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
            LanScanOutcome {
                devices: vec![scan_device.clone()],
                gateways: vec![GatewayInfo {
                    ip: "192.168.1.1".to_string(),
                    mac: "02:00:00:00:00:01".to_string(),
                    adapter: "Ethernet".to_string(),
                }],
                dhcp_servers: vec![DhcpServerInfo {
                    server_ip: "192.168.1.2".to_string(),
                    mac: "02:00:00:00:00:02".to_string(),
                    gateway: "192.168.1.1".to_string(),
                    dns: "192.168.1.1, 8.8.8.8".to_string(),
                    lease_seconds: 86400,
                }],
            }
        });

        let first = service.scan();
        assert!(first.scanning, "扫描应在后台运行");
        let started_deadline = Instant::now() + Duration::from_secs(2);
        while calls.load(Ordering::SeqCst) == 0 && Instant::now() < started_deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let second = service.scan();
        assert!(second.scanning, "扫描进行中再次触发应保持 scanning=true");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "同一时间只允许一个扫描");

        release.store(true, Ordering::SeqCst);
        let view = wait_scan_done(&service, Duration::from_secs(2));
        assert!(!view.scanning);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let device = view
            .devices
            .iter()
            .find(|d| d.mac == "00:50:56:00:00:81")
            .expect("扫描到的设备应合并进设备表");
        assert_eq!(device.ip, "192.168.1.81");
        assert_eq!(device.hostname, "printer");
        assert_eq!(device.vendor, "VMware");
        assert!(!device.trusted);
        assert_eq!(view.status.device_count, 1);

        assert_eq!(view.gateways.len(), 1);
        assert_eq!(view.gateways[0].ip, "192.168.1.1");
        assert_eq!(view.gateways[0].mac, "02:00:00:00:00:01");
        assert_eq!(view.gateways[0].adapter, "Ethernet");
        assert!(!view.gateways[0].trusted);
        assert_eq!(view.dhcp_servers.len(), 1);
        assert_eq!(view.dhcp_servers[0].server_ip, "192.168.1.2");
        assert_eq!(view.dhcp_servers[0].mac, "02:00:00:00:00:02");
        assert_eq!(view.dhcp_servers[0].gateway, "192.168.1.1");
        assert_eq!(view.dhcp_servers[0].dns, "192.168.1.1, 8.8.8.8");
        assert_eq!(view.dhcp_servers[0].lease_seconds, 86400);
        assert!(!view.dhcp_servers[0].trusted);

        // 扫描结果持久化：重新加载后设备仍在，环境快照不落盘。
        drop(service);
        let reloaded = new_service(&paths);
        let view = reloaded.query();
        assert!(view
            .devices
            .iter()
            .any(|d| d.mac == "00:50:56:00:00:81" && d.ip == "192.168.1.81"));
        assert!(view.gateways.is_empty());
        drop(reloaded);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn scan_stop_cancels_background_scan_without_merging() {
        let (paths, base) = temp_paths("scan-stop");
        let service = new_service(&paths);
        let started = Arc::new(AtomicBool::new(false));
        let observed_stop = Arc::new(AtomicBool::new(false));
        let started_clone = started.clone();
        let observed_clone = observed_stop.clone();
        service.set_scan_provider_for_test(move |stop| {
            started_clone.store(true, Ordering::SeqCst);
            while !stop.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
            observed_clone.store(true, Ordering::SeqCst);
            LanScanOutcome {
                devices: vec![ScanDevice {
                    mac: "00:50:56:00:00:90".to_string(),
                    ip: "192.168.1.90".to_string(),
                    hostname: "canceled".to_string(),
                    vendor: "VMware".to_string(),
                    adapter: "Ethernet".to_string(),
                }],
                gateways: vec![GatewayInfo {
                    ip: "192.168.1.1".to_string(),
                    mac: "02:00:00:00:00:01".to_string(),
                    adapter: "Ethernet".to_string(),
                }],
                dhcp_servers: Vec::new(),
            }
        });

        let view = service.scan();
        assert!(view.scanning);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !started.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(started.load(Ordering::SeqCst));

        let stopped = service.scan_stop();
        assert!(!stopped.scanning);
        assert!(observed_stop.load(Ordering::SeqCst));
        let view = service.query();
        assert!(
            view.devices.iter().all(|d| d.ip != "192.168.1.90"),
            "被取消的扫描不应合并设备: {:?}",
            view.devices
        );
        assert!(view.gateways.is_empty(), "被取消的扫描不应替换环境快照");
        assert!(!service.is_trusted("192.168.1.90"));
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn service_stop_signals_and_joins_running_scan() {
        let (paths, base) = temp_paths("scan-svc-stop");
        let service = new_service(&paths);
        let started = Arc::new(AtomicBool::new(false));
        let observed_stop = Arc::new(AtomicBool::new(false));
        let started_clone = started.clone();
        let observed_clone = observed_stop.clone();
        service.set_scan_provider_for_test(move |stop| {
            started_clone.store(true, Ordering::SeqCst);
            while !stop.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
            observed_clone.store(true, Ordering::SeqCst);
            LanScanOutcome::default()
        });
        assert!(service.scan().scanning);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !started.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        service.stop();
        assert!(
            observed_stop.load(Ordering::SeqCst),
            "服务停止应通知扫描线程退出"
        );
        assert!(!service.query().scanning);
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn environment_snapshot_and_devices_report_trusted_flags() {
        let (paths, base) = temp_paths("env-trust");
        let service = new_service(&paths);
        service.add_device_for_test("192.168.1.10", "02:00:00:00:00:10", "a", BASE_MS);
        service.add_device_for_test("192.168.1.11", "02:00:00:00:00:11", "b", BASE_MS);
        service.set_environment_for_test(
            vec![
                GatewayInfo {
                    ip: "192.168.1.1".to_string(),
                    mac: "AA:BB:CC:DD:EE:01".to_string(),
                    adapter: "Ethernet".to_string(),
                },
                GatewayInfo {
                    ip: "192.168.2.1".to_string(),
                    mac: "AA:BB:CC:DD:EE:02".to_string(),
                    adapter: "Wi-Fi".to_string(),
                },
            ],
            vec![
                DhcpServerInfo {
                    server_ip: "192.168.1.2".to_string(),
                    mac: "aa-bb-cc-dd-ee-03".to_string(),
                    gateway: "192.168.1.1".to_string(),
                    dns: "192.168.1.1".to_string(),
                    lease_seconds: 3600,
                },
                DhcpServerInfo {
                    server_ip: "192.168.2.2".to_string(),
                    mac: "AA:BB:CC:DD:EE:04".to_string(),
                    gateway: "192.168.2.1".to_string(),
                    dns: "8.8.8.8".to_string(),
                    lease_seconds: 7200,
                },
            ],
        );

        // 信任 IP、MAC（大小写/分隔符不敏感）
        service.trust("192.168.1.1");
        service.trust("aa-bb-cc-dd-ee-03");
        service.trust("02-00-00-00-00-10");
        service.trust("192.168.1.11");

        let view = service.query();
        let gw1 = view
            .gateways
            .iter()
            .find(|g| g.ip == "192.168.1.1")
            .unwrap();
        assert!(gw1.trusted, "按 IP 信任的网关应标记 trusted");
        let gw2 = view
            .gateways
            .iter()
            .find(|g| g.ip == "192.168.2.1")
            .unwrap();
        assert!(!gw2.trusted);

        let dhcp1 = view
            .dhcp_servers
            .iter()
            .find(|d| d.server_ip == "192.168.1.2")
            .unwrap();
        assert!(dhcp1.trusted, "按 MAC 信任的 DHCP 服务器应标记 trusted");
        let dhcp2 = view
            .dhcp_servers
            .iter()
            .find(|d| d.server_ip == "192.168.2.2")
            .unwrap();
        assert!(!dhcp2.trusted);

        let dev10 = view
            .devices
            .iter()
            .find(|d| d.mac == "02:00:00:00:00:10")
            .unwrap();
        assert!(dev10.trusted, "按 MAC 信任的设备应标记 trusted");
        let dev11 = view
            .devices
            .iter()
            .find(|d| d.mac == "02:00:00:00:00:11")
            .unwrap();
        assert!(dev11.trusted, "按 IP 信任的设备应标记 trusted");

        // 取消信任后标记立即更新
        let view = service.untrust("aa:bb:cc:dd:ee:03");
        assert!(
            !view
                .dhcp_servers
                .iter()
                .find(|d| d.server_ip == "192.168.1.2")
                .unwrap()
                .trusted
        );
        let view = service.untrust("192.168.1.11");
        assert!(
            !view
                .devices
                .iter()
                .find(|d| d.mac == "02:00:00:00:00:11")
                .unwrap()
                .trusted
        );

        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn trusted_mac_suppresses_arp_and_dhcp_alerts_and_auto_blocks() {
        let (paths, base) = temp_paths("mac-trust");
        let service = new_service(&paths);
        service.configure(&LanConfigureRequest {
            enabled: Some(false),
            auto_block_dhcp: Some(true),
            retention_days: None,
        });

        // ARP：基线 MAC .11，随后同一 IP 变更到已信任 MAC .12 → 抑制告警
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:11", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS,
        );
        service.trust("02-00-00-00-00-12");
        service.ingest_frame_for_test(
            &arp_reply_frame("02:00:00:00:00:12", [203, 0, 113, 5], [203, 0, 113, 1]),
            BASE_MS + 1000,
        );
        let view = service.query();
        assert!(
            view.events.iter().all(|e| e.category != "arp"),
            "受信任 MAC 的 ARP 变化不应告警: {:?}",
            view.events
        );

        // DHCP：基线服务器 .aa，随后非预期服务器 .cc 的 MAC 已信任 → 不告警也不自动封禁
        service.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:aa",
                [198, 51, 100, 1],
                "02:00:00:00:00:22",
                [1, 2, 3, 4],
                [198, 51, 100, 1],
                [198, 51, 100, 1],
            ),
            BASE_MS + 2000,
        );
        service.trust("02:00:00:00:00:cc");
        service.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:cc",
                [198, 51, 100, 88],
                "02:00:00:00:00:22",
                [1, 2, 3, 4],
                [198, 51, 100, 88],
                [198, 51, 100, 88],
            ),
            BASE_MS + 3000,
        );
        let view = service.query();
        assert!(
            view.events.iter().all(|e| e.category != "dhcp"),
            "受信任 MAC 的 DHCP 异常不应告警: {:?}",
            view.events
        );
        assert!(service.security_view("dhcp").blocks.is_empty());

        // 取消信任 MAC 后恢复告警与自动封禁
        let _ = service.untrust("02-00-00-00-00-CC");
        service.ingest_frame_for_test(
            &dhcp_offer_frame(
                "02:00:00:00:00:cc",
                [198, 51, 100, 88],
                "02:00:00:00:00:22",
                [1, 2, 3, 4],
                [198, 51, 100, 88],
                [198, 51, 100, 88],
            ),
            BASE_MS + 4000,
        );
        let view = service.query();
        assert!(view.events.iter().any(|e| e.category == "dhcp"
            && e.source_ip == "198.51.100.88"
            && e.source_mac.eq_ignore_ascii_case("02:00:00:00:00:CC")));
        let blocks = service.security_view("dhcp").blocks;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].source_ip, "198.51.100.88");

        drop(service);
        let _ = fs::remove_dir_all(base);
    }
}
