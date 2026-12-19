//! 反扫描服务（P5）：Npcap 入站探测抓包（TCP SYN / UDP / ICMP Echo）、
//! 端口/UDP/ICMP 扫描分析、自动临时封禁与状态持久化。

use antiscan::{
    parse_probe_packet, Alert, AntiScanAnalyzer, InboundProbe, ProbeDeduplicator, ProbeProtocol,
    Sensitivity, UdpListenerTable,
};
use contracts::{
    AntiScanBlockDto, AntiScanConfigureRequest, AntiScanEventDto, AntiScanSettingsDto,
    AntiScanStatusDto, AntiScanView,
};
use corelib::{AppPaths, FileLog, JsonStateFile};
use npcap::{npcap_info, NpcapLibrary, NpcapSession, PcapStats};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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
/// 与 C# 4.5 相同的 BPF：TCP SYN、ICMP Echo、ICMPv6 Echo、全部 UDP。
const CAPTURE_FILTER: &str = "((tcp and (tcp[tcpflags] & tcp-syn) != 0 and \
    (tcp[tcpflags] & tcp-ack) == 0) or (icmp and icmp[icmptype] == 8) or \
    (ip6 proto 58 and ip6[40] == 128) or udp)";
const LOCAL_IP_REFRESH: Duration = Duration::from_secs(30);
const SLEEP_CHUNK: Duration = Duration::from_millis(100);
const CAPTURE_STATS_POLL: Duration = Duration::from_millis(500);
const NPCAP_MISSING_MESSAGE: &str = "未找到 Npcap（wpcap.dll），无法进行反扫描检测";
const DEFAULT_TTL_MINUTES: u32 = 10;
/// UDP 全量抓包安全阀：每 30 秒检查一次丢包率。
const UDP_STATS_INTERVAL_MS: i64 = 30_000;
/// 丢包率超过 1% 时暂停 UDP 检测 10 分钟。
const UDP_PAUSE_MS: i64 = 10 * 60_000;

/// `antiscan/state.json`（schema 1）持久化内容。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    /// 4.5 UDP 安全阀状态。
    udp_paused: bool,
    udp_paused_until_ms: i64,
    udp_next_stats_ms: i64,
    udp_last_dropped: u64,
    udp_last_captured: u64,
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
    udp_listeners: Arc<UdpListenerTable>,
    dedup: Mutex<ProbeDeduplicator>,
    events_seen: AtomicU64,
    dropped_packets: AtomicU64,
    workers_alive: AtomicUsize,
    activated: AtomicBool,
    maintenance_interval: Duration,
    persist_interval: Duration,
    last_persisted: Mutex<Option<AntiScanState>>,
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

mod legacy;
mod worker;
use self::legacy::load_legacy_csharp_state;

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
                    AntiScanState::default()
                }
                Err(err) => {
                    log.warn(
                        "WAG-ANTISCAN-902",
                        format!("读取反扫描状态失败，使用默认值: {err}"),
                    );
                    AntiScanState::default()
                }
            }
        };
        let settings = normalize_settings(state.settings);
        let mut events = state.events;
        let blocks = state.blocks;
        trim_events(&mut events);
        let last_persisted = if loaded_from_file {
            Some(AntiScanState {
                settings: settings.clone(),
                events: events.clone(),
                blocks: blocks.clone(),
            })
        } else {
            None
        };
        let event_seq = events.len() as u64;
        let npcap_available = npcap_info().available;
        let udp_listeners = Arc::new(UdpListenerTable::new());
        let mut analyzer = AntiScanAnalyzer::new();
        analyzer.set_sensitivity(parse_sensitivity(&settings.sensitivity));
        analyzer.set_detect_udp(settings.detect_udp);
        analyzer.set_detect_icmp(settings.detect_icmp);
        {
            let listeners = udp_listeners.clone();
            analyzer.set_udp_port_filter(Some(Arc::new(move |port| listeners.is_listening(port))));
        }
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
                    udp_paused: false,
                    udp_paused_until_ms: 0,
                    udp_next_stats_ms: 0,
                    udp_last_dropped: 0,
                    udp_last_captured: 0,
                }),
                engine: Mutex::new(None),
                capture: Mutex::new(None),
                maintenance: Mutex::new(None),
                udp_listeners,
                dedup: Mutex::new(ProbeDeduplicator::new()),
                events_seen: AtomicU64::new(0),
                dropped_packets: AtomicU64::new(0),
                workers_alive: AtomicUsize::new(0),
                activated: AtomicBool::new(false),
                maintenance_interval,
                persist_interval,
                last_persisted: Mutex::new(last_persisted),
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
            return Ok("反扫描未启用".to_string());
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

    pub fn module_status(&self) -> (bool, bool, Option<String>) {
        let runtime = self.inner.lock();
        (
            runtime.settings.enabled,
            runtime.collecting,
            runtime.last_error.clone(),
        )
    }

    pub fn query(&self) -> AntiScanView {
        let runtime = self.inner.lock();
        let status = AntiScanStatusDto {
            enabled: runtime.settings.enabled,
            collecting: runtime.collecting,
            npcap_available: runtime.npcap_available,
            detect_udp: runtime.settings.detect_udp,
            detect_icmp: runtime.settings.detect_icmp,
            udp_paused: runtime.udp_paused,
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
        let (sensitivity_changed, allow_changed, enabled_changed, detect_changed, enabled_now) = {
            let mut runtime = self.inner.lock();
            let old = runtime.settings.clone();
            if let Some(enabled) = request.enabled {
                runtime.settings.enabled = enabled;
            }
            if let Some(sensitivity) = request.sensitivity.as_deref() {
                runtime.settings.sensitivity = normalize_sensitivity(sensitivity);
            }
            if let Some(detect_udp) = request.detect_udp {
                runtime.settings.detect_udp = detect_udp;
            }
            if let Some(detect_icmp) = request.detect_icmp {
                runtime.settings.detect_icmp = detect_icmp;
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
            let detect_changed = old.detect_udp != runtime.settings.detect_udp
                || old.detect_icmp != runtime.settings.detect_icmp;
            if sensitivity_changed {
                let sensitivity = parse_sensitivity(&runtime.settings.sensitivity);
                runtime.analyzer.set_sensitivity(sensitivity);
            }
            if detect_changed {
                let detect_udp = runtime.settings.detect_udp;
                let detect_icmp = runtime.settings.detect_icmp;
                runtime.analyzer.set_detect_udp(detect_udp);
                runtime.analyzer.set_detect_icmp(detect_icmp);
            }
            (
                sensitivity_changed,
                allow_changed,
                enabled_changed,
                detect_changed,
                runtime.settings.enabled,
            )
        };
        self.inner.persist();

        if self.inner.activated.load(Ordering::SeqCst)
            && (enabled_changed || sensitivity_changed || allow_changed || detect_changed)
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

    /// 测试入口：注入任意协议的入站探测（绕过 Npcap 与去重）。
    pub fn ingest_probe_for_test(&self, probe: InboundProbe, now_ms: i64) {
        self.inner.observe_probe(probe, now_ms);
    }

    /// 测试入口：注入一次入站 UDP 探测。
    pub fn ingest_udp_for_test(
        &self,
        source_ip: IpAddr,
        local_ip: IpAddr,
        local_port: u16,
        now_ms: i64,
    ) {
        self.inner.observe_probe(
            InboundProbe {
                protocol: ProbeProtocol::Udp,
                source_ip,
                source_port: 40_000,
                local_ip,
                local_port,
            },
            now_ms,
        );
    }

    /// 测试入口：注入一次入站 ICMP/ICMPv6 Echo 探测。
    pub fn ingest_icmp_for_test(&self, source_ip: IpAddr, local_ip: IpAddr, now_ms: i64) {
        self.inner.observe_probe(
            InboundProbe {
                protocol: ProbeProtocol::Icmp,
                source_ip,
                source_port: 0,
                local_ip,
                local_port: 0,
            },
            now_ms,
        );
    }

    /// 测试入口：设置本机 UDP 监听端口快照（防止真实系统端口影响测试）。
    pub fn set_udp_listeners_for_test(&self, ports: impl IntoIterator<Item = u16>) {
        self.inner.udp_listeners.set_ports_for_test(ports);
    }

    /// 测试入口：注入累计抓包统计（dropped/captured）并执行 UDP 安全阀逻辑。
    /// 返回执行后 `udp_paused` 状态。
    pub fn note_udp_stats(&self, now_ms: i64, dropped: u64, captured: u64) -> bool {
        self.inner.note_udp_stats_at(now_ms, dropped, captured)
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
mod tests;
