//! 按来源 IP 统计入站探测行为：60 秒滑动窗口内 TCP SYN / UDP / ICMP Echo 的探测特征。
//!
//! 规则与 C# `AntiScanAnalyzer`（4.0 / 4.5）一致：
//! - TCP：垂直（多端口）与水平（多本机地址）扫描；
//! - UDP：无人监听的目标端口数（监听端口由宿主/端口表过滤）；
//! - ICMP / ICMPv6 Echo：单位时间请求数；
//! - 告警冷却按「来源 + 协议」，同一来源换协议仍可单独告警。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use crate::packet::{InboundProbe, ProbeProtocol};

/// 滑动窗口长度：60 秒。
const WINDOW_MS: i64 = 60_000;
/// 快速窗口长度：10 秒（用于更快识别高强度端口扫描）。
const FAST_WINDOW_MS: i64 = 10_000;
/// 同一来源同协议告警冷却时间：10 分钟。
const COOLDOWN_MS: i64 = 600_000;
/// 最大跟踪来源数。
const MAX_SOURCES: usize = 8192;
/// 每个来源最多保留的探测记录数。
const MAX_HITS_PER_SOURCE: usize = 4096;

/// 判断某个本地 UDP 端口是否有人监听的回调（热路径只读端口表快照）。
pub type UdpPortFilter = Arc<dyn Fn(u16) -> bool + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Sensitivity {
    #[default]
    Standard,
    Conservative,
}

impl Sensitivity {
    /// 解析配置文本，接受 `standard` / `conservative`（忽略大小写与首尾空白）。
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "standard" => Some(Self::Standard),
            "conservative" => Some(Self::Conservative),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Conservative => "conservative",
        }
    }

    fn thresholds(self) -> Thresholds {
        match self {
            Self::Standard => Thresholds {
                medium_ports: 20,
                high_ports: 50,
                fast_ports: 20,
                medium_local_ips: 10,
                high_local_ips: 30,
                medium_udp_ports: 15,
                high_udp_ports: 30,
                fast_udp_ports: 12,
                medium_icmp: 20,
                high_icmp: 40,
            },
            Self::Conservative => Thresholds {
                medium_ports: 40,
                high_ports: 100,
                fast_ports: 40,
                medium_local_ips: 20,
                high_local_ips: 60,
                medium_udp_ports: 30,
                high_udp_ports: 60,
                fast_udp_ports: 24,
                medium_icmp: 40,
                high_icmp: 80,
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Thresholds {
    medium_ports: usize,
    high_ports: usize,
    fast_ports: usize,
    medium_local_ips: usize,
    high_local_ips: usize,
    medium_udp_ports: usize,
    high_udp_ports: usize,
    fast_udp_ports: usize,
    medium_icmp: usize,
    high_icmp: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Medium,
    High,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Medium => 1,
            Self::High => 2,
        }
    }
}

/// 扫描告警：由 `AntiScanAnalyzer::observe*` 在达到阈值且未被冷却抑制时产生。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub source_ip: String,
    /// tcp / udp / icmp
    pub protocol: String,
    pub severity: String,
    pub unique_ports: usize,
    pub unique_local_ips: usize,
    /// 窗口内触发本次告警的协议探测包数（TCP SYN / UDP 包 / ICMP Echo）。
    pub probe_count: usize,
    pub summary: String,
}

#[derive(Debug, Clone, Copy)]
struct Observation {
    ts: i64,
    local_ip: IpAddr,
    local_port: u16,
    protocol: ProbeProtocol,
}

#[derive(Debug, Clone, Copy)]
struct LastAlert {
    level: Level,
    at_ms: i64,
}

#[derive(Debug, Clone, Default)]
struct SourceState {
    observations: Vec<Observation>,
    last_seen_ms: i64,
    last_prune_ms: i64,
}

#[derive(Clone)]
pub struct AntiScanAnalyzer {
    sensitivity: Sensitivity,
    detect_udp: bool,
    detect_icmp: bool,
    udp_filter: Option<UdpPortFilter>,
    sources: HashMap<IpAddr, SourceState>,
    alerts: HashMap<(IpAddr, ProbeProtocol), LastAlert>,
    events_seen: u64,
}

impl Default for AntiScanAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for AntiScanAnalyzer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AntiScanAnalyzer")
            .field("sensitivity", &self.sensitivity)
            .field("detect_udp", &self.detect_udp)
            .field("detect_icmp", &self.detect_icmp)
            .field("sources", &self.sources.len())
            .field("events_seen", &self.events_seen)
            .finish()
    }
}

impl AntiScanAnalyzer {
    pub fn new() -> Self {
        Self {
            sensitivity: Sensitivity::Standard,
            detect_udp: true,
            detect_icmp: true,
            udp_filter: None,
            sources: HashMap::new(),
            alerts: HashMap::new(),
            events_seen: 0,
        }
    }

    pub fn set_sensitivity(&mut self, sensitivity: Sensitivity) {
        self.sensitivity = sensitivity;
    }

    pub fn set_detect_udp(&mut self, enabled: bool) {
        self.detect_udp = enabled;
    }

    pub fn set_detect_icmp(&mut self, enabled: bool) {
        self.detect_icmp = enabled;
    }

    pub fn detect_udp(&self) -> bool {
        self.detect_udp
    }

    pub fn detect_icmp(&self) -> bool {
        self.detect_icmp
    }

    /// 注入本地 UDP 监听端口过滤器；`None` 表示不过滤（离线测试用）。
    pub fn set_udp_port_filter(&mut self, filter: Option<UdpPortFilter>) {
        self.udp_filter = filter;
    }

    /// 已观察到的合法探测总数。
    pub fn events_seen(&self) -> u64 {
        self.events_seen
    }

    /// 当前跟踪的来源数量。
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    /// 兼容 4.0 接口：记录一次入站 TCP SYN 探测。
    pub fn observe(
        &mut self,
        source_ip: IpAddr,
        local_ip: IpAddr,
        local_port: u16,
        now_ms: i64,
    ) -> Option<Alert> {
        self.observe_probe(
            InboundProbe {
                protocol: ProbeProtocol::Tcp,
                source_ip,
                source_port: 1,
                local_ip,
                local_port,
            },
            now_ms,
        )
    }

    /// 记录一次入站探测（TCP SYN / UDP / ICMP Echo）；达到阈值且满足告警条件时返回告警。
    pub fn observe_probe(&mut self, probe: InboundProbe, now_ms: i64) -> Option<Alert> {
        match probe.protocol {
            ProbeProtocol::Tcp => {
                if probe.source_port == 0 || probe.local_port == 0 {
                    return None;
                }
            }
            ProbeProtocol::Udp => {
                if !self.detect_udp || probe.source_port == 0 || probe.local_port == 0 {
                    return None;
                }
                // 有人监听的端口收到的是“响应”或正常业务，不是扫描。
                if let Some(filter) = &self.udp_filter {
                    if filter(probe.local_port) {
                        return None;
                    }
                }
            }
            ProbeProtocol::Icmp => {
                if !self.detect_icmp {
                    return None;
                }
            }
        }

        if is_ignored_source(probe.source_ip) {
            return None;
        }

        self.events_seen = self.events_seen.wrapping_add(1);
        let thresholds = self.sensitivity.thresholds();

        if !self.sources.contains_key(&probe.source_ip) && self.sources.len() >= MAX_SOURCES {
            if let Some(oldest) = self
                .sources
                .iter()
                .min_by_key(|(_, state)| state.last_seen_ms)
                .map(|(ip, _)| *ip)
            {
                self.sources.remove(&oldest);
            }
        }

        let state = self.sources.entry(probe.source_ip).or_default();
        state.last_seen_ms = now_ms;
        state.observations.push(Observation {
            ts: now_ms,
            local_ip: probe.local_ip,
            local_port: probe.local_port,
            protocol: probe.protocol,
        });
        if state.observations.len() > MAX_HITS_PER_SOURCE {
            let excess = state.observations.len() - MAX_HITS_PER_SOURCE;
            state.observations.drain(..excess);
        }
        if state.observations.len().is_multiple_of(64)
            || now_ms.saturating_sub(state.last_prune_ms) >= 1_000
        {
            let prune_now = now_ms;
            state
                .observations
                .retain(|obs| prune_now.saturating_sub(obs.ts) < WINDOW_MS);
            state.last_prune_ms = now_ms;
        }

        let mut tcp_ports: HashSet<u16> = HashSet::new();
        let mut tcp_ports_fast: HashSet<u16> = HashSet::new();
        let mut tcp_hosts: HashSet<IpAddr> = HashSet::new();
        let mut tcp_count = 0usize;
        let mut udp_ports: HashSet<u16> = HashSet::new();
        let mut udp_ports_fast: HashSet<u16> = HashSet::new();
        let mut udp_hosts: HashSet<IpAddr> = HashSet::new();
        let mut udp_count = 0usize;
        let mut icmp_hosts: HashSet<IpAddr> = HashSet::new();
        let mut icmp_count = 0usize;

        // 单次遍历同时算三种协议。
        for obs in &state.observations {
            let age = now_ms.saturating_sub(obs.ts);
            if age >= WINDOW_MS {
                continue;
            }
            match obs.protocol {
                ProbeProtocol::Tcp => {
                    tcp_count += 1;
                    tcp_ports.insert(obs.local_port);
                    tcp_hosts.insert(obs.local_ip);
                    if age < FAST_WINDOW_MS {
                        tcp_ports_fast.insert(obs.local_port);
                    }
                }
                ProbeProtocol::Udp => {
                    udp_count += 1;
                    udp_ports.insert(obs.local_port);
                    udp_hosts.insert(obs.local_ip);
                    if age < FAST_WINDOW_MS {
                        udp_ports_fast.insert(obs.local_port);
                    }
                }
                ProbeProtocol::Icmp => {
                    icmp_count += 1;
                    icmp_hosts.insert(obs.local_ip);
                }
            }
        }

        let mut severity: Option<Level> = None;
        let mut protocol = ProbeProtocol::Tcp;

        if tcp_ports_fast.len() >= thresholds.fast_ports
            || tcp_ports.len() >= thresholds.high_ports
            || tcp_hosts.len() >= thresholds.high_local_ips
        {
            severity = Some(Level::High);
            protocol = ProbeProtocol::Tcp;
        } else if tcp_ports.len() >= thresholds.medium_ports
            || tcp_hosts.len() >= thresholds.medium_local_ips
        {
            severity = Some(Level::Medium);
            protocol = ProbeProtocol::Tcp;
        }

        if udp_ports_fast.len() >= thresholds.fast_udp_ports
            || udp_ports.len() >= thresholds.high_udp_ports
        {
            severity = Some(Level::High);
            protocol = ProbeProtocol::Udp;
        } else if severity.is_none() && udp_ports.len() >= thresholds.medium_udp_ports {
            severity = Some(Level::Medium);
            protocol = ProbeProtocol::Udp;
        }

        if icmp_count >= thresholds.high_icmp {
            severity = Some(Level::High);
            protocol = ProbeProtocol::Icmp;
        } else if severity.is_none() && icmp_count >= thresholds.medium_icmp {
            severity = Some(Level::Medium);
            protocol = ProbeProtocol::Icmp;
        }

        let level = severity?;

        // 冷却按「来源 + 协议」：同一来源换协议（TCP → UDP → ICMP）仍应单独告警。
        let alert_key = (probe.source_ip, protocol);
        if let Some(last) = self.alerts.get(&alert_key) {
            if now_ms.saturating_sub(last.at_ms) < COOLDOWN_MS && level.rank() <= last.level.rank()
            {
                return None;
            }
        }
        self.alerts.insert(
            alert_key,
            LastAlert {
                level,
                at_ms: now_ms,
            },
        );
        if self.alerts.len() > MAX_SOURCES * 2 {
            self.alerts
                .retain(|_, last| now_ms.saturating_sub(last.at_ms) < COOLDOWN_MS);
        }

        let source_text = probe.source_ip.to_string();
        let severity_text = level.as_str();
        let alert = match protocol {
            ProbeProtocol::Tcp => {
                let unique_ports = tcp_ports.len();
                let unique_local_ips = tcp_hosts.len();
                Alert {
                    source_ip: source_text.clone(),
                    protocol: ProbeProtocol::Tcp.as_str().to_string(),
                    severity: severity_text.to_string(),
                    unique_ports,
                    unique_local_ips,
                    probe_count: tcp_count,
                    summary: format!(
                        "检测到来源 {source_text} 的端口扫描：60 秒内 {unique_ports} 个端口、\
                         {unique_local_ips} 个本机地址，10 秒内 {} 个端口（级别 {severity_text}）",
                        tcp_ports_fast.len()
                    ),
                }
            }
            ProbeProtocol::Udp => {
                let unique_ports = udp_ports.len();
                let unique_local_ips = udp_hosts.len();
                Alert {
                    source_ip: source_text.clone(),
                    protocol: ProbeProtocol::Udp.as_str().to_string(),
                    severity: severity_text.to_string(),
                    unique_ports,
                    unique_local_ips,
                    probe_count: udp_count,
                    summary: format!(
                        "检测到来源 {source_text} 的 UDP 扫描：60 秒内 {unique_ports} 个端口、\
                         {unique_local_ips} 个本机地址，10 秒内 {} 个端口，探测 {udp_count} 次\
                         （级别 {severity_text}）",
                        udp_ports_fast.len()
                    ),
                }
            }
            ProbeProtocol::Icmp => {
                let unique_local_ips = icmp_hosts.len();
                Alert {
                    source_ip: source_text.clone(),
                    protocol: ProbeProtocol::Icmp.as_str().to_string(),
                    severity: severity_text.to_string(),
                    unique_ports: 0,
                    unique_local_ips,
                    probe_count: icmp_count,
                    summary: format!(
                        "检测到来源 {source_text} 的 ICMP 扫描：60 秒内 {icmp_count} 个 Echo 请求、\
                         {unique_local_ips} 个本机地址（级别 {severity_text}）"
                    ),
                }
            }
        };
        Some(alert)
    }

    /// 清空指定来源的滑动窗口与全部协议的告警冷却状态。
    pub fn reset_source(&mut self, source_ip: IpAddr) {
        self.sources.remove(&source_ip);
        self.alerts.retain(|(ip, _), _| *ip != source_ip);
    }

    /// 清空全部来源的滑动窗口与告警冷却状态。
    pub fn reset(&mut self) {
        self.sources.clear();
        self.alerts.clear();
        self.events_seen = 0;
    }
}

fn is_ignored_source(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_multicast() || ip.is_unspecified()
}

#[cfg(test)]
mod tests;
