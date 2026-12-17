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
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn source() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
    }

    fn local_ip(index: u16) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0A00_0000u32 + index as u32 + 1))
    }

    fn observe_ports(
        analyzer: &mut AntiScanAnalyzer,
        src: IpAddr,
        local: IpAddr,
        ports: impl IntoIterator<Item = u16>,
        now_ms: i64,
    ) -> Vec<Alert> {
        ports
            .into_iter()
            .filter_map(|port| analyzer.observe(src, local, port, now_ms))
            .collect()
    }

    fn trigger_medium_by_ips(
        analyzer: &mut AntiScanAnalyzer,
        src: IpAddr,
        count: u16,
        now_ms: i64,
    ) -> Option<Alert> {
        let mut last = None;
        for index in 0..count {
            last = analyzer.observe(src, local_ip(index), 445, now_ms);
        }
        last
    }

    fn udp_probe(src_port: u16, dst_port: u16) -> InboundProbe {
        InboundProbe {
            protocol: ProbeProtocol::Udp,
            source_ip: source(),
            source_port: src_port,
            local_ip: local_ip(0),
            local_port: dst_port,
        }
    }

    fn icmp_probe(local: IpAddr) -> InboundProbe {
        InboundProbe {
            protocol: ProbeProtocol::Icmp,
            source_ip: source(),
            source_port: 0,
            local_ip: local,
            local_port: 0,
        }
    }

    #[test]
    fn sensitivity_parses_and_formats() {
        assert_eq!(Sensitivity::default(), Sensitivity::Standard);
        assert_eq!(
            Sensitivity::from_str("standard"),
            Some(Sensitivity::Standard)
        );
        assert_eq!(
            Sensitivity::from_str("STANDARD"),
            Some(Sensitivity::Standard)
        );
        assert_eq!(
            Sensitivity::from_str("  Conservative "),
            Some(Sensitivity::Conservative)
        );
        assert_eq!(
            Sensitivity::from_str("conservative"),
            Some(Sensitivity::Conservative)
        );
        assert_eq!(Sensitivity::from_str("strict"), None);
        assert_eq!(Sensitivity::from_str(""), None);
        assert_eq!(Sensitivity::Standard.as_str(), "standard");
        assert_eq!(Sensitivity::Conservative.as_str(), "conservative");
    }

    #[test]
    fn standard_medium_threshold_and_ten_second_window_boundary() {
        // 19 个端口在 t=0 不足以触发；第 20 个端口在 t=9999 仍在 10 秒窗口内 => high。
        let mut fast = AntiScanAnalyzer::new();
        assert!(observe_ports(&mut fast, source(), local_ip(0), 1000..1019, 0).is_empty());
        let alert = fast
            .observe(source(), local_ip(0), 1019, 9_999)
            .expect("20 ports within 10s should alert high");
        assert_eq!(alert.source_ip, "203.0.113.9");
        assert_eq!(alert.protocol, "tcp");
        assert_eq!(alert.severity, "high");
        assert_eq!(alert.unique_ports, 20);
        assert_eq!(alert.unique_local_ips, 1);
        assert_eq!(alert.probe_count, 20);
        assert!(alert.summary.contains("203.0.113.9"));
        assert!(alert.summary.contains("20"));
        assert!(alert.summary.contains('1'));
        assert!(alert.summary.contains("high"));

        // 第 20 个端口在 t=10000 时，t=0 的 19 个端口已离开 10 秒窗口 => medium。
        let mut medium = AntiScanAnalyzer::new();
        assert!(observe_ports(&mut medium, source(), local_ip(0), 1000..1019, 0).is_empty());
        let alert = medium
            .observe(source(), local_ip(0), 1019, 10_000)
            .expect("20 ports within 60s should alert medium");
        assert_eq!(alert.severity, "medium");
        assert_eq!(alert.unique_ports, 20);
        assert_eq!(alert.unique_local_ips, 1);
        assert!(alert.summary.contains("medium"));
    }

    #[test]
    fn sixty_second_window_boundary_expires_old_ports() {
        // t=59999 时 t=0 的记录仍在 60 秒窗口内。
        let mut inside = AntiScanAnalyzer::new();
        assert!(observe_ports(&mut inside, source(), local_ip(0), 2000..2019, 0).is_empty());
        let alert = inside
            .observe(source(), local_ip(0), 2019, 59_999)
            .expect("record at t=0 is still inside 60s window at t=59999");
        assert_eq!(alert.severity, "medium");
        assert_eq!(alert.unique_ports, 20);

        // t=60000 时 t=0 的记录已过期，只统计新端口，不应告警。
        let mut expired = AntiScanAnalyzer::new();
        assert!(observe_ports(&mut expired, source(), local_ip(0), 2000..2019, 0).is_empty());
        assert!(expired
            .observe(source(), local_ip(0), 2019, 60_000)
            .is_none());
        assert!(observe_ports(&mut expired, source(), local_ip(0), 3000..3018, 60_000).is_empty());
    }

    #[test]
    fn standard_high_ports_threshold_escalates_from_medium() {
        let mut analyzer = AntiScanAnalyzer::new();
        let mut alerts = Vec::new();
        // 每秒 1 个端口：10 秒窗口内最多 10 个端口，不会触发高速规则。
        for index in 0..50u16 {
            let now = i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe(source(), local_ip(0), 4000 + index, now) {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].severity, "medium");
        assert_eq!(alerts[0].unique_ports, 20);
        assert_eq!(alerts[1].severity, "high");
        assert_eq!(alerts[1].unique_ports, 50);
    }

    #[test]
    fn standard_local_ip_thresholds() {
        let mut analyzer = AntiScanAnalyzer::new();
        let mut alerts = Vec::new();
        for index in 0..30u16 {
            if let Some(alert) = analyzer.observe(source(), local_ip(index), 445, 0) {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].severity, "medium");
        assert_eq!(alerts[0].unique_local_ips, 10);
        assert_eq!(alerts[0].unique_ports, 1);
        assert_eq!(alerts[1].severity, "high");
        assert_eq!(alerts[1].unique_local_ips, 30);
    }

    #[test]
    fn conservative_port_thresholds_are_doubled() {
        // 39 个端口（每秒 1 个）低于保守阈值 40。
        let mut analyzer = AntiScanAnalyzer::new();
        analyzer.set_sensitivity(Sensitivity::Conservative);
        let mut alerts = Vec::new();
        for index in 0..40u16 {
            let now = i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe(source(), local_ip(0), 5000 + index, now) {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, "medium");
        assert_eq!(alerts[0].unique_ports, 40);

        // 20 个端口在同一时刻也不会触发保守 fast 阈值 40。
        let mut quiet = AntiScanAnalyzer::new();
        quiet.set_sensitivity(Sensitivity::Conservative);
        assert!(observe_ports(&mut quiet, source(), local_ip(0), 6000..6020, 0).is_empty());

        // 40 个不同端口在 10 秒内 => 直接 high。
        let mut fast = AntiScanAnalyzer::new();
        fast.set_sensitivity(Sensitivity::Conservative);
        assert!(observe_ports(&mut fast, source(), local_ip(0), 7000..7039, 5_000).is_empty());
        let alert = fast
            .observe(source(), local_ip(0), 7039, 5_000)
            .expect("40 ports within 10s should alert high under conservative");
        assert_eq!(alert.severity, "high");
        assert_eq!(alert.unique_ports, 40);
    }

    #[test]
    fn conservative_high_port_threshold_and_local_ip_thresholds() {
        // 50 秒内 100 个不同端口（每秒 2 个），10 秒窗口约 20 个端口，最终达到 100 => high。
        let mut analyzer = AntiScanAnalyzer::new();
        analyzer.set_sensitivity(Sensitivity::Conservative);
        let mut alerts = Vec::new();
        for index in 0..100u16 {
            let now = i64::from(index / 2) * 1_000;
            if let Some(alert) = analyzer.observe(source(), local_ip(0), 8000 + index, now) {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].severity, "medium");
        assert_eq!(alerts[0].unique_ports, 40);
        assert_eq!(alerts[1].severity, "high");
        assert_eq!(alerts[1].unique_ports, 100);

        // 保守本机地址阈值：19 不告警，20 medium，60 high。
        let mut ips = AntiScanAnalyzer::new();
        ips.set_sensitivity(Sensitivity::Conservative);
        let mut ip_alerts = Vec::new();
        for index in 0..60u16 {
            if let Some(alert) = ips.observe(source(), local_ip(index), 445, 0) {
                ip_alerts.push(alert);
            }
        }
        assert_eq!(ip_alerts.len(), 2);
        assert_eq!(ip_alerts[0].severity, "medium");
        assert_eq!(ip_alerts[0].unique_local_ips, 20);
        assert_eq!(ip_alerts[1].severity, "high");
        assert_eq!(ip_alerts[1].unique_local_ips, 60);
    }

    #[test]
    fn same_level_cooldown_lasts_ten_minutes() {
        let mut analyzer = AntiScanAnalyzer::new();
        let first = trigger_medium_by_ips(&mut analyzer, source(), 10, 0)
            .expect("10 local ips should alert medium");
        assert_eq!(first.severity, "medium");

        // 60 秒后新一轮（旧记录已过期）仍处于 10 分钟同级别冷却中。
        assert!(trigger_medium_by_ips(&mut analyzer, source(), 10, 60_000).is_none());
        // 冷却结束前 1ms 仍被抑制。
        assert!(trigger_medium_by_ips(&mut analyzer, source(), 10, 599_999).is_none());
        // 恰好满 10 分钟允许再次告警。
        let again = trigger_medium_by_ips(&mut analyzer, source(), 1, 600_000)
            .expect("cooldown should expire at exactly 10 minutes");
        assert_eq!(again.severity, "medium");
    }

    #[test]
    fn escalation_to_high_breaks_cooldown_but_high_repeats_are_suppressed() {
        let mut analyzer = AntiScanAnalyzer::new();
        let mut alerts = Vec::new();
        for index in 0..50u16 {
            let now = i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe(source(), local_ip(0), 9000 + index, now) {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].severity, "medium");
        assert_eq!(alerts[1].severity, "high");
        assert_eq!(alerts[1].unique_ports, 50);

        // high 冷却期内再次 high 不重复告警。
        assert!(analyzer
            .observe(source(), local_ip(0), 9100, 50_000)
            .is_none());

        // high 冷却期内出现 medium 级别候选也不会重复告警。
        let mut burst = Vec::new();
        for index in 0..20u16 {
            let now = 110_000 + i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe(source(), local_ip(0), 9500 + index, now) {
                burst.push(alert);
            }
        }
        assert!(burst.is_empty());
    }

    #[test]
    fn ignores_loopback_multicast_and_unspecified_sources() {
        let ignored = ["127.0.0.1", "::1", "224.0.0.1", "ff02::1", "0.0.0.0", "::"];
        for raw in ignored {
            let src: IpAddr = raw.parse().unwrap();
            let mut analyzer = AntiScanAnalyzer::new();
            let alerts = observe_ports(&mut analyzer, src, local_ip(0), 0..60, 0);
            assert!(alerts.is_empty(), "source {raw} should be ignored");
        }
    }

    #[test]
    fn reset_source_clears_only_that_source_and_reset_clears_all() {
        let src_a: IpAddr = "203.0.113.1".parse().unwrap();
        let src_b: IpAddr = "203.0.113.2".parse().unwrap();
        let mut analyzer = AntiScanAnalyzer::new();
        assert_eq!(
            trigger_medium_by_ips(&mut analyzer, src_a, 10, 0)
                .expect("A alerts")
                .severity,
            "medium"
        );
        assert_eq!(
            trigger_medium_by_ips(&mut analyzer, src_b, 10, 0)
                .expect("B alerts")
                .severity,
            "medium"
        );

        analyzer.reset_source(src_a);
        // B 的窗口与冷却不受影响。
        assert!(analyzer.observe(src_b, local_ip(99), 445, 1).is_none());
        // A 窗口与冷却均已清空，可立即重新告警。
        assert_eq!(
            trigger_medium_by_ips(&mut analyzer, src_a, 10, 1)
                .expect("A alerts after reset_source")
                .severity,
            "medium"
        );

        analyzer.reset();
        assert_eq!(
            trigger_medium_by_ips(&mut analyzer, src_a, 10, 2)
                .expect("A alerts after reset")
                .severity,
            "medium"
        );
        assert_eq!(
            trigger_medium_by_ips(&mut analyzer, src_b, 10, 2)
                .expect("B alerts after reset")
                .severity,
            "medium"
        );
    }

    #[test]
    fn sensitivity_switch_changes_following_detection() {
        let mut analyzer = AntiScanAnalyzer::new();
        analyzer.set_sensitivity(Sensitivity::Conservative);
        let mut alerts = Vec::new();
        for index in 0..20u16 {
            if let Some(alert) = analyzer.observe(source(), local_ip(index), 445, 0) {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, "medium");
        assert_eq!(alerts[0].unique_local_ips, 20);

        analyzer.set_sensitivity(Sensitivity::Standard);
        let other: IpAddr = "203.0.113.50".parse().unwrap();
        let mut standard_alerts = Vec::new();
        for index in 0..10u16 {
            if let Some(alert) = analyzer.observe(other, local_ip(index), 445, 0) {
                standard_alerts.push(alert);
            }
        }
        assert_eq!(standard_alerts.len(), 1);
        assert_eq!(standard_alerts[0].unique_local_ips, 10);
    }

    #[test]
    fn supports_ipv6_source_and_local_addresses() {
        let src: IpAddr = "2001:db8::9".parse::<Ipv6Addr>().unwrap().into();
        let mut analyzer = AntiScanAnalyzer::new();
        let mut alerts = Vec::new();
        for index in 20..40u16 {
            let local: IpAddr =
                Ipv6Addr::from(0x2001_0db8_0000_0000_0000_0000_0000_0000u128 + u128::from(index))
                    .into();
            if let Some(alert) = analyzer.observe(src, local, 443, 0) {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].source_ip, "2001:db8::9");
        assert_eq!(alerts[0].severity, "medium");
        assert_eq!(alerts[0].unique_local_ips, 10);
        assert_eq!(alerts[0].unique_ports, 1);
    }

    // -------- 4.5 UDP / ICMP --------

    #[test]
    fn udp_standard_thresholds_medium_then_high() {
        let mut analyzer = AntiScanAnalyzer::new();
        let mut alerts = Vec::new();
        // 每秒 1 个端口：10 秒内最多 11 个 < 12，不会触发高速规则。
        for index in 0..15u32 {
            let now = i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe_probe(udp_probe(40000, 2000 + index as u16), now)
            {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].protocol, "udp");
        assert_eq!(alerts[0].severity, "medium");
        assert_eq!(alerts[0].unique_ports, 15);
        assert_eq!(alerts[0].probe_count, 15);
        assert_eq!(alerts[0].unique_local_ips, 1);
        assert!(alerts[0].summary.contains("UDP"));

        // 继续到 30 个端口 => high（同来源同协议 medium -> high 允许升级）。
        for index in 15..30u32 {
            let now = i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe_probe(udp_probe(40000, 2000 + index as u16), now)
            {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[1].protocol, "udp");
        assert_eq!(alerts[1].severity, "high");
        assert_eq!(alerts[1].unique_ports, 30);
        assert_eq!(alerts[1].probe_count, 30);
    }

    #[test]
    fn udp_fast_high_threshold_at_twelve_distinct_ports_in_ten_seconds() {
        let mut analyzer = AntiScanAnalyzer::new();
        let mut alerts = Vec::new();
        for port in 0..11u16 {
            if let Some(alert) = analyzer.observe_probe(udp_probe(40000, 3000 + port), 0) {
                alerts.push(alert);
            }
        }
        assert!(alerts.is_empty(), "11 UDP ports should not alert");
        let alert = analyzer
            .observe_probe(udp_probe(40000, 3011), 9_999)
            .expect("12 UDP ports within 10s should alert high");
        assert_eq!(alert.severity, "high");
        assert_eq!(alert.protocol, "udp");
        assert_eq!(alert.unique_ports, 12);
        assert_eq!(alert.probe_count, 12);
    }

    #[test]
    fn udp_conservative_thresholds() {
        // 保守：30 中危 / 60 高危 / 24 快速高危 / 40 中危 ICMP / 80 高危 ICMP。
        let mut analyzer = AntiScanAnalyzer::new();
        analyzer.set_sensitivity(Sensitivity::Conservative);
        let mut alerts = Vec::new();
        for index in 0..30u32 {
            let now = i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe_probe(udp_probe(40000, 3000 + index as u16), now)
            {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, "medium");
        assert_eq!(alerts[0].unique_ports, 30);

        for index in 30..60u32 {
            let now = i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe_probe(udp_probe(40000, 3000 + index as u16), now)
            {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[1].severity, "high");
        assert_eq!(alerts[1].unique_ports, 60);

        // 24 个端口在 10 秒内 => 直接 high。
        let mut fast = AntiScanAnalyzer::new();
        fast.set_sensitivity(Sensitivity::Conservative);
        let mut fast_alerts = Vec::new();
        for port in 0..24u16 {
            if let Some(alert) = fast.observe_probe(udp_probe(40000, 4000 + port), 0) {
                fast_alerts.push(alert);
            }
        }
        assert_eq!(fast_alerts.len(), 1);
        assert_eq!(fast_alerts[0].severity, "high");
        assert_eq!(fast_alerts[0].unique_ports, 24);
    }

    #[test]
    fn udp_ignored_when_disabled_listening_or_invalid_ports() {
        // 关闭 detect_udp。
        let mut disabled = AntiScanAnalyzer::new();
        disabled.set_detect_udp(false);
        for port in 0..100u16 {
            assert!(disabled
                .observe_probe(udp_probe(40000, 1000 + port), 0)
                .is_none());
        }

        // 监听端口过滤（有人监听的目标端口不计入）。
        let mut filtered = AntiScanAnalyzer::new();
        filtered.set_udp_port_filter(Some(Arc::new(|port| port == 53)));
        for port in 0..100u16 {
            assert!(filtered.observe_probe(udp_probe(40000, 53), 0).is_none());
            let _ = port;
        }
        // 非监听端口仍可触发。
        let mut alerts = Vec::new();
        for port in 0..15u16 {
            let now = i64::from(port) * 1_000;
            if let Some(alert) = filtered.observe_probe(udp_probe(40000, 5000 + port), now) {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].protocol, "udp");

        // 源端口或目标端口为 0 不计入。
        let mut invalid = AntiScanAnalyzer::new();
        for port in 0..100u16 {
            assert!(invalid
                .observe_probe(udp_probe(0, 1000 + port), 0)
                .is_none());
            assert!(invalid.observe_probe(udp_probe(40000, 0), 0).is_none());
        }
        assert!(invalid.observe_probe(udp_probe(1, 1), 0).is_none());
        assert_eq!(invalid.events_seen(), 1);
    }

    #[test]
    fn icmp_standard_and_conservative_thresholds() {
        // 标准：20 medium / 40 high。
        let mut analyzer = AntiScanAnalyzer::new();
        let mut alerts = Vec::new();
        for index in 0..40u32 {
            let now = i64::from(index) * 1_000;
            let local = if index < 20 { local_ip(0) } else { local_ip(1) };
            if let Some(alert) = analyzer.observe_probe(icmp_probe(local), now) {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 2, "{alerts:?}");
        assert_eq!(alerts[0].protocol, "icmp");
        assert_eq!(alerts[0].severity, "medium");
        assert_eq!(alerts[0].probe_count, 20);
        assert_eq!(alerts[0].unique_ports, 0);
        assert_eq!(alerts[0].unique_local_ips, 1);
        assert!(alerts[0].summary.contains("ICMP"));
        assert_eq!(alerts[1].protocol, "icmp");
        assert_eq!(alerts[1].severity, "high");
        assert_eq!(alerts[1].probe_count, 40);

        // 19 个不告警。
        let mut below = AntiScanAnalyzer::new();
        for index in 0..19u32 {
            assert!(below
                .observe_probe(icmp_probe(local_ip(0)), i64::from(index) * 1_000)
                .is_none());
        }

        // 保守：40 medium / 80 high。
        let mut conservative = AntiScanAnalyzer::new();
        conservative.set_sensitivity(Sensitivity::Conservative);
        let mut c_alerts = Vec::new();
        for index in 0..40u32 {
            let now = i64::from(index) * 500;
            if let Some(alert) = conservative.observe_probe(icmp_probe(local_ip(0)), now) {
                c_alerts.push(alert);
            }
        }
        assert_eq!(c_alerts.len(), 1);
        assert_eq!(c_alerts[0].severity, "medium");
        assert_eq!(c_alerts[0].probe_count, 40);
        for index in 40..80u32 {
            let now = i64::from(index) * 500;
            if let Some(alert) = conservative.observe_probe(icmp_probe(local_ip(0)), now) {
                c_alerts.push(alert);
            }
        }
        assert_eq!(c_alerts.len(), 2);
        assert_eq!(c_alerts[0].severity, "medium");
        assert_eq!(c_alerts[0].probe_count, 40);
        assert_eq!(c_alerts[1].severity, "high");
        assert_eq!(c_alerts[1].probe_count, 80);
    }

    #[test]
    fn icmp_disabled_is_ignored() {
        let mut analyzer = AntiScanAnalyzer::new();
        analyzer.set_detect_icmp(false);
        for index in 0..100u32 {
            assert!(analyzer
                .observe_probe(icmp_probe(local_ip(0)), i64::from(index) * 100)
                .is_none());
        }
        assert_eq!(analyzer.events_seen(), 0);
    }

    #[test]
    fn cooldown_is_keyed_by_source_and_protocol() {
        let mut analyzer = AntiScanAnalyzer::new();
        // TCP medium 告警。
        let tcp = trigger_medium_by_ips(&mut analyzer, source(), 10, 0).expect("tcp alert");
        assert_eq!(tcp.protocol, "tcp");

        // 同一来源冷却内 TCP 再次 medium 被抑制。
        let mut suppressed = Vec::new();
        for index in 0..15u32 {
            let now = 20_000 + i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe(source(), local_ip(0), 2000 + index as u16, now) {
                suppressed.push(alert);
            }
        }
        assert!(suppressed.is_empty());

        // TCP 中危告警在 t=0；70 秒后 TCP 窗口已过期但 10 分钟冷却仍有效，
        // 此时独立的 UDP 扫描仍应告警。
        let mut udp_alerts = Vec::new();
        for index in 0..15u32 {
            let now = 70_000 + i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe_probe(udp_probe(40000, 3000 + index as u16), now)
            {
                udp_alerts.push(alert);
            }
        }
        assert_eq!(udp_alerts.len(), 1);
        assert_eq!(udp_alerts[0].protocol, "udp");
        assert_eq!(udp_alerts[0].severity, "medium");

        // 同冷却内 UDP 再次 medium 被抑制。
        let mut udp_suppressed = Vec::new();
        for index in 0..15u32 {
            // 每秒 1 个新端口，放在 150 秒后（旧记录已过期，仍处于 UDP 冷却内）。
            let now = 150_000 + i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe_probe(udp_probe(40000, 4000 + index as u16), now)
            {
                udp_suppressed.push(alert);
            }
        }
        assert!(udp_suppressed.is_empty());

        // ICMP 也是独立冷却键（用新分析器避免其它协议候选干扰）：TCP 冷却期内 ICMP 仍告警。
        let mut icmp_analyzer = AntiScanAnalyzer::new();
        trigger_medium_by_ips(&mut icmp_analyzer, source(), 10, 0).expect("tcp alert");
        let mut icmp_alerts = Vec::new();
        for index in 0..20u32 {
            let now = 70_000 + i64::from(index) * 1_000;
            if let Some(alert) = icmp_analyzer.observe_probe(icmp_probe(local_ip(0)), now) {
                icmp_alerts.push(alert);
            }
        }
        assert_eq!(icmp_alerts.len(), 1);
        assert_eq!(icmp_alerts[0].protocol, "icmp");
        assert_eq!(icmp_alerts[0].severity, "medium");

        // reset_source 清掉该来源所有协议的冷却。
        analyzer.reset_source(source());
        let mut again = Vec::new();
        for index in 0..15u32 {
            let now = 200_000 + i64::from(index) * 1_000;
            if let Some(alert) = analyzer.observe_probe(udp_probe(40000, 7000 + index as u16), now)
            {
                again.push(alert);
            }
        }
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].protocol, "udp");
    }

    #[test]
    fn memory_is_bounded_for_sources_and_hits() {
        // 每个来源只发 1 个探测（低于阈值），来源数不超过 MaxSources。
        let mut analyzer = AntiScanAnalyzer::new();
        for index in 0..(MAX_SOURCES as u32 + 16) {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0B00_0000u32 + index));
            assert!(analyzer
                .observe(ip, local_ip(0), 445, i64::from(index))
                .is_none());
        }
        assert_eq!(analyzer.source_count(), MAX_SOURCES);

        // 单来源记录数不超过 MaxHitsPerSource。
        let mut hits = AntiScanAnalyzer::new();
        for index in 0..(MAX_HITS_PER_SOURCE as u16 + 100) {
            let _ = hits.observe(
                source(),
                local_ip(0),
                1 + (index % 1000),
                i64::from(index) / 10,
            );
        }
        let state = hits.sources.get(&source()).expect("source state");
        assert!(state.observations.len() <= MAX_HITS_PER_SOURCE);
    }
}
