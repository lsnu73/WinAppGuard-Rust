//! 按来源 IP 统计 SYN 探测行为：60 秒滑动窗口内的唯一目标端口与本机地址数。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// 滑动窗口长度：60 秒。
const WINDOW_MS: i64 = 60_000;
/// 快速窗口长度：10 秒（用于更快识别高强度端口扫描）。
const FAST_WINDOW_MS: i64 = 10_000;
/// 同一来源同级别告警冷却时间：10 分钟。
const COOLDOWN_MS: i64 = 600_000;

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
            },
            Self::Conservative => Thresholds {
                medium_ports: 40,
                high_ports: 100,
                fast_ports: 40,
                medium_local_ips: 20,
                high_local_ips: 60,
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
}

/// 扫描告警：由 `AntiScanAnalyzer::observe` 在达到阈值且未被冷却抑制时产生。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub source_ip: String,
    pub severity: String,
    pub unique_ports: usize,
    pub unique_local_ips: usize,
    pub summary: String,
}

#[derive(Debug, Clone, Copy)]
struct Observation {
    ts: i64,
    local_ip: IpAddr,
    local_port: u16,
}

#[derive(Debug, Clone, Copy)]
struct LastAlert {
    level: Level,
    at_ms: i64,
}

#[derive(Debug, Clone, Default)]
struct SourceState {
    observations: Vec<Observation>,
    last_alert: Option<LastAlert>,
}

#[derive(Debug, Clone)]
pub struct AntiScanAnalyzer {
    sensitivity: Sensitivity,
    sources: HashMap<IpAddr, SourceState>,
}

impl Default for AntiScanAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AntiScanAnalyzer {
    pub fn new() -> Self {
        Self {
            sensitivity: Sensitivity::Standard,
            sources: HashMap::new(),
        }
    }

    pub fn set_sensitivity(&mut self, sensitivity: Sensitivity) {
        self.sensitivity = sensitivity;
    }

    /// 记录一次入站 SYN 探测；达到阈值且满足告警条件时返回告警。
    pub fn observe(
        &mut self,
        source_ip: IpAddr,
        local_ip: IpAddr,
        local_port: u16,
        now_ms: i64,
    ) -> Option<Alert> {
        if is_ignored_source(source_ip) {
            return None;
        }
        let thresholds = self.sensitivity.thresholds();
        let state = self.sources.entry(source_ip).or_default();

        // 60 秒滑动窗口：恰好 60 秒前的记录视为已过期。
        state
            .observations
            .retain(|obs| now_ms.saturating_sub(obs.ts) < WINDOW_MS);
        state.observations.push(Observation {
            ts: now_ms,
            local_ip,
            local_port,
        });

        let mut ports_60s: HashSet<u16> = HashSet::new();
        let mut local_ips_60s: HashSet<IpAddr> = HashSet::new();
        let mut ports_10s: HashSet<u16> = HashSet::new();
        for obs in &state.observations {
            let age = now_ms.saturating_sub(obs.ts);
            if age < WINDOW_MS {
                ports_60s.insert(obs.local_port);
                local_ips_60s.insert(obs.local_ip);
                if age < FAST_WINDOW_MS {
                    ports_10s.insert(obs.local_port);
                }
            }
        }

        let level = if ports_10s.len() >= thresholds.fast_ports
            || ports_60s.len() >= thresholds.high_ports
            || local_ips_60s.len() >= thresholds.high_local_ips
        {
            Level::High
        } else if ports_60s.len() >= thresholds.medium_ports
            || local_ips_60s.len() >= thresholds.medium_local_ips
        {
            Level::Medium
        } else {
            return None;
        };

        if let Some(last) = state.last_alert {
            let elapsed = now_ms.saturating_sub(last.at_ms);
            if elapsed < COOLDOWN_MS {
                // 冷却期内允许从 medium 升级到 high，其余同级别/降级重复告警一律抑制。
                let escalated = level == Level::High && last.level != Level::High;
                if !escalated {
                    return None;
                }
            }
        }

        state.last_alert = Some(LastAlert {
            level,
            at_ms: now_ms,
        });

        let unique_ports = ports_60s.len();
        let unique_local_ips = local_ips_60s.len();
        Some(Alert {
            source_ip: source_ip.to_string(),
            severity: level.as_str().to_string(),
            unique_ports,
            unique_local_ips,
            summary: format!(
                "检测到来源 {source_ip} 的端口扫描：60 秒内 {unique_ports} 个端口、\
                 {unique_local_ips} 个本机地址，10 秒内 {} 个端口（级别 {}）",
                ports_10s.len(),
                level.as_str()
            ),
        })
    }

    /// 清空指定来源的滑动窗口与告警冷却状态。
    pub fn reset_source(&mut self, source_ip: IpAddr) {
        self.sources.remove(&source_ip);
    }

    /// 清空全部来源的滑动窗口与告警冷却状态。
    pub fn reset(&mut self) {
        self.sources.clear();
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
        assert_eq!(alert.severity, "high");
        assert_eq!(alert.unique_ports, 20);
        assert_eq!(alert.unique_local_ips, 1);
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
}
