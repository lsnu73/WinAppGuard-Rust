//! DNS 绕过检测（纯逻辑，不解析报文内容、不记录域名/负载）。
//!
//! 语义与 C# `DnsBypassDetector` 对齐：
//!   - 仅当出站且远端端口为 53 或 853 时继续判断；
//!   - 远端地址命中当前系统 DNS 服务器列表则忽略；
//!   - 其余计入绕过计数，仅保留计数与最近一次 `远端:端口/协议` 摘要；
//!   - 系统 DNS 列表缓存 1 分钟，读取失败时为空（不做白名单，宁可多报）；
//!   - IPv4/IPv6 地址统一解析为 `IpAddr` 做规范化比较。

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};

use crate::now_unix_ms;
use crate::system_dns::system_dns_servers;

/// 系统 DNS 列表刷新间隔（与 C# `TimeSpan.FromMinutes(1)` 一致）。
pub const SYSTEM_DNS_REFRESH_MS: i64 = 60_000;

/// 触发绕过判断的远端端口：UDP/TCP 53 与 TCP 853（DoT）。
const BYPASS_PORTS: [u16; 2] = [53, 853];

/// 传输层协议（仅用于绕过摘要展示与流观察）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

impl TransportProtocol {
    /// 与 C# `NetworkFlowObservation.Protocol` 一致的展示文本（`TCP` / `UDP`）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    /// 大小写不敏感解析 `TCP` / `UDP`；其他文本返回 `None`。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "TCP" => Some(Self::Tcp),
            "UDP" => Some(Self::Udp),
            _ => None,
        }
    }
}

impl fmt::Display for TransportProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 一条网络流观察（只含元数据；不包含负载、不保留原始报文）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowObservation {
    pub timestamp_unix_ms: i64,
    pub pid: u32,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub protocol: TransportProtocol,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub outbound: bool,
}

impl FlowObservation {
    /// 构造出站流观察（无进程身份时 pid=0、进程名为空）。
    pub fn outbound(
        remote_ip: IpAddr,
        remote_port: u16,
        protocol: TransportProtocol,
        timestamp_unix_ms: i64,
    ) -> Self {
        Self {
            timestamp_unix_ms,
            pid: 0,
            process_name: None,
            process_path: None,
            protocol,
            remote_ip,
            remote_port,
            outbound: true,
        }
    }

    /// 构造入站流观察。
    pub fn inbound(
        remote_ip: IpAddr,
        remote_port: u16,
        protocol: TransportProtocol,
        timestamp_unix_ms: i64,
    ) -> Self {
        Self {
            outbound: false,
            ..Self::outbound(remote_ip, remote_port, protocol, timestamp_unix_ms)
        }
    }
}

/// DNS 绕过计数快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BypassSnapshot {
    pub count: u64,
    /// 最近一次绕过的 `远端地址:远端端口/协议` 摘要（与 C# 格式一致）。
    pub last_remote: Option<String>,
    pub last_unix_ms: Option<i64>,
}

struct BypassState {
    count: u64,
    last_remote: Option<String>,
    last_unix_ms: Option<i64>,
    servers: HashSet<IpAddr>,
    servers_loaded_ms: Option<i64>,
    /// 测试注入或手动指定后不再自动刷新系统 DNS 列表。
    servers_injected: bool,
}

/// 独立的 DNS 绕过检测器（线程安全，状态有界：计数 + 最近一条摘要 + 系统 DNS 集合）。
pub struct BypassDetector {
    state: Mutex<BypassState>,
}

impl Default for BypassDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl BypassDetector {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BypassState {
                count: 0,
                last_remote: None,
                last_unix_ms: None,
                servers: HashSet::new(),
                servers_loaded_ms: None,
                servers_injected: false,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BypassState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 观察一条流；命中 DNS 绕过时返回 `true` 并累加计数。
    pub fn observe(&self, flow: &FlowObservation) -> bool {
        self.observe_at(
            flow.remote_ip,
            flow.remote_port,
            flow.protocol,
            flow.outbound,
            flow.timestamp_unix_ms,
        )
    }

    /// 观察一条流的基础字段（用于抓包帧等无进程身份的流）。
    ///
    /// 判定条件严格对齐 C#：`outbound == true` 且 `remote_port in (53, 853)` 且
    /// 远端地址不是系统 DNS。入站、其他端口一律忽略。
    pub fn observe_at(
        &self,
        remote_ip: IpAddr,
        remote_port: u16,
        protocol: TransportProtocol,
        outbound: bool,
        now_ms: i64,
    ) -> bool {
        if !outbound || !BYPASS_PORTS.contains(&remote_port) {
            return false;
        }
        let mut state = self.lock();
        Self::refresh_if_needed(&mut state, now_ms);
        if state.servers.contains(&remote_ip) {
            return false;
        }
        state.count = state.count.saturating_add(1);
        state.last_remote = Some(format!(
            "{}:{}/{}",
            remote_ip,
            remote_port,
            protocol.as_str()
        ));
        state.last_unix_ms = Some(now_ms);
        true
    }

    fn refresh_if_needed(state: &mut BypassState, now_ms: i64) {
        if state.servers_injected {
            return;
        }
        let due = match state.servers_loaded_ms {
            None => true,
            Some(loaded) => now_ms.saturating_sub(loaded) > SYSTEM_DNS_REFRESH_MS,
        };
        if !due {
            return;
        }
        state.servers_loaded_ms = Some(now_ms);
        // 读取失败时返回空集合：不做白名单，宁可多报也不漏报明显绕过。
        state.servers = system_dns_servers().into_iter().collect();
    }

    /// 注入系统 DNS 服务器列表（测试/回退用）。文本按 `IpAddr` 解析并规范化
    /// （例如 `2001:0DB8::0001` 与 `2001:db8::1` 等价），无法解析的条目忽略。
    pub fn set_system_servers<I, S>(&self, servers: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let parsed: HashSet<IpAddr> = servers
            .into_iter()
            .filter_map(|raw| raw.as_ref().trim().parse::<IpAddr>().ok())
            .collect();
        self.set_system_servers_ip(parsed);
    }

    /// 注入系统 DNS 服务器列表（已解析地址）。
    pub fn set_system_servers_ip<I: IntoIterator<Item = IpAddr>>(&self, servers: I) {
        let mut state = self.lock();
        state.servers = servers.into_iter().collect();
        state.servers_injected = true;
        state.servers_loaded_ms = Some(now_unix_ms());
    }

    /// 手动指定“空白名单”（不做系统 DNS 排除）。
    pub fn clear_system_servers(&self) {
        let mut state = self.lock();
        state.servers.clear();
        state.servers_injected = true;
        state.servers_loaded_ms = Some(now_unix_ms());
    }

    /// 恢复自动枚举系统 DNS（下次查询/观察时立即刷新）。
    pub fn use_auto_system_servers(&self) {
        let mut state = self.lock();
        state.servers_injected = false;
        state.servers_loaded_ms = None;
        state.servers.clear();
    }

    /// 地址是否属于当前系统 DNS 列表（使用系统时钟判断 1 分钟缓存）。
    pub fn is_system_dns(&self, address: IpAddr) -> bool {
        self.is_system_dns_at(address, now_unix_ms())
    }

    /// 同 [`Self::is_system_dns`]，但使用注入时间（便于确定性单测）。
    pub fn is_system_dns_at(&self, address: IpAddr, now_ms: i64) -> bool {
        let mut state = self.lock();
        Self::refresh_if_needed(&mut state, now_ms);
        state.servers.contains(&address)
    }

    /// 返回当前生效的系统 DNS 服务器（排序后的规范化地址）。
    pub fn system_servers(&self) -> Vec<IpAddr> {
        let mut state = self.lock();
        Self::refresh_if_needed(&mut state, now_unix_ms());
        let mut servers: Vec<IpAddr> = state.servers.iter().copied().collect();
        servers.sort();
        servers
    }

    pub fn snapshot(&self) -> BypassSnapshot {
        let state = self.lock();
        BypassSnapshot {
            count: state.count,
            last_remote: state.last_remote.clone(),
            last_unix_ms: state.last_unix_ms,
        }
    }

    /// 清零计数与最近摘要（保留当前系统 DNS 列表/注入配置）。
    pub fn reset_counters(&self) {
        let mut state = self.lock();
        state.count = 0;
        state.last_remote = None;
        state.last_unix_ms = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    const T0: i64 = 1_700_000_000_000;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn counts_outbound_port_53_and_853_not_in_system_list() {
        let detector = BypassDetector::new();
        detector.set_system_servers(["10.0.0.53"]);

        // 命中系统 DNS：忽略
        assert!(!detector.observe_at(v4(10, 0, 0, 53), 53, TransportProtocol::Udp, true, T0));
        // 非出站：忽略
        assert!(!detector.observe_at(v4(203, 0, 113, 9), 53, TransportProtocol::Udp, false, T0));
        // 非 53/853 端口：忽略
        assert!(!detector.observe_at(v4(203, 0, 113, 9), 80, TransportProtocol::Tcp, true, T0));
        // 443/DoH 不误报
        assert!(!detector.observe_at(v4(203, 0, 113, 9), 443, TransportProtocol::Tcp, true, T0));

        assert!(detector.observe_at(v4(203, 0, 113, 9), 53, TransportProtocol::Udp, true, T0 + 1));
        let snap = detector.snapshot();
        assert_eq!(snap.count, 1);
        assert_eq!(snap.last_remote.as_deref(), Some("203.0.113.9:53/UDP"));
        assert_eq!(snap.last_unix_ms, Some(T0 + 1));

        assert!(detector.observe_at(
            v4(203, 0, 113, 9),
            853,
            TransportProtocol::Tcp,
            true,
            T0 + 2
        ));
        let snap = detector.snapshot();
        assert_eq!(snap.count, 2);
        assert_eq!(snap.last_remote.as_deref(), Some("203.0.113.9:853/TCP"));
        assert_eq!(snap.last_unix_ms, Some(T0 + 2));
    }

    #[test]
    fn observe_flow_uses_only_metadata_and_keeps_no_process_identity() {
        let detector = BypassDetector::new();
        detector.clear_system_servers();
        let flow = FlowObservation {
            timestamp_unix_ms: T0,
            pid: 4242,
            process_name: Some("agent.exe".to_string()),
            process_path: Some(r"C:\Tools\agent.exe".to_string()),
            protocol: TransportProtocol::Udp,
            remote_ip: v4(198, 51, 100, 7),
            remote_port: 53,
            outbound: true,
        };
        assert!(detector.observe(&flow));
        let snap = detector.snapshot();
        assert_eq!(snap.count, 1);
        assert_eq!(snap.last_remote.as_deref(), Some("198.51.100.7:53/UDP"));
        assert_eq!(snap.last_unix_ms, Some(T0));
    }

    #[test]
    fn ipv6_system_server_comparison_is_canonical() {
        let detector = BypassDetector::new();
        detector.set_system_servers(["2001:0DB8:0000:0000:0000:0000:0000:0053"]);
        let canonical: IpAddr = "2001:db8::53".parse().unwrap();
        assert!(detector.is_system_dns_at(canonical, T0));
        assert!(!detector.observe_at(canonical, 53, TransportProtocol::Udp, true, T0));

        let other: IpAddr = "2001:db8::54".parse().unwrap();
        assert!(!detector.is_system_dns_at(other, T0));
        assert!(detector.observe_at(other, 853, TransportProtocol::Tcp, true, T0));
        let snap = detector.snapshot();
        assert_eq!(snap.count, 1);
        assert_eq!(snap.last_remote.as_deref(), Some("2001:db8::54:853/TCP"));
    }

    #[test]
    fn injected_servers_are_not_auto_refreshed() {
        let detector = BypassDetector::new();
        detector.set_system_servers(["10.0.0.53"]);
        // 即使超过 1 分钟缓存期，注入列表保持不变（不会被真实系统 DNS 覆盖）。
        let later = T0 + 10 * 60_000;
        assert!(!detector.observe_at(v4(10, 0, 0, 53), 53, TransportProtocol::Udp, true, later));
        assert!(detector.observe_at(v4(8, 8, 8, 8), 53, TransportProtocol::Udp, true, later));
        assert_eq!(detector.snapshot().count, 1);
    }

    #[test]
    fn clear_servers_means_no_whitelist_and_invalid_entries_are_ignored() {
        let detector = BypassDetector::new();
        detector.set_system_servers(["not-an-ip", "", " 10.0.0.53 "]);
        assert_eq!(detector.system_servers(), vec![v4(10, 0, 0, 53)]);
        detector.clear_system_servers();
        assert!(detector.system_servers().is_empty());
        assert!(detector.observe_at(v4(10, 0, 0, 53), 53, TransportProtocol::Udp, true, T0));
    }

    #[test]
    fn reset_counters_keeps_system_servers() {
        let detector = BypassDetector::new();
        detector.set_system_servers(["10.0.0.53"]);
        assert!(detector.observe_at(v4(203, 0, 113, 1), 53, TransportProtocol::Udp, true, T0));
        detector.reset_counters();
        assert_eq!(detector.snapshot(), BypassSnapshot::default());
        assert!(!detector.observe_at(v4(10, 0, 0, 53), 53, TransportProtocol::Udp, true, T0));
    }

    #[test]
    fn auto_servers_are_recognized_when_available() {
        let detector = BypassDetector::new();
        let servers = detector.system_servers();
        for server in servers {
            assert!(detector.is_system_dns(server));
        }
        // 自动模式重新启用后不应崩溃
        detector.use_auto_system_servers();
        let _ = detector.is_system_dns(IpAddr::V6(Ipv6Addr::LOCALHOST));
    }

    #[test]
    fn detector_is_usable_from_multiple_threads() {
        let detector = Arc::new(BypassDetector::new());
        detector.clear_system_servers();
        let mut handles = Vec::new();
        for i in 0..4u8 {
            let d = detector.clone();
            handles.push(std::thread::spawn(move || {
                for n in 0..100u8 {
                    d.observe_at(
                        v4(203, 0, 113, i.wrapping_add(n)),
                        53,
                        TransportProtocol::Udp,
                        true,
                        T0 + i64::from(n),
                    );
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(detector.snapshot().count, 400);
    }
}
