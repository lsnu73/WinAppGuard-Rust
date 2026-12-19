//! Flow IDS 规则引擎：beaconing / scan / lateral / DNS / ThreatFox IOC。

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

use contracts::{IdsSettingsDto, IdsSuppressionDto};

use crate::ioc::ThreatFoxIocStore;

const FLOW_RETENTION_MS: i64 = 30 * 60 * 1000;
const SCAN_WINDOW_MS: i64 = 60 * 1000;
const LATERAL_WINDOW_MS: i64 = 10 * 60 * 1000;
const DNS_WINDOW_MS: i64 = 10 * 60 * 1000;
const BEACON_WINDOW_MS: i64 = 10 * 60 * 1000;
const ALERT_COOLDOWN_MS: i64 = 30 * 60 * 1000;
const COOLDOWN_RETENTION_MS: i64 = 24 * 60 * 60 * 1000;
const MAX_FLOWS: usize = 20_000;
const MAX_DNS_OBSERVATIONS: usize = 20_000;
const MAX_ENDPOINTS: usize = 50_000;
const MAX_CONNECTIONS: usize = 64;

/// 一条网络流观察（只含元数据）。
#[derive(Debug, Clone)]
pub struct FlowObservation {
    pub pid: u32,
    pub process_name: String,
    pub process_path: Option<String>,
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_ip: String,
    pub local_port: u16,
    pub protocol: String,
    pub outbound: bool,
    pub bytes: u64,
    pub tcp_connect: bool,
    pub timestamp_ms: i64,
}

/// 一条 DNS 查询观察。
#[derive(Debug, Clone)]
pub struct DnsObservation {
    pub pid: u32,
    pub process_name: String,
    pub process_path: Option<String>,
    pub query_name: String,
    pub query_type: String,
    pub status: String,
    pub resolved_ip: Option<String>,
    pub timestamp_ms: i64,
}

/// 一条 IDS 告警（领域结果）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdsFinding {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: String,
    pub pid: u32,
    pub process_name: String,
    pub process_path: Option<String>,
    pub target: String,
    pub evidence: String,
    pub remote_address: Option<String>,
    pub remote_port: u32,
    pub local_address: Option<String>,
    pub local_port: u32,
    pub protocol: Option<String>,
    pub endpoint_kind: String,
}

#[derive(Debug, Clone, Default)]
struct ProcessIdentity {
    name: String,
    path: Option<String>,
}

#[derive(Debug, Clone)]
struct FlowState {
    pid: u32,
    process_name: String,
    process_path: Option<String>,
    protocol: String,
    remote_ip: String,
    remote_port: u16,
    local_ip: String,
    local_port: u16,
    last_seen_ms: i64,
    bytes_in: u64,
    bytes_out: u64,
    connections: VecDeque<i64>,
    outbound_seen: bool,
}

#[derive(Debug, Clone)]
struct EndpointHit {
    time_ms: i64,
    pid: u32,
    remote_ip: String,
    remote_port: u16,
}

#[derive(Debug, Clone)]
struct DnsState {
    time_ms: i64,
    pid: u32,
    query_name: String,
    status: String,
    resolved_ip: Option<String>,
    process_name: String,
    process_path: Option<String>,
}

/// 纯内存规则分析器。
pub struct IdsAnalyzer {
    settings: IdsSettingsDto,
    flows: HashMap<String, FlowState>,
    endpoints: Vec<EndpointHit>,
    dns: Vec<DnsState>,
    last_alert: HashMap<String, i64>,
    identities: HashMap<u32, ProcessIdentity>,
    events_seen: u64,
    events_lost: u64,
}

impl Default for IdsAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl IdsAnalyzer {
    pub fn new() -> Self {
        Self {
            settings: IdsSettingsDto::default(),
            flows: HashMap::new(),
            endpoints: Vec::new(),
            dns: Vec::new(),
            last_alert: HashMap::new(),
            identities: HashMap::new(),
            events_seen: 0,
            events_lost: 0,
        }
    }

    /// 更新规则开关/敏感度；关闭扫描类规则时清理对应窗口。
    pub fn configure(&mut self, settings: &IdsSettingsDto) {
        self.settings = settings.clone();
        if !settings.scan_rule && !settings.lateral_rule {
            self.endpoints.clear();
        }
        if !settings.dns_rule {
            self.dns.clear();
        }
    }

    pub fn observe_flow(&mut self, flow: &FlowObservation) {
        let pid = flow.pid;
        let remote_ip = flow.remote_ip.trim();
        let remote_port = flow.remote_port;
        let protocol = flow.protocol.trim().to_ascii_uppercase();

        if pid == 0 || remote_port == 0 || remote_ip.is_empty() {
            self.events_lost += 1;
            return;
        }

        self.events_seen += 1;
        self.remember_identity(pid, &flow.process_name, flow.process_path.as_deref());

        let key = format!("{pid}|{protocol}|{remote_ip}|{remote_port}");
        if !self.flows.contains_key(&key) && self.flows.len() >= MAX_FLOWS {
            self.evict_oldest_flows();
        }

        let timestamp = flow.timestamp_ms;
        let local_ip = flow.local_ip.trim().to_string();
        let local_port = flow.local_port;
        let outbound = flow.outbound;
        let tcp_connect = flow.tcp_connect;

        {
            let state = self.flows.entry(key).or_insert_with(|| FlowState {
                pid,
                process_name: String::new(),
                process_path: None,
                protocol: protocol.clone(),
                remote_ip: remote_ip.to_string(),
                remote_port,
                local_ip: String::new(),
                local_port: 0,
                last_seen_ms: timestamp,
                bytes_in: 0,
                bytes_out: 0,
                connections: VecDeque::new(),
                outbound_seen: false,
            });

            let name = flow.process_name.trim();
            if !name.is_empty() {
                state.process_name = name.to_string();
                state.process_path = flow
                    .process_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_string);
            } else if let Some(path) = flow
                .process_path
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
            {
                state.process_path = Some(path.to_string());
            }
            if !local_ip.is_empty() {
                state.local_ip = local_ip;
            }
            if local_port != 0 {
                state.local_port = local_port;
            }
            if timestamp > state.last_seen_ms {
                state.last_seen_ms = timestamp;
            }
            if flow.bytes > 0 {
                if outbound {
                    state.bytes_out = state.bytes_out.saturating_add(flow.bytes);
                } else {
                    state.bytes_in = state.bytes_in.saturating_add(flow.bytes);
                }
            }
            if outbound {
                state.outbound_seen = true;
            }
            if tcp_connect && outbound {
                state.connections.push_back(timestamp);
                while state.connections.len() > MAX_CONNECTIONS {
                    state.connections.pop_front();
                }
            }
        }

        if tcp_connect
            && outbound
            && protocol == "TCP"
            && !is_noisy_endpoint(remote_ip, remote_port)
        {
            self.endpoints.push(EndpointHit {
                time_ms: timestamp,
                pid,
                remote_ip: remote_ip.to_string(),
                remote_port,
            });
            if self.endpoints.len() > MAX_ENDPOINTS {
                let remove = 10_000.min(self.endpoints.len());
                self.endpoints.drain(0..remove);
                self.events_lost += remove as u64;
            }
        }
    }

    pub fn observe_dns(&mut self, dns: &DnsObservation) {
        let query_name = dns.query_name.trim();
        if dns.pid == 0 || query_name.is_empty() {
            return;
        }
        self.remember_identity(dns.pid, &dns.process_name, dns.process_path.as_deref());
        let resolved_ip = dns
            .resolved_ip
            .as_deref()
            .map(str::trim)
            .filter(|ip| !ip.is_empty())
            .map(str::to_string);
        self.dns.push(DnsState {
            time_ms: dns.timestamp_ms,
            pid: dns.pid,
            query_name: query_name.to_string(),
            status: dns.status.trim().to_string(),
            resolved_ip,
            process_name: dns.process_name.trim().to_string(),
            process_path: dns
                .process_path
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_string),
        });
        if self.dns.len() > MAX_DNS_OBSERVATIONS {
            let remove = self.dns.len() - MAX_DNS_OBSERVATIONS;
            self.dns.drain(0..remove);
            self.events_lost += remove as u64;
        }
    }

    /// 按当前设置评估一次，返回本次新产生的告警。
    pub fn evaluate(
        &mut self,
        now_ms: i64,
        suppressions: &[IdsSuppressionDto],
        ioc: Option<&ThreatFoxIocStore>,
    ) -> Vec<IdsFinding> {
        self.prune(now_ms);
        let factor: i64 = if self
            .settings
            .sensitivity
            .trim()
            .eq_ignore_ascii_case("conservative")
        {
            2
        } else {
            1
        };
        let mut alerts = Vec::with_capacity(4);

        if self.settings.beaconing_rule {
            self.evaluate_beaconing(now_ms, factor, suppressions, &mut alerts);
        }
        if self.settings.scan_rule {
            self.evaluate_scanning(now_ms, factor, suppressions, &mut alerts);
        }
        if self.settings.lateral_rule {
            self.evaluate_lateral(now_ms, factor, suppressions, &mut alerts);
        }
        if self.settings.dns_rule {
            self.evaluate_dns(now_ms, factor, suppressions, &mut alerts);
        }
        if self.settings.ioc_rule {
            if let Some(store) = ioc {
                self.evaluate_ioc(now_ms, suppressions, store, &mut alerts);
            }
        }

        alerts
    }

    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    pub fn events_seen(&self) -> u64 {
        self.events_seen
    }

    pub fn events_lost(&self) -> u64 {
        self.events_lost
    }

    /// 清空 flow/窗口/冷却与计数，保留配置。
    pub fn reset(&mut self) {
        self.flows.clear();
        self.endpoints.clear();
        self.dns.clear();
        self.last_alert.clear();
        self.identities.clear();
        self.events_seen = 0;
        self.events_lost = 0;
    }

    /// 清空告警冷却窗口（clear 时用），保留 flow 与配置。
    pub fn reset_alerts(&mut self) {
        self.last_alert.clear();
    }

    fn remember_identity(&mut self, pid: u32, name: &str, path: Option<&str>) {
        let name = name.trim();
        let path = path
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string);
        if name.is_empty() {
            if let Some(path) = path {
                let identity = self.identities.entry(pid).or_default();
                identity.path = Some(path);
            }
        } else {
            self.identities.insert(
                pid,
                ProcessIdentity {
                    name: name.to_string(),
                    path,
                },
            );
        }
    }

    fn identity_for(&self, pid: u32) -> ProcessIdentity {
        self.identities.get(&pid).cloned().unwrap_or_default()
    }

    fn evict_oldest_flows(&mut self) {
        let remove_count = (MAX_FLOWS / 10).max(1);
        let mut items: Vec<(i64, String)> = self
            .flows
            .iter()
            .map(|(key, flow)| (flow.last_seen_ms, key.clone()))
            .collect();
        items.sort_by_key(|(last_seen, _)| *last_seen);
        let mut removed = 0u64;
        for (_, key) in items.into_iter().take(remove_count) {
            if self.flows.remove(&key).is_some() {
                removed += 1;
            }
        }
        self.events_lost += removed;
    }

    fn prune(&mut self, now_ms: i64) {
        self.endpoints
            .retain(|hit| now_ms.saturating_sub(hit.time_ms) <= LATERAL_WINDOW_MS);
        self.dns
            .retain(|item| now_ms.saturating_sub(item.time_ms) <= DNS_WINDOW_MS);
        self.flows
            .retain(|_, flow| now_ms.saturating_sub(flow.last_seen_ms) <= FLOW_RETENTION_MS);
        self.last_alert
            .retain(|_, last| now_ms.saturating_sub(*last) <= COOLDOWN_RETENTION_MS);
    }
}

mod rules;

fn should_alert(
    last_alert: &mut HashMap<String, i64>,
    now_ms: i64,
    suppressions: &[IdsSuppressionDto],
    finding: &IdsFinding,
) -> bool {
    let key = format!(
        "{}|{}|{}",
        finding.rule_id,
        finding.pid,
        finding.target.to_ascii_lowercase()
    );
    if let Some(last) = last_alert.get(&key) {
        if now_ms.saturating_sub(*last) < ALERT_COOLDOWN_MS {
            return false;
        }
    }
    if is_suppressed(finding, suppressions, now_ms) {
        return false;
    }
    last_alert.insert(key, now_ms);
    true
}

fn is_suppressed(finding: &IdsFinding, suppressions: &[IdsSuppressionDto], now_ms: i64) -> bool {
    for suppression in suppressions {
        if let Some(until) = suppression.until_unix_ms {
            if until <= now_ms {
                continue;
            }
        }
        let rule_id = suppression.rule_id.trim();
        if rule_id != "*" && !rule_id.eq_ignore_ascii_case(&finding.rule_id) {
            continue;
        }
        if let Some(path) = suppression
            .process_path
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let matched = finding
                .process_path
                .as_deref()
                .is_some_and(|actual| actual.trim().eq_ignore_ascii_case(path));
            if !matched {
                continue;
            }
        }
        if let Some(name) = suppression
            .process_name
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if !finding.process_name.trim().eq_ignore_ascii_case(name) {
                continue;
            }
        }
        if let Some(target) = suppression
            .target
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if !target_matches(target, &finding.target) {
                continue;
            }
        }
        return true;
    }
    false
}

fn target_matches(suppressed: &str, actual: &str) -> bool {
    let s = suppressed.trim().trim_end_matches('.').to_ascii_lowercase();
    let a = actual.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || a == s {
        return true;
    }
    // 仅对域名形式（含字母）做后缀匹配，避免把 IP 片段误判为子域。
    if !s.bytes().any(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    a.len() > s.len() && a.ends_with(&s) && a.as_bytes()[a.len() - s.len() - 1] == b'.'
}

fn is_dns_success(status: &str) -> bool {
    let s = status.trim();
    s.is_empty()
        || s.eq_ignore_ascii_case("0")
        || s.eq_ignore_ascii_case("SUCCESS")
        || s.eq_ignore_ascii_case("OK")
        || s.eq_ignore_ascii_case("NOERROR")
}

fn is_two_level_suffix(last_two: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "com.hk", "com.tw", "com.sg",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.uk", "org.uk", "ac.uk", "gov.uk",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "com.kr", "co.kr", "or.kr", "net.kr",
        "org.kr", "com.br", "net.br", "org.br", "com.mx", "com.tr", "com.vn", "com.my", "com.ph",
        "com.ar", "com.co", "com.pe", "co.nz", "co.za", "co.in", "co.id", "com.ua",
    ];
    SUFFIXES
        .iter()
        .any(|suffix| last_two.eq_ignore_ascii_case(suffix))
}

fn parent_domain(name: &str) -> String {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() >= 3 {
        let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        if is_two_level_suffix(&last_two) {
            return format!("{}.{}", parts[parts.len() - 3], last_two).to_ascii_lowercase();
        }
    }
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]).to_ascii_lowercase()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

fn is_system_process(name: &str, path: Option<&str>) -> bool {
    if is_system_process_name(name) {
        return true;
    }
    if let Some(path) = path {
        let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
        if is_system_process_name(base) {
            return true;
        }
    }
    false
}

fn is_system_process_name(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "svchost",
        "svchost.exe",
        "winappguardsvc",
        "winappguardsvc.exe",
        "system",
        "system（内核）",
        "system (kernel)",
        "system idle process",
        "services",
        "services.exe",
        "lsass",
        "lsass.exe",
        "dns",
        "dns.exe",
        "smss",
        "smss.exe",
        "csrss",
        "csrss.exe",
        "wininit",
        "wininit.exe",
        "winlogon",
        "winlogon.exe",
        "spoolsv",
        "spoolsv.exe",
    ];
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    NAMES
        .iter()
        .any(|candidate| trimmed.eq_ignore_ascii_case(candidate))
}

fn is_private(address: &str) -> bool {
    let Ok(ip) = address.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let b = ip.octets();
    b[0] == 10 || (b[0] == 172 && (16..=31).contains(&b[1])) || (b[0] == 192 && b[1] == 168)
}

fn is_noisy_endpoint(address: &str, port: u16) -> bool {
    if matches!(port, 53 | 5353 | 5355 | 1900 | 3702 | 137 | 138) {
        return true;
    }
    match address.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let b = v4.octets();
            b[0] == 0
                || b[0] == 127
                || (b[0] == 169 && b[1] == 254)
                || b[0] >= 224
                || b == [255, 255, 255, 255]
        }
        Ok(IpAddr::V6(v6)) => {
            let segments = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segments[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}
