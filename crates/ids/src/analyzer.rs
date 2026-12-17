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

    fn evaluate_beaconing(
        &mut self,
        now_ms: i64,
        factor: i64,
        suppressions: &[IdsSuppressionDto],
        alerts: &mut Vec<IdsFinding>,
    ) {
        let minimum_connections = (6 * factor) as usize;
        let conservative = factor > 1;
        let max_jitter = if conservative { 0.20 } else { 0.35 };
        let max_average_bytes: u64 = if conservative { 128 * 1024 } else { 256 * 1024 };

        for flow in self.flows.values() {
            if flow.protocol != "TCP" || is_noisy_endpoint(&flow.remote_ip, flow.remote_port) {
                continue;
            }
            let mut times: Vec<i64> = flow
                .connections
                .iter()
                .copied()
                .filter(|time| now_ms.saturating_sub(*time) <= BEACON_WINDOW_MS)
                .collect();
            if times.len() < minimum_connections {
                continue;
            }
            times.sort_unstable();

            let identity = if flow.process_name.is_empty() {
                self.identity_for(flow.pid)
            } else {
                ProcessIdentity {
                    name: flow.process_name.clone(),
                    path: flow.process_path.clone(),
                }
            };
            if is_system_process(&identity.name, identity.path.as_deref()) {
                continue;
            }

            let mut intervals = Vec::with_capacity(times.len().saturating_sub(1));
            for pair in times.windows(2) {
                intervals.push((pair[1] - pair[0]) as f64 / 1000.0);
            }
            if intervals.iter().any(|value| *value < 4.0 || *value > 300.0) {
                continue;
            }
            let count = intervals.len() as f64;
            let mean = intervals.iter().sum::<f64>() / count;
            let variance = intervals
                .iter()
                .map(|value| (value - mean) * (value - mean))
                .sum::<f64>()
                / count;
            let cv = if mean > 0.0 {
                variance.sqrt() / mean
            } else {
                f64::MAX
            };
            let average_bytes =
                (flow.bytes_out.saturating_add(flow.bytes_in)) / (times.len().max(1) as u64);
            if mean < 4.0 || mean > 300.0 || cv > max_jitter || average_bytes > max_average_bytes {
                continue;
            }

            let target = format!("{}:{}", flow.remote_ip, flow.remote_port);
            let evidence = format!(
                "connections={}; mean={:.1}s; jitter={:.2}; avg={}B",
                times.len(),
                mean,
                cv,
                average_bytes
            );
            let finding = IdsFinding {
                rule_id: "beaconing".to_string(),
                rule_name: "Beaconing".to_string(),
                severity: "medium".to_string(),
                pid: flow.pid,
                process_name: identity.name,
                process_path: identity.path,
                target,
                evidence,
                remote_address: Some(flow.remote_ip.clone()),
                remote_port: flow.remote_port as u32,
                local_address: if flow.local_ip.is_empty() {
                    None
                } else {
                    Some(flow.local_ip.clone())
                },
                local_port: flow.local_port as u32,
                protocol: Some(flow.protocol.clone()),
                endpoint_kind: "ip-port".to_string(),
            };
            if should_alert(&mut self.last_alert, now_ms, suppressions, &finding) {
                alerts.push(finding);
            }
        }
    }

    fn evaluate_scanning(
        &mut self,
        now_ms: i64,
        factor: i64,
        suppressions: &[IdsSuppressionDto],
        alerts: &mut Vec<IdsFinding>,
    ) {
        let threshold = (15 * factor) as usize;
        let mut grouped: BTreeMap<u32, Vec<&EndpointHit>> = BTreeMap::new();
        for hit in &self.endpoints {
            if now_ms.saturating_sub(hit.time_ms) <= SCAN_WINDOW_MS {
                grouped.entry(hit.pid).or_default().push(hit);
            }
        }

        for (pid, hits) in grouped {
            let mut by_host: BTreeMap<String, std::collections::BTreeSet<u16>> = BTreeMap::new();
            let mut by_port: BTreeMap<u16, std::collections::BTreeSet<String>> = BTreeMap::new();
            for hit in hits {
                by_host
                    .entry(hit.remote_ip.clone())
                    .or_default()
                    .insert(hit.remote_port);
                if hit.remote_port != 80 && hit.remote_port != 443 {
                    by_port
                        .entry(hit.remote_port)
                        .or_default()
                        .insert(hit.remote_ip.clone());
                }
            }

            let vertical = by_host
                .iter()
                .find(|(_, ports)| ports.len() >= threshold)
                .map(|(host, ports)| (host.clone(), ports.len()));
            let horizontal = by_port
                .iter()
                .find(|(_, hosts)| hosts.len() >= threshold)
                .map(|(port, hosts)| (*port, hosts.len()));
            if vertical.is_none() && horizontal.is_none() {
                continue;
            }

            let count = vertical
                .as_ref()
                .map(|(_, ports)| *ports)
                .unwrap_or(0)
                .max(horizontal.as_ref().map(|(_, hosts)| *hosts).unwrap_or(0));
            let identity = self.identity_for(pid);
            let (target, evidence, remote_address, endpoint_kind) =
                if let Some((host, ports)) = vertical {
                    (
                        format!("host:{host}"),
                        format!("sameHost={host}; ports={ports}; window=60s"),
                        Some(host),
                        "ip",
                    )
                } else {
                    let (port, hosts) = horizontal.unwrap_or((0, 0));
                    (
                        format!("port:{port}"),
                        format!("samePort={port}; hosts={hosts}; window=60s"),
                        None,
                        "none",
                    )
                };
            let severity = if count >= threshold * 2 {
                "high"
            } else {
                "medium"
            };
            let finding = IdsFinding {
                rule_id: "scan".to_string(),
                rule_name: "Port scan".to_string(),
                severity: severity.to_string(),
                pid,
                process_name: identity.name,
                process_path: identity.path,
                target,
                evidence,
                remote_address,
                remote_port: 0,
                local_address: None,
                local_port: 0,
                protocol: None,
                endpoint_kind: endpoint_kind.to_string(),
            };
            if should_alert(&mut self.last_alert, now_ms, suppressions, &finding) {
                alerts.push(finding);
            }
        }
    }

    fn evaluate_lateral(
        &mut self,
        now_ms: i64,
        factor: i64,
        suppressions: &[IdsSuppressionDto],
        alerts: &mut Vec<IdsFinding>,
    ) {
        let threshold = (3 * factor) as usize;
        let mut grouped: BTreeMap<u32, std::collections::BTreeSet<String>> = BTreeMap::new();
        for hit in &self.endpoints {
            if now_ms.saturating_sub(hit.time_ms) > LATERAL_WINDOW_MS {
                continue;
            }
            if !matches!(hit.remote_port, 445 | 3389 | 5985 | 135 | 139) {
                continue;
            }
            if !is_private(&hit.remote_ip) {
                continue;
            }
            grouped
                .entry(hit.pid)
                .or_default()
                .insert(hit.remote_ip.clone());
        }

        for (pid, hosts) in grouped {
            if hosts.len() < threshold {
                continue;
            }
            let identity = self.identity_for(pid);
            if is_system_process(&identity.name, identity.path.as_deref()) {
                continue;
            }
            let target = "private-admin-ports".to_string();
            let evidence = format!(
                "privateHosts={}; ports=445,3389,5985,135,139; window=600s",
                hosts.len()
            );
            let finding = IdsFinding {
                rule_id: "lateral".to_string(),
                rule_name: "Lateral movement".to_string(),
                severity: "high".to_string(),
                pid,
                process_name: identity.name,
                process_path: identity.path,
                target,
                evidence,
                remote_address: None,
                remote_port: 0,
                local_address: None,
                local_port: 0,
                protocol: None,
                endpoint_kind: "none".to_string(),
            };
            if should_alert(&mut self.last_alert, now_ms, suppressions, &finding) {
                alerts.push(finding);
            }
        }
    }

    fn evaluate_dns(
        &mut self,
        now_ms: i64,
        factor: i64,
        suppressions: &[IdsSuppressionDto],
        alerts: &mut Vec<IdsFinding>,
    ) {
        let unique_threshold = (20 * factor) as usize;
        let long_threshold = (10 * factor) as usize;
        let mut grouped: BTreeMap<(u32, String), Vec<&DnsState>> = BTreeMap::new();
        for item in &self.dns {
            if now_ms.saturating_sub(item.time_ms) > DNS_WINDOW_MS {
                continue;
            }
            let parent = parent_domain(&item.query_name);
            if parent.is_empty() {
                continue;
            }
            grouped.entry((item.pid, parent)).or_default().push(item);
        }

        for ((pid, parent), items) in grouped {
            let observed_name = items
                .iter()
                .map(|item| item.process_name.as_str())
                .find(|name| !name.is_empty());
            let observed_path = items.iter().find_map(|item| item.process_path.as_deref());
            let identity = match observed_name {
                Some(name) => ProcessIdentity {
                    name: name.to_string(),
                    path: observed_path.map(str::to_string),
                },
                None => {
                    let mut identity = self.identity_for(pid);
                    if identity.path.is_none() {
                        identity.path = observed_path.map(str::to_string);
                    }
                    identity
                }
            };
            if is_system_process(&identity.name, identity.path.as_deref()) {
                continue;
            }

            let mut latest: BTreeMap<String, &DnsState> = BTreeMap::new();
            for item in items {
                let key = item.query_name.to_ascii_lowercase();
                match latest.get(&key) {
                    Some(existing) if existing.time_ms >= item.time_ms => {}
                    _ => {
                        latest.insert(key, item);
                    }
                }
            }

            let unique = latest.len();
            let long_names = latest
                .values()
                .filter(|item| item.query_name.chars().count() >= 40)
                .count();
            let nxdomain = latest
                .values()
                .filter(|item| !is_dns_success(&item.status))
                .count();
            let total = latest.len();
            let failure_ratio_hit = total >= unique_threshold && nxdomain * 100 / total >= 70;
            if unique < unique_threshold && long_names < long_threshold && !failure_ratio_hit {
                continue;
            }

            let evidence = format!(
                "parent={parent}; unique={unique}; long={long_names}; nxdomain={nxdomain}/{total}"
            );
            let finding = IdsFinding {
                rule_id: "dns".to_string(),
                rule_name: "DNS anomaly".to_string(),
                severity: "medium".to_string(),
                pid,
                process_name: identity.name,
                process_path: identity.path,
                target: parent,
                evidence,
                remote_address: None,
                remote_port: 0,
                local_address: None,
                local_port: 0,
                protocol: None,
                endpoint_kind: "domain".to_string(),
            };
            if should_alert(&mut self.last_alert, now_ms, suppressions, &finding) {
                alerts.push(finding);
            }
        }
    }

    fn evaluate_ioc(
        &mut self,
        now_ms: i64,
        suppressions: &[IdsSuppressionDto],
        store: &ThreatFoxIocStore,
        alerts: &mut Vec<IdsFinding>,
    ) {
        if store.is_empty() {
            return;
        }

        let mut candidates: Vec<IdsFinding> = Vec::new();

        for flow in self.flows.values() {
            if !flow.outbound_seen {
                continue;
            }
            let Some(matched) = store.match_ip(&flow.remote_ip) else {
                continue;
            };
            let identity = if flow.process_name.is_empty() {
                self.identity_for(flow.pid)
            } else {
                ProcessIdentity {
                    name: flow.process_name.clone(),
                    path: flow.process_path.clone(),
                }
            };
            candidates.push(
                IocCandidate {
                    pid: flow.pid,
                    process_name: identity.name,
                    process_path: identity.path,
                    matched,
                    source: format!(
                        "source=flow; remote={}:{}",
                        flow.remote_ip, flow.remote_port
                    ),
                    remote_address: None,
                    remote_port: flow.remote_port as u32,
                    local_address: if flow.local_ip.is_empty() {
                        None
                    } else {
                        Some(flow.local_ip.clone())
                    },
                    local_port: flow.local_port as u32,
                    protocol: if flow.protocol.is_empty() {
                        None
                    } else {
                        Some(flow.protocol.clone())
                    },
                    endpoint_kind: "ip",
                    remote_from_ioc: true,
                }
                .into_finding(),
            );
        }

        for obs in &self.dns {
            if let Some(resolved) = obs.resolved_ip.as_deref() {
                if let Some(matched) = store.match_ip(resolved) {
                    candidates.push(
                        IocCandidate {
                            pid: obs.pid,
                            process_name: obs.process_name.clone(),
                            process_path: obs.process_path.clone(),
                            matched,
                            source: format!(
                                "source=dns; query={}; resolved={resolved}",
                                obs.query_name
                            ),
                            remote_address: None,
                            remote_port: 0,
                            local_address: None,
                            local_port: 0,
                            protocol: None,
                            endpoint_kind: "ip",
                            remote_from_ioc: true,
                        }
                        .into_finding(),
                    );
                }
            }
            if let Some(matched) = store.match_domain(&obs.query_name) {
                candidates.push(
                    IocCandidate {
                        pid: obs.pid,
                        process_name: obs.process_name.clone(),
                        process_path: obs.process_path.clone(),
                        matched,
                        source: format!("source=dns; query={}", obs.query_name),
                        remote_address: None,
                        remote_port: 0,
                        local_address: None,
                        local_port: 0,
                        protocol: None,
                        endpoint_kind: "domain",
                        remote_from_ioc: false,
                    }
                    .into_finding(),
                );
            }
        }

        let existing_len = alerts.len();
        for finding in &alerts[..existing_len] {
            if let Some(remote) = finding.remote_address.as_deref() {
                if let Some(matched) = store.match_ip(remote) {
                    candidates.push(
                        IocCandidate {
                            pid: finding.pid,
                            process_name: finding.process_name.clone(),
                            process_path: finding.process_path.clone(),
                            matched,
                            source: format!(
                                "source=alert; rule={}; remote={remote}",
                                finding.rule_id
                            ),
                            remote_address: None,
                            remote_port: finding.remote_port,
                            local_address: finding.local_address.clone(),
                            local_port: finding.local_port,
                            protocol: finding.protocol.clone(),
                            endpoint_kind: "ip",
                            remote_from_ioc: true,
                        }
                        .into_finding(),
                    );
                }
            }
            if finding.endpoint_kind == "domain" {
                if let Some(matched) = store.match_domain(&finding.target) {
                    candidates.push(
                        IocCandidate {
                            pid: finding.pid,
                            process_name: finding.process_name.clone(),
                            process_path: finding.process_path.clone(),
                            matched,
                            source: format!(
                                "source=alert; rule={}; domain={}",
                                finding.rule_id, finding.target
                            ),
                            remote_address: None,
                            remote_port: finding.remote_port,
                            local_address: finding.local_address.clone(),
                            local_port: finding.local_port,
                            protocol: finding.protocol.clone(),
                            endpoint_kind: "domain",
                            remote_from_ioc: false,
                        }
                        .into_finding(),
                    );
                }
            }
        }

        candidates.sort_by(|a, b| {
            (a.pid, &a.target, &a.endpoint_kind, &a.evidence).cmp(&(
                b.pid,
                &b.target,
                &b.endpoint_kind,
                &b.evidence,
            ))
        });
        for finding in candidates {
            if should_alert(&mut self.last_alert, now_ms, suppressions, &finding) {
                alerts.push(finding);
            }
        }
    }
}

struct IocCandidate {
    pid: u32,
    process_name: String,
    process_path: Option<String>,
    matched: crate::ioc::IocMatch,
    source: String,
    remote_address: Option<String>,
    remote_port: u32,
    local_address: Option<String>,
    local_port: u32,
    protocol: Option<String>,
    endpoint_kind: &'static str,
    remote_from_ioc: bool,
}

impl IocCandidate {
    fn into_finding(self) -> IdsFinding {
        let severity = if self.matched.confidence >= 90 {
            "high"
        } else if self.matched.confidence >= 75 {
            "medium"
        } else {
            "low"
        };
        let evidence = format!(
            "{}; ioc={}; threat_type={}; confidence={}",
            self.source, self.matched.ioc, self.matched.threat_type, self.matched.confidence
        );
        IdsFinding {
            rule_id: "ioc".to_string(),
            rule_name: format!("ThreatFox IOC ({})", self.matched.threat_type),
            severity: severity.to_string(),
            pid: self.pid,
            process_name: self.process_name,
            process_path: self.process_path,
            target: self.matched.ioc.clone(),
            evidence,
            remote_address: if self.remote_from_ioc {
                Some(self.matched.ioc)
            } else {
                self.remote_address
            },
            remote_port: self.remote_port,
            local_address: self.local_address,
            local_port: self.local_port,
            protocol: self.protocol,
            endpoint_kind: self.endpoint_kind.to_string(),
        }
    }
}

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
