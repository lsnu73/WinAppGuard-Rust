use super::*;

impl IdsAnalyzer {
pub(super) fn evaluate_beaconing(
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

    pub(super) fn evaluate_scanning(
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

    pub(super) fn evaluate_lateral(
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

    pub(super) fn evaluate_dns(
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

    pub(super) fn evaluate_ioc(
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
