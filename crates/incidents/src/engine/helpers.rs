use super::*;

pub(super) fn base_node(
    counters: &mut Counters,
    kind: &str,
    observed_ms: i64,
    source_time_ms: Option<i64>,
    source: &str,
) -> IncidentNodeDto {
    counters.next_node_id = counters.next_node_id.saturating_add(1);
    IncidentNodeDto {
        id: counters.next_node_id,
        kind: kind.to_string(),
        observed_unix_ms: observed_ms,
        source_time_unix_ms: source_time_ms,
        source: source.to_string(),
        verdict: "none".to_string(),
        ..Default::default()
    }
}

pub(super) fn add_node(incident: &mut EngineIncident, node: IncidentNodeDto) -> Option<i64> {
    if incident.nodes.len() >= MAX_NODES_PER_INCIDENT {
        incident.truncated = true;
        return None;
    }
    let id = node.id;
    incident.nodes.push(node);
    Some(id)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn add_edge(
    incident: &mut EngineIncident,
    from_node_id: i64,
    to_node_id: i64,
    relation: &str,
    evidence_text: &str,
    weight: i32,
    uncertain: bool,
    edge_time_unix_ms: i64,
) {
    if incident.edges.len() >= MAX_EDGES_PER_INCIDENT {
        incident.truncated = true;
        return;
    }
    incident.edges.push(IncidentEdgeDto {
        from_node_id,
        to_node_id,
        relation: relation.to_string(),
        evidence_text: evidence_text.to_string(),
        weight,
        uncertain,
        edge_time_unix_ms,
    });
}

pub(super) fn get_or_add_process_node(
    incident: &mut EngineIncident,
    context: &ProcessContext,
    counters: &mut Counters,
) -> Option<i64> {
    if let Some(existing) = incident.nodes.iter().find(|node| {
        node.kind == "process"
            && node.pid == context.identity.pid
            && node.process_start_unix_ms == context.identity.start_unix_ms
    }) {
        return Some(existing.id);
    }
    let mut node = base_node(counters, "process", context.first_seen_ms, None, "process");
    node.exe_path = Some(context.image_path.clone());
    node.pid = context.identity.pid;
    node.process_start_unix_ms = context.identity.start_unix_ms;
    node.parent_pid = context.parent.map(|parent| parent.pid).unwrap_or(0);
    node.parent_start_unix_ms = context.parent.map(|parent| parent.start_unix_ms);
    node.attribution_exact = context.identity.is_known() && !context.is_seeded;
    node.lolbin_rule = context.lolbin_rule.clone();
    node.confidence = if context.lolbin_rule.is_some() {
        70
    } else {
        40
    };
    node.uncertain = !context.identity.is_known();
    add_node(incident, node)
}

pub(super) fn add_connection_spec(
    incident: &mut EngineIncident,
    spec: &ConnectionSpec,
    counters: &mut Counters,
) -> Option<i64> {
    let mut node = base_node(
        counters,
        "connection",
        spec.timeline_ms,
        spec.source_time_unix_ms,
        &spec.source,
    );
    node.pid = spec.identity.pid;
    node.process_start_unix_ms = spec.identity.start_unix_ms;
    node.remote = Some(spec.remote.clone());
    node.remote_port = spec.remote_port;
    node.protocol = spec.protocol.clone();
    node.confidence = spec.confidence;
    node.uncertain = spec.uncertain;
    add_node(incident, node)
}

pub(super) fn add_alert_node(
    incident: &mut EngineIncident,
    alert: &AlertEvidence,
    identity: &ProcessIdentity,
    counters: &mut Counters,
) -> Option<i64> {
    let mut node = base_node(
        counters,
        "alert",
        alert.timeline_ms,
        alert.source_time_unix_ms,
        &alert.source,
    );
    node.pid = identity.pid;
    node.process_start_unix_ms = identity.start_unix_ms;
    node.signature_id = Some(alert.signature_id.clone());
    node.category = alert.category.clone();
    node.remote = alert.remote.clone();
    node.remote_port = alert.remote_port.unwrap_or(0);
    node.domain = alert.domain.clone();
    node.confidence = alert.score;
    node.uncertain = !alert.raw_identity_known;
    add_node(incident, node)
}

pub(super) fn add_dns_evidence(
    incident: &mut EngineIncident,
    context: &ProcessContext,
    process_node: Option<i64>,
    counters: &mut Counters,
) {
    let Some(process_node) = process_node else {
        return;
    };
    let Some(dns) = context
        .recent_dns
        .iter()
        .filter(|dns| !dns.domain.trim().is_empty())
        .max_by_key(|dns| dns.timeline_ms)
    else {
        return;
    };
    let mut node = base_node(
        counters,
        "dns",
        dns.timeline_ms,
        dns.source_time_unix_ms,
        &dns.source,
    );
    node.pid = dns.identity.pid;
    node.process_start_unix_ms = dns.identity.start_unix_ms;
    node.domain = Some(dns.domain.clone());
    node.confidence = 40;
    node.uncertain = !dns.identity.is_known();
    if let Some(dns_node) = add_node(incident, node) {
        add_edge(
            incident,
            process_node,
            dns_node,
            "resolved",
            &format!("DNS 查询 {}", dns.domain),
            10,
            !dns.identity.is_known(),
            dns.timeline_ms,
        );
    }
}

pub(super) fn push_bounded<T>(list: &mut Vec<T>, item: T, max: usize) {
    list.push(item);
    if list.len() > max {
        let overflow = list.len() - max;
        list.drain(0..overflow);
    }
}

pub(super) fn pick_recent_flow(context: &ProcessContext) -> Option<FlowEvidence> {
    context
        .recent_flows
        .iter()
        .filter(|flow| flow.outbound)
        .max_by_key(|flow| flow.timeline_ms)
        .cloned()
}

pub(super) fn pick_recent_alert(context: &ProcessContext) -> Option<AlertEvidence> {
    context
        .recent_alerts
        .iter()
        .max_by_key(|alert| alert.timeline_ms)
        .cloned()
}
pub(super) fn status_for_verdict(verdict: &str) -> IncStatus {
    if verdict == "false_positive" {
        IncStatus::Dismissed
    } else {
        IncStatus::Resolved
    }
}

pub(super) fn verdict_node_value(verdict: &str) -> &str {
    match verdict {
        "allowed" => "allowed",
        "blocked" => "blocked",
        "false_positive" => "false_positive",
        _ => "none",
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_verdict_to_parts(
    nodes: &mut Vec<IncidentNodeDto>,
    edges: &mut Vec<IncidentEdgeDto>,
    truncated: &mut bool,
    root_pid: u32,
    root_start_unix_ms: i64,
    verdict: &str,
    reason: Option<&str>,
    source: &str,
    now_ms: i64,
) {
    if nodes.len() >= MAX_NODES_PER_INCIDENT {
        *truncated = true;
        return;
    }
    let next_id = nodes
        .iter()
        .map(|node| node.id)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
        .max(1);
    nodes.push(IncidentNodeDto {
        id: next_id,
        kind: "verdict".to_string(),
        observed_unix_ms: now_ms,
        source_time_unix_ms: None,
        source: source.to_string(),
        exe_path: None,
        pid: root_pid,
        process_start_unix_ms: root_start_unix_ms,
        parent_pid: 0,
        parent_start_unix_ms: None,
        attribution_exact: false,
        lolbin_rule: None,
        remote: None,
        remote_port: 0,
        protocol: None,
        domain: None,
        signature_id: None,
        category: None,
        confidence: 100,
        block_ref: None,
        verdict: verdict_node_value(verdict).to_string(),
        uncertain: false,
    });

    let root = nodes
        .iter()
        .find(|node| {
            node.kind == "process"
                && node.pid == root_pid
                && node.process_start_unix_ms == root_start_unix_ms
        })
        .or_else(|| {
            nodes
                .iter()
                .find(|node| node.kind == "process" && node.pid == root_pid)
        });
    let Some(root) = root else {
        return;
    };
    if edges.len() >= MAX_EDGES_PER_INCIDENT {
        *truncated = true;
        return;
    }
    let from_node_id = root.id;
    edges.push(IncidentEdgeDto {
        from_node_id,
        to_node_id: next_id,
        relation: "verdict".to_string(),
        evidence_text: reason.unwrap_or(verdict).to_string(),
        weight: 100,
        uncertain: false,
        edge_time_unix_ms: now_ms,
    });
}
