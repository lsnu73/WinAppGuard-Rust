use crate::engine::{apply_verdict_to_parts, normalize_verdict};
use contracts::IncidentDto;
use std::fmt::Write as _;

/// 导出事件链为 JSON（包含完整 nodes/edges）。
pub fn export_incident_json(incident: &IncidentDto) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(incident)
}

/// 导出事件链为可读 Markdown 证据报告。
pub fn export_incident_markdown(incident: &IncidentDto) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {}", display(&incident.title));
    let _ = writeln!(out);
    let _ = writeln!(out, "- ID: {}", incident.id);
    let _ = writeln!(out, "- Story: {}", display(&incident.story));
    let _ = writeln!(out, "- Status: {}", display(&incident.status));
    let _ = writeln!(out, "- Confidence: {}", incident.confidence);
    let _ = writeln!(out, "- Root PID: {}", incident.root_pid);
    let _ = writeln!(
        out,
        "- Root Start (Unix ms): {}",
        incident.root_start_unix_ms
    );
    let _ = writeln!(out, "- First (Unix ms): {}", incident.first_unix_ms);
    let _ = writeln!(out, "- Last (Unix ms): {}", incident.last_unix_ms);
    let _ = writeln!(out, "- Truncated: {}", incident.truncated);
    if let Some(reason) = incident.dismiss_reason.as_deref() {
        let _ = writeln!(out, "- Dismiss Reason: {reason}");
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "## Nodes ({})", incident.nodes.len());
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| ID | Kind | Observed (ms) | Source | PID | Process Start (ms) | Exe | Remote | Port | Protocol | Domain | Signature | LOLBin Rule | Confidence | Uncertain | Verdict |"
    );
    let _ = writeln!(
        out,
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    );
    for node in &incident.nodes {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            node.id,
            display(&node.kind),
            node.observed_unix_ms,
            display(&node.source),
            node.pid,
            node.process_start_unix_ms,
            opt(&node.exe_path),
            opt(&node.remote),
            node.remote_port,
            opt(&node.protocol),
            opt(&node.domain),
            opt(&node.signature_id),
            opt(&node.lolbin_rule),
            node.confidence,
            node.uncertain,
            display(&node.verdict),
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "## Edges ({})", incident.edges.len());
    let _ = writeln!(out);
    for edge in &incident.edges {
        let _ = writeln!(
            out,
            "- {} -> {} `{}` (weight {}, uncertain {}, time {}): {}",
            edge.from_node_id,
            edge.to_node_id,
            display(&edge.relation),
            edge.weight,
            edge.uncertain,
            edge.edge_time_unix_ms,
            display(&edge.evidence_text),
        );
    }
    let _ = writeln!(out);
    out
}

/// 对事件链应用用户裁决，追加 `verdict` 节点与 `verdict` 边，并更新状态。
///
/// 允许的裁决：`allowed` / `blocked` / `false_positive` / `resolved`。
/// `false_positive` → `dismissed`，其余 → `resolved`。
pub fn verdict_incident(
    incident: &mut IncidentDto,
    verdict: &str,
    reason: Option<&str>,
    now_ms: i64,
) -> Result<(), String> {
    let Some(normalized) = normalize_verdict(verdict) else {
        return Err(format!("不支持的裁决: {verdict}"));
    };
    incident.status = if normalized == "false_positive" {
        "dismissed".to_string()
    } else {
        "resolved".to_string()
    };
    incident.dismiss_reason = reason.map(str::to_string);
    incident.last_unix_ms = now_ms;
    let root_pid = incident.root_pid;
    let root_start = incident.root_start_unix_ms;
    apply_verdict_to_parts(
        &mut incident.nodes,
        &mut incident.edges,
        &mut incident.truncated,
        root_pid,
        root_start,
        normalized,
        reason,
        "user",
        now_ms,
    );
    Ok(())
}

fn display(value: &str) -> &str {
    if value.trim().is_empty() {
        "-"
    } else {
        value
    }
}

fn opt(value: &Option<String>) -> &str {
    value.as_deref().map(display).unwrap_or("-")
}
