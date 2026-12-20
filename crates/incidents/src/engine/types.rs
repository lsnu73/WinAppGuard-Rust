use super::*;

/// 最小进程身份：PID 会复用，必须同时带启动时间。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_unix_ms: i64,
}

impl ProcessIdentity {
    pub(super) fn is_known(&self) -> bool {
        self.pid > 0 && self.start_unix_ms != 0
    }

    pub(super) fn normalized(self) -> Self {
        if self.is_known() {
            self
        } else {
            Self {
                pid: self.pid,
                start_unix_ms: 0,
            }
        }
    }
}

/// 统一遥测事件信封（进程 / 流量 / DNS / 告警 / 阻断 / 裁决）。
#[derive(Debug, Clone)]
pub enum TelemetryEvent {
    ProcessStart {
        observed_unix_ms: i64,
        source_time_unix_ms: Option<i64>,
        source: String,
        identity: ProcessIdentity,
        parent: Option<ProcessIdentity>,
        parent_pid: u32,
        image_path: String,
        command_line: Option<String>,
        lolbin_rule: Option<String>,
        is_seeded: bool,
    },
    ProcessStop {
        observed_unix_ms: i64,
        source: String,
        identity: ProcessIdentity,
        stop_unix_ms: i64,
    },
    Flow {
        observed_unix_ms: i64,
        source_time_unix_ms: Option<i64>,
        source: String,
        identity: ProcessIdentity,
        process_name: String,
        process_path: Option<String>,
        remote: String,
        remote_port: u32,
        protocol: String,
        outbound: bool,
    },
    Dns {
        observed_unix_ms: i64,
        source_time_unix_ms: Option<i64>,
        source: String,
        identity: ProcessIdentity,
        process_name: String,
        process_path: Option<String>,
        domain: String,
        resolved_ip: Option<String>,
    },
    Alert {
        observed_unix_ms: i64,
        source_time_unix_ms: Option<i64>,
        source: String,
        identity: ProcessIdentity,
        process_name: String,
        process_path: Option<String>,
        signature_id: String,
        category: Option<String>,
        severity: String,
        score: i32,
        remote: Option<String>,
        remote_port: Option<u32>,
        domain: Option<String>,
    },
    Block {
        observed_unix_ms: i64,
        source_time_unix_ms: Option<i64>,
        source: String,
        identity: Option<ProcessIdentity>,
        target_path: Option<String>,
        target_remote: Option<String>,
        remote_port: Option<u32>,
        reason: String,
        removed: bool,
    },
    Verdict {
        observed_unix_ms: i64,
        source: String,
        incident_id: i64,
        verdict: String,
        reason: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentEngineOptions {
    #[serde(default = "default_true")]
    pub script_delivery_enabled: bool,
    #[serde(default = "default_true")]
    pub lolbin_c2_enabled: bool,
    #[serde(default = "default_true")]
    pub block_evasion_enabled: bool,
}

impl Default for IncidentEngineOptions {
    fn default() -> Self {
        Self {
            script_delivery_enabled: true,
            lolbin_c2_enabled: true,
            block_evasion_enabled: true,
        }
    }
}

impl From<&IncidentSettingsDto> for IncidentEngineOptions {
    fn from(dto: &IncidentSettingsDto) -> Self {
        Self {
            script_delivery_enabled: dto.script_delivery_enabled,
            lolbin_c2_enabled: dto.lolbin_c2_enabled,
            block_evasion_enabled: dto.block_evasion_enabled,
        }
    }
}

impl From<&IncidentEngineOptions> for IncidentSettingsDto {
    fn from(options: &IncidentEngineOptions) -> Self {
        Self {
            enabled: true,
            script_delivery_enabled: options.script_delivery_enabled,
            lolbin_c2_enabled: options.lolbin_c2_enabled,
            block_evasion_enabled: options.block_evasion_enabled,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentStats {
    pub active_incidents: usize,
    pub processes: usize,
    pub pending: usize,
    pub candidates: u64,
    pub unattributed: u64,
    pub pending_dropped: u64,
    pub story_fires: u64,
    pub truncated_incidents: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IncStatus {
    Active,
    Resolved,
    Dismissed,
}

impl IncStatus {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Resolved => "resolved",
            Self::Dismissed => "dismissed",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct Counters {
    pub(super) next_incident_id: i64,
    pub(super) next_node_id: i64,
}

#[derive(Debug, Clone)]
pub(super) struct FlowInput {
    pub(super) observed_unix_ms: i64,
    pub(super) source_time_unix_ms: Option<i64>,
    pub(super) source: String,
    pub(super) identity: ProcessIdentity,
    pub(super) process_path: Option<String>,
    pub(super) remote: String,
    pub(super) remote_port: u32,
    pub(super) protocol: String,
    pub(super) outbound: bool,
}

#[derive(Debug, Clone)]
pub(super) struct AlertInput {
    pub(super) observed_unix_ms: i64,
    pub(super) source_time_unix_ms: Option<i64>,
    pub(super) source: String,
    pub(super) identity: ProcessIdentity,
    pub(super) process_path: Option<String>,
    pub(super) signature_id: String,
    pub(super) category: Option<String>,
    pub(super) score: i32,
    pub(super) remote: Option<String>,
    pub(super) remote_port: Option<u32>,
    pub(super) domain: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct FlowEvidence {
    pub(super) timeline_ms: i64,
    pub(super) source_time_unix_ms: Option<i64>,
    pub(super) source: String,
    pub(super) identity: ProcessIdentity,
    pub(super) remote: String,
    pub(super) remote_port: u32,
    pub(super) protocol: String,
    pub(super) outbound: bool,
}

#[derive(Debug, Clone)]
pub(super) struct DnsEvidence {
    pub(super) timeline_ms: i64,
    pub(super) source_time_unix_ms: Option<i64>,
    pub(super) source: String,
    pub(super) identity: ProcessIdentity,
    pub(super) domain: String,
}

#[derive(Debug, Clone)]
pub(super) struct AlertEvidence {
    pub(super) timeline_ms: i64,
    pub(super) source_time_unix_ms: Option<i64>,
    pub(super) source: String,
    pub(super) raw_identity_known: bool,
    pub(super) signature_id: String,
    pub(super) category: Option<String>,
    pub(super) score: i32,
    pub(super) remote: Option<String>,
    pub(super) remote_port: Option<u32>,
    pub(super) domain: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct ProcessContext {
    pub(super) identity: ProcessIdentity,
    pub(super) parent: Option<ProcessIdentity>,
    pub(super) image_path: String,
    pub(super) lolbin_rule: Option<String>,
    pub(super) is_seeded: bool,
    pub(super) blocked: bool,
    pub(super) blocked_parent: bool,
    pub(super) alert_count: usize,
    pub(super) last_alert_score: i32,
    pub(super) first_seen_ms: i64,
    pub(super) last_seen_ms: i64,
    pub(super) recent_flows: Vec<FlowEvidence>,
    pub(super) recent_dns: Vec<DnsEvidence>,
    pub(super) recent_alerts: Vec<AlertEvidence>,
}

impl ProcessContext {
    pub(super) fn is_candidate(&self) -> bool {
        self.lolbin_rule
            .as_deref()
            .is_some_and(|rule| !rule.trim().is_empty())
            || self.blocked
            || self.blocked_parent
            || self.alert_count > 0
    }
}

#[derive(Debug, Clone)]
pub(super) enum PendingPayload {
    Flow(FlowInput),
    Alert(AlertInput),
}

#[derive(Debug, Clone)]
pub(super) struct Pending {
    pub(super) pid: u32,
    pub(super) due_ms: i64,
    pub(super) payload: PendingPayload,
}

#[derive(Debug, Clone)]
pub(super) struct EngineIncident {
    pub(super) id: i64,
    pub(super) story: String,
    pub(super) title: String,
    pub(super) status: IncStatus,
    pub(super) confidence: i32,
    pub(super) root: ProcessIdentity,
    pub(super) first_ms: i64,
    pub(super) last_ms: i64,
    pub(super) truncated: bool,
    pub(super) dismiss_reason: Option<String>,
    pub(super) nodes: Vec<IncidentNodeDto>,
    pub(super) edges: Vec<IncidentEdgeDto>,
}

impl EngineIncident {
    pub(super) fn touch(&mut self, time_ms: i64) {
        if time_ms < self.first_ms {
            self.first_ms = time_ms;
        }
        if time_ms > self.last_ms {
            self.last_ms = time_ms;
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct ConnectionSpec {
    pub(super) timeline_ms: i64,
    pub(super) source_time_unix_ms: Option<i64>,
    pub(super) source: String,
    pub(super) identity: ProcessIdentity,
    pub(super) remote: String,
    pub(super) remote_port: u32,
    pub(super) protocol: Option<String>,
    pub(super) confidence: i32,
    pub(super) uncertain: bool,
}

impl ConnectionSpec {
    pub(super) fn from_flow(flow: &FlowEvidence) -> Self {
        Self {
            timeline_ms: flow.timeline_ms,
            source_time_unix_ms: flow.source_time_unix_ms,
            source: flow.source.clone(),
            identity: flow.identity,
            remote: flow.remote.clone(),
            remote_port: flow.remote_port,
            protocol: Some(flow.protocol.clone()),
            confidence: 50,
            uncertain: !flow.identity.is_known(),
        }
    }

    pub(super) fn from_alert_remote(remote: &str, port: u32, timeline_ms: i64) -> Self {
        Self {
            timeline_ms,
            source_time_unix_ms: None,
            source: "alert".to_string(),
            identity: ProcessIdentity {
                pid: 0,
                start_unix_ms: 0,
            },
            remote: remote.to_string(),
            remote_port: port,
            protocol: None,
            confidence: 45,
            uncertain: true,
        }
    }
}
