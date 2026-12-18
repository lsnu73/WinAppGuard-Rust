use contracts::{IncidentDto, IncidentEdgeDto, IncidentNodeDto, IncidentSettingsDto};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const MAX_ACTIVE_INCIDENTS: usize = 200;
const MAX_PROCESSES: usize = 4096;
const MAX_NODES_PER_INCIDENT: usize = 200;
const MAX_EDGES_PER_INCIDENT: usize = 500;
const MAX_RECENT_EVIDENCE: usize = 32;
const MAX_PENDING: usize = 1024;
const MAX_BLOCKED_PATHS: usize = 4096;
const DUPLICATE_WINDOW_MS: i64 = 10 * 60 * 1000;
const PROCESS_RETENTION_MS: i64 = 2 * 60 * 60 * 1000;
const PENDING_RETENTION_MS: i64 = 90 * 1000;
const SCRIPT_DELIVERY_WINDOW_MS: i64 = 10 * 60 * 1000;
const PRUNE_INTERVAL_MS: i64 = 30 * 1000;

const STORY_SCRIPT_DELIVERY: &str = "script_delivery";
const STORY_LOLBIN_C2: &str = "lolbin_c2";
const STORY_BLOCK_EVASION: &str = "block_evasion";

const DOCUMENT_PROCESSES: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "acrord32.exe",
    "acrobat.exe",
    "foxitreader.exe",
    "wps.exe",
    "et.exe",
    "wpp.exe",
];

fn default_true() -> bool {
    true
}

/// 最小进程身份：PID 会复用，必须同时带启动时间。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_unix_ms: i64,
}

impl ProcessIdentity {
    fn is_known(&self) -> bool {
        self.pid > 0 && self.start_unix_ms != 0
    }

    fn normalized(self) -> Self {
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
enum IncStatus {
    Active,
    Resolved,
    Dismissed,
}

impl IncStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Resolved => "resolved",
            Self::Dismissed => "dismissed",
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Counters {
    next_incident_id: i64,
    next_node_id: i64,
}

#[derive(Debug, Clone)]
struct FlowInput {
    observed_unix_ms: i64,
    source_time_unix_ms: Option<i64>,
    source: String,
    identity: ProcessIdentity,
    process_path: Option<String>,
    remote: String,
    remote_port: u32,
    protocol: String,
    outbound: bool,
}

#[derive(Debug, Clone)]
struct AlertInput {
    observed_unix_ms: i64,
    source_time_unix_ms: Option<i64>,
    source: String,
    identity: ProcessIdentity,
    process_path: Option<String>,
    signature_id: String,
    category: Option<String>,
    score: i32,
    remote: Option<String>,
    remote_port: Option<u32>,
    domain: Option<String>,
}

#[derive(Debug, Clone)]
struct FlowEvidence {
    timeline_ms: i64,
    source_time_unix_ms: Option<i64>,
    source: String,
    identity: ProcessIdentity,
    remote: String,
    remote_port: u32,
    protocol: String,
    outbound: bool,
}

#[derive(Debug, Clone)]
struct DnsEvidence {
    timeline_ms: i64,
    source_time_unix_ms: Option<i64>,
    source: String,
    identity: ProcessIdentity,
    domain: String,
}

#[derive(Debug, Clone)]
struct AlertEvidence {
    timeline_ms: i64,
    source_time_unix_ms: Option<i64>,
    source: String,
    raw_identity_known: bool,
    signature_id: String,
    category: Option<String>,
    score: i32,
    remote: Option<String>,
    remote_port: Option<u32>,
    domain: Option<String>,
}

#[derive(Debug, Clone)]
struct ProcessContext {
    identity: ProcessIdentity,
    parent: Option<ProcessIdentity>,
    image_path: String,
    lolbin_rule: Option<String>,
    is_seeded: bool,
    blocked: bool,
    blocked_parent: bool,
    alert_count: usize,
    last_alert_score: i32,
    first_seen_ms: i64,
    last_seen_ms: i64,
    recent_flows: Vec<FlowEvidence>,
    recent_dns: Vec<DnsEvidence>,
    recent_alerts: Vec<AlertEvidence>,
}

impl ProcessContext {
    fn is_candidate(&self) -> bool {
        self.lolbin_rule
            .as_deref()
            .is_some_and(|rule| !rule.trim().is_empty())
            || self.blocked
            || self.blocked_parent
            || self.alert_count > 0
    }
}

#[derive(Debug, Clone)]
enum PendingPayload {
    Flow(FlowInput),
    Alert(AlertInput),
}

#[derive(Debug, Clone)]
struct Pending {
    pid: u32,
    due_ms: i64,
    payload: PendingPayload,
}

#[derive(Debug, Clone)]
struct EngineIncident {
    id: i64,
    story: String,
    title: String,
    status: IncStatus,
    confidence: i32,
    root: ProcessIdentity,
    first_ms: i64,
    last_ms: i64,
    truncated: bool,
    dismiss_reason: Option<String>,
    nodes: Vec<IncidentNodeDto>,
    edges: Vec<IncidentEdgeDto>,
}

impl EngineIncident {
    fn touch(&mut self, time_ms: i64) {
        if time_ms < self.first_ms {
            self.first_ms = time_ms;
        }
        if time_ms > self.last_ms {
            self.last_ms = time_ms;
        }
    }
}

#[derive(Debug, Clone)]
struct ConnectionSpec {
    timeline_ms: i64,
    source_time_unix_ms: Option<i64>,
    source: String,
    identity: ProcessIdentity,
    remote: String,
    remote_port: u32,
    protocol: Option<String>,
    confidence: i32,
    uncertain: bool,
}

impl ConnectionSpec {
    fn from_flow(flow: &FlowEvidence) -> Self {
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

    fn from_alert_remote(remote: &str, port: u32, timeline_ms: i64) -> Self {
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

/// 事件链关联引擎：单消费者、内存有界、纯逻辑可回放。
pub struct IncidentEngine {
    options: IncidentEngineOptions,
    processes: HashMap<ProcessIdentity, ProcessContext>,
    blocked_paths: HashSet<String>,
    active: Vec<EngineIncident>,
    pending: Vec<Pending>,
    last_fired: HashMap<(ProcessIdentity, &'static str), i64>,
    counters: Counters,
    candidates: u64,
    unattributed: u64,
    pending_dropped: u64,
    story_fires: u64,
    truncated_incidents: u64,
    next_prune_ms: i64,
}

impl IncidentEngine {
    pub fn new(options: IncidentEngineOptions) -> Self {
        Self {
            options,
            processes: HashMap::new(),
            blocked_paths: HashSet::new(),
            active: Vec::new(),
            pending: Vec::new(),
            last_fired: HashMap::new(),
            counters: Counters::default(),
            candidates: 0,
            unattributed: 0,
            pending_dropped: 0,
            story_fires: 0,
            truncated_incidents: 0,
            next_prune_ms: i64::MIN,
        }
    }

    pub fn set_options(&mut self, options: IncidentEngineOptions) {
        self.options = options;
    }

    pub fn options(&self) -> &IncidentEngineOptions {
        &self.options
    }

    /// 清空测试运行产生的事件链内存状态，保留 Story 开关配置。
    pub fn clear_runtime_state(&mut self) {
        self.processes.clear();
        self.blocked_paths.clear();
        self.active.clear();
        self.pending.clear();
        self.last_fired.clear();
        self.counters = Counters::default();
        self.candidates = 0;
        self.unattributed = 0;
        self.pending_dropped = 0;
        self.story_fires = 0;
        self.truncated_incidents = 0;
    }

    /// 处理一个遥测事件，返回新建或更新的 Incidents（含完整 nodes/edges）。
    pub fn handle_event(&mut self, event: TelemetryEvent, now_ms: i64) -> Vec<IncidentDto> {
        let mut out = Vec::new();
        if now_ms >= self.next_prune_ms {
            self.next_prune_ms = now_ms.saturating_add(PRUNE_INTERVAL_MS);
            self.prune(now_ms);
        }

        match event {
            TelemetryEvent::ProcessStart {
                observed_unix_ms,
                source_time_unix_ms,
                identity,
                parent,
                image_path,
                lolbin_rule,
                is_seeded,
                ..
            } => {
                self.on_process_start(
                    observed_unix_ms,
                    source_time_unix_ms,
                    identity,
                    parent,
                    &image_path,
                    lolbin_rule,
                    is_seeded,
                    now_ms,
                    &mut out,
                );
            }
            TelemetryEvent::ProcessStop {
                identity,
                stop_unix_ms,
                ..
            } => {
                self.on_process_stop(identity, stop_unix_ms);
            }
            TelemetryEvent::Flow {
                observed_unix_ms,
                source_time_unix_ms,
                source,
                identity,
                process_path,
                remote,
                remote_port,
                protocol,
                outbound,
                ..
            } => {
                let input = FlowInput {
                    observed_unix_ms,
                    source_time_unix_ms,
                    source,
                    identity,
                    process_path,
                    remote,
                    remote_port,
                    protocol,
                    outbound,
                };
                self.on_flow(input, now_ms, &mut out);
            }
            TelemetryEvent::Dns {
                observed_unix_ms,
                source_time_unix_ms,
                source,
                identity,
                process_path,
                domain,
                ..
            } => {
                let timeline_ms = source_time_unix_ms.unwrap_or(observed_unix_ms);
                let identity = identity.normalized();
                self.get_or_create_context(identity, timeline_ms);
                self.update_context_path(identity, process_path.as_deref());
                let evidence = DnsEvidence {
                    timeline_ms,
                    source_time_unix_ms,
                    source,
                    identity,
                    domain,
                };
                let candidate = {
                    let ctx = self
                        .processes
                        .get_mut(&identity)
                        .expect("context created above");
                    ctx.last_seen_ms = ctx.last_seen_ms.max(timeline_ms);
                    push_bounded(&mut ctx.recent_dns, evidence.clone(), MAX_RECENT_EVIDENCE);
                    ctx.is_candidate()
                };
                if candidate {
                    let child = self
                        .processes
                        .get(&identity)
                        .cloned()
                        .expect("context exists");
                    self.try_fire_script_delivery(&child, None, None, now_ms, &mut out);
                }
            }
            TelemetryEvent::Alert {
                observed_unix_ms,
                source_time_unix_ms,
                source,
                identity,
                process_path,
                signature_id,
                category,
                score,
                remote,
                remote_port,
                domain,
                ..
            } => {
                let input = AlertInput {
                    observed_unix_ms,
                    source_time_unix_ms,
                    source,
                    identity,
                    process_path,
                    signature_id,
                    category,
                    score,
                    remote,
                    remote_port,
                    domain,
                };
                self.on_alert(input, now_ms, &mut out);
            }
            TelemetryEvent::Block {
                observed_unix_ms,
                source_time_unix_ms,
                identity,
                target_path,
                removed,
                ..
            } => {
                self.on_block(
                    observed_unix_ms,
                    source_time_unix_ms,
                    identity,
                    target_path,
                    removed,
                );
            }
            TelemetryEvent::Verdict {
                source,
                incident_id,
                verdict,
                reason,
                ..
            } => {
                self.on_verdict(
                    incident_id,
                    &verdict,
                    reason.as_deref(),
                    &source,
                    now_ms,
                    &mut out,
                );
            }
        }
        out
    }

    /// 清理过期 pending / 进程上下文，返回状态变化（当前无状态变化返回空）。
    pub fn tick(&mut self, now_ms: i64) -> Vec<IncidentDto> {
        self.prune(now_ms);
        self.next_prune_ms = now_ms.saturating_add(PRUNE_INTERVAL_MS);
        Vec::new()
    }

    pub fn stats(&self) -> IncidentStats {
        IncidentStats {
            active_incidents: self.active.len(),
            processes: self.processes.len(),
            pending: self.pending.len(),
            candidates: self.candidates,
            unattributed: self.unattributed,
            pending_dropped: self.pending_dropped,
            story_fires: self.story_fires,
            truncated_incidents: self.truncated_incidents,
        }
    }

    pub fn reset(&mut self) {
        self.processes.clear();
        self.blocked_paths.clear();
        self.active.clear();
        self.pending.clear();
        self.last_fired.clear();
        self.counters = Counters::default();
        self.candidates = 0;
        self.unattributed = 0;
        self.pending_dropped = 0;
        self.story_fires = 0;
        self.truncated_incidents = 0;
        self.next_prune_ms = i64::MIN;
    }

    #[allow(clippy::too_many_arguments)]
    fn on_process_start(
        &mut self,
        observed_unix_ms: i64,
        source_time_unix_ms: Option<i64>,
        identity: ProcessIdentity,
        parent: Option<ProcessIdentity>,
        image_path: &str,
        lolbin_rule: Option<String>,
        is_seeded: bool,
        now_ms: i64,
        out: &mut Vec<IncidentDto>,
    ) {
        let identity = identity.normalized();
        let timeline_ms = source_time_unix_ms.unwrap_or(observed_unix_ms);
        let parent = parent.filter(|value| value.is_known());
        let lolbin_rule = lolbin_rule
            .filter(|rule| !rule.trim().is_empty())
            .or_else(|| fallback_lolbin_rule(image_path));
        let blocked_path = !image_path.trim().is_empty()
            && self
                .blocked_paths
                .contains(&image_path.trim().to_ascii_lowercase());
        let parent_blocked = parent
            .and_then(|parent_id| self.processes.get(&parent_id))
            .is_some_and(|ctx| ctx.blocked);
        let context = self.get_or_create_context(identity, timeline_ms);
        context.image_path = image_path.to_string();
        context.parent = parent;
        context.lolbin_rule = lolbin_rule;
        context.is_seeded = is_seeded;
        context.last_seen_ms = context.last_seen_ms.max(timeline_ms);
        if blocked_path {
            context.blocked = true;
        }
        if parent_blocked {
            context.blocked_parent = true;
        }
        if context.is_candidate() {
            self.candidates = self.candidates.saturating_add(1);
        }
        self.drain_pending(identity, now_ms, out);
    }

    fn on_process_stop(&mut self, identity: ProcessIdentity, stop_unix_ms: i64) {
        let identity = identity.normalized();
        if let Some(context) = self.processes.get_mut(&identity) {
            context.last_seen_ms = context.last_seen_ms.max(stop_unix_ms);
        }
    }

    fn on_flow(&mut self, mut input: FlowInput, now_ms: i64, out: &mut Vec<IncidentDto>) {
        let identity = input.identity.normalized();
        let timeline_ms = input.source_time_unix_ms.unwrap_or(input.observed_unix_ms);
        self.get_or_create_context(identity, timeline_ms);
        self.update_context_path(identity, input.process_path.as_deref());

        let image_empty = self
            .processes
            .get(&identity)
            .is_none_or(|ctx| ctx.image_path.is_empty());
        if image_empty && !identity.is_known() {
            input.identity = identity;
            self.add_pending(PendingPayload::Flow(input), identity.pid, now_ms);
            return;
        }

        let evidence = FlowEvidence {
            timeline_ms,
            source_time_unix_ms: input.source_time_unix_ms,
            source: input.source,
            identity,
            remote: input.remote,
            remote_port: input.remote_port,
            protocol: input.protocol,
            outbound: input.outbound,
        };
        let candidate = {
            let context = self
                .processes
                .get_mut(&identity)
                .expect("context created above");
            context.last_seen_ms = context.last_seen_ms.max(timeline_ms);
            push_bounded(
                &mut context.recent_flows,
                evidence.clone(),
                MAX_RECENT_EVIDENCE,
            );
            context.is_candidate()
        };
        if !candidate {
            return;
        }
        let child = self
            .processes
            .get(&identity)
            .cloned()
            .expect("context exists");
        self.try_fire_script_delivery(&child, Some(&evidence), None, now_ms, out);
        self.try_fire_lolbin_c2(&child, Some(&evidence), None, now_ms, out);
        self.try_fire_block_evasion(&child, &evidence, now_ms, out);
    }

    fn on_alert(&mut self, input: AlertInput, now_ms: i64, out: &mut Vec<IncidentDto>) {
        let raw_identity_known = input.identity.is_known();
        let identity = if raw_identity_known {
            input.identity.normalized()
        } else if let Some(found) = self.find_by_pid(input.identity.pid) {
            found
        } else {
            input.identity.normalized()
        };
        if !identity.is_known() {
            self.add_pending(PendingPayload::Alert(input), identity.pid, now_ms);
            return;
        }

        let timeline_ms = input.source_time_unix_ms.unwrap_or(input.observed_unix_ms);
        self.get_or_create_context(identity, timeline_ms);
        self.update_context_path(identity, input.process_path.as_deref());

        let evidence = AlertEvidence {
            timeline_ms,
            source_time_unix_ms: input.source_time_unix_ms,
            source: input.source,
            raw_identity_known,
            signature_id: input.signature_id,
            category: input.category,
            score: input.score,
            remote: input.remote,
            remote_port: input.remote_port,
            domain: input.domain,
        };
        let candidate = {
            let context = self
                .processes
                .get_mut(&identity)
                .expect("context created above");
            context.last_seen_ms = context.last_seen_ms.max(timeline_ms);
            context.alert_count = context.alert_count.saturating_add(1);
            context.last_alert_score = context.last_alert_score.max(evidence.score);
            push_bounded(
                &mut context.recent_alerts,
                evidence.clone(),
                MAX_RECENT_EVIDENCE,
            );
            context.is_candidate()
        };
        if candidate {
            self.candidates = self.candidates.saturating_add(1);
        }
        let child = self
            .processes
            .get(&identity)
            .cloned()
            .expect("context exists");
        self.try_fire_script_delivery(&child, None, Some(&evidence), now_ms, out);
        self.try_fire_lolbin_c2(&child, None, Some(&evidence), now_ms, out);
    }

    fn on_block(
        &mut self,
        observed_unix_ms: i64,
        source_time_unix_ms: Option<i64>,
        identity: Option<ProcessIdentity>,
        target_path: Option<String>,
        removed: bool,
    ) {
        let path = target_path
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let identity = identity.filter(|value| value.pid > 0);
        let timeline_ms = source_time_unix_ms.unwrap_or(observed_unix_ms);

        if removed {
            if let Some(path) = path {
                self.blocked_paths.remove(&path.to_ascii_lowercase());
                for context in self.processes.values_mut() {
                    if context.image_path.eq_ignore_ascii_case(path) {
                        context.blocked = false;
                    }
                }
            }
            if let Some(identity) = identity {
                let identity = identity.normalized();
                if let Some(context) = self.processes.get_mut(&identity) {
                    context.blocked = false;
                }
            }
            return;
        }

        let mut matched: Vec<ProcessIdentity> = Vec::new();
        if let Some(path) = path {
            if self.blocked_paths.len() > MAX_BLOCKED_PATHS {
                self.blocked_paths.clear();
            }
            self.blocked_paths.insert(path.to_ascii_lowercase());
            for context in self.processes.values_mut() {
                if context.image_path.eq_ignore_ascii_case(path) {
                    context.blocked = true;
                    matched.push(context.identity);
                }
            }
        }
        if let Some(identity) = identity {
            let identity = identity.normalized();
            self.get_or_create_context(identity, timeline_ms);
            if let Some(context) = self.processes.get_mut(&identity) {
                context.blocked = true;
                if context.image_path.is_empty() {
                    if let Some(path) = path {
                        context.image_path = path.to_string();
                    }
                }
            }
            matched.push(identity);
        }
        for parent in matched {
            if !parent.is_known() {
                continue;
            }
            for context in self.processes.values_mut() {
                if context.parent == Some(parent) {
                    context.blocked_parent = true;
                }
            }
        }
    }

    fn on_verdict(
        &mut self,
        incident_id: i64,
        verdict: &str,
        reason: Option<&str>,
        source: &str,
        now_ms: i64,
        out: &mut Vec<IncidentDto>,
    ) {
        let Some(verdict) = normalize_verdict(verdict) else {
            return;
        };
        let Some(idx) = self
            .active
            .iter()
            .position(|incident| incident.id == incident_id)
        else {
            return;
        };
        let source = if source.trim().is_empty() {
            "user"
        } else {
            source
        };
        let incident = &mut self.active[idx];
        incident.status = status_for_verdict(verdict);
        incident.dismiss_reason = reason.map(str::to_string);
        incident.last_ms = now_ms;
        let root_pid = incident.root.pid;
        let root_start = incident.root.start_unix_ms;
        let reason_text = incident.dismiss_reason.clone();
        apply_verdict_to_parts(
            &mut incident.nodes,
            &mut incident.edges,
            &mut incident.truncated,
            root_pid,
            root_start,
            verdict,
            reason_text.as_deref(),
            source,
            now_ms,
        );
        let dto = self.to_dto(&self.active[idx]);
        out.push(dto);
    }

    #[allow(clippy::too_many_arguments)]
    fn try_fire_script_delivery(
        &mut self,
        child: &ProcessContext,
        flow: Option<&FlowEvidence>,
        alert: Option<&AlertEvidence>,
        now_ms: i64,
        out: &mut Vec<IncidentDto>,
    ) {
        if !self.options.script_delivery_enabled
            || !child
                .lolbin_rule
                .as_deref()
                .is_some_and(|rule| !rule.trim().is_empty())
        {
            return;
        }
        let Some(parent_id) = child.parent else {
            return;
        };
        let Some(parent) = self.processes.get(&parent_id).cloned() else {
            return;
        };
        if !is_document_process(&parent.image_path) {
            return;
        }
        if child.first_seen_ms.saturating_sub(parent.first_seen_ms) > SCRIPT_DELIVERY_WINDOW_MS {
            return;
        }

        let evidence_alert = alert.cloned().or_else(|| pick_recent_alert(child));
        let evidence_flow = flow.cloned().or_else(|| pick_recent_flow(child));
        let connection = if let Some(flow) = evidence_flow.as_ref() {
            Some(ConnectionSpec::from_flow(flow))
        } else {
            evidence_alert
                .as_ref()
                .filter(|alert| {
                    alert
                        .remote
                        .as_deref()
                        .is_some_and(|remote| !remote.is_empty())
                })
                .map(|alert| {
                    ConnectionSpec::from_alert_remote(
                        alert.remote.as_deref().unwrap_or(""),
                        alert.remote_port.unwrap_or(0),
                        alert.timeline_ms,
                    )
                })
        };
        let Some(connection) = connection else {
            return;
        };

        let mut confidence = 55;
        if parent_id.is_known() {
            confidence += 15;
        }
        confidence += 10;
        if evidence_alert.is_some() {
            confidence += 10;
        }
        if parent.blocked {
            confidence += 5;
        }
        let confidence = confidence.clamp(0, 95);
        if confidence < 75 {
            return;
        }

        let child_clone = child.clone();
        let parent_clone = parent.clone();
        let alert_clone = evidence_alert.clone();
        self.fire(
            STORY_SCRIPT_DELIVERY,
            child.identity,
            "疑似脚本/宏投递并建立外联",
            confidence,
            now_ms,
            out,
            move |incident, counters| {
                let parent_node = get_or_add_process_node(incident, &parent_clone, counters);
                let child_node = get_or_add_process_node(incident, &child_clone, counters);
                let flow_node = add_connection_spec(incident, &connection, counters);
                if let (Some(from), Some(to)) = (parent_node, child_node) {
                    add_edge(
                        incident,
                        from,
                        to,
                        "spawned",
                        &format!(
                            "父进程 {} 启动 {}",
                            parent_clone.image_path, child_clone.image_path
                        ),
                        confidence,
                        parent_clone.identity.start_unix_ms == 0,
                        child_clone.first_seen_ms,
                    );
                }
                if let (Some(from), Some(to)) = (child_node, flow_node) {
                    add_edge(
                        incident,
                        from,
                        to,
                        "connected",
                        &format!(
                            "子进程首次外联 {}:{}",
                            connection.remote, connection.remote_port
                        ),
                        20,
                        !child_clone.identity.is_known(),
                        connection.timeline_ms,
                    );
                }
                add_dns_evidence(incident, &child_clone, child_node, counters);
                if let (Some(alert), Some(child_node_id)) = (alert_clone.as_ref(), child_node) {
                    let alert_node =
                        add_alert_node(incident, alert, &child_clone.identity, counters);
                    if let Some(to) = alert_node {
                        add_edge(
                            incident,
                            child_node_id,
                            to,
                            "alerted",
                            &format!("命中告警 {}", alert.signature_id),
                            10,
                            !alert.raw_identity_known,
                            alert.timeline_ms,
                        );
                    }
                }
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn try_fire_lolbin_c2(
        &mut self,
        child: &ProcessContext,
        flow: Option<&FlowEvidence>,
        alert: Option<&AlertEvidence>,
        now_ms: i64,
        out: &mut Vec<IncidentDto>,
    ) {
        if !self.options.lolbin_c2_enabled {
            return;
        }
        let Some(rule) = child
            .lolbin_rule
            .clone()
            .filter(|rule| !rule.trim().is_empty())
        else {
            return;
        };
        let evidence_alert = alert.cloned().or_else(|| pick_recent_alert(child));
        let evidence_flow = flow.cloned().or_else(|| pick_recent_flow(child));

        if evidence_alert.is_none() && child.alert_count == 0 {
            return;
        }
        let alert_remote = evidence_alert
            .as_ref()
            .and_then(|alert| alert.remote.as_deref())
            .filter(|remote| !remote.is_empty());
        if evidence_flow.is_none() && alert_remote.is_none() {
            return;
        }

        let mut confidence = 50;
        confidence += if evidence_alert.is_some() { 20 } else { 15 };
        confidence += if evidence_flow.is_some() { 10 } else { 5 };
        if child.alert_count > 0 {
            confidence += 5;
        }
        let confidence = confidence.clamp(0, 95);
        if confidence < 65 {
            return;
        }

        let connection = if let Some(flow) = evidence_flow.as_ref() {
            ConnectionSpec::from_flow(flow)
        } else {
            let alert = evidence_alert.as_ref().expect("alert remote checked above");
            ConnectionSpec::from_alert_remote(
                alert.remote.as_deref().unwrap_or(""),
                alert.remote_port.unwrap_or(0),
                alert.timeline_ms,
            )
        };

        let child_clone = child.clone();
        let alert_clone = evidence_alert.clone();
        self.fire(
            STORY_LOLBIN_C2,
            child.identity,
            "疑似 LOLBin 外联/C2",
            confidence,
            now_ms,
            out,
            move |incident, counters| {
                let process_node = get_or_add_process_node(incident, &child_clone, counters);
                let connection_node = add_connection_spec(incident, &connection, counters);
                if let (Some(from), Some(to)) = (process_node, connection_node) {
                    add_edge(
                        incident,
                        from,
                        to,
                        "connected",
                        &format!("LOLBin {rule} 建立外联"),
                        confidence,
                        !child_clone.identity.is_known(),
                        connection.timeline_ms,
                    );
                }
                add_dns_evidence(incident, &child_clone, process_node, counters);
                if let (Some(alert), Some(process_node_id)) = (alert_clone.as_ref(), process_node) {
                    let alert_node =
                        add_alert_node(incident, alert, &child_clone.identity, counters);
                    if let Some(to) = alert_node {
                        add_edge(
                            incident,
                            process_node_id,
                            to,
                            "alerted",
                            &format!("命中告警 {}", alert.signature_id),
                            10,
                            !alert.raw_identity_known,
                            alert.timeline_ms,
                        );
                    }
                }
            },
        );
    }

    fn try_fire_block_evasion(
        &mut self,
        child: &ProcessContext,
        flow: &FlowEvidence,
        now_ms: i64,
        out: &mut Vec<IncidentDto>,
    ) {
        if !self.options.block_evasion_enabled || !child.blocked_parent {
            return;
        }
        if child.identity == flow.identity && !flow.outbound {
            return;
        }
        let Some(parent_id) = child.parent else {
            return;
        };
        let Some(parent) = self.processes.get(&parent_id).cloned() else {
            return;
        };
        if !parent.blocked {
            return;
        }

        let mut confidence = 65;
        if child.blocked {
            confidence -= 20;
        } else {
            confidence += 5;
        }
        if flow.outbound {
            confidence += 5;
        }
        let confidence = confidence.clamp(0, 95);
        if confidence < 65 {
            return;
        }

        let child_clone = child.clone();
        let flow_clone = flow.clone();
        let connection = ConnectionSpec::from_flow(flow);
        self.fire(
            STORY_BLOCK_EVASION,
            child.identity,
            "已阻断程序通过子进程继续外联",
            confidence,
            now_ms,
            out,
            move |incident, counters| {
                let parent_node = get_or_add_process_node(incident, &parent, counters);
                let child_node = get_or_add_process_node(incident, &child_clone, counters);
                let flow_node = add_connection_spec(incident, &connection, counters);
                if let (Some(from), Some(to)) = (parent_node, child_node) {
                    add_edge(
                        incident,
                        from,
                        to,
                        "spawned",
                        &format!(
                            "已阻断程序 {} 启动子进程 {}",
                            parent.image_path, child_clone.image_path
                        ),
                        25,
                        false,
                        child_clone.first_seen_ms,
                    );
                }
                if let (Some(from), Some(to)) = (child_node, flow_node) {
                    add_edge(
                        incident,
                        from,
                        to,
                        "connected",
                        &format!(
                            "子进程未被阻断，观察到外联 {}:{}",
                            flow_clone.remote, flow_clone.remote_port
                        ),
                        20,
                        true,
                        flow_clone.timeline_ms,
                    );
                }
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn fire<F>(
        &mut self,
        story: &'static str,
        root: ProcessIdentity,
        title: &str,
        confidence: i32,
        now_ms: i64,
        out: &mut Vec<IncidentDto>,
        fill: F,
    ) where
        F: FnOnce(&mut EngineIncident, &mut Counters),
    {
        let key = (root, story);
        if let Some(&last) = self.last_fired.get(&key) {
            if now_ms.saturating_sub(last) < DUPLICATE_WINDOW_MS {
                if let Some(idx) = self.find_active_index(root, story) {
                    fill(&mut self.active[idx], &mut self.counters);
                    let incident = &mut self.active[idx];
                    if confidence > incident.confidence {
                        incident.confidence = confidence;
                    }
                    incident.touch(now_ms);
                    let dto = self.to_dto(&self.active[idx]);
                    out.push(dto);
                    return;
                }
            }
        }

        let id = self.counters.next_incident_id.saturating_add(1);
        self.counters.next_incident_id = id;
        let mut incident = EngineIncident {
            id,
            story: story.to_string(),
            title: title.to_string(),
            status: IncStatus::Active,
            confidence,
            root,
            first_ms: now_ms,
            last_ms: now_ms,
            truncated: false,
            dismiss_reason: None,
            nodes: Vec::new(),
            edges: Vec::new(),
        };
        fill(&mut incident, &mut self.counters);
        if incident.nodes.is_empty() {
            return;
        }
        let truncated = incident.truncated;
        self.active.push(incident);
        self.last_fired.insert(key, now_ms);
        self.story_fires = self.story_fires.saturating_add(1);
        if truncated {
            self.truncated_incidents = self.truncated_incidents.saturating_add(1);
        }
        if let Some(incident) = self.active.last() {
            let dto = self.to_dto(incident);
            out.push(dto);
        }
        self.trim_active();
    }

    fn to_dto(&self, incident: &EngineIncident) -> IncidentDto {
        IncidentDto {
            id: incident.id,
            story: incident.story.clone(),
            title: incident.title.clone(),
            status: incident.status.as_str().to_string(),
            confidence: incident.confidence,
            root_pid: incident.root.pid,
            root_start_unix_ms: incident.root.start_unix_ms,
            first_unix_ms: incident.first_ms,
            last_unix_ms: incident.last_ms,
            truncated: incident.truncated,
            dismiss_reason: incident.dismiss_reason.clone(),
            nodes: incident.nodes.clone(),
            edges: incident.edges.clone(),
        }
    }

    fn find_active_index(&self, root: ProcessIdentity, story: &'static str) -> Option<usize> {
        self.active.iter().position(|incident| {
            incident.status == IncStatus::Active && incident.root == root && incident.story == story
        })
    }

    fn get_or_create_context(
        &mut self,
        identity: ProcessIdentity,
        timeline_ms: i64,
    ) -> &mut ProcessContext {
        let inserted = if let std::collections::hash_map::Entry::Vacant(entry) =
            self.processes.entry(identity)
        {
            entry.insert(ProcessContext {
                identity,
                parent: None,
                image_path: String::new(),
                lolbin_rule: None,
                is_seeded: false,
                blocked: false,
                blocked_parent: false,
                alert_count: 0,
                last_alert_score: 0,
                first_seen_ms: timeline_ms,
                last_seen_ms: timeline_ms,
                recent_flows: Vec::new(),
                recent_dns: Vec::new(),
                recent_alerts: Vec::new(),
            });
            true
        } else {
            false
        };
        if inserted {
            self.trim_processes();
        }
        self.processes
            .get_mut(&identity)
            .expect("context inserted above")
    }

    fn update_context_path(&mut self, identity: ProcessIdentity, path: Option<&str>) {
        let Some(path) = path.map(str::trim).filter(|value| !value.is_empty()) else {
            return;
        };
        let blocked = self.blocked_paths.contains(&path.to_ascii_lowercase());
        if let Some(context) = self.processes.get_mut(&identity) {
            if context.image_path.is_empty() {
                context.image_path = path.to_string();
            }
            if blocked {
                context.blocked = true;
            }
        }
    }

    fn find_by_pid(&self, pid: u32) -> Option<ProcessIdentity> {
        let mut best: Option<(ProcessIdentity, i64)> = None;
        for context in self.processes.values() {
            if context.identity.pid == pid && context.identity.is_known() {
                let replace = best.is_none_or(|(_, seen)| context.last_seen_ms >= seen);
                if replace {
                    best = Some((context.identity, context.last_seen_ms));
                }
            }
        }
        best.map(|(identity, _)| identity)
    }

    fn add_pending(&mut self, payload: PendingPayload, pid: u32, now_ms: i64) {
        if pid == 0 {
            self.unattributed = self.unattributed.saturating_add(1);
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            self.pending.remove(0);
            self.pending_dropped = self.pending_dropped.saturating_add(1);
        }
        self.pending.push(Pending {
            pid,
            due_ms: now_ms.saturating_add(PENDING_RETENTION_MS),
            payload,
        });
    }

    fn drain_pending(
        &mut self,
        identity: ProcessIdentity,
        now_ms: i64,
        out: &mut Vec<IncidentDto>,
    ) {
        if self.pending.is_empty() || identity.pid == 0 {
            return;
        }
        let mut index = self.pending.len();
        while index > 0 {
            index -= 1;
            if self.pending[index].pid != identity.pid {
                continue;
            }
            let pending = self.pending.remove(index);
            match pending.payload {
                PendingPayload::Flow(mut input) => {
                    input.identity = identity;
                    self.on_flow(input, now_ms, out);
                }
                PendingPayload::Alert(mut input) => {
                    input.identity = identity;
                    self.on_alert(input, now_ms, out);
                }
            }
        }
    }

    fn prune(&mut self, now_ms: i64) {
        let before = self.pending.len();
        self.pending.retain(|pending| pending.due_ms > now_ms);
        let dropped = before.saturating_sub(self.pending.len());
        self.pending_dropped = self.pending_dropped.saturating_add(dropped as u64);

        let process_cutoff = now_ms.saturating_sub(PROCESS_RETENTION_MS);
        self.processes
            .retain(|_, context| context.last_seen_ms >= process_cutoff);

        let fire_cutoff = now_ms.saturating_sub(DUPLICATE_WINDOW_MS.saturating_mul(2));
        self.last_fired.retain(|_, last| *last >= fire_cutoff);

        self.trim_active();
    }

    fn trim_processes(&mut self) {
        if self.processes.len() <= MAX_PROCESSES {
            return;
        }
        let overflow = self.processes.len() - MAX_PROCESSES;
        let mut order: Vec<(ProcessIdentity, i64)> = self
            .processes
            .iter()
            .map(|(identity, context)| (*identity, context.last_seen_ms))
            .collect();
        order.sort_by_key(|(identity, last)| (*last, identity.pid, identity.start_unix_ms));
        for (identity, _) in order.into_iter().take(overflow) {
            self.processes.remove(&identity);
        }
    }

    fn trim_active(&mut self) {
        if self.active.len() <= MAX_ACTIVE_INCIDENTS {
            return;
        }
        let overflow = self.active.len() - MAX_ACTIVE_INCIDENTS;
        let mut removable: Vec<(i64, i64, usize)> = self
            .active
            .iter()
            .enumerate()
            .filter(|(_, incident)| incident.status != IncStatus::Active)
            .map(|(idx, incident)| (incident.last_ms, incident.id, idx))
            .collect();
        removable.sort_by_key(|(last, id, _)| (*last, *id));
        let mut indices: Vec<usize> = removable
            .into_iter()
            .take(overflow)
            .map(|(_, _, idx)| idx)
            .collect();
        indices.sort_unstable_by(|a, b| b.cmp(a));
        for idx in indices {
            self.active.remove(idx);
        }

        if self.active.len() <= MAX_ACTIVE_INCIDENTS {
            return;
        }
        let overflow = self.active.len() - MAX_ACTIVE_INCIDENTS;
        let mut oldest: Vec<(i64, i64, usize)> = self
            .active
            .iter()
            .enumerate()
            .map(|(idx, incident)| (incident.last_ms, incident.id, idx))
            .collect();
        oldest.sort_by_key(|(last, id, _)| (*last, *id));
        let mut indices: Vec<usize> = oldest
            .into_iter()
            .take(overflow)
            .map(|(_, _, idx)| idx)
            .collect();
        indices.sort_unstable_by(|a, b| b.cmp(a));
        for idx in indices {
            self.active.remove(idx);
        }
    }
}

fn base_node(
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

fn add_node(incident: &mut EngineIncident, node: IncidentNodeDto) -> Option<i64> {
    if incident.nodes.len() >= MAX_NODES_PER_INCIDENT {
        incident.truncated = true;
        return None;
    }
    let id = node.id;
    incident.nodes.push(node);
    Some(id)
}

#[allow(clippy::too_many_arguments)]
fn add_edge(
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

fn get_or_add_process_node(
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

fn add_connection_spec(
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

fn add_alert_node(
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

fn add_dns_evidence(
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

fn push_bounded<T>(list: &mut Vec<T>, item: T, max: usize) {
    list.push(item);
    if list.len() > max {
        let overflow = list.len() - max;
        list.drain(0..overflow);
    }
}

fn pick_recent_flow(context: &ProcessContext) -> Option<FlowEvidence> {
    context
        .recent_flows
        .iter()
        .filter(|flow| flow.outbound)
        .max_by_key(|flow| flow.timeline_ms)
        .cloned()
}

fn pick_recent_alert(context: &ProcessContext) -> Option<AlertEvidence> {
    context
        .recent_alerts
        .iter()
        .max_by_key(|alert| alert.timeline_ms)
        .cloned()
}

fn file_name_lower(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn is_document_process(path: &str) -> bool {
    let name = file_name_lower(path);
    !name.is_empty() && DOCUMENT_PROCESSES.contains(&name.as_str())
}

fn fallback_lolbin_rule(image_path: &str) -> Option<String> {
    let name = file_name_lower(image_path);
    let stem = name.strip_suffix(".exe")?;
    let canonical = match stem {
        "powershell" | "pwsh" => "powershell",
        "cmd" => "cmd",
        "wscript" => "wscript",
        "cscript" => "cscript",
        "mshta" => "mshta",
        "rundll32" => "rundll32",
        "regsvr32" => "regsvr32",
        "installutil" => "installutil",
        "certutil" => "certutil",
        "bitsadmin" => "bitsadmin",
        "msbuild" => "msbuild",
        "msiexec" => "msiexec",
        "forfiles" => "forfiles",
        "curl" => "curl",
        "expand" => "expand",
        _ => return None,
    };
    Some(format!("lolbin:{canonical}"))
}

pub(crate) fn normalize_verdict(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allowed" => Some("allowed"),
        "blocked" => Some("blocked"),
        "false_positive" => Some("false_positive"),
        "resolved" => Some("resolved"),
        _ => None,
    }
}

fn status_for_verdict(verdict: &str) -> IncStatus {
    if verdict == "false_positive" {
        IncStatus::Dismissed
    } else {
        IncStatus::Resolved
    }
}

fn verdict_node_value(verdict: &str) -> &str {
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
