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

mod helpers;
mod stories;
mod types;
pub use self::types::{IncidentEngineOptions, IncidentStats, ProcessIdentity, TelemetryEvent};
use self::types::*;
use self::helpers::*;
pub(crate) use self::helpers::apply_verdict_to_parts;
use self::stories::fallback_lolbin_rule;
pub(crate) use self::stories::normalize_verdict;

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
