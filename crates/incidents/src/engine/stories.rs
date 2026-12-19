use super::*;

impl IncidentEngine {
#[allow(clippy::too_many_arguments)]
    pub(super) fn try_fire_script_delivery(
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
    pub(super) fn try_fire_lolbin_c2(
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

    pub(super) fn try_fire_block_evasion(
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
    pub(super) fn fire<F>(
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
}

pub(super) fn file_name_lower(path: &str) -> String {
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

pub(super) fn is_document_process(path: &str) -> bool {
    let name = file_name_lower(path);
    !name.is_empty() && DOCUMENT_PROCESSES.contains(&name.as_str())
}

pub(super) fn fallback_lolbin_rule(image_path: &str) -> Option<String> {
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
