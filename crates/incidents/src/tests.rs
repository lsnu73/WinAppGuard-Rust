use crate::{
    export_incident_json, export_incident_markdown, verdict_incident, IncidentEngine,
    IncidentEngineOptions, IncidentStats, ProcessIdentity, TelemetryBus, TelemetryBusStats,
    TelemetryEvent,
};
use contracts::{IncidentDto, IncidentSettingsDto};
use std::collections::HashSet;

const MAX_NODES_PER_INCIDENT: usize = 200;
const DUPLICATE_WINDOW_MS: i64 = 10 * 60 * 1000;
const PENDING_RETENTION_MS: i64 = 90 * 1000;

fn id(pid: u32, start: i64) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        start_unix_ms: start,
    }
}

fn start_event(
    observed: i64,
    identity: ProcessIdentity,
    parent: Option<ProcessIdentity>,
    image_path: &str,
    lolbin_rule: Option<&str>,
) -> TelemetryEvent {
    TelemetryEvent::ProcessStart {
        observed_unix_ms: observed,
        source_time_unix_ms: None,
        source: "test".to_string(),
        identity,
        parent,
        parent_pid: parent.map(|p| p.pid).unwrap_or(0),
        image_path: image_path.to_string(),
        command_line: None,
        lolbin_rule: lolbin_rule.map(str::to_string),
        is_seeded: false,
    }
}

fn flow_event(
    observed: i64,
    identity: ProcessIdentity,
    remote: &str,
    port: u32,
    outbound: bool,
) -> TelemetryEvent {
    TelemetryEvent::Flow {
        observed_unix_ms: observed,
        source_time_unix_ms: None,
        source: "network".to_string(),
        identity,
        process_name: "test.exe".to_string(),
        process_path: None,
        remote: remote.to_string(),
        remote_port: port,
        protocol: "TCP".to_string(),
        outbound,
    }
}

fn dns_event(observed: i64, identity: ProcessIdentity, domain: &str) -> TelemetryEvent {
    TelemetryEvent::Dns {
        observed_unix_ms: observed,
        source_time_unix_ms: None,
        source: "dns".to_string(),
        identity,
        process_name: "test.exe".to_string(),
        process_path: None,
        domain: domain.to_string(),
        resolved_ip: None,
    }
}

fn alert_event(
    observed: i64,
    identity: ProcessIdentity,
    signature: &str,
    remote: Option<&str>,
    remote_port: Option<u32>,
) -> TelemetryEvent {
    TelemetryEvent::Alert {
        observed_unix_ms: observed,
        source_time_unix_ms: None,
        source: "ids".to_string(),
        identity,
        process_name: "test.exe".to_string(),
        process_path: None,
        signature_id: signature.to_string(),
        category: Some("malware".to_string()),
        severity: "high".to_string(),
        score: 85,
        remote: remote.map(str::to_string),
        remote_port,
        domain: None,
    }
}

fn block_event(
    observed: i64,
    identity: Option<ProcessIdentity>,
    target_path: Option<&str>,
    removed: bool,
) -> TelemetryEvent {
    TelemetryEvent::Block {
        observed_unix_ms: observed,
        source_time_unix_ms: None,
        source: "rules".to_string(),
        identity,
        target_path: target_path.map(str::to_string),
        target_remote: None,
        remote_port: None,
        reason: "test block".to_string(),
        removed,
    }
}

fn new_engine() -> IncidentEngine {
    IncidentEngine::new(IncidentEngineOptions::default())
}

#[test]
fn script_delivery_story_fires_with_dns_and_edges() {
    let mut engine = new_engine();
    let parent = id(100, 1_000);
    let child = id(200, 1_100);
    assert!(engine
        .handle_event(
            start_event(
                1_000,
                parent,
                None,
                r"C:\Program Files\Office\winword.exe",
                None
            ),
            1_000
        )
        .is_empty());
    assert!(engine
        .handle_event(
            start_event(
                1_100,
                child,
                Some(parent),
                r"C:\Windows\System32\powershell.exe",
                Some("lolbin:powershell")
            ),
            1_100
        )
        .is_empty());
    assert!(engine
        .handle_event(dns_event(1_150, child, "evil.example"), 1_150)
        .is_empty());
    let out = engine.handle_event(flow_event(1_200, child, "203.0.113.5", 443, true), 1_200);
    assert_eq!(out.len(), 1);
    let incident = &out[0];
    assert_eq!(incident.story, "script_delivery");
    assert_eq!(incident.status, "active");
    assert_eq!(incident.root_pid, 200);
    assert_eq!(incident.root_start_unix_ms, 1_100);
    assert!(incident.confidence >= 80);
    assert!(incident.id > 0);
    assert!(!incident.title.is_empty());
    assert!(incident
        .nodes
        .iter()
        .all(|node| node.id > 0 && !node.kind.is_empty()));
    let process_nodes: Vec<_> = incident
        .nodes
        .iter()
        .filter(|node| node.kind == "process")
        .collect();
    assert_eq!(process_nodes.len(), 2);
    let dns_node = incident
        .nodes
        .iter()
        .find(|node| node.kind == "dns")
        .expect("dns evidence node");
    assert_eq!(dns_node.domain.as_deref(), Some("evil.example"));
    let connection = incident
        .nodes
        .iter()
        .find(|node| node.kind == "connection")
        .expect("connection node");
    assert_eq!(connection.remote.as_deref(), Some("203.0.113.5"));
    assert_eq!(connection.remote_port, 443);
    assert_eq!(connection.protocol.as_deref(), Some("TCP"));
    assert!(!connection.uncertain);

    let spawned = incident
        .edges
        .iter()
        .find(|edge| edge.relation == "spawned")
        .expect("spawned edge");
    let parent_node = process_nodes.iter().find(|node| node.pid == 100).unwrap();
    let child_node = process_nodes.iter().find(|node| node.pid == 200).unwrap();
    assert_eq!(spawned.from_node_id, parent_node.id);
    assert_eq!(spawned.to_node_id, child_node.id);
    assert!(!spawned.uncertain);
    let connected = incident
        .edges
        .iter()
        .find(|edge| edge.relation == "connected")
        .expect("connected edge");
    assert_eq!(connected.from_node_id, child_node.id);
    assert_eq!(connected.to_node_id, connection.id);
    assert_eq!(connected.weight, 20);
    let resolved = incident
        .edges
        .iter()
        .find(|edge| edge.relation == "resolved")
        .expect("resolved edge");
    assert_eq!(resolved.to_node_id, dns_node.id);
    let node_ids: HashSet<i64> = incident.nodes.iter().map(|node| node.id).collect();
    for edge in &incident.edges {
        assert!(node_ids.contains(&edge.from_node_id));
        assert!(node_ids.contains(&edge.to_node_id));
    }
    assert_eq!(engine.stats().story_fires, 1);
    assert_eq!(engine.stats().active_incidents, 1);
}

#[test]
fn script_delivery_requires_document_parent_and_lolbin_child() {
    let mut engine = new_engine();
    let normal_parent = id(110, 1_000);
    let child = id(210, 1_100);
    engine.handle_event(
        start_event(1_000, normal_parent, None, r"C:\Apps\notepad.exe", None),
        1_000,
    );
    engine.handle_event(
        start_event(
            1_100,
            child,
            Some(normal_parent),
            r"C:\Windows\System32\powershell.exe",
            None,
        ),
        1_100,
    );
    assert!(engine
        .handle_event(flow_event(1_200, child, "203.0.113.5", 443, true), 1_200)
        .is_empty());

    let mut engine = new_engine();
    let doc = id(120, 1_000);
    let benign_child = id(220, 1_100);
    engine.handle_event(
        start_event(1_000, doc, None, r"C:\Apps\excel.exe", None),
        1_000,
    );
    engine.handle_event(
        start_event(1_100, benign_child, Some(doc), r"C:\Apps\notepad.exe", None),
        1_100,
    );
    assert!(engine
        .handle_event(
            flow_event(1_200, benign_child, "203.0.113.5", 443, true),
            1_200
        )
        .is_empty());
}

#[test]
fn lolbin_c2_fires_from_alert_and_fallback_name() {
    let mut engine = new_engine();
    let lolbin = id(400, 2_000);
    engine.handle_event(
        start_event(2_000, lolbin, None, r"C:\Windows\System32\cmd.exe", None),
        2_000,
    );
    let out = engine.handle_event(
        alert_event(2_100, lolbin, "IDS-1001", Some("198.51.100.9"), Some(443)),
        2_100,
    );
    assert_eq!(out.len(), 1);
    let incident = &out[0];
    assert_eq!(incident.story, "lolbin_c2");
    assert!(incident.confidence >= 65);
    let process_node = incident
        .nodes
        .iter()
        .find(|node| node.kind == "process")
        .unwrap();
    assert_eq!(process_node.lolbin_rule.as_deref(), Some("lolbin:cmd"));
    let connection = incident
        .nodes
        .iter()
        .find(|node| node.kind == "connection")
        .unwrap();
    assert_eq!(connection.remote.as_deref(), Some("198.51.100.9"));
    assert_eq!(connection.remote_port, 443);
    assert!(connection.uncertain);
    let alert_node = incident
        .nodes
        .iter()
        .find(|node| node.kind == "alert")
        .unwrap();
    assert_eq!(alert_node.signature_id.as_deref(), Some("IDS-1001"));
    assert!(incident
        .edges
        .iter()
        .any(|edge| edge.relation == "connected"));
    assert!(incident.edges.iter().any(|edge| edge.relation == "alerted"));
}

#[test]
fn lolbin_c2_requires_alert_or_remote_evidence() {
    let mut engine = new_engine();
    let lolbin = id(410, 2_000);
    engine.handle_event(
        start_event(
            2_000,
            lolbin,
            None,
            r"C:\Windows\System32\powershell.exe",
            Some("lolbin:powershell"),
        ),
        2_000,
    );
    assert!(engine
        .handle_event(flow_event(2_100, lolbin, "203.0.113.1", 443, true), 2_100)
        .is_empty());
    let mut no_remote = new_engine();
    no_remote.handle_event(
        start_event(
            2_000,
            lolbin,
            None,
            r"C:\Windows\System32\powershell.exe",
            Some("lolbin:powershell"),
        ),
        2_000,
    );
    assert!(no_remote
        .handle_event(alert_event(2_200, lolbin, "IDS-2", None, None), 2_200)
        .is_empty());
}

#[test]
fn block_evasion_fires_after_blocked_parent_child_outbound_and_is_less_confident() {
    let mut engine = new_engine();
    let parent = id(700, 3_000);
    let child = id(701, 3_100);
    engine.handle_event(
        start_event(3_000, parent, None, r"C:\Apps\evil.exe", None),
        3_000,
    );
    engine.handle_event(
        block_event(3_050, None, Some(r"C:\Apps\evil.exe"), false),
        3_050,
    );
    engine.handle_event(
        start_event(3_100, child, Some(parent), r"C:\Apps\helper.exe", None),
        3_100,
    );
    let out = engine.handle_event(flow_event(3_200, child, "198.51.100.77", 8080, true), 3_200);
    assert_eq!(out.len(), 1);
    let incident = &out[0];
    assert_eq!(incident.story, "block_evasion");
    assert!(incident.confidence < 80);
    assert!(incident.confidence >= 65);
    let spawned = incident
        .edges
        .iter()
        .find(|edge| edge.relation == "spawned")
        .expect("spawned edge");
    assert_eq!(spawned.weight, 25);
    let connected = incident
        .edges
        .iter()
        .find(|edge| edge.relation == "connected")
        .expect("connected edge");
    assert_eq!(connected.weight, 20);
    assert!(connected.uncertain);
    assert_eq!(incident.root_pid, 701);
}

#[test]
fn block_evasion_accepts_identity_block_and_removed_block_clears_it() {
    let mut engine = new_engine();
    let parent = id(710, 3_000);
    let child = id(711, 3_100);
    engine.handle_event(
        start_event(3_000, parent, None, r"C:\Apps\evil.exe", None),
        3_000,
    );
    engine.handle_event(block_event(3_050, Some(parent), None, false), 3_050);
    engine.handle_event(
        start_event(3_100, child, Some(parent), r"C:\Apps\helper.exe", None),
        3_100,
    );
    let out = engine.handle_event(flow_event(3_200, child, "198.51.100.78", 8080, true), 3_200);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].story, "block_evasion");

    let mut engine = new_engine();
    engine.handle_event(
        start_event(3_000, parent, None, r"C:\Apps\evil.exe", None),
        3_000,
    );
    engine.handle_event(
        block_event(3_050, None, Some(r"C:\Apps\evil.exe"), false),
        3_050,
    );
    engine.handle_event(
        block_event(3_060, None, Some(r"C:\Apps\evil.exe"), true),
        3_060,
    );
    let child2 = id(712, 3_100);
    engine.handle_event(
        start_event(3_100, child2, Some(parent), r"C:\Apps\helper.exe", None),
        3_100,
    );
    assert!(engine
        .handle_event(
            flow_event(3_200, child2, "198.51.100.79", 8080, true),
            3_200
        )
        .is_empty());
}

#[test]
fn duplicate_window_merges_updates_and_recreates_after_window() {
    let mut engine = new_engine();
    let parent = id(800, 4_000);
    let child = id(801, 4_100);
    engine.handle_event(
        start_event(4_000, parent, None, r"C:\Apps\powerpnt.exe", None),
        4_000,
    );
    engine.handle_event(
        start_event(
            4_100,
            child,
            Some(parent),
            r"C:\Windows\System32\wscript.exe",
            Some("lolbin:wscript"),
        ),
        4_100,
    );
    let first = engine.handle_event(flow_event(4_200, child, "1.1.1.1", 80, true), 4_200);
    assert_eq!(first.len(), 1);
    let first_id = first[0].id;
    let second = engine.handle_event(flow_event(5_200, child, "2.2.2.2", 443, true), 5_200);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].id, first_id, "10 分钟内同根同故事合并");
    assert_eq!(engine.stats().story_fires, 1);

    let later = 4_200 + DUPLICATE_WINDOW_MS + 1_000;
    let third = engine.handle_event(flow_event(later, child, "3.3.3.3", 443, true), later);
    assert_eq!(third.len(), 1);
    assert_ne!(third[0].id, first_id, "超过去重窗口生成新事件链");
    assert_eq!(engine.stats().story_fires, 2);
}

#[test]
fn options_disable_stories() {
    let mut engine = IncidentEngine::new(IncidentEngineOptions {
        script_delivery_enabled: false,
        lolbin_c2_enabled: false,
        block_evasion_enabled: false,
    });
    assert!(!engine.options().script_delivery_enabled);
    let settings: IncidentSettingsDto = (&IncidentEngineOptions::default()).into();
    assert_eq!(settings, IncidentSettingsDto::default());
    let back: IncidentEngineOptions = (&settings).into();
    assert_eq!(back, IncidentEngineOptions::default());
    let parsed: IncidentEngineOptions = serde_json::from_str("{}").unwrap();
    assert!(parsed.script_delivery_enabled);
    assert!(parsed.lolbin_c2_enabled);
    assert!(parsed.block_evasion_enabled);

    let parent = id(900, 5_000);
    let child = id(901, 5_100);
    engine.handle_event(
        start_event(5_000, parent, None, r"C:\Apps\winword.exe", None),
        5_000,
    );
    engine.handle_event(
        start_event(
            5_100,
            child,
            Some(parent),
            r"C:\Windows\System32\mshta.exe",
            Some("lolbin:mshta"),
        ),
        5_100,
    );
    assert!(engine
        .handle_event(flow_event(5_200, child, "1.2.3.4", 443, true), 5_200)
        .is_empty());
    assert!(engine
        .handle_event(
            alert_event(5_300, child, "IDS-9", Some("8.8.8.8"), Some(53)),
            5_300
        )
        .is_empty());
    engine.set_options(IncidentEngineOptions::default());
    let out = engine.handle_event(
        alert_event(5_400, child, "IDS-9", Some("8.8.8.8"), Some(53)),
        5_400,
    );
    assert!(!out.is_empty());
    assert!(out.iter().any(|incident| incident.story == "lolbin_c2"));
}

#[test]
fn incomplete_events_are_pending_expire_and_drain_on_process_start() {
    let mut engine = new_engine();
    let unknown = id(500, 0);
    assert!(engine
        .handle_event(flow_event(6_000, unknown, "1.1.1.1", 443, true), 6_000)
        .is_empty());
    assert_eq!(engine.stats().pending, 1);
    assert!(engine.tick(6_000 + PENDING_RETENTION_MS + 1).is_empty());
    assert_eq!(engine.stats().pending, 0);
    assert_eq!(engine.stats().pending_dropped, 1);
    let zero = ProcessIdentity {
        pid: 0,
        start_unix_ms: 0,
    };
    engine.handle_event(flow_event(6_100, zero, "1.1.1.1", 443, true), 6_100);
    assert_eq!(engine.stats().unattributed, 1);

    let parent = id(510, 7_000);
    let child = id(511, 7_100);
    engine.handle_event(
        start_event(7_000, parent, None, r"C:\Apps\winword.exe", None),
        7_000,
    );
    let unknown_child = id(511, 0);
    assert!(engine
        .handle_event(
            flow_event(7_150, unknown_child, "5.6.7.8", 443, true),
            7_150
        )
        .is_empty());
    assert_eq!(engine.stats().pending, 1);
    let out = engine.handle_event(
        start_event(
            7_100,
            child,
            Some(parent),
            r"C:\Windows\System32\powershell.exe",
            Some("lolbin:powershell"),
        ),
        7_200,
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].story, "script_delivery");
    assert_eq!(engine.stats().pending, 0);
}

#[test]
fn verdict_event_and_helper_update_status_nodes_edges_and_exports() {
    let mut engine = new_engine();
    let parent = id(1_000, 8_000);
    let child = id(1_001, 8_100);
    engine.handle_event(
        start_event(8_000, parent, None, r"C:\Apps\winword.exe", None),
        8_000,
    );
    engine.handle_event(
        start_event(
            8_100,
            child,
            Some(parent),
            r"C:\Windows\System32\powershell.exe",
            Some("lolbin:powershell"),
        ),
        8_100,
    );
    let created = engine.handle_event(flow_event(8_200, child, "203.0.113.4", 443, true), 8_200);
    let dto = created[0].clone();
    assert_eq!(dto.status, "active");

    let out = engine.handle_event(
        TelemetryEvent::Verdict {
            observed_unix_ms: 8_300,
            source: "ui".to_string(),
            incident_id: dto.id,
            verdict: "false_positive".to_string(),
            reason: Some("benign script".to_string()),
        },
        8_300,
    );
    assert_eq!(out.len(), 1);
    let updated = &out[0];
    assert_eq!(updated.status, "dismissed");
    assert_eq!(updated.dismiss_reason.as_deref(), Some("benign script"));
    let verdict_node = updated.nodes.last().unwrap();
    assert_eq!(verdict_node.kind, "verdict");
    assert_eq!(verdict_node.verdict, "false_positive");
    assert_eq!(verdict_node.confidence, 100);
    let verdict_edge = updated.edges.last().unwrap();
    assert_eq!(verdict_edge.relation, "verdict");
    assert_eq!(verdict_edge.to_node_id, verdict_node.id);

    let mut standalone = dto.clone();
    verdict_incident(&mut standalone, "allowed", Some("user ok"), 9_000).unwrap();
    assert_eq!(standalone.status, "resolved");
    assert_eq!(standalone.dismiss_reason.as_deref(), Some("user ok"));
    assert_eq!(standalone.last_unix_ms, 9_000);
    let node = standalone.nodes.last().unwrap();
    assert_eq!(node.kind, "verdict");
    assert_eq!(node.verdict, "allowed");
    let edge = standalone.edges.last().unwrap();
    assert_eq!(edge.relation, "verdict");
    let root_node = dto
        .nodes
        .iter()
        .find(|node| node.kind == "process" && node.pid == dto.root_pid)
        .unwrap();
    assert_eq!(edge.from_node_id, root_node.id);
    assert!(verdict_incident(&mut standalone, "bogus", None, 9_100).is_err());

    let json = export_incident_json(&standalone).unwrap();
    let parsed: IncidentDto = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, standalone);
    let md = export_incident_markdown(&standalone);
    assert!(md.contains(&standalone.title));
    assert!(md.contains("verdict"));
    assert!(md.contains("203.0.113.4"));
}

#[test]
fn reset_clears_state_and_node_limit_truncates() {
    let mut engine = new_engine();
    let parent = id(1_100, 10_000);
    let child = id(1_101, 10_100);
    engine.handle_event(
        start_event(10_000, parent, None, r"C:\Apps\winword.exe", None),
        10_000,
    );
    engine.handle_event(
        start_event(
            10_100,
            child,
            Some(parent),
            r"C:\Windows\System32\powershell.exe",
            Some("lolbin:powershell"),
        ),
        10_100,
    );
    let mut out = Vec::new();
    for i in 0..210 {
        let time = 10_200 + i;
        out = engine.handle_event(
            flow_event(time, child, &format!("10.0.0.{}", i % 250), 443, true),
            time,
        );
    }
    let last = out.last().unwrap();
    assert_eq!(last.nodes.len(), MAX_NODES_PER_INCIDENT);
    assert!(last.truncated);

    let mut manual = last.clone();
    let before = manual.nodes.len();
    verdict_incident(&mut manual, "resolved", None, 12_000).unwrap();
    assert_eq!(manual.nodes.len(), before);
    assert!(manual.truncated);
    assert_eq!(manual.status, "resolved");

    engine.reset();
    assert_eq!(engine.stats(), IncidentStats::default());
    let out = engine.handle_event(
        start_event(
            13_000,
            id(1_102, 13_000),
            None,
            r"C:\Windows\System32\cmd.exe",
            None,
        ),
        13_000,
    );
    assert!(out.is_empty());
    let out = engine.handle_event(
        alert_event(13_100, id(1_102, 13_000), "SIG", Some("1.1.1.1"), Some(443)),
        13_100,
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].id, 1);
}

#[test]
fn telemetry_event_variants_are_usable_with_bus_and_stats_default() {
    let bus = TelemetryBus::new(128, 256);
    assert_eq!(bus.stats(), TelemetryBusStats::default().with_capacity(384));
    let stop = TelemetryEvent::ProcessStop {
        observed_unix_ms: 10,
        source: "test".to_string(),
        identity: id(1, 1),
        stop_unix_ms: 10,
    };
    assert!(bus.publish(stop));
    assert_eq!(bus.stats().priority_depth, 1);
}

trait StatsExt {
    fn with_capacity(self, capacity: usize) -> Self;
}

impl StatsExt for TelemetryBusStats {
    fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }
}
