use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

fn default_active() -> String {
    "active".to_string()
}

fn default_none() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentSettingsDto {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub script_delivery_enabled: bool,
    #[serde(default = "default_true")]
    pub lolbin_c2_enabled: bool,
    #[serde(default = "default_true")]
    pub block_evasion_enabled: bool,
}

impl Default for IncidentSettingsDto {
    fn default() -> Self {
        Self {
            enabled: true,
            script_delivery_enabled: true,
            lolbin_c2_enabled: true,
            block_evasion_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentNodeDto {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub observed_unix_ms: i64,
    #[serde(default)]
    pub source_time_unix_ms: Option<i64>,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub exe_path: Option<String>,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub process_start_unix_ms: i64,
    #[serde(default)]
    pub parent_pid: u32,
    #[serde(default)]
    pub parent_start_unix_ms: Option<i64>,
    #[serde(default)]
    pub attribution_exact: bool,
    #[serde(default)]
    pub lolbin_rule: Option<String>,
    #[serde(default)]
    pub remote: Option<String>,
    #[serde(default)]
    pub remote_port: u32,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub signature_id: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub confidence: i32,
    #[serde(default)]
    pub block_ref: Option<String>,
    #[serde(default = "default_none")]
    pub verdict: String,
    #[serde(default)]
    pub uncertain: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentEdgeDto {
    #[serde(default)]
    pub from_node_id: i64,
    #[serde(default)]
    pub to_node_id: i64,
    #[serde(default)]
    pub relation: String,
    #[serde(default)]
    pub evidence_text: String,
    #[serde(default)]
    pub weight: i32,
    #[serde(default)]
    pub uncertain: bool,
    #[serde(default)]
    pub edge_time_unix_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentDto {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub story: String,
    #[serde(default)]
    pub title: String,
    #[serde(default = "default_active")]
    pub status: String,
    #[serde(default)]
    pub confidence: i32,
    #[serde(default)]
    pub root_pid: u32,
    #[serde(default)]
    pub root_start_unix_ms: i64,
    #[serde(default)]
    pub first_unix_ms: i64,
    #[serde(default)]
    pub last_unix_ms: i64,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub dismiss_reason: Option<String>,
    #[serde(default)]
    pub nodes: Vec<IncidentNodeDto>,
    #[serde(default)]
    pub edges: Vec<IncidentEdgeDto>,
}

impl Default for IncidentDto {
    fn default() -> Self {
        Self {
            id: 0,
            story: String::new(),
            title: String::new(),
            status: "active".to_string(),
            confidence: 0,
            root_pid: 0,
            root_start_unix_ms: 0,
            first_unix_ms: 0,
            last_unix_ms: 0,
            truncated: false,
            dismiss_reason: None,
            nodes: Vec::new(),
            edges: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentStatusDto {
    #[serde(default)]
    pub started: bool,
    #[serde(default)]
    pub active_incidents: usize,
    #[serde(default)]
    pub processes: usize,
    #[serde(default)]
    pub pending: usize,
    #[serde(default)]
    pub candidates: u64,
    #[serde(default)]
    pub unattributed: u64,
    #[serde(default)]
    pub pending_dropped: u64,
    #[serde(default)]
    pub story_fires: u64,
    #[serde(default)]
    pub truncated_incidents: u64,
    #[serde(default)]
    pub bus_published: u64,
    #[serde(default)]
    pub bus_dropped: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentsView {
    #[serde(default)]
    pub status: IncidentStatusDto,
    #[serde(default)]
    pub settings: IncidentSettingsDto,
    #[serde(default)]
    pub incidents: Vec<IncidentDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentDetailView {
    #[serde(default)]
    pub status: IncidentStatusDto,
    #[serde(default)]
    pub settings: IncidentSettingsDto,
    #[serde(default)]
    pub incident: Option<IncidentDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentsQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub story: Option<String>,
    #[serde(default)]
    pub min_confidence: Option<i32>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentQueryRequest {
    #[serde(default)]
    pub incident_id: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentCommandRequest {
    #[serde(default)]
    pub incident_id: i64,
    #[serde(default)]
    pub incident_verdict: Option<String>,
    #[serde(default)]
    pub incident_verdict_reason: Option<String>,
    #[serde(default)]
    pub incident_settings: Option<IncidentSettingsDto>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incident_defaults_enable_all_stories() {
        let s = IncidentSettingsDto::default();
        assert!(s.enabled);
        assert!(s.script_delivery_enabled);
        assert!(s.lolbin_c2_enabled);
        assert!(s.block_evasion_enabled);
        let round: IncidentSettingsDto = serde_json::from_str("{}").unwrap();
        assert_eq!(round, s);
        let disabled: IncidentSettingsDto =
            serde_json::from_str(r#"{"enabled":false}"#).unwrap();
        assert!(!disabled.enabled);
        assert!(disabled.script_delivery_enabled);
    }

    #[test]
    fn incident_views_roundtrip_camel_case() {
        let json = r#"{"incidentId":7,"incidentVerdict":"false_positive","incidentVerdictReason":"benign","incidentSettings":{"scriptDeliveryEnabled":false}}"#;
        let req: IncidentCommandRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.incident_id, 7);
        assert_eq!(req.incident_verdict.as_deref(), Some("false_positive"));
        assert!(!req.incident_settings.unwrap().script_delivery_enabled);
        let view = IncidentDetailView {
            incident: Some(IncidentDto::default()),
            ..Default::default()
        };
        let text = serde_json::to_string(&view).unwrap();
        let back: IncidentDetailView = serde_json::from_str(&text).unwrap();
        assert_eq!(back, view);
    }
}
