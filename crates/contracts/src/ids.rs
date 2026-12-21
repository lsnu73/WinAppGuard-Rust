use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

fn default_standard() -> String {
    "standard".to_string()
}

fn default_30() -> u32 {
    30
}

fn default_75() -> i32 {
    75
}

fn default_10() -> u32 {
    10
}

fn default_rule_id() -> String {
    "*".to_string()
}

fn default_status_new() -> String {
    "new".to_string()
}

fn default_endpoint_kind() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdsSettingsDto {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_standard")]
    pub sensitivity: String,
    #[serde(default = "default_30")]
    pub retention_days: u32,
    #[serde(default = "default_true")]
    pub beaconing_rule: bool,
    #[serde(default = "default_true")]
    pub scan_rule: bool,
    #[serde(default = "default_true")]
    pub lateral_rule: bool,
    #[serde(default = "default_true")]
    pub dns_rule: bool,
    #[serde(default = "default_true")]
    pub ioc_rule: bool,
    #[serde(default = "default_75")]
    pub ioc_min_confidence: i32,
}

impl Default for IdsSettingsDto {
    fn default() -> Self {
        Self {
            enabled: true,
            sensitivity: "standard".to_string(),
            retention_days: 30,
            beaconing_rule: true,
            scan_rule: true,
            lateral_rule: true,
            dns_rule: true,
            ioc_rule: true,
            ioc_min_confidence: 75,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdsAlertDto {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub time_unix_ms: i64,
    #[serde(default = "default_standard")]
    pub severity: String,
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub rule_name: String,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default = "default_status_new")]
    pub status: String,
    #[serde(default)]
    pub remote_address: Option<String>,
    #[serde(default)]
    pub remote_port: u32,
    #[serde(default)]
    pub local_address: Option<String>,
    #[serde(default)]
    pub local_port: u32,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default = "default_endpoint_kind")]
    pub endpoint_kind: String,
}

impl Default for IdsAlertDto {
    fn default() -> Self {
        Self {
            id: String::new(),
            time_unix_ms: 0,
            severity: "medium".to_string(),
            rule_id: String::new(),
            rule_name: String::new(),
            pid: 0,
            process_name: String::new(),
            process_path: None,
            target: String::new(),
            evidence: String::new(),
            status: "new".to_string(),
            remote_address: None,
            remote_port: 0,
            local_address: None,
            local_port: 0,
            protocol: None,
            endpoint_kind: "none".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdsSuppressionDto {
    #[serde(default)]
    pub id: String,
    #[serde(default = "default_rule_id")]
    pub rule_id: String,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub until_unix_ms: Option<i64>,
}

impl Default for IdsSuppressionDto {
    fn default() -> Self {
        Self {
            id: String::new(),
            rule_id: "*".to_string(),
            process_path: None,
            process_name: None,
            target: None,
            until_unix_ms: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdsStatusDto {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub collecting: bool,
    #[serde(default = "default_standard")]
    pub sensitivity: String,
    #[serde(default)]
    pub flow_count: usize,
    #[serde(default)]
    pub events_seen: u64,
    #[serde(default)]
    pub events_lost: u64,
    #[serde(default)]
    pub alerts_new: usize,
    #[serde(default)]
    pub alerts_total: usize,
    #[serde(default)]
    pub last_alert_unix_ms: Option<i64>,
    #[serde(default)]
    pub suppression_count: usize,
    #[serde(default)]
    pub ioc_enabled: bool,
    #[serde(default)]
    pub ioc_loaded: bool,
    #[serde(default)]
    pub ioc_count: usize,
    #[serde(default)]
    pub ioc_min_confidence: i32,
    #[serde(default)]
    pub ioc_source_unix_ms: Option<i64>,
    #[serde(default)]
    pub ioc_matches: u64,
    #[serde(default)]
    pub ioc_last_error: Option<String>,
    #[serde(default)]
    pub ioc_expected_path: String,
    #[serde(default)]
    pub ioc_file_exists: bool,
    #[serde(default)]
    pub ioc_bad_lines: usize,
    #[serde(default)]
    pub ioc_last_attempt_unix_ms: Option<i64>,
    #[serde(default)]
    pub ioc_dataset_generated_unix_ms: Option<i64>,
    #[serde(default)]
    pub ioc_dataset_ip_count: usize,
    #[serde(default)]
    pub ioc_dataset_domain_count: usize,
    #[serde(default)]
    pub ioc_dataset_min_confidence: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdsView {
    #[serde(default)]
    pub status: IdsStatusDto,
    #[serde(default)]
    pub settings: IdsSettingsDto,
    #[serde(default)]
    pub alerts: Vec<IdsAlertDto>,
    #[serde(default)]
    pub suppressions: Vec<IdsSuppressionDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdsCommandRequest {
    #[serde(default)]
    pub ids_settings: Option<IdsSettingsDto>,
    #[serde(default)]
    pub ids_alert_id: Option<String>,
    #[serde(default = "default_10")]
    pub ids_block_minutes: u32,
    #[serde(default)]
    pub ids_suppression: Option<IdsSuppressionDto>,
    #[serde(default)]
    pub ids_remove_suppression: bool,
    #[serde(default)]
    pub ids_remove_suppression_ids: Option<Vec<String>>,
    #[serde(default)]
    pub ids_suppress_hours: Option<u32>,
    #[serde(default)]
    pub source_path: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_settings_defaults_are_enabled_and_standard() {
        let s = IdsSettingsDto::default();
        assert!(s.enabled);
        assert_eq!(s.sensitivity, "standard");
        assert_eq!(s.retention_days, 30);
        assert_eq!(s.ioc_min_confidence, 75);
        let round: IdsSettingsDto = serde_json::from_str("{}").unwrap();
        assert_eq!(round, s);
    }

    #[test]
    fn ids_command_request_accepts_empty_and_camel_case() {
        let empty: IdsCommandRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(empty.ids_block_minutes, 10);
        assert!(empty.ids_settings.is_none());
        let json = r#"{"idsAlertId":"a1","idsBlockMinutes":30,"idsRemoveSuppression":true,"idsSuppressHours":24}"#;
        let req: IdsCommandRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.ids_alert_id.as_deref(), Some("a1"));
        assert_eq!(req.ids_block_minutes, 30);
        assert!(req.ids_remove_suppression);
        assert_eq!(req.ids_suppress_hours, Some(24));
    }

    #[test]
    fn ids_status_ioc_ops_fields_are_camel_case_and_backward_compatible() {
        let minimal: IdsStatusDto =
            serde_json::from_str(r#"{"enabled":true,"iocCount":3}"#).unwrap();
        assert!(minimal.enabled);
        assert_eq!(minimal.ioc_count, 3);
        assert_eq!(minimal.ioc_bad_lines, 0);
        assert_eq!(minimal.ioc_last_attempt_unix_ms, None);
        assert_eq!(minimal.ioc_dataset_generated_unix_ms, None);
        assert_eq!(minimal.ioc_dataset_ip_count, 0);
        assert_eq!(minimal.ioc_dataset_domain_count, 0);
        assert_eq!(minimal.ioc_dataset_min_confidence, 0);

        let status = IdsStatusDto {
            ioc_loaded: true,
            ioc_count: 5,
            ioc_bad_lines: 2,
            ioc_last_attempt_unix_ms: Some(1_795_871_107_000),
            ioc_dataset_generated_unix_ms: Some(1_795_871_106_000),
            ioc_dataset_ip_count: 10,
            ioc_dataset_domain_count: 20,
            ioc_dataset_min_confidence: 75,
            ..IdsStatusDto::default()
        };
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("\"iocBadLines\":2"));
        assert!(json.contains("\"iocLastAttemptUnixMs\":1795871107000"));
        assert!(json.contains("\"iocDatasetGeneratedUnixMs\":1795871106000"));
        assert!(json.contains("\"iocDatasetIpCount\":10"));
        assert!(json.contains("\"iocDatasetDomainCount\":20"));
        assert!(json.contains("\"iocDatasetMinConfidence\":75"));
        let round: IdsStatusDto = serde_json::from_str(&json).unwrap();
        assert_eq!(round, status);
    }
}
