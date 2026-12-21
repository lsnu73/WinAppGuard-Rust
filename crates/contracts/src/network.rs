use serde::{Deserialize, Serialize};

fn default_false() -> bool {
    false
}

fn default_true() -> bool {
    true
}

fn default_curated() -> String {
    "curated".to_string()
}

fn default_30() -> u32 {
    30
}

fn default_10() -> u32 {
    10
}

fn default_new() -> String {
    "new".to_string()
}

fn default_none() -> String {
    "none".to_string()
}

pub const NETWORK_RULE_CATEGORIES: [&str; 8] = [
    "malware",
    "exploit",
    "dns",
    "ja3",
    "coinminer",
    "phishing",
    "web_client",
    "other",
];

pub fn default_enabled_categories() -> Vec<String> {
    NETWORK_RULE_CATEGORIES
        .iter()
        .filter(|c| **c != "phishing")
        .map(|c| (*c).to_string())
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDetectionSettingsDto {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default = "default_curated")]
    pub rule_profile: String,
    #[serde(default = "default_true")]
    pub notify: bool,
    #[serde(default = "default_30")]
    pub retention_days: u32,
    #[serde(default = "default_enabled_categories")]
    pub enabled_rule_categories: Vec<String>,
    #[serde(default)]
    pub capture_device_id: String,
}

impl Default for NetworkDetectionSettingsDto {
    fn default() -> Self {
        Self {
            enabled: false,
            rule_profile: "curated".to_string(),
            notify: true,
            retention_days: 30,
            enabled_rule_categories: default_enabled_categories(),
            capture_device_id: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkAlertDto {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub time_unix_ms: i64,
    #[serde(default)]
    pub signature_id: i64,
    #[serde(default)]
    pub signature: String,
    #[serde(default = "default_none")]
    pub severity: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub rule_category: String,
    #[serde(default)]
    pub confidence: i32,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub app_proto: String,
    #[serde(default)]
    pub local_address: String,
    #[serde(default)]
    pub local_port: u32,
    #[serde(default)]
    pub remote_address: String,
    #[serde(default)]
    pub remote_port: u32,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub flow_id: i64,
    #[serde(default)]
    pub evidence: String,
    #[serde(default = "default_new")]
    pub status: String,
    #[serde(default = "default_none")]
    pub block_state: String,
}

impl Default for NetworkAlertDto {
    fn default() -> Self {
        Self {
            id: String::new(),
            time_unix_ms: 0,
            signature_id: 0,
            signature: String::new(),
            severity: "medium".to_string(),
            category: String::new(),
            rule_category: String::new(),
            confidence: 0,
            protocol: String::new(),
            app_proto: String::new(),
            local_address: String::new(),
            local_port: 0,
            remote_address: String::new(),
            remote_port: 0,
            pid: 0,
            process_name: String::new(),
            process_path: None,
            flow_id: 0,
            evidence: String::new(),
            status: "new".to_string(),
            block_state: "none".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDetectionStatusDto {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub preparing: bool,
    #[serde(default)]
    pub collecting: bool,
    #[serde(default)]
    pub suricata_version: Option<String>,
    #[serde(default)]
    pub rules_version: Option<String>,
    #[serde(default)]
    pub rule_count: u32,
    #[serde(default = "default_curated")]
    pub rule_profile: String,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub suricata_path: Option<String>,
    #[serde(default)]
    pub suricata_candidates: Vec<String>,
    #[serde(default)]
    pub rules_dir: String,
    #[serde(default)]
    pub missing_rule_files: Vec<String>,
    #[serde(default)]
    pub rules_ready: bool,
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
    pub active_blocks: usize,
    #[serde(default)]
    pub eve_path: Option<String>,
    #[serde(default)]
    pub capture_device_name: Option<String>,
    #[serde(default)]
    pub capture_device_fallback: bool,
    #[serde(default)]
    pub capture_device_note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkBlockDto {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub rule_name: Option<String>,
    #[serde(default)]
    pub alert_id: Option<String>,
    #[serde(default)]
    pub created_unix_ms: i64,
    #[serde(default)]
    pub expires_unix_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkCaptureDeviceDto {
    pub device: String,
    pub name: String,
    #[serde(default)]
    pub active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDetectionView {
    #[serde(default)]
    pub status: NetworkDetectionStatusDto,
    #[serde(default)]
    pub settings: NetworkDetectionSettingsDto,
    #[serde(default)]
    pub alerts: Vec<NetworkAlertDto>,
    #[serde(default)]
    pub blocks: Vec<NetworkBlockDto>,
    #[serde(default)]
    pub devices: Vec<NetworkCaptureDeviceDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRequest {
    #[serde(default)]
    pub network_detection_settings: Option<NetworkDetectionSettingsDto>,
    #[serde(default)]
    pub network_alert_id: Option<String>,
    #[serde(default)]
    pub network_block_kind: Option<String>,
    #[serde(default)]
    pub network_block_target: Option<String>,
    #[serde(default = "default_10")]
    pub network_block_minutes: u32,
    #[serde(default)]
    pub network_block_id: Option<String>,
    #[serde(default)]
    pub network_block_release_all: bool,
    #[serde(default)]
    pub source_path: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_settings_default_disabled_and_curated_categories() {
        let s = NetworkDetectionSettingsDto::default();
        assert!(!s.enabled);
        assert_eq!(s.rule_profile, "curated");
        assert_eq!(s.retention_days, 30);
        assert!(!s.enabled_rule_categories.iter().any(|c| c == "phishing"));
        assert_eq!(s.enabled_rule_categories.len(), 7);
        let round: NetworkDetectionSettingsDto = serde_json::from_str("{}").unwrap();
        assert_eq!(round, s);
    }

    #[test]
    fn network_request_defaults_and_camel_case() {
        let req: NetworkRequest = serde_json::from_str(r#"{"networkBlockMinutes":30}"#).unwrap();
        assert_eq!(req.network_block_minutes, 30);
        let empty: NetworkRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(empty.network_block_minutes, 10);
        assert!(!empty.network_block_release_all);
    }
}
