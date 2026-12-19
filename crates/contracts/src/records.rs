//! 审计 / DNS / 本机配置完整性的 IPC 线格式（camelCase）。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventDto {
    pub time_unix_ms: i64,
    /// `connect` 或 `blocked`。
    pub kind: String,
    #[serde(default)]
    pub process_path: String,
    #[serde(default)]
    pub process_id: u32,
    #[serde(default)]
    pub remote_address: String,
    #[serde(default)]
    pub remote_port: u16,
    #[serde(default)]
    pub protocol: u8,
    #[serde(default)]
    pub filter_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default)]
    pub domain_is_guess: bool,
}

fn default_dns_enabled() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditSettingsDto {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "DomainLookup")]
    pub domain_lookup: bool,
    #[serde(alias = "RetentionDays")]
    pub retention_days: i64,
    #[serde(alias = "DnsRetentionDays")]
    pub dns_retention_days: i64,
    #[serde(default = "default_dns_enabled", alias = "DnsEnabled")]
    pub dns_enabled: bool,
}

impl Default for AuditSettingsDto {
    fn default() -> Self {
        Self {
            enabled: true,
            domain_lookup: true,
            retention_days: 7,
            dns_retention_days: 7,
            dns_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditQueryRequest {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub size: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditQueryResult {
    pub events: Vec<AuditEventDto>,
    pub total: usize,
    #[serde(default)]
    pub connect_count: usize,
    #[serde(default)]
    pub blocked_count: usize,
    pub page: u32,
    pub size: u32,
    pub settings: AuditSettingsDto,
    pub collecting: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditConfigureRequest {
    #[serde(default)]
    pub audit_enabled: Option<bool>,
    #[serde(default)]
    pub audit_domain_lookup: Option<bool>,
    #[serde(default)]
    pub audit_retention_days: Option<i64>,
    #[serde(default)]
    pub dns_retention_days: Option<i64>,
    #[serde(default)]
    pub dns_enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsQueryRequest {
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecordDto {
    pub time_unix_ms: i64,
    pub pid: u32,
    #[serde(default)]
    pub process_path: String,
    #[serde(default)]
    pub process_name: String,
    pub query_name: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub event_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsQueryResult {
    pub records: Vec<DnsRecordDto>,
    pub total: usize,
    pub collecting: bool,
    #[serde(default = "default_dns_enabled")]
    pub enabled: bool,
    pub retention_days: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClearResult {
    pub deleted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigIntegrityStatusDto {
    pub baseline_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_unix_ms: Option<i64>,
    pub item_count: usize,
    pub changed_count: usize,
    pub event_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigItemDto {
    pub kind: String,
    pub scope: String,
    pub current: String,
    pub baseline: String,
    pub baseline_exists: bool,
    pub changed: bool,
    pub severity: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigEventDto {
    pub time_unix_ms: i64,
    pub kind: String,
    pub scope: String,
    pub summary: String,
    pub old_value: String,
    pub new_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigIntegrityView {
    pub status: ConfigIntegrityStatusDto,
    pub items: Vec<ConfigItemDto>,
    pub events: Vec<ConfigEventDto>,
}
