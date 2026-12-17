//! 独立可选 DNS 监控（DNS 绕过计数 + DNS TTL 追踪）。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsMonitorSettingsDto {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsMonitorStatusDto {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub collecting: bool,
    #[serde(default)]
    pub npcap_available: bool,
    #[serde(default)]
    pub bypass_count: u64,
    #[serde(default)]
    pub bypass_last_remote: Option<String>,
    #[serde(default)]
    pub bypass_last_unix_ms: Option<i64>,
    #[serde(default)]
    pub ttl_domains: usize,
    #[serde(default)]
    pub ttl_short_domains: usize,
    #[serde(default)]
    pub ttl_suspicious_domains: usize,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsMonitorView {
    #[serde(default)]
    pub status: DnsMonitorStatusDto,
    #[serde(default)]
    pub settings: DnsMonitorSettingsDto,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsMonitorConfigureRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
}
