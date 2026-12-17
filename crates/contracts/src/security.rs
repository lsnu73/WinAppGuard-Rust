//! P4/P5/P6 管理、反扫描与局域网安全 IPC DTO（camelCase）。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValueRequest {
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardResult {
    pub affected: usize,
    pub message: String,
}

// ---------------- 反扫描（P5） ----------------

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntiScanSettingsDto {
    pub enabled: bool,
    /// standard / conservative
    pub sensitivity: String,
    #[serde(default = "default_true")]
    pub detect_udp: bool,
    #[serde(default = "default_true")]
    pub detect_icmp: bool,
    pub auto_block: bool,
    #[serde(alias = "blockMinutes")]
    pub block_ttl_minutes: u32,
    #[serde(default, alias = "allowlist")]
    pub allow_list: Vec<String>,
}

impl Default for AntiScanSettingsDto {
    fn default() -> Self {
        Self {
            enabled: false,
            sensitivity: "standard".to_string(),
            detect_udp: true,
            detect_icmp: true,
            auto_block: false,
            block_ttl_minutes: 10,
            allow_list: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntiScanEventDto {
    pub id: String,
    pub time_unix_ms: i64,
    pub source_ip: String,
    /// tcp / udp / icmp
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// medium / high
    pub severity: String,
    pub unique_ports: u32,
    pub unique_local_ips: u32,
    #[serde(default)]
    pub probe_count: u32,
    pub summary: String,
}

fn default_protocol() -> String {
    "tcp".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntiScanBlockDto {
    pub source_ip: String,
    pub created_unix_ms: i64,
    pub expires_unix_ms: i64,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntiScanStatusDto {
    pub enabled: bool,
    pub collecting: bool,
    pub npcap_available: bool,
    #[serde(default = "default_true")]
    pub detect_udp: bool,
    #[serde(default = "default_true")]
    pub detect_icmp: bool,
    #[serde(default)]
    pub udp_paused: bool,
    pub blocked_count: usize,
    pub event_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntiScanView {
    pub status: AntiScanStatusDto,
    pub settings: AntiScanSettingsDto,
    pub events: Vec<AntiScanEventDto>,
    pub blocks: Vec<AntiScanBlockDto>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AntiScanConfigureRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub sensitivity: Option<String>,
    #[serde(default)]
    pub detect_udp: Option<bool>,
    #[serde(default)]
    pub detect_icmp: Option<bool>,
    #[serde(default)]
    pub auto_block: Option<bool>,
    #[serde(default)]
    pub block_ttl_minutes: Option<u32>,
    #[serde(default)]
    pub allow_list: Option<Vec<String>>,
}

// ---------------- 局域网安全（P6） ----------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanSettingsDto {
    pub enabled: bool,
    pub auto_block_dhcp: bool,
    pub retention_days: u32,
}

impl Default for LanSettingsDto {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_block_dhcp: false,
            retention_days: 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanDeviceDto {
    pub mac: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub hostname: String,
    pub vendor: String,
    #[serde(default)]
    pub trusted: bool,
    pub first_seen_unix_ms: i64,
    pub last_seen_unix_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanEventDto {
    pub id: String,
    pub time_unix_ms: i64,
    /// arp / dhcp / ipv6 / dns / name
    pub category: String,
    /// info / medium / high
    pub severity: String,
    #[serde(default)]
    pub source_ip: String,
    #[serde(default)]
    pub source_mac: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanBlockDto {
    pub source_ip: String,
    pub category: String,
    pub created_unix_ms: i64,
    pub expires_unix_ms: i64,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanStatusDto {
    pub enabled: bool,
    pub collecting: bool,
    pub npcap_available: bool,
    pub device_count: usize,
    pub event_count: usize,
    pub trusted_count: usize,
    pub blocked_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanGatewayDto {
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub adapter: String,
    #[serde(default)]
    pub trusted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanDhcpServerDto {
    #[serde(default)]
    pub server_ip: String,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub gateway: String,
    #[serde(default)]
    pub dns: String,
    #[serde(default)]
    pub lease_seconds: u32,
    #[serde(default)]
    pub trusted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanView {
    pub status: LanStatusDto,
    pub settings: LanSettingsDto,
    pub devices: Vec<LanDeviceDto>,
    pub events: Vec<LanEventDto>,
    #[serde(default)]
    pub trusted: Vec<String>,
    #[serde(default)]
    pub gateways: Vec<LanGatewayDto>,
    #[serde(default)]
    pub dhcp_servers: Vec<LanDhcpServerDto>,
    #[serde(default)]
    pub scanning: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityView {
    pub status: LanStatusDto,
    pub events: Vec<LanEventDto>,
    #[serde(default)]
    pub trusted: Vec<String>,
    #[serde(default)]
    pub blocks: Vec<LanBlockDto>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanConfigureRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub auto_block_dhcp: Option<bool>,
    #[serde(default)]
    pub retention_days: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanBlockRequest {
    #[serde(default)]
    pub source_ip: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub minutes: Option<u32>,
}
