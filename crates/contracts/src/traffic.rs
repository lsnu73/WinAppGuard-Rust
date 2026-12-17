//! 流量统计 IPC 线格式（P3，camelCase）。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficProgramDto {
    /// 聚合键：程序完整路径小写、`pid:<pid>` 或 `unattributed`。
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub name: String,
    pub is_path_known: bool,
    #[serde(default)]
    pub pids: Vec<u32>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub tcp_bytes_in: u64,
    pub tcp_bytes_out: u64,
    pub udp_bytes_in: u64,
    pub udp_bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    pub last_seen_unix_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficAdapterDto {
    pub device: String,
    pub name: String,
    /// `running` / `failed` / `stopped`。
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub tcp_bytes_in: u64,
    pub tcp_bytes_out: u64,
    pub udp_bytes_in: u64,
    pub udp_bytes_out: u64,
    pub tcp_packets: u64,
    pub udp_packets: u64,
    pub received: u64,
    pub dropped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficStatusDto {
    pub collecting: bool,
    pub paused: bool,
    pub npcap_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub npcap_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wpcap_path: Option<String>,
    pub default_route_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub started_unix_ms: i64,
    pub adapter_count: usize,
    pub failed_adapter_count: usize,
    pub rate_in_bps: u64,
    pub rate_out_bps: u64,
    pub pps: u64,
    /// 高流量采样估算中（`pps` 超过阈值时仅解析 1/N 包并按 N 放大字节数）。
    #[serde(default)]
    pub sampled: bool,
    pub dropped: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSeriesDto {
    pub start_unix_ms: i64,
    pub interval_ms: u32,
    pub bytes_in: Vec<u64>,
    pub bytes_out: Vec<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficDeviceDto {
    pub device: String,
    pub name: String,
    #[serde(default)]
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficView {
    pub programs: Vec<TrafficProgramDto>,
    pub status: TrafficStatusDto,
    pub series: TrafficSeriesDto,
    pub adapters: Vec<TrafficAdapterDto>,
    #[serde(default)]
    pub devices: Vec<TrafficDeviceDto>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficConfigRequest {
    #[serde(default)]
    pub paused: Option<bool>,
    #[serde(default)]
    pub default_route_only: Option<bool>,
    #[serde(default)]
    pub device_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficClearResult {
    pub deleted_programs: usize,
    pub view: TrafficView,
}
