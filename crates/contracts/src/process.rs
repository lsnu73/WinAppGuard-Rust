//! 进程健康与程序画像 IPC DTO。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessProfileDto {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub first_seen_unix_ms: i64,
    #[serde(default)]
    pub last_seen_unix_ms: i64,
    #[serde(default)]
    pub run_count: u64,
    #[serde(default)]
    pub child_names: Vec<String>,
    #[serde(default)]
    pub observed_ports: Vec<u16>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub lolbin_rule: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessProfilesView {
    #[serde(default)]
    pub profiles: Vec<ProcessProfileDto>,
    #[serde(default)]
    pub total: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessHealthDto {
    #[serde(default)]
    pub monitor_running: bool,
    #[serde(default)]
    pub table_entries: usize,
    #[serde(default)]
    pub events_seen: u64,
    #[serde(default)]
    pub events_lost: u64,
    #[serde(default)]
    pub lolbin_matches: u64,
    #[serde(default)]
    pub profile_count: usize,
}
