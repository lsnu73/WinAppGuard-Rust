//! 独立可选 DNS 监控（DNS 绕过计数 + DNS TTL 追踪）。

use serde::{Deserialize, Serialize};

/// 默认保留的 TTL 域名记录数量。
pub const DNS_MONITOR_DEFAULT_MAX_RECORDS: u32 = 512;
/// 允许设置的最少记录数量。
pub const DNS_MONITOR_MIN_MAX_RECORDS: u32 = 16;
/// 允许设置的最多记录数量。
pub const DNS_MONITOR_MAX_MAX_RECORDS: u32 = 10_000;

fn default_max_records() -> u32 {
    DNS_MONITOR_DEFAULT_MAX_RECORDS
}

/// 将最大记录数限制到允许范围。
pub fn clamp_dns_monitor_max_records(value: u32) -> u32 {
    value.clamp(
        DNS_MONITOR_MIN_MAX_RECORDS,
        DNS_MONITOR_MAX_MAX_RECORDS,
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsMonitorSettingsDto {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_records")]
    pub max_records: u32,
}

impl Default for DnsMonitorSettingsDto {
    fn default() -> Self {
        Self {
            enabled: false,
            max_records: default_max_records(),
        }
    }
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
    #[serde(default)]
    pub max_records: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_default_uses_default_max_records_and_legacy_json_loads_default() {
        let settings = DnsMonitorSettingsDto::default();
        assert!(!settings.enabled);
        assert_eq!(settings.max_records, DNS_MONITOR_DEFAULT_MAX_RECORDS);

        let legacy: DnsMonitorSettingsDto = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
        assert!(legacy.enabled);
        assert_eq!(legacy.max_records, DNS_MONITOR_DEFAULT_MAX_RECORDS);
    }

    #[test]
    fn max_records_clamp_enforces_bounds() {
        assert_eq!(clamp_dns_monitor_max_records(0), DNS_MONITOR_MIN_MAX_RECORDS);
        assert_eq!(
            clamp_dns_monitor_max_records(DNS_MONITOR_MIN_MAX_RECORDS - 1),
            DNS_MONITOR_MIN_MAX_RECORDS
        );
        assert_eq!(clamp_dns_monitor_max_records(512), 512);
        assert_eq!(
            clamp_dns_monitor_max_records(DNS_MONITOR_MAX_MAX_RECORDS + 1),
            DNS_MONITOR_MAX_MAX_RECORDS
        );
    }
}
