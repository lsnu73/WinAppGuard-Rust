use super::*;

pub(super) fn parse_iso8601_ms(raw: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(raw.trim())
        .ok()
        .map(|dt| dt.timestamp_millis())
}

pub(super) fn json_string_array(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// 读取 C# 4.x/6.x 写入的 schema/data 局域网状态（设备/信任/封禁字段不同）。
pub(super) fn load_legacy_csharp_state(path: &std::path::Path) -> Option<LanState> {
    let raw = std::fs::read_to_string(path).ok()?;
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw.as_str());
    let root: serde_json::Value = serde_json::from_str(raw).ok()?;
    let data = root.get("data")?.as_object()?;
    let settings = data.get("settings").and_then(|v| v.as_object());
    let legacy_markers = data.contains_key("trustedDevices")
        || data.contains_key("trustedDnsServers")
        || data.contains_key("dhcpServers")
        || data.contains_key("gateways")
        || data.contains_key("baselineReadyUtc")
        || data.contains_key("dnsBaselineReadyUtc")
        || settings.is_some_and(|obj| obj.contains_key("dhcpBlockEnabled"));
    if !legacy_markers {
        return None;
    }
    let retention_days = settings
        .and_then(|obj| obj.get("retentionDays"))
        .and_then(|v| v.as_u64())
        .unwrap_or(7) as u32;
    let auto_block_dhcp = settings
        .and_then(|obj| obj.get("dhcpBlockEnabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let enabled = settings
        .and_then(|obj| obj.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut trusted = json_string_array(data.get("trusted"));
    trusted.extend(json_string_array(data.get("trustedDevices")));
    trusted.extend(json_string_array(data.get("trustedDnsServers")));
    let mut blocks = Vec::new();
    if let Some(items) = data.get("blocks").and_then(|v| v.as_array()) {
        for item in items {
            if let Ok(block) = serde_json::from_value::<LanBlockDto>(item.clone()) {
                blocks.push(block);
                continue;
            }
            let Some(server_ip) = item
                .get("serverIp")
                .or_else(|| item.get("sourceIp"))
                .and_then(|v| v.as_str())
            else {
                continue;
            };
            if server_ip.trim().is_empty() {
                continue;
            }
            let expires = item
                .get("untilUtc")
                .or_else(|| item.get("expiresUtc"))
                .and_then(|v| v.as_str())
                .and_then(parse_iso8601_ms)
                .unwrap_or(0);
            let summary = item
                .get("reason")
                .or_else(|| item.get("summary"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            blocks.push(LanBlockDto {
                source_ip: server_ip.trim().to_string(),
                category: "dhcp".to_string(),
                created_unix_ms: 0,
                expires_unix_ms: expires,
                summary,
            });
        }
    }
    let mut devices = Vec::new();
    if let Some(items) = data.get("devices").and_then(|v| v.as_array()) {
        for item in items {
            if let Ok(device) = serde_json::from_value::<LanDeviceDto>(item.clone()) {
                devices.push(device);
                continue;
            }
            let mac = item
                .get("mac")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if mac.is_empty() {
                continue;
            }
            let ip = item
                .get("ip")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let hostname = item
                .get("name")
                .or_else(|| item.get("hostname"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let vendor = item
                .get("vendor")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let first = item
                .get("firstSeenUtc")
                .and_then(|v| v.as_str())
                .and_then(parse_iso8601_ms)
                .unwrap_or(0);
            let last = item
                .get("lastSeenUtc")
                .and_then(|v| v.as_str())
                .and_then(parse_iso8601_ms)
                .unwrap_or(first);
            devices.push(LanDeviceDto {
                mac,
                ip,
                hostname,
                vendor,
                trusted: false,
                first_seen_unix_ms: first,
                last_seen_unix_ms: last,
            });
        }
    }
    Some(LanState {
        settings: LanSettingsDto {
            enabled,
            auto_block_dhcp,
            retention_days,
        },
        trusted,
        events: Vec::new(),
        blocks,
        devices,
    })
}
