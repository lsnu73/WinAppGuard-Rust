use super::*;

pub(super) fn parse_iso8601_ms(raw: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(raw.trim())
        .ok()
        .map(|dt| dt.timestamp_millis())
}

/// 读取 C# 4.x/6.x 写入的 schema/data 状态（字段名与块结构不同）。
pub(super) fn load_legacy_csharp_state(path: &std::path::Path) -> Option<AntiScanState> {
    let raw = std::fs::read_to_string(path).ok()?;
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw.as_str());
    let root: serde_json::Value = serde_json::from_str(raw).ok()?;
    let data = root.get("data")?;
    let settings = data.get("settings")?.as_object()?;
    let blocks_raw = data
        .get("blocks")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    let settings_legacy = settings.contains_key("blockMinutes")
        || settings.contains_key("allowlist")
        || settings.contains_key("version");
    let blocks_legacy = blocks_raw
        .iter()
        .any(|item| item.get("address").is_some() || item.get("blockedUntilUtc").is_some());
    if !settings_legacy && !blocks_legacy {
        return None;
    }
    let enabled = settings
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let sensitivity = settings
        .get("sensitivity")
        .and_then(|v| v.as_str())
        .unwrap_or("standard")
        .to_string();
    let detect_udp = settings
        .get("detectUdp")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let detect_icmp = settings
        .get("detectIcmp")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let auto_block = settings
        .get("autoBlock")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let block_minutes = settings
        .get("blockMinutes")
        .or_else(|| settings.get("blockTtlMinutes"))
        .and_then(|v| v.as_u64())
        .unwrap_or(10) as u32;
    let allow_list = settings
        .get("allowlist")
        .or_else(|| settings.get("allowList"))
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut blocks = Vec::new();
    for item in blocks_raw {
        if let Ok(block) = serde_json::from_value::<AntiScanBlockDto>(item.clone()) {
            blocks.push(block);
            continue;
        }
        let Some(address) = item.get("address").and_then(|v| v.as_str()) else {
            continue;
        };
        if address.trim().is_empty() {
            continue;
        }
        let expires = item
            .get("blockedUntilUtc")
            .and_then(|v| v.as_str())
            .and_then(parse_iso8601_ms)
            .unwrap_or(0);
        let summary = item
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        blocks.push(AntiScanBlockDto {
            source_ip: address.trim().to_string(),
            created_unix_ms: 0,
            expires_unix_ms: expires,
            summary,
        });
    }
    Some(AntiScanState {
        settings: AntiScanSettingsDto {
            enabled,
            sensitivity,
            detect_udp,
            detect_icmp,
            auto_block,
            block_ttl_minutes: block_minutes,
            allow_list,
        },
        events: Vec::new(),
        blocks,
    })
}
