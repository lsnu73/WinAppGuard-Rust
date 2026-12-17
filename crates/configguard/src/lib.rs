//! 本机配置完整性：只读采集 hosts、WinINET 代理/PAC、WinHTTP、组策略代理与 DNS 服务器，
//! 与用户确认的基线比较并产生变化事件；不修改任何系统配置。

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_SZ, REG_VALUE_TYPE,
};

pub const KIND_HOSTS: &str = "hosts";
pub const KIND_PROXY: &str = "proxy";
pub const KIND_PAC: &str = "pac";
pub const KIND_WINHTTP: &str = "winhttp";
pub const KIND_POLICY: &str = "policy";
pub const KIND_DNS: &str = "dns";

pub const ALERT_COOLDOWN_MS: i64 = 10 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEntry {
    pub kind: String,
    pub scope: String,
    pub value: String,
    pub summary: String,
}

impl ConfigEntry {
    pub fn key(&self) -> String {
        format!("{}|{}", self.kind, self.scope)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigChange {
    pub time_unix_ms: i64,
    pub kind: String,
    pub scope: String,
    pub summary: String,
    pub old_value: String,
    pub new_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigItem {
    pub kind: String,
    pub scope: String,
    pub current: String,
    pub baseline: String,
    pub baseline_exists: bool,
    pub changed: bool,
    pub severity: String,
}

fn deserialize_baseline_time<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RawTime {
        Int(i64),
        Str(String),
    }
    let raw = Option::<RawTime>::deserialize(deserializer)?;
    Ok(match raw {
        None => None,
        Some(RawTime::Int(value)) => Some(value),
        Some(RawTime::Str(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else if let Ok(value) = trimmed.parse::<i64>() {
                Some(value)
            } else {
                chrono::DateTime::parse_from_rfc3339(trimmed)
                    .ok()
                    .map(|dt| dt.timestamp_millis())
            }
        }
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigState {
    #[serde(
        default,
        alias = "baselineUtc",
        deserialize_with = "deserialize_baseline_time"
    )]
    pub baseline_unix_ms: Option<i64>,
    pub baseline: Vec<ConfigEntry>,
    pub observed: Vec<ConfigEntry>,
}

/// 归一化 hosts 内容：去掉注释、保留合法 IP 行、名字小写排序。
pub fn normalize_hosts(lines: &[String]) -> String {
    let mut entries = Vec::new();
    for raw in lines {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(address) = parts.next() else {
            continue;
        };
        if address.parse::<IpAddr>().is_err() {
            continue;
        }
        let mut names: Vec<String> = parts
            .map(|name| name.to_lowercase())
            .filter(|name| !name.is_empty())
            .collect();
        if names.is_empty() {
            continue;
        }
        names.sort();
        names.dedup();
        entries.push(format!("{address} {}", names.join(",")));
    }
    entries.sort();
    entries.join("\n")
}

/// 只读采集当前本机配置快照。
pub fn collect_snapshot() -> Vec<ConfigEntry> {
    let mut result = Vec::new();
    result.push(collect_hosts());
    result.extend(collect_user_proxies());
    if let Some(entry) = collect_winhttp() {
        result.push(entry);
    }
    if let Some(entry) = collect_policy() {
        result.push(entry);
    }
    result.extend(collect_dns());
    result.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.scope.cmp(&b.scope)));
    result
}

fn collect_hosts() -> ConfigEntry {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let etc = PathBuf::from(root)
        .join("System32")
        .join("drivers")
        .join("etc");
    let mut lines = Vec::new();
    for name in ["hosts", "hosts.ics"] {
        if let Ok(content) = fs::read_to_string(etc.join(name)) {
            lines.extend(content.lines().map(str::to_string));
        }
    }
    let value = normalize_hosts(&lines);
    ConfigEntry {
        kind: KIND_HOSTS.to_string(),
        scope: String::new(),
        summary: truncate(&value.replace('\n', "; "), 240),
        value,
    }
}

fn collect_user_proxies() -> Vec<ConfigEntry> {
    let mut entries = Vec::new();
    let Some(users) = open_key(HKEY_USERS, "", KEY_READ | KEY_WOW64_64KEY) else {
        return entries;
    };
    for sid in enum_subkeys(users) {
        if sid.ends_with("_Classes") {
            continue;
        }
        let subkey = format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let Some(key) = open_key(users, &subkey, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        let enable = query_dword(key, "ProxyEnable").unwrap_or(0);
        let server = query_string(key, "ProxyServer").unwrap_or_default();
        let server = server.trim().to_string();
        let auto = query_dword(key, "AutoDetect").unwrap_or(0);
        let pac = query_string(key, "AutoConfigURL").unwrap_or_default();
        let pac = pac.trim().to_string();
        entries.push(ConfigEntry {
            kind: KIND_PROXY.to_string(),
            scope: sid.clone(),
            value: format!("enable={enable};server={server};auto={auto}"),
            summary: format!(
                "enable={enable}; server={}; auto={auto}",
                if server.is_empty() { "-" } else { &server }
            ),
        });
        entries.push(ConfigEntry {
            kind: KIND_PAC.to_string(),
            scope: sid,
            value: pac.clone(),
            summary: pac,
        });
    }
    // SAFETY: 句柄来自 RegOpenKeyExW。
    unsafe {
        RegCloseKey(users);
    }
    entries.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.scope.cmp(&b.scope)));
    entries
}

fn collect_winhttp() -> Option<ConfigEntry> {
    let key = open_key(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections",
        KEY_READ | KEY_WOW64_64KEY,
    )?;
    let bytes = query_binary(key, "WinHttpSettings").unwrap_or_default();
    let value: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    Some(ConfigEntry {
        kind: KIND_WINHTTP.to_string(),
        scope: String::new(),
        summary: truncate(&value, 48),
        value,
    })
}

fn collect_policy() -> Option<ConfigEntry> {
    let path = r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
    match open_key(HKEY_LOCAL_MACHINE, path, KEY_READ | KEY_WOW64_64KEY) {
        Some(key) => {
            let enable = query_dword(key, "ProxyEnable").unwrap_or(0);
            let server = query_string(key, "ProxyServer")
                .unwrap_or_default()
                .trim()
                .to_string();
            let pac = query_string(key, "AutoConfigURL")
                .unwrap_or_default()
                .trim()
                .to_string();
            Some(ConfigEntry {
                kind: KIND_POLICY.to_string(),
                scope: String::new(),
                value: format!("enable={enable};server={server};pac={pac}"),
                summary: format!(
                    "enable={enable}; server={}; pac={}",
                    if server.is_empty() { "-" } else { &server },
                    if pac.is_empty() { "-" } else { &pac }
                ),
            })
        }
        None => Some(ConfigEntry {
            kind: KIND_POLICY.to_string(),
            scope: String::new(),
            value: "enable=0;server=;pac=".to_string(),
            summary: String::new(),
        }),
    }
}

fn collect_dns() -> Vec<ConfigEntry> {
    let path = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    let Some(interfaces) = open_key(HKEY_LOCAL_MACHINE, path, KEY_READ | KEY_WOW64_64KEY) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for guid in enum_subkeys(interfaces) {
        let Some(key) = open_key(interfaces, &guid, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        let static_dns = query_string(key, "NameServer").unwrap_or_default();
        let dhcp_dns = query_string(key, "DhcpNameServer").unwrap_or_default();
        let servers = if static_dns.trim().is_empty() {
            dhcp_dns.trim().to_string()
        } else {
            static_dns.trim().to_string()
        };
        if !servers.is_empty() {
            entries.push(ConfigEntry {
                kind: KIND_DNS.to_string(),
                scope: guid,
                summary: servers.clone(),
                value: servers,
            });
        }
    }
    // SAFETY: 句柄来自 RegOpenKeyExW。
    unsafe {
        RegCloseKey(interfaces);
    }
    entries.sort_by(|a, b| a.scope.cmp(&b.scope));
    entries
}

fn truncate(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        value.to_string()
    } else {
        let mut out: String = value.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open_key(root: HKEY, path: &str, sam: u32) -> Option<HKEY> {
    let wide_path = wide(path);
    let mut handle: HKEY = null_mut();
    // SAFETY: wide_path 以 NUL 结尾，handle 输出有效。
    let rc = unsafe { RegOpenKeyExW(root, wide_path.as_ptr(), 0, sam, &mut handle) };
    if rc == ERROR_SUCCESS && !handle.is_null() {
        Some(handle)
    } else {
        None
    }
}

fn enum_subkeys(key: HKEY) -> Vec<String> {
    let mut names = Vec::new();
    let mut index = 0u32;
    loop {
        let mut buffer = vec![0u16; 256];
        let mut len = buffer.len() as u32;
        // SAFETY: buffer 可写，len 输入输出有效；其余输出参数传空。
        let rc = unsafe {
            RegEnumKeyExW(
                key,
                index,
                buffer.as_mut_ptr(),
                &mut len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            break;
        }
        buffer.truncate(len as usize);
        names.push(String::from_utf16_lossy(&buffer));
        index += 1;
    }
    names
}

fn query_raw(key: HKEY, name: &str) -> Option<(REG_VALUE_TYPE, Vec<u8>)> {
    let wide_name = wide(name);
    let mut value_type: REG_VALUE_TYPE = 0;
    let mut size: u32 = 0;
    // SAFETY: 首次调用探测大小。
    let rc = unsafe {
        RegQueryValueExW(
            key,
            wide_name.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc != ERROR_SUCCESS || size == 0 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    // SAFETY: buffer 大小与探测一致。
    let rc = unsafe {
        RegQueryValueExW(
            key,
            wide_name.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            buffer.as_mut_ptr(),
            &mut size,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    buffer.truncate(size as usize);
    Some((value_type, buffer))
}

fn query_string(key: HKEY, name: &str) -> Option<String> {
    let (value_type, bytes) = query_raw(key, name)?;
    if value_type != REG_SZ || bytes.len() < 2 {
        return None;
    }
    let (chunks, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = chunks
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|u| *u != 0)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn query_dword(key: HKEY, name: &str) -> Option<u32> {
    let (value_type, bytes) = query_raw(key, name)?;
    if value_type != REG_DWORD || bytes.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn query_binary(key: HKEY, name: &str) -> Option<Vec<u8>> {
    let (_, bytes) = query_raw(key, name)?;
    Some(bytes)
}

fn is_default(entry: &ConfigEntry) -> bool {
    match entry.kind.as_str() {
        KIND_HOSTS => entry.value.trim().is_empty(),
        KIND_PROXY => entry.value == "enable=0;server=;auto=0",
        KIND_PAC => entry.value.trim().is_empty(),
        KIND_WINHTTP => entry.value.trim().is_empty(),
        KIND_POLICY => entry.value == "enable=0;server=;pac=",
        KIND_DNS => entry.value.trim().is_empty(),
        _ => entry.value.trim().is_empty(),
    }
}

/// 本机配置完整性分析器：维护基线、上次观察值与告警冷却。
pub struct ConfigAnalyzer {
    baseline_unix_ms: Option<i64>,
    baseline: BTreeMap<String, ConfigEntry>,
    observed: BTreeMap<String, ConfigEntry>,
    last_alert: HashMap<String, i64>,
}

impl Default for ConfigAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigAnalyzer {
    pub fn new() -> Self {
        Self {
            baseline_unix_ms: None,
            baseline: BTreeMap::new(),
            observed: BTreeMap::new(),
            last_alert: HashMap::new(),
        }
    }

    pub fn load(state: ConfigState) -> Self {
        let mut analyzer = Self {
            baseline_unix_ms: state.baseline_unix_ms,
            ..Self::new()
        };
        for entry in state.baseline {
            analyzer.baseline.insert(entry.key(), entry);
        }
        for entry in state.observed {
            analyzer.observed.insert(entry.key(), entry);
        }
        if analyzer.observed.is_empty() {
            analyzer.observed = analyzer.baseline.clone();
        }
        analyzer
    }

    pub fn export_state(&self) -> ConfigState {
        ConfigState {
            baseline_unix_ms: self.baseline_unix_ms,
            baseline: self.baseline.values().cloned().collect(),
            observed: self.observed.values().cloned().collect(),
        }
    }

    pub fn has_baseline(&self) -> bool {
        self.baseline_unix_ms.is_some() && !self.baseline.is_empty()
    }

    pub fn baseline_count(&self) -> usize {
        self.baseline.len()
    }

    pub fn baseline_unix_ms(&self) -> Option<i64> {
        self.baseline_unix_ms
    }

    pub fn set_baseline(&mut self, entries: &[ConfigEntry], now_unix_ms: i64) {
        self.baseline.clear();
        self.observed.clear();
        self.last_alert.clear();
        self.baseline_unix_ms = Some(now_unix_ms);
        for entry in entries {
            self.baseline.insert(entry.key(), entry.clone());
            self.observed.insert(entry.key(), entry.clone());
        }
    }

    pub fn compare(&mut self, current: &[ConfigEntry], now_unix_ms: i64) -> Vec<ConfigChange> {
        let mut unique: BTreeMap<String, ConfigEntry> = BTreeMap::new();
        for entry in current {
            unique.insert(entry.key(), entry.clone());
        }
        if !self.has_baseline() {
            self.set_baseline(current, now_unix_ms);
            return Vec::new();
        }

        let mut changes = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for (key, entry) in unique {
            seen.insert(key.clone());
            match self.observed.get(&key) {
                None => {
                    self.observed.insert(key.clone(), entry.clone());
                    if !self.baseline.contains_key(&key) && !is_default(&entry) {
                        changes.push(ConfigChange {
                            time_unix_ms: now_unix_ms,
                            kind: entry.kind.clone(),
                            scope: entry.scope.clone(),
                            summary: format!("新增配置: {}", entry.summary),
                            old_value: String::new(),
                            new_value: entry.value.clone(),
                        });
                    }
                }
                Some(previous) if previous.value == entry.value => {}
                Some(previous) => {
                    let old_value = previous.value.clone();
                    let old_summary = previous.summary.clone();
                    self.observed.insert(key.clone(), entry.clone());
                    changes.push(ConfigChange {
                        time_unix_ms: now_unix_ms,
                        kind: entry.kind.clone(),
                        scope: entry.scope.clone(),
                        summary: format!(
                            "配置变化: {} -> {}",
                            if old_summary.is_empty() {
                                "-"
                            } else {
                                &old_summary
                            },
                            if entry.summary.is_empty() {
                                "-"
                            } else {
                                &entry.summary
                            }
                        ),
                        old_value,
                        new_value: entry.value.clone(),
                    });
                }
            }
        }
        for key in self.observed.keys().cloned().collect::<Vec<_>>() {
            if !seen.contains(&key) {
                self.observed.remove(&key);
            }
        }

        let mut emitted = Vec::new();
        for change in changes {
            let key = format!("{}|{}", change.kind, change.scope);
            if let Some(last) = self.last_alert.get(&key) {
                if now_unix_ms - *last < ALERT_COOLDOWN_MS {
                    continue;
                }
            }
            self.last_alert.insert(key, now_unix_ms);
            emitted.push(change);
        }
        emitted
    }

    pub fn build_items(&self, current: &[ConfigEntry]) -> Vec<ConfigItem> {
        let mut map: BTreeMap<String, ConfigEntry> = BTreeMap::new();
        for entry in current {
            map.insert(entry.key(), entry.clone());
        }
        for (key, baseline) in &self.baseline {
            map.entry(key.clone()).or_insert_with(|| ConfigEntry {
                kind: baseline.kind.clone(),
                scope: baseline.scope.clone(),
                value: String::new(),
                summary: String::new(),
            });
        }
        let mut items = Vec::new();
        for (key, entry) in map {
            let baseline = self.baseline.get(&key);
            let current_value = if entry.value.is_empty() && !current.iter().any(|c| c.key() == key)
            {
                String::new()
            } else {
                entry.value.clone()
            };
            let baseline_value = baseline.map(|b| b.value.clone()).unwrap_or_default();
            let baseline_exists = baseline.is_some();
            let changed = !baseline_exists || baseline_value != current_value;
            let severity = match entry.kind.as_str() {
                KIND_HOSTS | KIND_PROXY | KIND_PAC | KIND_POLICY => "high",
                _ => "medium",
            };
            items.push(ConfigItem {
                kind: entry.kind,
                scope: entry.scope,
                current: current_value,
                baseline: baseline_value,
                baseline_exists,
                changed,
                severity: severity.to_string(),
            });
        }
        items
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, scope: &str, value: &str) -> ConfigEntry {
        ConfigEntry {
            kind: kind.to_string(),
            scope: scope.to_string(),
            value: value.to_string(),
            summary: value.to_string(),
        }
    }

    #[test]
    fn hosts_normalization_ignores_comments_invalid_and_sorts() {
        let lines = vec![
            "127.0.0.1 localhost".to_string(),
            "# comment".to_string(),
            "  10.0.0.1  B.Test a.test # inline".to_string(),
            "not-an-ip bad".to_string(),
            "::1 localhost".to_string(),
            "10.0.0.2".to_string(),
        ];
        let normalized = normalize_hosts(&lines);
        assert_eq!(
            normalized,
            "10.0.0.1 a.test,b.test\n127.0.0.1 localhost\n::1 localhost"
        );
        assert_eq!(normalize_hosts(&[]), "");
    }

    #[test]
    fn first_compare_sets_baseline_then_reports_changes_with_cooldown() {
        let mut analyzer = ConfigAnalyzer::new();
        let base = vec![
            entry(KIND_HOSTS, "", "127.0.0.1 localhost"),
            entry(KIND_PROXY, "S-1", "enable=0;server=;auto=0"),
        ];
        assert!(!analyzer.has_baseline());
        assert!(analyzer.compare(&base, 1000).is_empty());
        assert!(analyzer.has_baseline());
        assert_eq!(analyzer.baseline_count(), 2);

        // 相同配置无变化
        assert!(analyzer.compare(&base, 2000).is_empty());

        // 基线变化产生一条事件
        let mut changed = base.clone();
        changed[0].value = "10.0.0.1 evil.test".to_string();
        changed[0].summary = "10.0.0.1 evil.test".to_string();
        let changes = analyzer.compare(&changed, 3000);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].kind, KIND_HOSTS);
        assert_eq!(changes[0].new_value, "10.0.0.1 evil.test");

        // 冷却期内再次变化被抑制
        changed[0].value = "10.0.0.1 evil2.test".to_string();
        assert!(analyzer.compare(&changed, 4000).is_empty());
        // 超过 10 分钟后再次变化重新告警
        changed[0].value = "10.0.0.1 evil3.test".to_string();
        let later = 3000 + ALERT_COOLDOWN_MS + 1;
        assert_eq!(analyzer.compare(&changed, later).len(), 1);
    }

    #[test]
    fn non_default_new_entry_reports_added_and_rebaseline_resets() {
        let mut analyzer = ConfigAnalyzer::new();
        let base = vec![entry(KIND_HOSTS, "", "127.0.0.1 localhost")];
        analyzer.compare(&base, 1000);

        // 新出现一个默认代理配置（不告警）与新 DNS（告警）
        let mut current = base.clone();
        current.push(entry(KIND_PROXY, "S-1", "enable=0;server=;auto=0"));
        assert!(analyzer.compare(&current, 2000).is_empty());

        current.push(entry(KIND_DNS, "IF-1", "8.8.8.8"));
        let changes = analyzer.compare(&current, 3000);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].kind, KIND_DNS);
        assert!(changes[0].old_value.is_empty());

        analyzer.set_baseline(&current, 4000);
        assert_eq!(analyzer.export_state().baseline.len(), 3);
        assert!(analyzer.compare(&current, 5000).is_empty());
        let items = analyzer.build_items(&current);
        assert!(items.iter().all(|i| !i.changed));
    }

    #[test]
    fn state_roundtrip_and_changed_items_after_drift() {
        let state = ConfigState {
            baseline_unix_ms: Some(100),
            baseline: vec![entry(KIND_HOSTS, "", "orig")],
            observed: vec![entry(KIND_HOSTS, "", "orig")],
        };
        let analyzer = ConfigAnalyzer::load(state);
        assert!(analyzer.has_baseline());
        let current = vec![entry(KIND_HOSTS, "", "changed")];
        let items = analyzer.build_items(&current);
        assert_eq!(items.len(), 1);
        assert!(items[0].changed);
        assert_eq!(items[0].current, "changed");
        assert_eq!(items[0].baseline, "orig");
        assert_eq!(items[0].severity, "high");
        let exported = analyzer.export_state();
        assert_eq!(exported.baseline_unix_ms, Some(100));
        assert_eq!(exported.baseline[0].value, "orig");
    }

    #[test]
    fn collect_snapshot_contains_hosts_and_policy() {
        let snapshot = collect_snapshot();
        assert!(snapshot.iter().any(|e| e.kind == KIND_HOSTS));
        assert!(snapshot.iter().any(|e| e.kind == KIND_POLICY));
        let hosts = snapshot.iter().filter(|e| e.kind == KIND_HOSTS).count();
        assert_eq!(hosts, 1);
    }
}
