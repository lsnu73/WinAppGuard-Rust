use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_PROFILES: usize = 512;
const MAX_LIST_ITEMS: usize = 64;
const FILE_SCHEMA: u32 = 1;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// 程序画像：只保存进程路径、时间、运行次数及子进程/端口/域名元数据。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProgramProfile {
    pub path: String,
    pub name: String,
    pub first_seen_unix_ms: i64,
    pub last_seen_unix_ms: i64,
    pub run_count: u64,
    pub child_names: Vec<String>,
    pub observed_ports: Vec<u16>,
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lolbin_rule: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProfileFile {
    schema: u32,
    profiles: Vec<ProgramProfile>,
}

#[derive(Debug, Default)]
pub struct ProgramProfileStore {
    path: Option<PathBuf>,
    profiles: HashMap<String, ProgramProfile>,
}

impl ProgramProfileStore {
    /// 从磁盘加载画像；文件缺失或损坏时以空表启动（损坏文件改名保留）。
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut store = Self {
            path: Some(path),
            profiles: HashMap::new(),
        };
        let _ = store.reload();
        store
    }

    pub fn new_in_memory() -> Self {
        Self {
            path: None,
            profiles: HashMap::new(),
        }
    }

    pub fn observe_process(&mut self, path: &str, name: &str, now_ms: i64) {
        let key = normalize_key(path);
        if key.is_empty() {
            return;
        }
        let entry = self.entry_for(path, name, now_ms);
        entry.last_seen_unix_ms = entry.last_seen_unix_ms.max(now_ms);
        entry.run_count = entry.run_count.saturating_add(1);
        if !name.trim().is_empty() {
            entry.name = name.trim().to_string();
        }
        self.trim_profiles();
    }

    /// 记录进程命中的 LOLBin 规则 ID（仅规则标识，不保存命令行原文）。
    pub fn set_lolbin_rule(&mut self, path: &str, rule: &str, now_ms: i64) {
        let key = normalize_key(path);
        if key.is_empty() {
            return;
        }
        let rule = rule.trim();
        if rule.is_empty() {
            return;
        }
        let derived_name = name_from_path(path);
        let entry = self.entry_for(path, &derived_name, now_ms);
        entry.last_seen_unix_ms = entry.last_seen_unix_ms.max(now_ms);
        entry.lolbin_rule = Some(rule.to_string());
        self.trim_profiles();
    }

    pub fn observe_child(&mut self, parent_path: &str, child_name: &str, now_ms: i64) {
        let key = normalize_key(parent_path);
        if key.is_empty() {
            return;
        }
        let derived_name = name_from_path(parent_path);
        let entry = self.entry_for(parent_path, &derived_name, now_ms);
        entry.last_seen_unix_ms = entry.last_seen_unix_ms.max(now_ms);
        let child = child_name.trim();
        if !child.is_empty() && !contains_ignore_case(&entry.child_names, child) {
            entry.child_names.push(child.to_string());
            if entry.child_names.len() > MAX_LIST_ITEMS {
                let overflow = entry.child_names.len() - MAX_LIST_ITEMS;
                entry.child_names.drain(0..overflow);
            }
        }
        self.trim_profiles();
    }

    pub fn observe_network(
        &mut self,
        path: &str,
        now_ms: i64,
        remote_port: Option<u16>,
        domain: Option<&str>,
    ) {
        let key = normalize_key(path);
        if key.is_empty() {
            return;
        }
        let derived_name = name_from_path(path);
        let entry = self.entry_for(path, &derived_name, now_ms);
        entry.last_seen_unix_ms = entry.last_seen_unix_ms.max(now_ms);
        if let Some(port) = remote_port {
            if port != 0 && !entry.observed_ports.contains(&port) {
                entry.observed_ports.push(port);
                if entry.observed_ports.len() > MAX_LIST_ITEMS {
                    let overflow = entry.observed_ports.len() - MAX_LIST_ITEMS;
                    entry.observed_ports.drain(0..overflow);
                }
            }
        }
        if let Some(domain) = domain.map(str::trim).filter(|value| !value.is_empty()) {
            if !contains_ignore_case(&entry.domains, domain) {
                entry.domains.push(domain.to_string());
                if entry.domains.len() > MAX_LIST_ITEMS {
                    let overflow = entry.domains.len() - MAX_LIST_ITEMS;
                    entry.domains.drain(0..overflow);
                }
            }
        }
        self.trim_profiles();
    }

    pub fn get(&self, path: &str) -> Option<&ProgramProfile> {
        self.profiles.get(&normalize_key(path))
    }

    pub fn profiles(&self) -> Vec<ProgramProfile> {
        let mut list: Vec<ProgramProfile> = self.profiles.values().cloned().collect();
        list.sort_by(|a, b| {
            b.last_seen_unix_ms.cmp(&a.last_seen_unix_ms).then_with(|| {
                a.path
                    .to_ascii_lowercase()
                    .cmp(&b.path.to_ascii_lowercase())
            })
        });
        list
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    pub fn clear(&mut self) {
        self.profiles.clear();
    }

    /// 原子保存：同目录临时文件写入 + sync_all 后重命名覆盖目标。
    pub fn save(&self) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
        }

        let mut profiles = self.profiles();
        profiles.truncate(MAX_PROFILES);
        for profile in &mut profiles {
            bound_profile(profile);
        }
        let payload = ProfileFile {
            schema: FILE_SCHEMA,
            profiles,
        };
        let json = serde_json::to_string_pretty(&payload).map_err(|err| err.to_string())?;

        let mut tmp_name = path.as_os_str().to_os_string();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        tmp_name.push(format!(".tmp-{}-{}", std::process::id(), seq));
        let tmp_path = PathBuf::from(tmp_name);
        let write_result = (|| -> Result<(), String> {
            let mut file = fs::File::create(&tmp_path).map_err(|err| err.to_string())?;
            file.write_all(json.as_bytes())
                .map_err(|err| err.to_string())?;
            file.sync_all().map_err(|err| err.to_string())?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.to_string());
        }
        Ok(())
    }

    pub fn reload(&mut self) -> Result<(), String> {
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.profiles.clear();
                return Ok(());
            }
            Err(err) => return Err(err.to_string()),
        };

        let parsed = parse_profiles(&raw);
        match parsed {
            Ok(profiles) => {
                self.profiles.clear();
                for profile in profiles {
                    if profile.path.trim().is_empty() {
                        continue;
                    }
                    self.profiles.insert(normalize_key(&profile.path), profile);
                }
                self.trim_profiles();
                Ok(())
            }
            Err(message) => {
                backup_corrupt(&path);
                self.profiles.clear();
                Err(message)
            }
        }
    }

    fn entry_for(&mut self, path: &str, name: &str, now_ms: i64) -> &mut ProgramProfile {
        let key = normalize_key(path);
        let trimmed_path = path.trim().to_string();
        let trimmed_name = if name.trim().is_empty() {
            name_from_path(path)
        } else {
            name.trim().to_string()
        };
        let entry = self.profiles.entry(key).or_insert_with(|| ProgramProfile {
            path: trimmed_path,
            name: trimmed_name,
            first_seen_unix_ms: now_ms,
            last_seen_unix_ms: now_ms,
            run_count: 0,
            child_names: Vec::new(),
            observed_ports: Vec::new(),
            domains: Vec::new(),
            lolbin_rule: None,
        });
        if entry.first_seen_unix_ms == 0 {
            entry.first_seen_unix_ms = now_ms;
        }
        if now_ms >= 0 && now_ms < entry.first_seen_unix_ms {
            entry.first_seen_unix_ms = now_ms;
        }
        entry
    }

    fn trim_profiles(&mut self) {
        if self.profiles.len() <= MAX_PROFILES {
            return;
        }
        let mut sorted: Vec<(String, i64)> = self
            .profiles
            .iter()
            .map(|(key, profile)| (key.clone(), profile.last_seen_unix_ms))
            .collect();
        sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (key, _) in sorted.into_iter().skip(MAX_PROFILES) {
            self.profiles.remove(&key);
        }
    }
}

fn parse_profiles(raw: &str) -> Result<Vec<ProgramProfile>, String> {
    if let Ok(file) = serde_json::from_str::<ProfileFile>(raw) {
        if file.schema > FILE_SCHEMA {
            return Err(format!(
                "程序画像 schema {} 高于当前支持的 {}",
                file.schema, FILE_SCHEMA
            ));
        }
        return Ok(file.profiles);
    }
    serde_json::from_str::<Vec<ProgramProfile>>(raw).map_err(|err| err.to_string())
}

fn bound_profile(profile: &mut ProgramProfile) {
    if profile.child_names.len() > MAX_LIST_ITEMS {
        let overflow = profile.child_names.len() - MAX_LIST_ITEMS;
        profile.child_names.drain(0..overflow);
    }
    if profile.observed_ports.len() > MAX_LIST_ITEMS {
        let overflow = profile.observed_ports.len() - MAX_LIST_ITEMS;
        profile.observed_ports.drain(0..overflow);
    }
    if profile.domains.len() > MAX_LIST_ITEMS {
        let overflow = profile.domains.len() - MAX_LIST_ITEMS;
        profile.domains.drain(0..overflow);
    }
}

fn normalize_key(path: &str) -> String {
    path.trim().to_ascii_lowercase()
}

fn name_from_path(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"');
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_string()
}

fn contains_ignore_case(list: &[String], value: &str) -> bool {
    list.iter().any(|item| item.eq_ignore_ascii_case(value))
}

fn backup_corrupt(path: &Path) {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".corrupt-{stamp}"));
    let _ = fs::rename(path, PathBuf::from(name));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wag-processmon-profile-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn observe_process_child_network_and_save_reload_roundtrip() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("profiles.json");
        let mut store = ProgramProfileStore::load(&path);
        assert_eq!(store.len(), 0);

        store.observe_process(r"C:\Apps\Browser.exe", "Browser.exe", 1000);
        store.observe_process(r"c:\apps\browser.exe", "Browser.exe", 2000);
        store.observe_child(r"C:\Apps\Browser.exe", "cmd.exe", 2500);
        store.observe_child(r"C:\Apps\Browser.exe", "cmd.exe", 2600);
        store.observe_network(r"C:\Apps\Browser.exe", 3000, Some(443), Some("example.com"));
        store.observe_network(r"C:\Apps\Browser.exe", 3100, Some(443), Some("EXAMPLE.com"));

        let profile = store.get(r"c:\apps\browser.exe").unwrap();
        assert_eq!(profile.path, r"C:\Apps\Browser.exe");
        assert_eq!(profile.name, "Browser.exe");
        assert_eq!(profile.first_seen_unix_ms, 1000);
        assert_eq!(profile.last_seen_unix_ms, 3100);
        assert_eq!(profile.run_count, 2);
        assert_eq!(profile.child_names, vec!["cmd.exe".to_string()]);
        assert_eq!(profile.observed_ports, vec![443]);
        assert_eq!(profile.domains, vec!["example.com".to_string()]);

        store.save().unwrap();
        let mut reloaded = ProgramProfileStore::load(&path);
        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded.get(r"C:\Apps\Browser.exe"), Some(profile));
        reloaded.reload().unwrap();
        assert_eq!(reloaded.len(), 1);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn in_memory_store_save_is_noop_and_lists_are_bounded() {
        let mut store = ProgramProfileStore::new_in_memory();
        for i in 0..100 {
            store.observe_child(r"C:\Apps\Parent.exe", &format!("child{i}.exe"), i);
            store.observe_network(
                r"C:\Apps\Parent.exe",
                i,
                Some((1000 + i) as u16),
                Some(&format!("d{i}.example")),
            );
        }
        store.save().unwrap();
        let profile = store.get(r"C:\Apps\Parent.exe").unwrap();
        assert_eq!(profile.child_names.len(), MAX_LIST_ITEMS);
        assert_eq!(profile.observed_ports.len(), MAX_LIST_ITEMS);
        assert_eq!(profile.domains.len(), MAX_LIST_ITEMS);
        assert_eq!(profile.child_names.last().unwrap(), "child99.exe");
    }

    #[test]
    fn corrupt_file_is_backed_up_and_reload_returns_error() {
        let dir = temp_dir("corrupt");
        let path = dir.join("profiles.json");
        fs::write(&path, b"{not json").unwrap();
        let mut store = ProgramProfileStore::new_in_memory();
        store.path = Some(path.clone());
        assert!(store.reload().is_err());
        assert_eq!(store.len(), 0);
        assert!(!path.exists());
        let backups: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"))
            .collect();
        assert_eq!(backups.len(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn profiles_capped_at_512_most_recent() {
        let mut store = ProgramProfileStore::new_in_memory();
        for i in 0..600 {
            store.observe_process(&format!(r"C:\Apps\p{i}.exe"), "p.exe", i);
        }
        assert_eq!(store.len(), 512);
        assert!(store.get(r"C:\Apps\p0.exe").is_none());
        assert!(store.get(r"C:\Apps\p599.exe").is_some());
    }

    #[test]
    fn lolbin_rule_roundtrip_and_old_json_compat() {
        let dir = temp_dir("lolbin");
        let path = dir.join("profiles.json");
        let mut store = ProgramProfileStore::load(&path);
        store.observe_process(r"C:\Windows\System32\cmd.exe", "cmd.exe", 1000);
        store.set_lolbin_rule(r"C:\Windows\System32\cmd.exe", " lolbin:cmd ", 1100);
        store.set_lolbin_rule(r"C:\Windows\System32\cmd.exe", "   ", 1200);
        let profile = store.get(r"c:\windows\system32\cmd.exe").unwrap();
        assert_eq!(profile.lolbin_rule.as_deref(), Some("lolbin:cmd"));
        assert_eq!(profile.last_seen_unix_ms, 1100);
        assert_eq!(profile.run_count, 1, "设置规则不应重复计入运行次数");

        store.save().unwrap();
        let mut reloaded = ProgramProfileStore::load(&path);
        let loaded = reloaded.get(r"C:\Windows\System32\cmd.exe").unwrap();
        assert_eq!(loaded.lolbin_rule.as_deref(), Some("lolbin:cmd"));
        reloaded.reload().unwrap();
        assert_eq!(
            reloaded
                .get(r"C:\Windows\System32\cmd.exe")
                .unwrap()
                .lolbin_rule
                .as_deref(),
            Some("lolbin:cmd")
        );

        // 旧版 JSON 没有 lolbinRule 字段：应能安全加载为 None。
        let legacy = r#"{
            "schema": 1,
            "profiles": [{
                "path": "C:\\Legacy\\App.exe",
                "name": "App.exe",
                "firstSeenUnixMs": 100,
                "lastSeenUnixMs": 200,
                "runCount": 3,
                "childNames": ["a.exe"],
                "observedPorts": [443],
                "domains": ["example.com"]
            }]
        }"#;
        let legacy_path = dir.join("legacy.json");
        fs::write(&legacy_path, legacy).unwrap();
        let legacy_store = ProgramProfileStore::load(&legacy_path);
        let loaded = legacy_store.get(r"C:\Legacy\App.exe").unwrap();
        assert_eq!(loaded.lolbin_rule, None);
        assert_eq!(loaded.run_count, 3);
        assert_eq!(loaded.domains, vec!["example.com".to_string()]);

        // 无规则时序列化不写入 lolbinRule 键。
        let mut plain = ProgramProfileStore::new_in_memory();
        plain.observe_process(r"C:\Apps\Plain.exe", "Plain.exe", 1);
        let json = serde_json::to_string(&plain.profiles()).unwrap();
        assert!(
            !json.contains("lolbinRule"),
            "未命中规则时不应输出 lolbinRule: {json}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_saves_use_unique_temp_names_and_leave_no_leftovers() {
        let dir = temp_dir("concurrent-save");
        let path = dir.join("profiles.json");
        let stores: Vec<std::sync::Arc<ProgramProfileStore>> = (0..4)
            .map(|writer| {
                let mut store = ProgramProfileStore::load(&path);
                store.observe_process(&format!(r"C:\Apps\w{writer}.exe"), "w.exe", writer);
                std::sync::Arc::new(store)
            })
            .collect();
        let mut handles = Vec::new();
        for store in stores {
            handles.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    store.save().unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        let reloaded = ProgramProfileStore::load(&path);
        assert_eq!(reloaded.len(), 1);
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "并发保存后不应残留临时文件: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(dir);
    }
}
