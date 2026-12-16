//! P4 新程序联网提醒：本地记录、基线化、观察与通知冷却纯逻辑。
//!
//! 记录保存在 `AppPaths::local_data_dir()/first-seen-programs.json`（schema 1），
//! 兼容旧式顶层裸 JSON 数组（由 `corelib::JsonStateFile` 自动识别并升级）。

use corelib::{clock::now_unix_ms, JsonStateFile, TcpConnection};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub const NEW_PROGRAMS_SCHEMA: u32 = 1;
pub const MAX_NEW_PROGRAM_RECORDS: usize = 2000;
/// 同一程序 24 小时内不重复通知。
pub const NOTIFY_DEDUP_MS: i64 = 24 * 60 * 60 * 1000;
/// 两次提示之间至少间隔 10 秒。
pub const TOAST_COOLDOWN_MS: i64 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewProgramRecord {
    pub path: String,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub first_seen_unix_ms: i64,
    #[serde(default)]
    pub last_seen_unix_ms: i64,
    #[serde(default)]
    pub known: bool,
    /// 启用提醒时已在线的程序：不提醒、显示为基线来源。
    #[serde(default)]
    pub baseline: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notified_unix_ms: Option<i64>,
}

impl NewProgramRecord {
    /// 既非已知也非基线记录才视为“新程序”。
    pub fn is_new(&self) -> bool {
        !self.known && !self.baseline
    }
}

/// 路径归一化键：去空白、去 `\\?\` 前缀、忽略大小写。
pub fn normalize_program_key(path: &str) -> String {
    let trimmed = path.trim();
    trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn program_file_name(path: &str) -> String {
    let trimmed = path.trim();
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    stripped
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(stripped)
        .to_string()
}

/// 从连接扫描结果提取去重后的非空程序路径（保留首次出现的原始写法）。
pub fn connection_paths(connections: &[TcpConnection]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    for conn in connections {
        let path = conn.process.path.trim();
        if path.is_empty() {
            continue;
        }
        if seen.insert(normalize_program_key(path)) {
            paths.push(path.to_string());
        }
    }
    paths
}

pub fn new_program_matches(record: &NewProgramRecord, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    record.process_name.to_ascii_lowercase().contains(&query)
        || record.path.to_ascii_lowercase().contains(&query)
}

pub fn filtered_new_programs<'a>(
    records: &'a [NewProgramRecord],
    query: &str,
    only_new: bool,
) -> Vec<&'a NewProgramRecord> {
    records
        .iter()
        .filter(|record| (!only_new || record.is_new()) && new_program_matches(record, query))
        .collect()
}

/// 单条通知是否应当发出：只针对新程序；尊重 24 小时去重与 10 秒冷却。
#[allow(dead_code)]
pub fn notification_due(
    record: &NewProgramRecord,
    now_ms: i64,
    last_toast_ms: Option<i64>,
) -> bool {
    if !record.is_new() {
        return false;
    }
    if let Some(notified) = record.notified_unix_ms {
        if now_ms.saturating_sub(notified) < NOTIFY_DEDUP_MS {
            return false;
        }
    }
    if let Some(last) = last_toast_ms {
        if now_ms.saturating_sub(last) < TOAST_COOLDOWN_MS {
            return false;
        }
    }
    true
}

/// 收集当前可排队的新程序通知（只应用 24 小时去重并写入通知时间；
/// 10 秒显示冷却由 [`ToastThrottle`] 控制队列消费节奏）。
pub fn collect_due_notifications(records: &mut [NewProgramRecord], now_ms: i64) -> Vec<String> {
    let mut out = Vec::new();
    for record in records.iter_mut() {
        if !record.is_new() {
            continue;
        }
        if let Some(notified) = record.notified_unix_ms {
            if now_ms.saturating_sub(notified) < NOTIFY_DEDUP_MS {
                continue;
            }
        }
        record.notified_unix_ms = Some(now_ms);
        out.push(record.path.clone());
    }
    out
}

/// 提示冷却器：保证两次提示至少间隔 [`TOAST_COOLDOWN_MS`]。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ToastThrottle {
    last_toast_ms: Option<i64>,
}

impl ToastThrottle {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(dead_code)]
    pub fn last_toast_ms(&self) -> Option<i64> {
        self.last_toast_ms
    }

    pub fn can_emit(&self, now_ms: i64) -> bool {
        match self.last_toast_ms {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= TOAST_COOLDOWN_MS,
        }
    }

    pub fn mark_emitted(&mut self, now_ms: i64) {
        self.last_toast_ms = Some(now_ms);
    }
}

/// 新程序本地记录存储。
pub struct NewProgramStore {
    file: JsonStateFile<Vec<NewProgramRecord>>,
    records: Vec<NewProgramRecord>,
    error: Option<String>,
    dirty: bool,
}

impl NewProgramStore {
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let file = JsonStateFile::new(path, NEW_PROGRAMS_SCHEMA);
        let mut store = Self {
            file,
            records: Vec::new(),
            error: None,
            dirty: false,
        };
        match store.file.load() {
            Ok(Some(outcome)) => {
                store.records = outcome.value;
                store.dirty = outcome.needs_rewrite;
                if store.records.len() > MAX_NEW_PROGRAM_RECORDS {
                    store.enforce_cap();
                    store.dirty = true;
                }
            }
            Ok(None) => {}
            Err(err) => store.error = Some(err.to_string()),
        }
        store
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        self.file.path()
    }

    pub fn records(&self) -> &[NewProgramRecord] {
        &self.records
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn has_unsaved_changes(&self) -> bool {
        self.dirty
    }

    pub fn record(&self, path: &str) -> Option<&NewProgramRecord> {
        let key = normalize_program_key(path);
        if key.is_empty() {
            return None;
        }
        self.records
            .iter()
            .find(|record| normalize_program_key(&record.path) == key)
    }

    pub fn save(&mut self) -> Result<(), String> {
        match self.file.save(&self.records) {
            Ok(()) => {
                self.error = None;
                self.dirty = false;
                Ok(())
            }
            Err(err) => {
                let message = err.to_string();
                self.error = Some(message.clone());
                Err(message)
            }
        }
    }

    fn enforce_cap(&mut self) -> bool {
        let mut removed = false;
        while self.records.len() > MAX_NEW_PROGRAM_RECORDS {
            let oldest = self
                .records
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| {
                    a.last_seen_unix_ms
                        .cmp(&b.last_seen_unix_ms)
                        .then(a.first_seen_unix_ms.cmp(&b.first_seen_unix_ms))
                })
                .map(|(index, _)| index);
            match oldest {
                Some(index) => {
                    self.records.remove(index);
                    removed = true;
                }
                None => break,
            }
        }
        removed
    }

    /// 把当前在线程序路径记录为基线（不提醒），返回新增或新标记为基线的条数。
    pub fn enable_baseline(&mut self, current_paths: &[String]) -> usize {
        let now = now_unix_ms();
        let mut changed = 0;
        let mut touched = false;
        for raw in current_paths {
            let path = raw.trim();
            if path.is_empty() {
                continue;
            }
            let key = normalize_program_key(path);
            if let Some(record) = self
                .records
                .iter_mut()
                .find(|record| normalize_program_key(&record.path) == key)
            {
                if !record.baseline {
                    record.baseline = true;
                    changed += 1;
                }
                record.known = true;
                if now > record.last_seen_unix_ms {
                    record.last_seen_unix_ms = now;
                }
                touched = true;
            } else {
                self.records.push(NewProgramRecord {
                    path: path.to_string(),
                    process_name: program_file_name(path),
                    first_seen_unix_ms: now,
                    last_seen_unix_ms: now,
                    known: true,
                    baseline: true,
                    notified_unix_ms: None,
                });
                changed += 1;
                touched = true;
            }
        }
        if self.enforce_cap() {
            touched = true;
        }
        if touched {
            self.dirty = true;
        }
        changed
    }

    /// 仅在模式开启时观察连接；模式关闭时不做任何记录。
    pub fn observe_connections_when(
        &mut self,
        mode_enabled: bool,
        connections: &[TcpConnection],
        now_ms: i64,
    ) -> Vec<String> {
        if !mode_enabled {
            return Vec::new();
        }
        let mut observed: Vec<(String, String, String)> = Vec::new();
        for conn in connections {
            let path = conn.process.path.trim();
            if path.is_empty() {
                continue;
            }
            let key = normalize_program_key(path);
            let name = if conn.process.process_name.trim().is_empty() {
                program_file_name(path)
            } else {
                conn.process.process_name.trim().to_string()
            };
            match observed
                .iter_mut()
                .find(|(existing, _, _)| *existing == key)
            {
                Some((_, _, existing_name)) => {
                    if existing_name.is_empty() && !name.is_empty() {
                        *existing_name = name;
                    }
                }
                None => observed.push((key, path.to_string(), name)),
            }
        }

        let mut new_paths = Vec::new();
        for (key, path, name) in observed {
            match self
                .records
                .iter_mut()
                .find(|record| normalize_program_key(&record.path) == key)
            {
                Some(record) => {
                    if now_ms > record.last_seen_unix_ms {
                        record.last_seen_unix_ms = now_ms;
                        self.dirty = true;
                    }
                    if record.process_name.trim().is_empty() && !name.is_empty() {
                        record.process_name = name;
                        self.dirty = true;
                    }
                }
                None => {
                    self.records.push(NewProgramRecord {
                        path: path.clone(),
                        process_name: name,
                        first_seen_unix_ms: now_ms,
                        last_seen_unix_ms: now_ms,
                        known: false,
                        baseline: false,
                        notified_unix_ms: None,
                    });
                    new_paths.push(path);
                    self.dirty = true;
                }
            }
        }
        if !new_paths.is_empty() && self.enforce_cap() {
            self.dirty = true;
        }
        new_paths
    }

    /// 观察连接（调用方负责仅在模式开启时调用）。
    pub fn observe_connections(
        &mut self,
        connections: &[TcpConnection],
        now_ms: i64,
    ) -> Vec<String> {
        self.observe_connections_when(true, connections, now_ms)
    }

    pub fn mark_known(&mut self, path: &str) -> bool {
        let key = normalize_program_key(path);
        if key.is_empty() {
            return false;
        }
        match self
            .records
            .iter_mut()
            .find(|record| normalize_program_key(&record.path) == key)
        {
            Some(record) => {
                if !record.known {
                    record.known = true;
                    self.dirty = true;
                }
                true
            }
            None => false,
        }
    }

    pub fn mark_all_known(&mut self) -> usize {
        let mut changed = 0;
        for record in &mut self.records {
            if !record.known {
                record.known = true;
                changed += 1;
            }
        }
        if changed > 0 {
            self.dirty = true;
        }
        changed
    }

    pub fn delete(&mut self, path: &str) -> bool {
        let key = normalize_program_key(path);
        if key.is_empty() {
            return false;
        }
        let before = self.records.len();
        self.records
            .retain(|record| normalize_program_key(&record.path) != key);
        let removed = self.records.len() != before;
        if removed {
            self.dirty = true;
        }
        removed
    }

    pub fn clear(&mut self) {
        self.records.clear();
        self.dirty = true;
    }

    #[allow(dead_code)]
    pub fn is_new_path(&self, path: &str) -> bool {
        self.record(path).map(|r| r.is_new()).unwrap_or(false)
    }

    #[allow(dead_code)]
    pub fn new_paths(&self) -> Vec<String> {
        self.records
            .iter()
            .filter(|record| record.is_new())
            .map(|record| record.path.clone())
            .collect()
    }

    /// 给出一批路径中尚未见过（或仍是新程序）的项，去重并忽略空路径。
    #[allow(dead_code)]
    pub fn is_new_paths(&self, paths: &[String]) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for raw in paths {
            let path = raw.trim();
            if path.is_empty() {
                continue;
            }
            let key = normalize_program_key(path);
            if !seen.insert(key.clone()) {
                continue;
            }
            match self
                .records
                .iter()
                .find(|record| normalize_program_key(&record.path) == key)
            {
                Some(record) if !record.is_new() => {}
                _ => out.push(path.to_string()),
            }
        }
        out
    }

    #[allow(dead_code)]
    pub fn mark_notified(&mut self, path: &str, now_ms: i64) -> bool {
        let key = normalize_program_key(path);
        if key.is_empty() {
            return false;
        }
        match self
            .records
            .iter_mut()
            .find(|record| normalize_program_key(&record.path) == key)
        {
            Some(record) => {
                record.notified_unix_ms = Some(now_ms);
                self.dirty = true;
                true
            }
            None => false,
        }
    }

    /// 收集当前应排队提醒的新程序路径，并记录通知时间（24 小时去重）。
    pub fn collect_due_notifications(&mut self, now_ms: i64) -> Vec<String> {
        let out = collect_due_notifications(&mut self.records, now_ms);
        if !out.is_empty() {
            self.dirty = true;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corelib::{ProcessIdentity, TcpState};
    use std::net::SocketAddr;

    fn temp_file(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wag-new-programs-{tag}-{}-{}",
            std::process::id(),
            corelib::clock::compact_timestamp()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("first-seen-programs.json")
    }

    fn conn(pid: u32, name: &str, path: &str) -> TcpConnection {
        TcpConnection {
            ipv6: false,
            local: "192.168.1.2:50000".parse::<SocketAddr>().unwrap(),
            remote: "93.184.216.34:443".parse::<SocketAddr>().unwrap(),
            state: TcpState::Established,
            pid,
            process: ProcessIdentity {
                pid,
                path: path.to_string(),
                process_name: name.to_string(),
            },
        }
    }

    #[test]
    fn baseline_paths_are_not_reported_as_new() {
        let mut store = NewProgramStore::load(temp_file("baseline"));
        let changed =
            store.enable_baseline(&[r"C:\Apps\Browser.exe".to_string(), "  ".to_string()]);
        assert_eq!(changed, 1);
        assert_eq!(store.records().len(), 1);
        let record = &store.records()[0];
        assert!(record.baseline);
        assert!(record.known);
        assert!(!record.is_new());

        let last_before = store.records()[0].last_seen_unix_ms;
        let new_paths = store.observe_connections(
            &[conn(10, "Browser.exe", r"\\?\c:\apps\browser.exe")],
            1_000,
        );
        assert!(new_paths.is_empty());
        assert_eq!(store.records().len(), 1);
        assert_eq!(store.records()[0].last_seen_unix_ms, last_before);

        let future = last_before + 500;
        let new_paths =
            store.observe_connections(&[conn(11, "Browser.exe", r"C:\Apps\Browser.exe")], future);
        assert!(new_paths.is_empty());
        assert_eq!(store.records()[0].last_seen_unix_ms, future);

        // 再次基线化相同路径不会增加记录。
        assert_eq!(
            store.enable_baseline(&[r"C:\Apps\Browser.exe".to_string()]),
            0
        );
        assert_eq!(store.records().len(), 1);
    }

    #[test]
    fn mode_disabled_records_nothing() {
        let mut store = NewProgramStore::load(temp_file("disabled"));
        let new_paths = store.observe_connections_when(
            false,
            &[conn(10, "Browser.exe", r"C:\Apps\Browser.exe")],
            1_000,
        );
        assert!(new_paths.is_empty());
        assert!(store.records().is_empty());
        assert!(!store.has_unsaved_changes());

        let new_paths = store.observe_connections_when(
            true,
            &[conn(10, "Browser.exe", r"C:\Apps\Browser.exe")],
            1_000,
        );
        assert_eq!(new_paths, vec![r"C:\Apps\Browser.exe".to_string()]);
        assert_eq!(store.records().len(), 1);
    }

    #[test]
    fn first_discovery_marks_new_and_merges_multiple_pids() {
        let mut store = NewProgramStore::load(temp_file("discover"));
        let new_paths = store.observe_connections(
            &[
                conn(10, "Browser.exe", r"C:\Apps\Browser.exe"),
                conn(11, "Browser.exe", r"\\?\C:\Apps\Browser.exe"),
                conn(20, "", ""),
            ],
            5_000,
        );
        assert_eq!(new_paths, vec![r"C:\Apps\Browser.exe".to_string()]);
        assert_eq!(store.records().len(), 1);
        let record = &store.records()[0];
        assert_eq!(record.process_name, "Browser.exe");
        assert_eq!(record.first_seen_unix_ms, 5_000);
        assert_eq!(record.last_seen_unix_ms, 5_000);
        assert!(record.is_new());
        assert!(!record.baseline);

        // 第二次观察同一路径（不同 PID）不重复返回，只更新 last_seen。
        let again =
            store.observe_connections(&[conn(12, "Browser.exe", r"c:\apps\browser.exe")], 9_000);
        assert!(again.is_empty());
        assert_eq!(store.records().len(), 1);
        assert_eq!(store.records()[0].first_seen_unix_ms, 5_000);
        assert_eq!(store.records()[0].last_seen_unix_ms, 9_000);
    }

    #[test]
    fn empty_paths_are_ignored() {
        let mut store = NewProgramStore::load(temp_file("empty"));
        let new_paths = store.observe_connections(&[conn(1, "", ""), conn(2, "", "   ")], 1_000);
        assert!(new_paths.is_empty());
        assert!(store.records().is_empty());
        assert!(
            connection_paths(&[conn(1, "a", "  "), conn(2, "b", r"C:\A.exe")])
                .contains(&r"C:\A.exe".to_string())
        );
    }

    #[test]
    fn cap_evicts_oldest_records() {
        let mut store = NewProgramStore::load(temp_file("cap"));
        let mut connections = Vec::new();
        for index in 0..(MAX_NEW_PROGRAM_RECORDS + 5) {
            connections.push(conn(1, "App.exe", &format!(r"C:\Apps\App{index}.exe")));
        }
        // 旧记录时间更早，新批量观察时淘汰最旧。
        let new_paths = store.observe_connections(&connections, 10_000);
        assert_eq!(new_paths.len(), MAX_NEW_PROGRAM_RECORDS + 5);
        assert_eq!(store.records().len(), MAX_NEW_PROGRAM_RECORDS);

        // 先以递增时间写入 2000 条，再写入新记录淘汰旧记录。
        let mut store = NewProgramStore::load(temp_file("cap2"));
        for index in 0..MAX_NEW_PROGRAM_RECORDS {
            store.observe_connections(
                &[conn(1, "App.exe", &format!(r"C:\Old\Old{index}.exe"))],
                1_000 + index as i64,
            );
        }
        assert_eq!(store.records().len(), MAX_NEW_PROGRAM_RECORDS);
        let added =
            store.observe_connections(&[conn(1, "New.exe", r"C:\New\Fresh.exe")], 1_000_000);
        assert_eq!(added, vec![r"C:\New\Fresh.exe".to_string()]);
        assert_eq!(store.records().len(), MAX_NEW_PROGRAM_RECORDS);
        assert!(store.record(r"C:\New\Fresh.exe").is_some());
        assert!(store.record(r"C:\Old\Old0.exe").is_none());
        assert!(store.record(r"C:\Old\Old1.exe").is_some());
    }

    #[test]
    fn mark_known_delete_and_clear() {
        let mut store = NewProgramStore::load(temp_file("mutations"));
        store.observe_connections(
            &[
                conn(1, "A.exe", r"C:\Apps\A.exe"),
                conn(2, "B.exe", r"C:\Apps\B.exe"),
                conn(3, "C.exe", r"C:\Apps\C.exe"),
            ],
            1_000,
        );
        assert_eq!(store.new_paths().len(), 3);
        assert!(store.is_new_path(r"C:\Apps\A.exe"));
        assert!(store.mark_known(r"\\?\c:\apps\a.exe"));
        assert!(!store.is_new_path(r"C:\Apps\A.exe"));
        assert_eq!(store.new_paths().len(), 2);
        assert_eq!(store.mark_all_known(), 2);
        assert_eq!(store.mark_all_known(), 0);
        assert!(store.new_paths().is_empty());

        assert!(store.delete(r"C:\Apps\B.exe"));
        assert!(!store.delete(r"C:\Apps\B.exe"));
        assert_eq!(store.records().len(), 2);

        store.clear();
        assert!(store.records().is_empty());
        assert!(store.record(r"C:\Apps\C.exe").is_none());
    }

    #[test]
    fn new_paths_helper_filters_known_and_dedups() {
        let mut store = NewProgramStore::load(temp_file("helper"));
        store.observe_connections(&[conn(1, "A.exe", r"C:\Apps\A.exe")], 1_000);
        store.mark_known(r"C:\Apps\A.exe");
        let query = vec![
            r"C:\Apps\A.exe".to_string(),
            r"C:\Apps\B.exe".to_string(),
            r"C:\Apps\b.exe".to_string(),
            " ".to_string(),
        ];
        assert_eq!(
            store.is_new_paths(&query),
            vec![r"C:\Apps\B.exe".to_string()]
        );
    }

    #[test]
    fn notification_cooldown_and_24h_dedup() {
        let record = NewProgramRecord {
            path: r"C:\Apps\A.exe".to_string(),
            process_name: "A.exe".to_string(),
            first_seen_unix_ms: 0,
            last_seen_unix_ms: 0,
            known: false,
            baseline: false,
            notified_unix_ms: None,
        };
        assert!(notification_due(&record, 100_000, None));
        assert!(!notification_due(&record, 100_000, Some(95_000)));
        assert!(notification_due(&record, 100_000, Some(90_000)));

        let mut notified = record.clone();
        notified.notified_unix_ms = Some(100_000);
        assert!(!notification_due(
            &notified,
            100_000 + NOTIFY_DEDUP_MS - 1,
            None
        ));
        assert!(notification_due(&notified, 100_000 + NOTIFY_DEDUP_MS, None));

        let mut known = record.clone();
        known.known = true;
        assert!(!notification_due(&known, 100_000, None));
        let mut baseline = record;
        baseline.baseline = true;
        assert!(!notification_due(&baseline, 100_000, None));
    }

    #[test]
    fn collect_due_notifications_marks_and_dedups() {
        let mut records = vec![
            NewProgramRecord {
                path: r"C:\Apps\A.exe".to_string(),
                process_name: "A.exe".to_string(),
                first_seen_unix_ms: 0,
                last_seen_unix_ms: 0,
                known: false,
                baseline: false,
                notified_unix_ms: None,
            },
            NewProgramRecord {
                path: r"C:\Apps\Known.exe".to_string(),
                process_name: "Known.exe".to_string(),
                first_seen_unix_ms: 0,
                last_seen_unix_ms: 0,
                known: true,
                baseline: false,
                notified_unix_ms: None,
            },
        ];
        let first = collect_due_notifications(&mut records, 100_000);
        assert_eq!(first, vec![r"C:\Apps\A.exe".to_string()]);
        assert_eq!(records[0].notified_unix_ms, Some(100_000));
        assert!(collect_due_notifications(&mut records, 100_000 + NOTIFY_DEDUP_MS - 1).is_empty());
        assert_eq!(
            collect_due_notifications(&mut records, 100_000 + NOTIFY_DEDUP_MS),
            vec![r"C:\Apps\A.exe".to_string()]
        );
    }

    #[test]
    fn toast_throttle_enforces_ten_second_spacing() {
        let mut throttle = ToastThrottle::new();
        assert!(throttle.can_emit(1_000));
        throttle.mark_emitted(1_000);
        assert_eq!(throttle.last_toast_ms(), Some(1_000));
        assert!(!throttle.can_emit(1_000 + TOAST_COOLDOWN_MS - 1));
        assert!(throttle.can_emit(1_000 + TOAST_COOLDOWN_MS));
        throttle.mark_emitted(11_000);
        assert!(!throttle.can_emit(15_000));
        assert!(throttle.can_emit(21_000));
    }

    #[test]
    fn legacy_bare_json_array_loads_and_rewrites() {
        let path = temp_file("legacy");
        let legacy = serde_json::json!([
            {
                "path": r"C:\Legacy\Old.exe",
                "processName": "Old.exe",
                "firstSeenUnixMs": 111,
                "lastSeenUnixMs": 222,
                "known": false,
                "baseline": false,
                "notifiedUnixMs": 333
            }
        ]);
        std::fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        let mut store = NewProgramStore::load(&path);
        assert!(store.error().is_none());
        assert_eq!(store.records().len(), 1);
        assert_eq!(store.records()[0].path, r"C:\Legacy\Old.exe");
        assert_eq!(store.records()[0].last_seen_unix_ms, 222);
        assert_eq!(store.records()[0].notified_unix_ms, Some(333));
        assert!(store.has_unsaved_changes());

        store.save().unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("\"schema\""));
        let reloaded = NewProgramStore::load(&path);
        assert_eq!(reloaded.records().len(), 1);
        assert!(!reloaded.has_unsaved_changes());
    }

    #[test]
    fn store_roundtrip_and_missing_file() {
        let path = temp_file("roundtrip");
        let mut store = NewProgramStore::load(&path);
        assert!(store.error().is_none());
        assert!(!store.path().exists());
        store.observe_connections(&[conn(1, "A.exe", r"C:\Apps\A.exe")], 1_000);
        store.save().unwrap();
        assert!(path.is_file());

        let reloaded = NewProgramStore::load(&path);
        assert_eq!(reloaded.records().len(), 1);
        assert_eq!(reloaded.records()[0].path, r"C:\Apps\A.exe");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
