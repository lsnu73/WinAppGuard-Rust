//! 本机配置完整性服务：基线建立、周期比较、变化事件 JSONL 持久化与查询。

use configguard::{ConfigAnalyzer, ConfigEntry, ConfigItem, ConfigState};
use contracts::{ConfigEventDto, ConfigIntegrityStatusDto, ConfigIntegrityView, ConfigItemDto};
use corelib::{AppPaths, FileLog, JsonStateFile, JsonlEventLog};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const CONFIG_SCHEMA: u32 = 1;
const MAX_EVENTS: usize = 500;
const SLEEP_CHUNK: Duration = Duration::from_millis(50);

fn sleep_interruptible(stop: &AtomicBool, total: Duration) -> bool {
    let deadline = Instant::now() + total;
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        thread::sleep((deadline - now).min(SLEEP_CHUNK));
    }
}

struct ConfigRuntime {
    analyzer: ConfigAnalyzer,
    current: Vec<ConfigEntry>,
    events: Vec<ConfigEventDto>,
    running: bool,
    last_error: Option<String>,
}

struct ConfigInner {
    state_file: JsonStateFile<ConfigState>,
    event_log: JsonlEventLog<ConfigEventDto>,
    log: FileLog,
    interval: Duration,
    runtime: Mutex<ConfigRuntime>,
    last_persisted: Mutex<Option<ConfigState>>,
    stop: AtomicBool,
}

impl ConfigInner {
    fn lock(&self) -> MutexGuard<'_, ConfigRuntime> {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn collect_once(&self, entries: &[ConfigEntry], now_ms: i64) -> ConfigIntegrityView {
        let mut runtime = self.lock();
        let before = runtime.analyzer.export_state();
        let changes = runtime.analyzer.compare(entries, now_ms);
        let after = runtime.analyzer.export_state();
        let state_changed = before != after;
        let has_changes = !changes.is_empty();
        runtime.current = entries.to_vec();

        for change in changes {
            let event = ConfigEventDto {
                time_unix_ms: change.time_unix_ms,
                kind: change.kind,
                scope: change.scope,
                summary: change.summary,
                old_value: change.old_value,
                new_value: change.new_value,
            };
            if let Err(err) = self.event_log.append(&event) {
                let message = format!("追加配置变化事件失败: {err}");
                self.log.error("WAG-CONFIG-003", &message);
                runtime.last_error = Some(message);
            }
            runtime.events.push(event);
        }
        if runtime.events.len() > MAX_EVENTS {
            let excess = runtime.events.len() - MAX_EVENTS;
            runtime.events.drain(..excess);
        }
        let already_persisted = self
            .last_persisted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            == Some(&after);
        if (state_changed || has_changes) && !already_persisted {
            match self.state_file.save(&after) {
                Ok(()) => {
                    *self
                        .last_persisted
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(after);
                }
                Err(err) => {
                    let message = format!("保存配置完整性状态失败: {err}");
                    self.log.error("WAG-CONFIG-004", &message);
                    runtime.last_error = Some(message);
                }
            }
        }
        build_view(&runtime)
    }
}

fn build_view(runtime: &ConfigRuntime) -> ConfigIntegrityView {
    let items = runtime.analyzer.build_items(&runtime.current);
    let item_count = items.len();
    let changed_count = items.iter().filter(|item| item.changed).count();
    let status = ConfigIntegrityStatusDto {
        baseline_ready: runtime.analyzer.has_baseline(),
        baseline_unix_ms: runtime.analyzer.baseline_unix_ms(),
        item_count,
        changed_count,
        event_count: runtime.events.len(),
        last_error: runtime.last_error.clone(),
    };
    ConfigIntegrityView {
        status,
        items: items.into_iter().map(map_item).collect(),
        events: runtime.events.clone(),
    }
}

fn map_item(item: ConfigItem) -> ConfigItemDto {
    ConfigItemDto {
        kind: item.kind,
        scope: item.scope,
        current: item.current,
        baseline: item.baseline,
        baseline_exists: item.baseline_exists,
        changed: item.changed,
        severity: item.severity,
    }
}

/// 本机配置完整性服务：`config/state.json` 保存基线与观察值，`config/events.jsonl` 追加变化事件。
pub struct ConfigIntegrityService {
    inner: Arc<ConfigInner>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl ConfigIntegrityService {
    pub fn new(paths: &AppPaths, log: FileLog, interval: Duration) -> Self {
        let config_dir = paths.service_data_dir().join("config");
        let state_file = JsonStateFile::new(config_dir.join("state.json"), CONFIG_SCHEMA);
        let event_log = JsonlEventLog::new(config_dir.join("events.jsonl"), None);

        let mut last_error: Option<String> = None;
        let mut loaded_from_file = false;
        let loaded_state = match state_file.load() {
            Ok(Some(outcome)) => {
                loaded_from_file = true;
                outcome.value
            }
            Ok(None) => ConfigState::default(),
            Err(err) => {
                log.warn(
                    "WAG-CONFIG-901",
                    format!("读取配置完整性状态失败，使用默认基线: {err}"),
                );
                last_error = Some(err.to_string());
                ConfigState::default()
            }
        };
        let last_persisted = if loaded_from_file {
            Some(loaded_state.clone())
        } else {
            None
        };
        let events = match event_log.tail(MAX_EVENTS) {
            Ok(events) => events,
            Err(err) => {
                log.warn(
                    "WAG-CONFIG-902",
                    format!("读取配置完整性事件失败，忽略历史事件: {err}"),
                );
                if last_error.is_none() {
                    last_error = Some(err.to_string());
                }
                Vec::new()
            }
        };
        let analyzer = ConfigAnalyzer::load(loaded_state);
        let current = analyzer.export_state().observed;

        Self {
            inner: Arc::new(ConfigInner {
                state_file,
                event_log,
                log,
                interval,
                runtime: Mutex::new(ConfigRuntime {
                    analyzer,
                    current,
                    events,
                    running: false,
                    last_error,
                }),
                last_persisted: Mutex::new(last_persisted),
                stop: AtomicBool::new(false),
            }),
            thread: Mutex::new(None),
        }
    }

    pub fn start(&self) -> Result<String, String> {
        {
            let mut runtime = self.inner.lock();
            if runtime.running {
                return Ok("本机配置完整性检查已在运行".to_string());
            }
            runtime.running = true;
        }
        self.inner.stop.store(false, Ordering::SeqCst);

        let snapshot = configguard::collect_snapshot();
        let now = corelib::clock::now_unix_ms();
        self.inner.collect_once(&snapshot, now);

        let inner = self.inner.clone();
        let handle = match thread::Builder::new()
            .name("wag-config-integrity".to_string())
            .spawn(move || config_monitor_loop(inner))
        {
            Ok(handle) => handle,
            Err(err) => {
                let message = format!("创建配置完整性检查线程失败: {err}");
                self.inner.log.error("WAG-CONFIG-002", &message);
                self.inner.stop.store(true, Ordering::SeqCst);
                let mut runtime = self.inner.lock();
                runtime.running = false;
                runtime.last_error = Some(message.clone());
                return Err(message);
            }
        };
        *self.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        self.inner
            .log
            .info("WAG-CONFIG-001", "本机配置完整性检查已启动");
        Ok("本机配置基线检查已启动".to_string())
    }

    pub fn stop(&self) {
        let was_running = {
            let mut runtime = self.inner.lock();
            let was_running = runtime.running;
            runtime.running = false;
            was_running
        };
        self.inner.stop.store(true, Ordering::SeqCst);
        let handle = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        if was_running {
            let state = self.inner.lock().analyzer.export_state();
            let already_persisted = self
                .inner
                .last_persisted
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                == Some(&state);
            if !already_persisted {
                match self.inner.state_file.save(&state) {
                    Ok(()) => {
                        *self
                            .inner
                            .last_persisted
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some(state);
                    }
                    Err(err) => {
                        let message = format!("停止时保存配置完整性状态失败: {err}");
                        self.inner.log.error("WAG-CONFIG-005", &message);
                        self.inner.lock().last_error = Some(message);
                    }
                }
            }
        }
    }

    pub fn query(&self) -> ConfigIntegrityView {
        let runtime = self.inner.lock();
        build_view(&runtime)
    }

    pub fn clear_events(&self) -> ConfigIntegrityView {
        let mut runtime = self.inner.lock();
        runtime.events.clear();
        if let Err(err) = self.inner.event_log.clear() {
            let message = format!("清空配置完整性事件失败: {err}");
            self.inner.log.error("WAG-CONFIG-006", &message);
            runtime.last_error = Some(message);
        }
        build_view(&runtime)
    }

    pub fn rebaseline(&self) -> ConfigIntegrityView {
        let entries = configguard::collect_snapshot();
        let now = corelib::clock::now_unix_ms();
        let mut runtime = self.inner.lock();
        runtime.analyzer.set_baseline(&entries, now);
        runtime.current = entries;
        let state = runtime.analyzer.export_state();
        runtime.last_error = None;
        match self.inner.state_file.save(&state) {
            Ok(()) => {
                *self
                    .inner
                    .last_persisted
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(state);
            }
            Err(err) => {
                let message = format!("保存配置完整性基线失败: {err}");
                self.inner.log.error("WAG-CONFIG-007", &message);
                runtime.last_error = Some(message);
            }
        }
        build_view(&runtime)
    }

    pub fn collect_once_for_test(
        &self,
        entries: &[ConfigEntry],
        now_ms: i64,
    ) -> ConfigIntegrityView {
        self.inner.collect_once(entries, now_ms)
    }
}

impl Drop for ConfigIntegrityService {
    fn drop(&mut self) {
        self.stop();
    }
}

fn config_monitor_loop(inner: Arc<ConfigInner>) {
    while !inner.stop.load(Ordering::SeqCst) {
        if !sleep_interruptible(&inner.stop, inner.interval) {
            break;
        }
        let snapshot = configguard::collect_snapshot();
        let now = corelib::clock::now_unix_ms();
        inner.collect_once(&snapshot, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;

    fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-svc-config-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
        (paths, base)
    }

    fn new_service(paths: &AppPaths) -> ConfigIntegrityService {
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        ConfigIntegrityService::new(paths, log, Duration::from_secs(30))
    }

    fn entry(kind: &str, scope: &str, value: &str) -> ConfigEntry {
        ConfigEntry {
            kind: kind.to_string(),
            scope: scope.to_string(),
            value: value.to_string(),
            summary: value.to_string(),
        }
    }

    fn cleanup(service: ConfigIntegrityService, base: PathBuf) {
        drop(service);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn baseline_is_established_and_persisted() {
        let (paths, base) = temp_paths("baseline");
        let service = new_service(&paths);
        let base_entries = vec![
            entry("hosts", "", "127.0.0.1 localhost"),
            entry("proxy", "S-1", "enable=0;server=;auto=0"),
        ];

        let view = service.collect_once_for_test(&base_entries, 1_000);
        assert!(view.status.baseline_ready);
        assert_eq!(view.status.baseline_unix_ms, Some(1_000));
        assert_eq!(view.status.item_count, 2);
        assert_eq!(view.status.changed_count, 0);
        assert_eq!(view.status.event_count, 0);
        assert!(view.status.last_error.is_none());
        assert!(view
            .items
            .iter()
            .all(|item| !item.changed && item.baseline_exists));
        assert!(view.events.is_empty());

        let state_path = paths.service_data_dir().join("config").join("state.json");
        assert!(state_path.is_file());
        let raw = fs::read_to_string(&state_path).unwrap();
        assert!(raw.contains("127.0.0.1 localhost"));

        cleanup(service, base);
    }

    #[test]
    fn change_emits_event_and_persists_jsonl_across_restart() {
        let (paths, base) = temp_paths("change");
        let service = new_service(&paths);
        let base_entries = vec![entry("hosts", "", "127.0.0.1 localhost")];
        service.collect_once_for_test(&base_entries, 1_000);

        let changed = vec![entry("hosts", "", "10.0.0.1 evil.test")];
        let view = service.collect_once_for_test(&changed, 2_000);
        assert_eq!(view.status.changed_count, 1);
        assert_eq!(view.status.event_count, 1);
        let event = &view.events[0];
        assert_eq!(event.time_unix_ms, 2_000);
        assert_eq!(event.kind, "hosts");
        assert_eq!(event.scope, "");
        assert_eq!(event.old_value, "127.0.0.1 localhost");
        assert_eq!(event.new_value, "10.0.0.1 evil.test");
        assert!(event.summary.contains("配置变化"));
        let item = view.items.iter().find(|i| i.kind == "hosts").unwrap();
        assert!(item.changed);
        assert_eq!(item.current, "10.0.0.1 evil.test");
        assert_eq!(item.baseline, "127.0.0.1 localhost");
        assert_eq!(item.severity, "high");

        let events_path = paths.service_data_dir().join("config").join("events.jsonl");
        let raw = fs::read_to_string(&events_path).unwrap();
        let lines: Vec<ConfigEventDto> = raw
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines, vec![event.clone()]);

        drop(service);
        let restarted = new_service(&paths);
        let view = restarted.query();
        assert!(view.status.baseline_ready);
        assert_eq!(view.status.baseline_unix_ms, Some(1_000));
        assert_eq!(view.status.changed_count, 1);
        assert_eq!(view.status.event_count, 1);
        assert_eq!(view.events[0], *event);
        let item = view.items.iter().find(|i| i.kind == "hosts").unwrap();
        assert!(item.changed);
        assert_eq!(item.current, "10.0.0.1 evil.test");

        // 相同快照不再产生事件
        let view = restarted.collect_once_for_test(&changed, 3_000);
        assert_eq!(view.status.event_count, 1);

        cleanup(restarted, base);
    }

    #[test]
    fn clear_events_and_rebaseline_reset_expected_state() {
        let (paths, base) = temp_paths("clear");
        let service = new_service(&paths);
        let base_entries = vec![entry("hosts", "", "127.0.0.1 localhost")];
        service.collect_once_for_test(&base_entries, 1_000);
        let changed = vec![entry("hosts", "", "10.0.0.1 evil.test")];
        let view = service.collect_once_for_test(&changed, 2_000);
        assert_eq!(view.status.event_count, 1);
        assert_eq!(view.status.changed_count, 1);

        let view = service.rebaseline();
        assert_eq!(view.status.changed_count, 0);
        assert!(view.status.baseline_ready);
        assert!(view.status.baseline_unix_ms.is_some());
        assert_ne!(view.status.baseline_unix_ms, Some(1_000));
        assert!(view.items.iter().all(|item| !item.changed));
        assert!(view.status.last_error.is_none());
        assert_eq!(view.status.event_count, 1);

        let view = service.clear_events();
        assert_eq!(view.status.event_count, 0);
        assert!(view.events.is_empty());
        assert!(view.status.baseline_ready);
        assert!(!paths
            .service_data_dir()
            .join("config")
            .join("events.jsonl")
            .exists());

        drop(service);
        let restarted = new_service(&paths);
        let view = restarted.query();
        assert_eq!(view.status.event_count, 0);
        assert!(view.status.baseline_ready);

        cleanup(restarted, base);
    }

    #[test]
    fn corrupt_state_and_events_do_not_crash() {
        let (paths, base) = temp_paths("corrupt");
        let config_dir = paths.service_data_dir().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(config_dir.join("state.json"), "{ broken json").unwrap();
        let valid = ConfigEventDto {
            time_unix_ms: 1_234,
            kind: "hosts".to_string(),
            scope: String::new(),
            summary: "old".to_string(),
            old_value: "a".to_string(),
            new_value: "b".to_string(),
        };
        fs::write(
            config_dir.join("events.jsonl"),
            format!("not-json\n{}\n", serde_json::to_string(&valid).unwrap()),
        )
        .unwrap();

        let service = new_service(&paths);
        let view = service.query();
        assert!(!view.status.baseline_ready);
        assert!(view.status.last_error.is_some());
        assert_eq!(view.status.event_count, 1);
        assert_eq!(view.events[0], valid);

        let backups: Vec<_> = fs::read_dir(&config_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"))
            .collect();
        assert_eq!(backups.len(), 1);

        let view = service.collect_once_for_test(&[entry("hosts", "", "x")], 5_000);
        assert!(view.status.baseline_ready);
        assert_eq!(view.status.baseline_unix_ms, Some(5_000));

        let view = service.rebaseline();
        assert!(view.status.last_error.is_none());
        assert!(view.status.baseline_ready);

        cleanup(service, base);
    }

    #[test]
    fn event_cache_keeps_latest_500() {
        let (paths, base) = temp_paths("cap");
        let config_dir = paths.service_data_dir().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let mut content = String::new();
        for i in 0..505i64 {
            let event = ConfigEventDto {
                time_unix_ms: i,
                kind: "hosts".to_string(),
                scope: String::new(),
                summary: format!("event-{i}"),
                old_value: String::new(),
                new_value: format!("v{i}"),
            };
            content.push_str(&serde_json::to_string(&event).unwrap());
            content.push('\n');
        }
        fs::write(config_dir.join("events.jsonl"), content).unwrap();

        let service = new_service(&paths);
        let view = service.query();
        assert_eq!(view.status.event_count, 500);
        assert_eq!(view.events.first().unwrap().time_unix_ms, 5);
        assert_eq!(view.events.last().unwrap().time_unix_ms, 504);

        service.collect_once_for_test(&[entry("hosts", "", "base")], 1_000);
        let view = service.collect_once_for_test(&[entry("hosts", "", "changed")], 2_000);
        assert_eq!(view.status.event_count, 500);
        assert_eq!(view.events.last().unwrap().time_unix_ms, 2_000);
        assert_eq!(view.events.last().unwrap().new_value, "changed");
        assert_eq!(view.events.first().unwrap().time_unix_ms, 6);

        cleanup(service, base);
    }
}
