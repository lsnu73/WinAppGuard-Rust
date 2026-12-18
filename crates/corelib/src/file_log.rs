use crate::clock::now_local;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct FileLog {
    inner: Arc<Inner>,
}

struct Inner {
    name: String,
    dir: PathBuf,
    retain_days: i64,
    stderr_tx: Option<SyncSender<Vec<u8>>>,
    gate: Mutex<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    fn label(self) -> &'static str {
        match self {
            LogLevel::Info => "INFO ",
            LogLevel::Warn => "WARN ",
            LogLevel::Error => "ERROR",
        }
    }
}

impl FileLog {
    /// 按天分文件写入 `<dir>/<name>-YYYYMMDD.log`，并清理超过 `retain_days` 天的旧日志。
    pub fn new(name: impl Into<String>, dir: impl Into<PathBuf>, retain_days: i64) -> Self {
        let inner = Inner {
            name: name.into(),
            dir: dir.into(),
            retain_days,
            stderr_tx: None,
            gate: Mutex::new(()),
        };
        let _ = fs::create_dir_all(&inner.dir);
        let log = Self {
            inner: Arc::new(inner),
        };
        log.cleanup_old();
        log
    }

    /// 额外把日志回显到 stderr；使用有界后台队列，控制台暂停/选中时不会阻塞业务线程。
    pub fn with_stderr(mut self) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(256);
            if std::thread::Builder::new()
                .name("wag-log-stderr".to_string())
                .spawn(move || {
                    let mut stderr = std::io::stderr();
                    while let Ok(chunk) = rx.recv() {
                        let _ = stderr.write_all(&chunk);
                        let _ = stderr.flush();
                    }
                })
                .is_ok()
            {
                inner.stderr_tx = Some(tx);
            }
        }
        self
    }

    pub fn dir(&self) -> &Path {
        &self.inner.dir
    }

    pub fn info(&self, code: &str, message: impl AsRef<str>) {
        self.write(LogLevel::Info, code, message.as_ref());
    }

    pub fn warn(&self, code: &str, message: impl AsRef<str>) {
        self.write(LogLevel::Warn, code, message.as_ref());
    }

    pub fn error(&self, code: &str, message: impl AsRef<str>) {
        self.write(LogLevel::Error, code, message.as_ref());
    }

    fn current_file(&self) -> PathBuf {
        let day = now_local().format("%Y%m%d");
        self.inner
            .dir
            .join(format!("{}-{}.log", self.inner.name, day))
    }

    fn write(&self, level: LogLevel, code: &str, message: &str) {
        let line = format!(
            "[{}][{}][{}] {}\r\n",
            now_local().format("%Y-%m-%d %H:%M:%S%.3f %:z"),
            level.label(),
            code,
            message.replace(['\r', '\n'], " ")
        );
        let _guard = self.inner.gate.lock().unwrap_or_else(|e| e.into_inner());
        let _ = fs::create_dir_all(&self.inner.dir);
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.current_file())
        {
            let _ = file.write_all(line.as_bytes());
        }
        if let Some(tx) = &self.inner.stderr_tx {
            let _ = tx.try_send(line.into_bytes());
        }
    }

    fn cleanup_old(&self) {
        let retain = self.inner.retain_days;
        if retain <= 0 {
            return;
        }
        let Ok(entries) = fs::read_dir(&self.inner.dir) else {
            return;
        };
        let cutoff = std::time::SystemTime::now()
            - std::time::Duration::from_secs(retain as u64 * 24 * 3600);
        let prefix = format!("{}-", self.inner.name);
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with(&prefix) || !name.ends_with(".log") {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let Ok(modified) = meta.modified() else {
                continue;
            };
            if modified < cutoff {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_daily_file_with_level_and_code() {
        let dir = std::env::temp_dir().join(format!(
            "wag-filelog-test-{}-{}",
            std::process::id(),
            crate::clock::compact_timestamp()
        ));
        let log = FileLog::new("service", &dir, 7);
        log.info("boot", "started\nline2");
        log.warn("slow", "op took 120ms");
        log.error("wfp", "access denied");

        let day = now_local().format("%Y%m%d");
        let content = fs::read_to_string(dir.join(format!("service-{day}.log"))).unwrap();
        assert!(content.contains("[INFO ][boot] started line2"));
        assert!(content.contains("[WARN ][slow] op took 120ms"));
        assert!(content.contains("[ERROR][wfp] access denied"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn cleanup_removes_only_expired_matching_logs() {
        let dir = std::env::temp_dir().join(format!(
            "wag-filelog-clean-{}-{}",
            std::process::id(),
            crate::clock::compact_timestamp()
        ));
        fs::create_dir_all(&dir).unwrap();

        let old_service = dir.join("service-20000101.log");
        let old_other = dir.join("other-20000101.log");
        let recent_service = dir.join("service-recent.log");
        let not_log = dir.join("service-20000101.txt");
        for path in [&old_service, &old_other, &recent_service, &not_log] {
            fs::write(path, b"x").unwrap();
        }
        let ten_days_ago =
            std::time::SystemTime::now() - std::time::Duration::from_secs(10 * 24 * 3600);
        for path in [&old_service, &old_other, &not_log] {
            let file = OpenOptions::new().write(true).open(path).unwrap();
            file.set_modified(ten_days_ago).unwrap();
        }

        let _log = FileLog::new("service", &dir, 7);
        assert!(!old_service.exists(), "过期且匹配前缀的日志应被清理");
        assert!(old_other.exists(), "其他前缀日志不应被删除");
        assert!(recent_service.exists(), "未过期日志不应被删除");
        assert!(not_log.exists(), "非 .log 文件不应被删除");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn non_positive_retention_disables_cleanup() {
        let dir = std::env::temp_dir().join(format!(
            "wag-filelog-retain-{}-{}",
            std::process::id(),
            crate::clock::compact_timestamp()
        ));
        fs::create_dir_all(&dir).unwrap();
        let old = dir.join("service-20000101.log");
        fs::write(&old, b"x").unwrap();
        let file = OpenOptions::new().write(true).open(&old).unwrap();
        file.set_modified(
            std::time::SystemTime::now() - std::time::Duration::from_secs(30 * 24 * 3600),
        )
        .unwrap();

        let _log = FileLog::new("service", &dir, 0);
        assert!(old.exists());
        let _ = fs::remove_dir_all(dir);
    }
}
