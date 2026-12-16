use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EventLogError {
    #[error("事件日志 I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("事件序列化失败: {0}")]
    Serialize(serde_json::Error),
}

/// JSONL 事件日志：追加写入、可选按大小轮转（保留一个 `.1` 备份）、容忍坏行。
pub struct JsonlEventLog<T> {
    path: PathBuf,
    max_bytes: Option<u64>,
    _marker: std::marker::PhantomData<T>,
}

impl<T: Serialize + DeserializeOwned> JsonlEventLog<T> {
    pub fn new(path: impl Into<PathBuf>, max_bytes: Option<u64>) -> Self {
        Self {
            path: path.into(),
            max_bytes,
            _marker: std::marker::PhantomData,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn rotated_path(&self) -> PathBuf {
        let mut name = self.path.as_os_str().to_os_string();
        name.push(".1");
        PathBuf::from(name)
    }

    pub fn append(&self, value: &T) -> Result<(), EventLogError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut line = serde_json::to_string(value).map_err(EventLogError::Serialize)?;
        line.push('\n');

        if let Some(max) = self.max_bytes {
            if let Ok(meta) = fs::metadata(&self.path) {
                if meta.len() > 0 && meta.len() + line.len() as u64 > max {
                    let rotated = self.rotated_path();
                    let _ = fs::remove_file(&rotated);
                    fs::rename(&self.path, &rotated)?;
                }
            }
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        Ok(())
    }

    /// 读取全部记录（兼容轮转备份中更旧的记录在前），跳过空行与坏行。
    pub fn read_all(&self) -> Result<Vec<T>, EventLogError> {
        let mut values = Vec::new();
        let rotated = self.rotated_path();

        for path in [rotated, self.path.clone()] {
            let raw = match fs::read_to_string(&path) {
                Ok(raw) => raw,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(EventLogError::Io(err)),
            };
            for line in raw.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                if let Ok(value) = serde_json::from_str::<T>(line) {
                    values.push(value);
                }
            }
        }
        Ok(values)
    }

    pub fn tail(&self, limit: usize) -> Result<Vec<T>, EventLogError> {
        let mut all = self.read_all()?;
        if all.len() > limit {
            all.drain(..all.len() - limit);
        }
        Ok(all)
    }

    pub fn clear(&self) -> Result<(), EventLogError> {
        for path in [self.path.clone(), self.rotated_path()] {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(EventLogError::Io(err)),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Event {
        id: u32,
        text: String,
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wag-events-test-{tag}-{}-{}",
            std::process::id(),
            crate::clock::compact_timestamp()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn append_read_tail_and_clear() {
        let dir = temp_dir("basic");
        let path = dir.join("alerts.jsonl");
        let log = JsonlEventLog::<Event>::new(&path, None);

        assert!(log.read_all().unwrap().is_empty());
        for id in 0..5 {
            log.append(&Event {
                id,
                text: format!("e{id}"),
            })
            .unwrap();
        }
        assert_eq!(log.read_all().unwrap().len(), 5);
        let tail = log.tail(2).unwrap();
        assert_eq!(tail.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3, 4]);

        log.clear().unwrap();
        assert!(log.read_all().unwrap().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rotation_keeps_old_data_and_skips_malformed_lines() {
        let dir = temp_dir("rotate");
        let path = dir.join("events.jsonl");
        let log = JsonlEventLog::<Event>::new(&path, Some(48));

        for id in 0..4 {
            log.append(&Event {
                id,
                text: "payload-payload".to_string(),
            })
            .unwrap();
        }

        assert!(path.exists());
        assert!(log.rotated_path().exists());
        let all = log.read_all().unwrap();
        assert!(all.len() >= 2);
        assert_eq!(all.last().unwrap().id, 3);

        // 坏行与空行被跳过，不阻塞后续记录
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"not-json\n\n").unwrap();
        drop(file);
        log.append(&Event {
            id: 9,
            text: "ok".to_string(),
        })
        .unwrap();
        let all = log.read_all().unwrap();
        assert_eq!(all.last().unwrap().id, 9);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn append_creates_parent_dirs_and_clear_tolerates_missing_files() {
        let dir = temp_dir("nested");
        let path = dir.join("nested").join("deeper").join("events.jsonl");
        let log = JsonlEventLog::<Event>::new(&path, None);

        log.clear().unwrap();
        log.append(&Event {
            id: 1,
            text: "x".to_string(),
        })
        .unwrap();
        assert_eq!(log.read_all().unwrap().len(), 1);
        assert!(log.tail(10).unwrap().len() == 1);
        assert!(log.tail(0).unwrap().is_empty());

        log.clear().unwrap();
        log.clear().unwrap();
        assert!(!path.exists());
        let _ = fs::remove_dir_all(dir);
    }
}
