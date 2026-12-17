use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use thiserror::Error;

static PATH_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum StateError {
    #[error("状态文件 I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("状态文件序列化失败: {0}")]
    Serialize(serde_json::Error),
    #[error("状态文件 {path:?} 已损坏，原文件已保留为 {backup:?}: {message}")]
    Corrupt {
        path: PathBuf,
        backup: PathBuf,
        message: String,
    },
    #[error("状态文件 {path:?} 的 schema {found} 高于当前支持的 {expected}")]
    UnsupportedSchema {
        path: PathBuf,
        found: u32,
        expected: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadOutcome<T> {
    pub value: T,
    /// 文件里的 schema 版本；旧式无外壳文件为 0。
    pub schema: u32,
    /// 是否为旧式无外壳格式（顶层直接是 T）。
    pub legacy: bool,
    /// 下次保存会升级到当前 schema。
    pub needs_rewrite: bool,
}

#[derive(Serialize, Deserialize)]
struct Envelope<T> {
    schema: u32,
    data: T,
}

/// 带 schema 外壳的 JSON 状态文件：原子写入、读旧写新、损坏保留 `.corrupt-*`。
pub struct JsonStateFile<T> {
    path: PathBuf,
    schema: u32,
    _marker: std::marker::PhantomData<T>,
}

impl<T: Serialize + DeserializeOwned> JsonStateFile<T> {
    pub fn new(path: impl Into<PathBuf>, schema: u32) -> Self {
        Self {
            path: path.into(),
            schema,
            _marker: std::marker::PhantomData,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 同一状态文件（规范化后的绝对路径，大小写不敏感）共享的进程内锁。
    fn lock_for_path(&self) -> Arc<Mutex<()>> {
        let absolute = std::path::absolute(&self.path).unwrap_or_else(|_| self.path.clone());
        let key = PathBuf::from(absolute.to_string_lossy().to_lowercase());
        let registry = PATH_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut map = registry.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(key)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// 读取状态文件。
    ///
    /// - 文件不存在：`Ok(None)`
    /// - 读取成功：`Ok(Some(LoadOutcome))`；旧格式（无外壳或更低 schema）会标记 `needs_rewrite`
    /// - 内容损坏：把原文件重命名为 `<file>.corrupt-<timestamp>` 后返回 `Corrupt`，绝不静默覆盖
    /// - schema 高于当前版本：返回 `UnsupportedSchema`，不改动原文件
    pub fn load(&self) -> Result<Option<LoadOutcome<T>>, StateError> {
        let lock = self.lock_for_path();
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load_locked()
    }

    fn load_locked(&self) -> Result<Option<LoadOutcome<T>>, StateError> {
        let raw = match fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StateError::Io(err)),
        };
        // 旧 C# StreamWriter 可能写入 UTF-8 BOM；JSON 解析前剥离。
        let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw.as_str());

        if raw.trim().is_empty() {
            let backup = self.backup_corrupt()?;
            return Err(StateError::Corrupt {
                path: self.path.clone(),
                backup,
                message: "文件为空".to_string(),
            });
        }

        // 1) 当前 / 旧版 schema 外壳
        match serde_json::from_str::<Envelope<T>>(raw) {
            Ok(env) => {
                if env.schema > self.schema {
                    return Err(StateError::UnsupportedSchema {
                        path: self.path.clone(),
                        found: env.schema,
                        expected: self.schema,
                    });
                }
                let needs_rewrite = env.schema != self.schema;
                Ok(Some(LoadOutcome {
                    value: env.data,
                    schema: env.schema,
                    legacy: false,
                    needs_rewrite,
                }))
            }
            Err(envelope_err) => {
                // 带 schema/data 外壳但 data 结构不匹配时，不能退化成“按 T 解析顶层对象”，
                // 否则全字段带 default 的 T 会把旧状态误读成空状态并在下次保存时覆盖旧文件。
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) {
                    if let Some(object) = value.as_object() {
                        if object.contains_key("schema") && object.contains_key("data") {
                            let backup = self.backup_corrupt()?;
                            return Err(StateError::Corrupt {
                                path: self.path.clone(),
                                backup,
                                message: format!("状态外壳 data 结构不兼容: {envelope_err}"),
                            });
                        }
                    }
                }
                // 2) 旧式无外壳 JSON（例如旧版直接写顶层 T）
                match serde_json::from_str::<T>(raw) {
                    Ok(value) => Ok(Some(LoadOutcome {
                        value,
                        schema: 0,
                        legacy: true,
                        needs_rewrite: true,
                    })),
                    Err(_) => {
                        let backup = self.backup_corrupt()?;
                        Err(StateError::Corrupt {
                            path: self.path.clone(),
                            backup,
                            message: envelope_err.to_string(),
                        })
                    }
                }
            }
        }
    }

    /// 原子写入：先写同目录临时文件并 `sync_all`，再重命名覆盖目标。
    /// 同一路径的读写通过进程内锁串行化，临时文件使用 pid + 进程内唯一序号命名。
    pub fn save(&self, value: &T) -> Result<(), StateError> {
        let lock = self.lock_for_path();
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        self.save_locked(value)
    }

    fn save_locked(&self, value: &T) -> Result<(), StateError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }

        let envelope = Envelope {
            schema: self.schema,
            data: value,
        };
        let bytes = serde_json::to_vec_pretty(&envelope).map_err(StateError::Serialize)?;

        let tmp = self.tmp_path();
        let write_result = (|| -> Result<(), StateError> {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(StateError::Io(err));
        }
        Ok(())
    }

    fn tmp_path(&self) -> PathBuf {
        let mut name = self.path.as_os_str().to_os_string();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        name.push(format!(".tmp-{}-{}", std::process::id(), seq));
        PathBuf::from(name)
    }

    fn backup_corrupt(&self) -> Result<PathBuf, StateError> {
        let mut name = self.path.as_os_str().to_os_string();
        name.push(format!(".corrupt-{}", crate::clock::compact_timestamp()));
        let backup = PathBuf::from(name);
        match fs::rename(&self.path, &backup) {
            Ok(()) => Ok(backup),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(backup),
            Err(err) => Err(StateError::Io(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Sample {
        enabled: bool,
        count: u32,
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "core-test-{tag}-{}-{}",
            std::process::id(),
            crate::clock::compact_timestamp()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn roundtrip_missing_and_overwrite() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("state.json");
        let file = JsonStateFile::<Sample>::new(&path, 2);

        assert!(file.load().unwrap().is_none());

        let value = Sample {
            enabled: true,
            count: 3,
        };
        file.save(&value).unwrap();

        let loaded = file.load().unwrap().unwrap();
        assert_eq!(loaded.value, value);
        assert_eq!(loaded.schema, 2);
        assert!(!loaded.legacy);
        assert!(!loaded.needs_rewrite);

        // 覆盖已有文件
        file.save(&Sample {
            enabled: false,
            count: 9,
        })
        .unwrap();
        assert_eq!(file.load().unwrap().unwrap().value.count, 9);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_bare_json_is_read_and_marked_for_rewrite() {
        let dir = temp_dir("legacy");
        let path = dir.join("state.json");
        fs::write(&path, r#"{"enabled":true,"count":1}"#).unwrap();

        let file = JsonStateFile::<Sample>::new(&path, 2);
        let loaded = file.load().unwrap().unwrap();
        assert!(loaded.legacy);
        assert!(loaded.needs_rewrite);
        assert_eq!(loaded.schema, 0);
        assert_eq!(loaded.value.count, 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn utf8_bom_is_accepted_for_legacy_settings() {
        let dir = temp_dir("bom");
        let path = dir.join("state.json");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(br#"{"enabled":true,"count":7}"#);
        fs::write(&path, bytes).unwrap();

        let file = JsonStateFile::<Sample>::new(&path, 2);
        let loaded = file.load().unwrap().unwrap();
        assert_eq!(loaded.value.count, 7);
        assert!(loaded.legacy);
        let backups: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"))
            .collect();
        assert!(backups.is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn incompatible_envelope_is_not_misread_as_empty_legacy_state() {
        #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
        struct AllDefault {
            #[serde(default)]
            enabled: bool,
        }
        let dir = temp_dir("bad-envelope");
        let path = dir.join("state.json");
        fs::write(&path, r#"{"schema":1,"data":[1,2,3]}"#).unwrap();
        let file = JsonStateFile::<AllDefault>::new(&path, 1);
        let err = file.load().unwrap_err();
        assert!(matches!(err, StateError::Corrupt { .. }), "{err}");
        assert!(!path.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn older_schema_is_readable_and_marked_for_rewrite() {
        let dir = temp_dir("oldschema");
        let path = dir.join("state.json");
        fs::write(&path, r#"{"schema":1,"data":{"enabled":false,"count":4}}"#).unwrap();

        let file = JsonStateFile::<Sample>::new(&path, 2);
        let loaded = file.load().unwrap().unwrap();
        assert!(!loaded.legacy);
        assert!(loaded.needs_rewrite);
        assert_eq!(loaded.schema, 1);
        assert_eq!(loaded.value.count, 4);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn future_schema_is_rejected_without_touching_file() {
        let dir = temp_dir("future");
        let path = dir.join("state.json");
        let content = r#"{"schema":9,"data":{"enabled":false,"count":4}}"#;
        fs::write(&path, content).unwrap();

        let file = JsonStateFile::<Sample>::new(&path, 2);
        let err = file.load().unwrap_err();
        assert!(matches!(
            err,
            StateError::UnsupportedSchema { found: 9, .. }
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), content);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_file_is_preserved_as_backup() {
        let dir = temp_dir("corrupt");
        let path = dir.join("state.json");
        fs::write(&path, "{ broken json").unwrap();

        let file = JsonStateFile::<Sample>::new(&path, 2);
        let err = file.load().unwrap_err();
        let StateError::Corrupt { backup, .. } = err else {
            panic!("expected corrupt error");
        };

        assert!(!path.exists());
        assert!(backup.exists());
        assert!(backup
            .file_name()
            .unwrap()
            .to_string_lossy()
            .contains(".corrupt-"));
        assert_eq!(fs::read_to_string(&backup).unwrap(), "{ broken json");

        // 之后保存默认值不会覆盖坏文件备份
        file.save(&Sample {
            enabled: false,
            count: 0,
        })
        .unwrap();
        assert!(backup.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn empty_file_is_treated_as_corrupt_and_preserved() {
        let dir = temp_dir("empty");
        let path = dir.join("state.json");
        fs::write(&path, "   \r\n").unwrap();

        let file = JsonStateFile::<Sample>::new(&path, 2);
        let err = file.load().unwrap_err();
        let StateError::Corrupt { backup, .. } = err else {
            panic!("expected corrupt error");
        };
        assert!(!path.exists());
        assert!(backup.exists());
        assert_eq!(fs::read_to_string(&backup).unwrap(), "   \r\n");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn save_creates_parent_dirs_and_cleans_up_temp_file() {
        let dir = temp_dir("parent");
        let path = dir.join("nested").join("deeper").join("state.json");
        let file = JsonStateFile::<Sample>::new(&path, 2);
        file.save(&Sample {
            enabled: true,
            count: 1,
        })
        .unwrap();
        assert!(path.is_file());
        assert_eq!(file.load().unwrap().unwrap().value.count, 1);

        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "保存后不应残留临时文件");
        let _ = fs::remove_dir_all(dir);
    }

    fn temp_file_leftovers(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect()
    }

    #[test]
    fn concurrent_saves_are_complete_and_leave_no_temp_files() {
        let dir = temp_dir("concurrent-save");
        let path = dir.join("state.json");
        let file = std::sync::Arc::new(JsonStateFile::<Sample>::new(&path, 2));
        let mut handles = Vec::new();
        for writer in 0..8u32 {
            let file = file.clone();
            handles.push(std::thread::spawn(move || {
                for round in 0..50u32 {
                    let value = Sample {
                        enabled: writer.is_multiple_of(2),
                        count: writer * 1000 + round,
                    };
                    file.save(&value).unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        let loaded = file.load().unwrap().unwrap();
        let writer = loaded.value.count / 1000;
        assert!(writer < 8);
        assert_eq!(loaded.value.enabled, writer.is_multiple_of(2));
        assert_eq!(loaded.schema, 2);
        let leftovers = temp_file_leftovers(&dir);
        assert!(
            leftovers.is_empty(),
            "并发保存后不应残留临时文件: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_load_and_save_never_observe_torn_values() {
        let dir = temp_dir("concurrent-load-save");
        let path = dir.join("state.json");
        let file = std::sync::Arc::new(JsonStateFile::<Sample>::new(&path, 2));
        file.save(&Sample {
            enabled: true,
            count: 0,
        })
        .unwrap();

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut writers = Vec::new();
        for writer in 0..4u32 {
            let file = file.clone();
            writers.push(std::thread::spawn(move || {
                for round in 0..80u32 {
                    let value = Sample {
                        enabled: writer.is_multiple_of(2),
                        count: writer * 100 + round,
                    };
                    file.save(&value).unwrap();
                }
            }));
        }
        let reader_file = file.clone();
        let reader_stop = stop.clone();
        let reader = std::thread::spawn(move || {
            let mut reads = 0usize;
            while reads < 50 || !reader_stop.load(Ordering::Relaxed) {
                let loaded = reader_file.load().unwrap().unwrap();
                let writer = loaded.value.count / 100;
                assert!(writer < 4, "读取到不完整的值: {:?}", loaded.value);
                assert_eq!(loaded.value.enabled, writer.is_multiple_of(2));
                reads += 1;
            }
            reads
        });
        for handle in writers {
            handle.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        let reads = reader.join().unwrap();
        assert!(reads >= 50);

        let leftovers = temp_file_leftovers(&dir);
        assert!(
            leftovers.is_empty(),
            "并发读写后不应残留临时文件: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn different_paths_save_independently() {
        let dir = temp_dir("independent-paths");
        let path_a = dir.join("a.json");
        let path_b = dir.join("b.json");
        let file_a = JsonStateFile::<Sample>::new(&path_a, 2);
        let file_b = JsonStateFile::<Sample>::new(&path_b, 2);
        let handle_a = {
            let value_fn = |round: u32| Sample {
                enabled: true,
                count: round,
            };
            std::thread::spawn(move || {
                for round in 0..40u32 {
                    file_a.save(&value_fn(round)).unwrap();
                }
                file_a
            })
        };
        let handle_b = {
            let value_fn = |round: u32| Sample {
                enabled: false,
                count: 100 + round,
            };
            std::thread::spawn(move || {
                for round in 0..40u32 {
                    file_b.save(&value_fn(round)).unwrap();
                }
                file_b
            })
        };
        let file_a = handle_a.join().unwrap();
        let file_b = handle_b.join().unwrap();
        let loaded_a = file_a.load().unwrap().unwrap().value;
        let loaded_b = file_b.load().unwrap().unwrap().value;
        assert_eq!(
            loaded_a,
            Sample {
                enabled: true,
                count: 39
            }
        );
        assert_eq!(
            loaded_b,
            Sample {
                enabled: false,
                count: 139
            }
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(windows)]
    #[test]
    fn path_lock_is_shared_for_case_insensitive_paths() {
        let dir = temp_dir("case-lock");
        let mixed = dir.join("state.json");
        let upper = PathBuf::from(mixed.to_string_lossy().to_uppercase());
        let file_a = JsonStateFile::<Sample>::new(&mixed, 2);
        let file_b = JsonStateFile::<Sample>::new(&upper, 2);
        assert!(Arc::ptr_eq(
            &file_a.lock_for_path(),
            &file_b.lock_for_path()
        ));
        let _ = fs::remove_dir_all(dir);
    }
}
