use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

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

    /// 读取状态文件。
    ///
    /// - 文件不存在：`Ok(None)`
    /// - 读取成功：`Ok(Some(LoadOutcome))`；旧格式（无外壳或更低 schema）会标记 `needs_rewrite`
    /// - 内容损坏：把原文件重命名为 `<file>.corrupt-<timestamp>` 后返回 `Corrupt`，绝不静默覆盖
    /// - schema 高于当前版本：返回 `UnsupportedSchema`，不改动原文件
    pub fn load(&self) -> Result<Option<LoadOutcome<T>>, StateError> {
        let raw = match fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StateError::Io(err)),
        };

        if raw.trim().is_empty() {
            let backup = self.backup_corrupt()?;
            return Err(StateError::Corrupt {
                path: self.path.clone(),
                backup,
                message: "文件为空".to_string(),
            });
        }

        // 1) 当前 / 旧版 schema 外壳
        match serde_json::from_str::<Envelope<T>>(&raw) {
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
                // 2) 旧式无外壳 JSON（例如旧版直接写顶层 T）
                match serde_json::from_str::<T>(&raw) {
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
    pub fn save(&self, value: &T) -> Result<(), StateError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }

        let envelope = Envelope {
            schema: self.schema,
            data: value,
        };
        let bytes = serde_json::to_vec_pretty(&envelope).map_err(StateError::Serialize)?;

        let tmp = self.tmp_path();
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }

        if let Err(err) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(StateError::Io(err));
        }
        Ok(())
    }

    fn tmp_path(&self) -> PathBuf {
        let mut name = self.path.as_os_str().to_os_string();
        name.push(format!(".tmp-{}", std::process::id()));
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
}
