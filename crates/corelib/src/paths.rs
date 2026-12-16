use std::path::{Path, PathBuf};

const DATA_DIR_NAME: &str = "WinAppGuard";

/// 应用目录布局。
///
/// - 服务数据：`%ProgramData%\WinAppGuard`（可用 `WAG_SERVICE_DATA_DIR` 覆盖，便于测试）
/// - 界面数据：`%LOCALAPPDATA%\WinAppGuard`（可用 `WAG_LOCAL_DATA_DIR` 覆盖）
#[derive(Debug, Clone)]
pub struct AppPaths {
    service_data: PathBuf,
    local_data: PathBuf,
}

impl AppPaths {
    pub fn from_env() -> Self {
        let service_data = std::env::var_os("WAG_SERVICE_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let base = std::env::var_os("ProgramData")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
                base.join(DATA_DIR_NAME)
            });

        let local_data = std::env::var_os("WAG_LOCAL_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let base = std::env::var_os("LOCALAPPDATA")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));
                base.join(DATA_DIR_NAME)
            });

        Self {
            service_data,
            local_data,
        }
    }

    pub fn with_roots(service_data: impl Into<PathBuf>, local_data: impl Into<PathBuf>) -> Self {
        Self {
            service_data: service_data.into(),
            local_data: local_data.into(),
        }
    }

    pub fn service_data_dir(&self) -> &Path {
        &self.service_data
    }

    pub fn local_data_dir(&self) -> &Path {
        &self.local_data
    }

    pub fn service_logs_dir(&self) -> PathBuf {
        self.service_data.join("logs")
    }

    /// 服务侧状态文件，例如 `rules-state.json`。
    pub fn service_state_file(&self, name: &str) -> PathBuf {
        self.service_data.join(name)
    }

    /// 服务侧事件日志，例如 `ids/alerts.jsonl`。
    pub fn service_event_log(&self, relative: &str) -> PathBuf {
        self.service_data.join(relative)
    }

    pub fn ui_state_file(&self) -> PathBuf {
        self.local_data.join("ui-state.json")
    }

    pub fn ui_settings_file(&self) -> PathBuf {
        self.local_data.join("settings.json")
    }

    /// 创建服务需要的基础目录。
    pub fn ensure_service_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.service_data)?;
        std::fs::create_dir_all(self.service_logs_dir())?;
        Ok(())
    }

    pub fn ensure_local_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.local_data)?;
        Ok(())
    }
}

impl Default for AppPaths {
    fn default() -> Self {
        Self::from_env()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn with_roots_maps_service_and_ui_files() {
        let paths = AppPaths::with_roots(r"C:\svc-root", r"C:\ui-root");
        assert_eq!(paths.service_data_dir(), Path::new(r"C:\svc-root"));
        assert_eq!(paths.local_data_dir(), Path::new(r"C:\ui-root"));
        assert_eq!(paths.service_logs_dir(), Path::new(r"C:\svc-root\logs"));
        assert_eq!(
            paths.service_state_file("rules-state.json"),
            Path::new(r"C:\svc-root\rules-state.json")
        );
        assert_eq!(
            paths.service_event_log(r"ids\alerts.jsonl"),
            Path::new(r"C:\svc-root\ids\alerts.jsonl")
        );
        assert_eq!(
            paths.ui_state_file(),
            Path::new(r"C:\ui-root\ui-state.json")
        );
        assert_eq!(
            paths.ui_settings_file(),
            Path::new(r"C:\ui-root\settings.json")
        );
    }

    #[test]
    fn ensure_dirs_creates_expected_layout() {
        let base = std::env::temp_dir().join(format!(
            "wag-paths-test-{}-{}",
            std::process::id(),
            crate::clock::compact_timestamp()
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));

        paths.ensure_service_dirs().unwrap();
        paths.ensure_local_dirs().unwrap();
        assert!(paths.service_data_dir().is_dir());
        assert!(paths.service_logs_dir().is_dir());
        assert!(paths.local_data_dir().is_dir());

        // 幂等
        paths.ensure_service_dirs().unwrap();
        paths.ensure_local_dirs().unwrap();
        let _ = fs::remove_dir_all(base);
    }
}
