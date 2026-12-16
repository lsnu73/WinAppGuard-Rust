//! 开机自启：写入 HKCU Run 项，命令行为 `"ui.exe" --autostart`。

use std::path::Path;
use std::process::Command;

const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "WinAppGuard";

pub fn autostart_command_for(exe: &Path) -> String {
    format!("\"{}\" --autostart", exe.display())
}

pub fn is_enabled() -> bool {
    Command::new("reg")
        .args(["query", RUN_KEY, "/v", VALUE_NAME])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

pub fn set_enabled(enabled: bool) -> Result<(), String> {
    if enabled {
        let exe = std::env::current_exe().map_err(|e| format!("取当前程序路径失败: {e}"))?;
        let command = autostart_command_for(&exe);
        let output = Command::new("reg")
            .args([
                "add", RUN_KEY, "/v", VALUE_NAME, "/t", "REG_SZ", "/d", &command, "/f",
            ])
            .output()
            .map_err(|e| format!("调用 reg 失败: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "写入开机自启失败: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    } else {
        let output = Command::new("reg")
            .args(["delete", RUN_KEY, "/v", VALUE_NAME, "/f"])
            .output()
            .map_err(|e| format!("调用 reg 失败: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // 本来就不存在时按成功处理
            if !stderr.contains("找不到") && !stderr.to_ascii_lowercase().contains("unable to find")
            {
                return Err(format!("删除开机自启失败: {}", stderr.trim()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn autostart_command_quotes_exe_and_passes_flag() {
        let command = autostart_command_for(&PathBuf::from(r"C:\Program Files\WinAppGuard\ui.exe"));
        assert_eq!(
            command,
            r#""C:\Program Files\WinAppGuard\ui.exe" --autostart"#
        );
    }
}
