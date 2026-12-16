use crate::error::{WfpError, WfpResult};
use std::path::{Path, PathBuf};

/// 受保护进程文件名（仅限制"阻止"，不限制"允许"）。
const PROTECTED_NAMES: &[&str] = &[
    // Windows 内核与核心进程
    "system",
    "system idle process",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "audiodg.exe",
    // 安全软件
    "mspmeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    // 自我保护
    "winappguard.exe",
    "ui.exe",
    "svc.exe",
];

fn normalize_for_compare(path: &str) -> String {
    path.strip_prefix(r"\\?\").unwrap_or(path).to_lowercase()
}

fn current_exe_normalized() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let text = exe.to_string_lossy();
    Some(normalize_for_compare(&text))
}

/// 返回受保护原因；未受保护返回 None。
pub fn protected_reason(full_path: &str) -> Option<String> {
    let normalized = normalize_for_compare(full_path);
    if let Some(self_exe) = current_exe_normalized() {
        if normalized == self_exe {
            return Some("这是 WinAppGuard 自身，阻止它会导致无法再通过界面解除拦截。".to_string());
        }
    }
    let file_name = Path::new(full_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if PROTECTED_NAMES.iter().any(|name| *name == file_name) {
        return Some(format!(
            "{file_name} 是受保护的系统关键进程或安全软件，阻止它可能导致系统异常、无法登录或断网。"
        ));
    }
    None
}

/// 校验并规范化程序路径（对齐原版 FirewallManager.ValidateProgramPath）。
pub fn validate_program_path(raw: &str, for_blocking: bool) -> WfpResult<String> {
    if raw.trim().is_empty() {
        return Err(WfpError::InvalidProgramPath("程序路径不能为空".to_string()));
    }

    let absolute: PathBuf = std::path::absolute(raw).map_err(|err| {
        WfpError::InvalidProgramPath(format!("程序路径格式不正确：{raw}（{err}）"))
    })?;
    let full = absolute.to_string_lossy().into_owned();

    if full.starts_with(r"\\") || full.starts_with("//") {
        return Err(WfpError::InvalidProgramPath(format!(
            "不支持把网络共享（UNC）路径加入防火墙规则：{full}"
        )));
    }

    if !absolute.is_file() {
        return Err(WfpError::InvalidProgramPath(format!(
            "找不到该程序文件：{full}"
        )));
    }

    let extension = absolute
        .extension()
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !extension.eq_ignore_ascii_case("exe") {
        let shown = if extension.is_empty() {
            "没有扩展名".to_string()
        } else {
            format!("是「{extension}」")
        };
        return Err(WfpError::InvalidProgramPath(format!(
            "只能对 .exe 文件设置防火墙规则，当前文件{shown}。"
        )));
    }

    if for_blocking {
        if let Some(reason) = protected_reason(&full) {
            return Err(WfpError::ProtectedProcess(reason));
        }
    }

    Ok(full)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wag-protect-test-{tag}-{}-{}",
            std::process::id(),
            crate::guid::format_guid(&crate::guid::build_filter_key(tag))
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rejects_empty_missing_and_non_exe() {
        assert!(matches!(
            validate_program_path("   ", true),
            Err(WfpError::InvalidProgramPath(_))
        ));
        assert!(matches!(
            validate_program_path(r"C:\definitely\missing\app.exe", true),
            Err(WfpError::InvalidProgramPath(_))
        ));

        let dir = temp_dir("ext");
        let txt = dir.join("note.txt");
        fs::write(&txt, b"x").unwrap();
        assert!(matches!(
            validate_program_path(txt.to_str().unwrap(), true),
            Err(WfpError::InvalidProgramPath(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_unc_paths() {
        let err = validate_program_path(r"\\server\share\app.exe", false).unwrap_err();
        assert!(matches!(err, WfpError::InvalidProgramPath(_)));
    }

    #[test]
    fn protected_only_blocked_for_blocking_rules() {
        let dir = temp_dir("protected");
        let lsass = dir.join("lsass.exe");
        fs::write(&lsass, b"MZ").unwrap();
        let path = lsass.to_str().unwrap();

        assert!(matches!(
            validate_program_path(path, true),
            Err(WfpError::ProtectedProcess(_))
        ));
        // 放行规则允许操作受保护进程
        assert_eq!(validate_program_path(path, false).unwrap(), path);

        let app = dir.join("MyTool.exe");
        fs::write(&app, b"MZ").unwrap();
        assert_eq!(
            validate_program_path(app.to_str().unwrap(), true).unwrap(),
            app.to_str().unwrap()
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn protected_names_match_case_insensitively_and_ignore_verbatim_prefix() {
        let reason = protected_reason(r"\\?\C:\Windows\System32\LSASS.EXE");
        assert!(reason.is_some(), "大小写与 \\\\?\\ 前缀不应绕过保护");
        assert!(protected_reason(r"C:\Windows\System32\svchost.exe").is_some());
        assert!(protected_reason(r"C:\Tools\not-a-protected-app.exe").is_none());
        assert!(protected_reason("").is_none());
    }

    #[test]
    fn current_executable_is_always_protected() {
        let exe = std::env::current_exe().unwrap();
        let reason = protected_reason(exe.to_str().unwrap()).expect("self exe protected");
        assert!(reason.contains("WinAppGuard"));
    }

    #[test]
    fn validates_extensions_case_insensitively_and_rejects_directories() {
        let dir = temp_dir("extcase");
        let exe = dir.join("Tool.EXE");
        fs::write(&exe, b"MZ").unwrap();
        let path = exe.to_str().unwrap();
        assert_eq!(validate_program_path(path, true).unwrap(), path);

        assert!(matches!(
            validate_program_path(dir.to_str().unwrap(), false),
            Err(WfpError::InvalidProgramPath(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }
}
