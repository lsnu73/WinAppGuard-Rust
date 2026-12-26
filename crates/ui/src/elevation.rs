//! 提权写命令路径：先直接请求控制面；返回 not_elevated 时用 UAC 拉起
//! `svc.exe --elevated-ipc <请求> <响应>` 完成同一条命令。
//! 直接调用 ShellExecuteExW("runas") 并隐藏进程窗口，避免 PowerShell 控制台闪现。

use contracts::{PipeClient, ServiceRequest, ServiceResponse};
use serde_json::Value;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
    SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

const ELEVATED_HELPER_TIMEOUT_MS: u32 = 30_000;

pub fn send_command(command: &str, params: Value) -> Result<ServiceResponse, String> {
    let request = ServiceRequest::new(command, params);
    let response = PipeClient::new()
        .request(&request, Duration::from_secs(2))
        .map_err(|err| err.to_string())?;
    if !needs_elevation(&response) {
        return Ok(response);
    }
    spawn_elevated_helper(&request)
}

/// 直接调用被服务拒绝为权限不足时，尝试通过 UAC 提权助手重发同一条请求。
/// 受保护模式所有者已签名请求时通常直接成功，不会走到这里。
fn needs_elevation(response: &ServiceResponse) -> bool {
    if response.ok {
        return false;
    }
    matches!(
        response.error_code.as_deref(),
        Some("not_elevated" | "forbidden" | "unauthorized")
    )
}

fn spawn_elevated_helper(request: &ServiceRequest) -> Result<ServiceResponse, String> {
    let exe = std::env::current_exe().map_err(|e| format!("取当前程序路径失败: {e}"))?;
    let dir = exe.parent().ok_or_else(|| "无法定位程序目录".to_string())?;
    let svc = dir.join("svc.exe");
    if !svc.is_file() {
        return Err(format!("找不到提权助手 {}", svc.display()));
    }

    static SEQ: AtomicU32 = AtomicU32::new(0);
    let temp_dir = std::env::temp_dir().join(format!(
        "wag-elevated-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&temp_dir).map_err(|e| format!("创建提权临时目录失败: {e}"))?;
    let request_path = temp_dir.join("request.json");
    let response_path = temp_dir.join("response.json");
    let request_json = serde_json::to_vec(request).map_err(|e| format!("序列化请求失败: {e}"))?;
    std::fs::write(&request_path, request_json).map_err(|e| format!("写请求文件失败: {e}"))?;

    let parameters = elevated_helper_parameters(&request_path, &response_path);
    let process = match shell_execute_runas(&svc, Some(&parameters), None, SW_HIDE) {
        Ok(handle) => handle,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&temp_dir);
            return Err(err);
        }
    };
    let exit_code = match wait_elevated_process(process) {
        Ok(code) => code,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&temp_dir);
            return Err(err);
        }
    };
    if exit_code != 0 {
        let _ = std::fs::remove_dir_all(&temp_dir);
        return Err("提权被取消或提权助手执行失败".to_string());
    }
    let raw = std::fs::read_to_string(&response_path).map_err(|e| {
        let _ = std::fs::remove_dir_all(&temp_dir);
        format!("读取提权响应失败: {e}")
    })?;
    let _ = std::fs::remove_dir_all(&temp_dir);
    serde_json::from_str::<ServiceResponse>(&raw).map_err(|e| format!("解析提权响应失败: {e}"))
}

/// 正常启动界面时通过一次 UAC 以管理员身份重启自身，后续写操作直接命中服务端；
/// 用户取消或启动失败时调用方回退到普通权限运行。
pub(crate) fn relaunch_self_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("取当前程序路径失败: {e}"))?;
    let directory = exe.parent();
    let process = shell_execute_runas(&exe, None, directory, SW_SHOWNORMAL)?;
    if !process.is_null() {
        // SAFETY: 句柄由 ShellExecuteExW 返回且仅在此关闭一次。
        unsafe {
            CloseHandle(process);
        }
    }
    Ok(())
}

fn to_wide(text: &str) -> Vec<u16> {
    OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// 按 Windows 命令行参数规则加引号，保证临时路径含空格或引号时不会被拆分。
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|ch| matches!(ch, ' ' | '\t' | '\n' | '\x0b' | '"'))
    {
        return arg.to_string();
    }
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..=backslashes {
                quoted.push('\\');
            }
            quoted.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                quoted.push('\\');
            }
            backslashes = 0;
            quoted.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        quoted.push('\\');
    }
    quoted.push('"');
    quoted
}

fn elevated_helper_parameters(request_path: &Path, response_path: &Path) -> String {
    format!(
        "--elevated-ipc {} {}",
        quote_windows_arg(&request_path.to_string_lossy()),
        quote_windows_arg(&response_path.to_string_lossy())
    )
}

fn shell_execute_runas(
    file: &Path,
    parameters: Option<&str>,
    directory: Option<&Path>,
    show: i32,
) -> Result<HANDLE, String> {
    let verb = to_wide("runas");
    let file_wide = to_wide(&file.to_string_lossy());
    let params_wide = parameters.map(to_wide);
    let dir_wide = directory.map(|path| to_wide(&path.to_string_lossy()));

    // SAFETY: 零初始化的 SHELLEXECUTEINFOW 是合法起点，下面显式填充所有使用字段。
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    info.hwnd = null_mut();
    info.lpVerb = verb.as_ptr();
    info.lpFile = file_wide.as_ptr();
    info.lpParameters = params_wide.as_ref().map_or(null(), |wide| wide.as_ptr());
    info.lpDirectory = dir_wide.as_ref().map_or(null(), |wide| wide.as_ptr());
    info.nShow = show;
    info.hInstApp = null_mut();
    info.lpIDList = null_mut();
    info.lpClass = null();
    info.hkeyClass = null_mut();
    info.dwHotKey = 0;
    info.hProcess = null_mut();

    // SAFETY: 宽字符串在调用期间存活；runas 走系统 UAC，不创建额外控制台进程。
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(shell_execute_error(code));
    }
    Ok(info.hProcess)
}

fn shell_execute_error(code: u32) -> String {
    if code == ERROR_CANCELLED {
        "提权被取消或提权助手执行失败".to_string()
    } else {
        format!(
            "启动 UAC 提权失败: {}",
            std::io::Error::from_raw_os_error(code as i32)
        )
    }
}

fn wait_elevated_process(process: HANDLE) -> Result<u32, String> {
    if process.is_null() {
        return Err("提权助手未返回进程句柄".to_string());
    }
    // SAFETY: 句柄来自 ShellExecuteExW 的 hProcess，等待结束后统一关闭。
    let wait = unsafe { WaitForSingleObject(process, ELEVATED_HELPER_TIMEOUT_MS) };
    let mut exit_code = 0u32;
    let result = if wait == WAIT_OBJECT_0 {
        // SAFETY: process 有效，exit_code 可写。
        let ok = unsafe { GetExitCodeProcess(process, &mut exit_code) };
        if ok == 0 {
            Err(format!(
                "读取提权助手退出码失败: {}",
                std::io::Error::last_os_error()
            ))
        } else {
            Ok(exit_code)
        }
    } else if wait == WAIT_TIMEOUT {
        Err("提权助手执行超时".to_string())
    } else {
        Err(format!(
            "等待提权助手失败: {}",
            std::io::Error::last_os_error()
        ))
    };
    // SAFETY: 句柄由本函数接管且仅关闭一次。
    unsafe {
        CloseHandle(process);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevation_is_attempted_for_permission_errors_only() {
        let mut resp = ServiceResponse::ok(1, serde_json::Value::Null);
        assert!(!needs_elevation(&resp));
        for code in ["not_elevated", "forbidden", "unauthorized"] {
            resp.ok = false;
            resp.error_code = Some(code.to_string());
            assert!(needs_elevation(&resp), "{code}");
        }
        for code in ["not_found", "invalid_request", "conflict", "internal"] {
            resp.ok = false;
            resp.error_code = Some(code.to_string());
            assert!(!needs_elevation(&resp), "{code}");
        }
        resp.ok = false;
        resp.error_code = None;
        assert!(!needs_elevation(&resp));
    }

    #[test]
    fn elevated_parameters_quote_paths() {
        let parameters = elevated_helper_parameters(
            Path::new(r"C:\Users\O'Brien\AppData\Local\Temp\wag elevated\request.json"),
            Path::new(r"C:\Temp\response.json"),
        );
        assert_eq!(
            parameters,
            r#"--elevated-ipc "C:\Users\O'Brien\AppData\Local\Temp\wag elevated\request.json" C:\Temp\response.json"#
        );
    }

    #[test]
    fn quote_windows_arg_handles_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(quote_windows_arg("plain"), "plain");
        assert_eq!(quote_windows_arg("with space"), "\"with space\"");
        assert_eq!(quote_windows_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(
            quote_windows_arg(r"C:\dir with space\"),
            r#""C:\dir with space\\""#
        );
    }
}
