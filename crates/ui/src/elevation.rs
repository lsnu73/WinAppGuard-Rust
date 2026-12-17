//! 提权写命令路径：先直接请求控制面；返回 not_elevated 时用 UAC 拉起
//! `svc.exe --elevated-ipc <请求> <响应>` 完成同一条命令。

use contracts::{PipeClient, ServiceRequest, ServiceResponse};
use serde_json::Value;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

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

    let script = elevated_script(
        &svc.to_string_lossy(),
        &request_path.to_string_lossy(),
        &response_path.to_string_lossy(),
    );
    let status = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ])
        .status()
        .map_err(|e| format!("启动 UAC 提权失败: {e}"))?;
    if !status.success() {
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

fn ps_quote(value: &str) -> String {
    value.replace('\'', "''")
}

fn elevated_script(svc: &str, request_path: &str, response_path: &str) -> String {
    format!(
        "Start-Process -FilePath '{}' -ArgumentList '--elevated-ipc \"{}\" \"{}\"' -Verb RunAs -Wait -WindowStyle Hidden",
        ps_quote(svc),
        ps_quote(request_path),
        ps_quote(response_path)
    )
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
    fn elevated_script_quotes_paths() {
        let script = elevated_script(
            r"C:\Program Files\WinAppGuard\svc.exe",
            r"C:\Users\O'Brien\Temp\request.json",
            r"C:\Temp\response.json",
        );
        assert!(script.starts_with("Start-Process -FilePath "));
        assert!(script.contains("-Verb RunAs"));
        assert!(script.contains(r"C:\Program Files\WinAppGuard\svc.exe"));
        assert!(script.contains("O''Brien"));
        assert!(script.contains("--elevated-ipc"));
    }
}
