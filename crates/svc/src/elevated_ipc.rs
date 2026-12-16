//! 提权助手入口：界面用 UAC 以管理员身份拉起 `svc.exe --elevated-ipc <req> <resp>`。
//! 助手进程提权后发送请求到控制面，服务端根据管道客户端令牌授予 Write 权限。

use contracts::{ErrorCode, PipeClient, ServiceRequest, ServiceResponse};
use std::time::Duration;

pub fn run_elevated_ipc(request_path: &str, response_path: &str) -> i32 {
    let raw = match std::fs::read_to_string(request_path) {
        Ok(raw) => raw,
        Err(err) => {
            eprintln!("读取提权请求文件失败: {err}");
            return 1;
        }
    };
    let request: ServiceRequest = match serde_json::from_str(&raw) {
        Ok(req) => req,
        Err(err) => {
            eprintln!("解析提权请求失败: {err}");
            return 1;
        }
    };
    let request_id = request.id;
    let response = match PipeClient::new().request(&request, Duration::from_secs(10)) {
        Ok(resp) => resp,
        Err(err) => ServiceResponse::error(request_id, ErrorCode::Offline, err.to_string()),
    };
    let json = match serde_json::to_vec_pretty(&response) {
        Ok(json) => json,
        Err(err) => {
            eprintln!("序列化提权响应失败: {err}");
            return 1;
        }
    };
    match std::fs::write(response_path, json) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("写入提权响应文件失败: {err}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wag-elevated-ipc-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn missing_or_invalid_request_file_returns_error() {
        let dir = temp_dir("bad");
        let missing = dir.join("missing.json");
        let response = dir.join("resp.json");
        assert_eq!(
            run_elevated_ipc(missing.to_str().unwrap(), response.to_str().unwrap()),
            1
        );
        assert!(!response.exists());

        let invalid = dir.join("invalid.json");
        std::fs::write(&invalid, "{not json").unwrap();
        assert_eq!(
            run_elevated_ipc(invalid.to_str().unwrap(), response.to_str().unwrap()),
            1
        );
        assert!(!response.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
