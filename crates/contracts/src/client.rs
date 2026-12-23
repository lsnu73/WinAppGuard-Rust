use crate::commands::AUTH_CHALLENGE;
use crate::protected::{
    global_signer, request_signing_bytes, AuthChallengeResponse, RequestSigner,
};
use crate::protocol::{
    read_frame, write_frame, AuthEnvelope, FrameError, ServiceRequest, ServiceResponse,
    StatusPayload,
};
use base64::Engine as _;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_SHARE_NONE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("连接服务超时（{0:?}）")]
    Timeout(Duration),
    #[error("命名管道连接失败，Win32 错误码 {0}")]
    Win32(u32),
    #[error("协议帧错误: {0}")]
    Frame(#[from] FrameError),
    #[error("响应 id 不匹配：请求 {expected}，响应 {actual}")]
    IdMismatch { expected: u64, actual: u64 },
    #[error("服务返回错误 [{code}]: {message}")]
    Service { code: String, message: String },
    #[error("请求签名失败: {0}")]
    Signing(String),
}

struct PipeHandle(HANDLE);

impl Drop for PipeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: 句柄来自 CreateFileW，且仅在本结构体内持有。
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

impl Read for PipeHandle {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut read = 0u32;
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: buf 有效且长度不超过 u32::MAX；OVERLAPPED 传空表示同步读。
        let ok = unsafe {
            ReadFile(
                self.0,
                buf.as_mut_ptr(),
                len,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(read as usize)
    }
}

impl Write for PipeHandle {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut written = 0u32;
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: buf 有效且长度不超过 u32::MAX。
        let ok = unsafe {
            WriteFile(
                self.0,
                buf.as_ptr(),
                len,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 同步命名管道客户端：连接服务、发送一条请求、读取一条响应。
#[derive(Clone)]
pub struct PipeClient {
    pipe_name: String,
    signer: Option<Arc<dyn RequestSigner>>,
    use_global_signer: bool,
}

impl std::fmt::Debug for PipeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeClient")
            .field("pipe_name", &self.pipe_name)
            .field("has_signer", &self.signer.is_some())
            .field("use_global_signer", &self.use_global_signer)
            .finish()
    }
}

impl PipeClient {
    pub fn new() -> Self {
        Self {
            pipe_name: crate::PIPE_NAME.to_string(),
            signer: None,
            use_global_signer: true,
        }
    }

    pub fn with_pipe_name(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            signer: None,
            use_global_signer: true,
        }
    }

    pub fn with_signer(pipe_name: impl Into<String>, signer: Arc<dyn RequestSigner>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            signer: Some(signer),
            use_global_signer: false,
        }
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// 探测命名管道是否已有服务实例监听；不发送请求、不触发受保护模式认证日志。
    pub fn is_pipe_available(&self) -> bool {
        const ERROR_ACCESS_DENIED: u32 = 5;
        let wide = to_wide(&self.pipe_name);
        // SAFETY: wide 以 NUL 结尾且在调用期间存活；安全属性传空。
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_NONE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            // SAFETY: handle 来自 CreateFileW，仅此处关闭一次。
            unsafe {
                CloseHandle(handle);
            }
            return true;
        }
        // SAFETY: 无前置条件。
        let err = unsafe { GetLastError() };
        matches!(err, ERROR_PIPE_BUSY | ERROR_ACCESS_DENIED)
    }

    fn effective_signer(&self) -> Option<Arc<dyn RequestSigner>> {
        self.signer.clone().or_else(|| {
            if self.use_global_signer {
                global_signer()
            } else {
                None
            }
        })
    }

    fn connect(&self, timeout: Duration) -> Result<PipeHandle, ClientError> {
        let wide = to_wide(&self.pipe_name);
        let deadline = Instant::now() + timeout;

        loop {
            // SAFETY: wide 以 NUL 结尾且在调用期间存活；安全属性传空。
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_NONE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };

            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                return Ok(PipeHandle(handle));
            }

            // SAFETY: 无前置条件。
            let err = unsafe { GetLastError() };
            let now = Instant::now();
            if now >= deadline {
                return Err(ClientError::Timeout(timeout));
            }

            match err {
                // 所有实例忙：等待管道可用，最多等到截止时间。
                ERROR_PIPE_BUSY => {
                    let remaining = deadline.saturating_duration_since(now);
                    let ms = remaining.as_millis().clamp(1, u32::MAX as u128) as u32;
                    // SAFETY: wide 以 NUL 结尾。
                    unsafe {
                        WaitNamedPipeW(wide.as_ptr(), ms);
                    }
                }
                // 服务尚未启动：短暂退避后重试，直到超时。
                ERROR_FILE_NOT_FOUND => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                other => return Err(ClientError::Win32(other)),
            }
        }
    }

    fn raw_request(
        &self,
        request: &ServiceRequest,
        timeout: Duration,
    ) -> Result<ServiceResponse, ClientError> {
        let mut handle = self.connect(timeout)?;
        write_frame(&mut handle, request)?;
        let response: ServiceResponse = read_frame(&mut handle)?;
        if response.id != request.id {
            return Err(ClientError::IdMismatch {
                expected: request.id,
                actual: response.id,
            });
        }
        Ok(response)
    }

    /// 发送一条请求并读取响应（连接阶段受 `timeout` 限制）。
    /// 配置了签名器且不是 `auth.challenge` 时，先取一次性 nonce 再发送带签名请求。
    pub fn request(
        &self,
        request: &ServiceRequest,
        timeout: Duration,
    ) -> Result<ServiceResponse, ClientError> {
        let Some(signer) = self.effective_signer() else {
            return self.raw_request(request, timeout);
        };
        if request.command == AUTH_CHALLENGE {
            return self.raw_request(request, timeout);
        }
        let challenge_req = ServiceRequest::new(AUTH_CHALLENGE, serde_json::Value::Null);
        let challenge_resp = self.raw_request(&challenge_req, timeout)?;
        if !challenge_resp.ok {
            return Err(ClientError::Service {
                code: challenge_resp
                    .error_code
                    .unwrap_or_else(|| "auth_failed".to_string()),
                message: challenge_resp.message.unwrap_or_default(),
            });
        }
        let challenge: AuthChallengeResponse = serde_json::from_value(challenge_resp.data)
            .map_err(|e| ClientError::Service {
                code: "invalid_payload".to_string(),
                message: format!("auth.challenge 响应无效: {e}"),
            })?;
        let nonce_bytes = base64::engine::general_purpose::STANDARD
            .decode(challenge.nonce.as_bytes())
            .map_err(|e| ClientError::Signing(format!("nonce 不是合法 base64: {e}")))?;
        let signing_bytes = request_signing_bytes(&nonce_bytes, request)
            .map_err(|e| ClientError::Signing(e.to_string()))?;
        let signature = signer.sign(&signing_bytes).map_err(ClientError::Signing)?;
        let mut signed = request.clone();
        signed.auth = Some(AuthEnvelope {
            nonce: challenge.nonce,
            signature: base64::engine::general_purpose::STANDARD.encode(signature),
        });
        self.raw_request(&signed, timeout)
    }

    pub fn status(&self, timeout: Duration) -> Result<StatusPayload, ClientError> {
        let request = ServiceRequest::new(crate::commands::STATUS, serde_json::Value::Null);
        let response = self.request(&request, timeout)?;
        if !response.ok {
            return Err(ClientError::Service {
                code: response.error_code.unwrap_or_else(|| "unknown".to_string()),
                message: response.message.unwrap_or_default(),
            });
        }
        serde_json::from_value(response.data).map_err(|e| ClientError::Service {
            code: "invalid_payload".to_string(),
            message: e.to_string(),
        })
    }
}

impl Default for PipeClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::{PING, STATUS};
    use crate::error::ErrorCode;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::Ordering;
    use std::thread;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe,
    };

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const ERROR_PIPE_CONNECTED: u32 = 535;

    fn unique_pipe(tag: &str) -> String {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        format!(
            r"\\.\pipe\WinAppGuard.ContractsTest.{}.{tag}.{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn spawn_one_shot_server(
        pipe_name: String,
        handler: impl FnOnce(ServiceRequest) -> ServiceResponse + Send + 'static,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let wide = to_wide(&pipe_name);
            // SAFETY: wide 以 NUL 结尾；参数均为有效同步字节流管道配置。
            let handle = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    0,
                    1,
                    64 * 1024,
                    64 * 1024,
                    0,
                    null(),
                )
            };
            assert!(!handle.is_null() && handle != INVALID_HANDLE_VALUE);
            let mut pipe = PipeHandle(handle);
            // SAFETY: handle 有效；同步等待客户端连接。
            let connected = unsafe { ConnectNamedPipe(handle, null_mut()) };
            if connected == 0 {
                // SAFETY: 读取线程局部错误码。
                let err = unsafe { GetLastError() };
                assert_eq!(err, ERROR_PIPE_CONNECTED, "ConnectNamedPipe 失败: {err}");
            }
            let request: ServiceRequest = read_frame(&mut pipe).expect("读取请求帧");
            let response = handler(request);
            write_frame(&mut pipe, &response).expect("写入响应帧");
            // 保持服务端句柄存活到客户端读完并关闭连接，避免响应尚未读取就被断开。
            let mut eof = [0u8; 1];
            let _ = pipe.read(&mut eof);
            // SAFETY: handle 有效。
            unsafe {
                DisconnectNamedPipe(handle);
            }
        })
    }

    fn with_client_request(
        tag: &str,
        request: ServiceRequest,
        handler: impl FnOnce(ServiceRequest) -> ServiceResponse + Send + 'static,
    ) -> Result<ServiceResponse, ClientError> {
        let pipe_name = unique_pipe(tag);
        let server = spawn_one_shot_server(pipe_name.clone(), handler);
        let result =
            PipeClient::with_pipe_name(pipe_name).request(&request, Duration::from_secs(2));
        server.join().expect("server thread");
        result
    }

    #[test]
    fn default_and_custom_pipe_names() {
        assert_eq!(PipeClient::new().pipe_name(), crate::PIPE_NAME);
        assert!(PipeClient::default().pipe_name().ends_with(".v5"));
        assert_eq!(
            PipeClient::with_pipe_name(r"\\.\pipe\X").pipe_name(),
            r"\\.\pipe\X"
        );
    }

    #[test]
    fn request_roundtrip_over_named_pipe() {
        let request = ServiceRequest::new(PING, serde_json::Value::Null);
        let request_id = request.id;
        let response = with_client_request("roundtrip", request, move |req| {
            assert_eq!(req.id, request_id);
            ServiceResponse::ok(req.id, serde_json::json!({"pong": true}))
        })
        .expect("request should succeed");
        assert!(response.ok);
        assert_eq!(response.data["pong"], true);
    }

    #[test]
    fn response_id_mismatch_is_detected() {
        let request = ServiceRequest::new(PING, serde_json::Value::Null);
        let request_id = request.id;
        let err = with_client_request("mismatch", request, move |req| {
            ServiceResponse::ok(req.id + 1, serde_json::Value::Null)
        })
        .unwrap_err();
        match err {
            ClientError::IdMismatch { expected, actual } => {
                assert_eq!(expected, request_id);
                assert_eq!(actual, request_id + 1);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn service_error_status_maps_to_client_error() {
        let client_err = {
            let pipe_name = unique_pipe("status-error");
            let server = spawn_one_shot_server(pipe_name.clone(), |req| {
                ServiceResponse::error(req.id, ErrorCode::Unauthorized, "denied")
            });
            let result = PipeClient::with_pipe_name(pipe_name)
                .status(Duration::from_secs(2))
                .unwrap_err();
            server.join().expect("server thread");
            result
        };
        match client_err {
            ClientError::Service { code, message } => {
                assert_eq!(code, "unauthorized");
                assert_eq!(message, "denied");
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn status_rejects_invalid_payload() {
        let pipe_name = unique_pipe("bad-payload");
        let server = spawn_one_shot_server(pipe_name.clone(), |req| {
            ServiceResponse::ok(req.id, serde_json::json!({"unexpected": 1}))
        });
        let err = PipeClient::with_pipe_name(pipe_name)
            .status(Duration::from_secs(2))
            .unwrap_err();
        server.join().expect("server thread");
        match err {
            ClientError::Service { code, .. } => assert_eq!(code, "invalid_payload"),
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn nonexistent_pipe_times_out() {
        let pipe_name = unique_pipe("missing");
        let started = Instant::now();
        let err = PipeClient::with_pipe_name(pipe_name)
            .request(
                &ServiceRequest::new(STATUS, serde_json::Value::Null),
                Duration::from_millis(80),
            )
            .unwrap_err();
        assert!(matches!(err, ClientError::Timeout(_)), "unexpected: {err}");
        assert!(started.elapsed() >= Duration::from_millis(70));
    }
}
