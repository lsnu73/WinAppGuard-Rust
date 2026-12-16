use crate::router::CommandRouter;
use contracts::policy::ClientPermissions;
use contracts::protocol::{read_frame, write_frame, FrameError, ServiceRequest, ServiceResponse};
use contracts::ErrorCode;
use corelib::FileLog;
use std::ffi::{c_void, OsStr};
use std::io::{Read, Write};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use wfp::dacl::{parse_sddl, OwnedSecurityDescriptor};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_SHARE_NONE, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_NO_DATA: u32 = 232;
const PIPE_BUFFER_SIZE: u32 = 64 * 1024;

/// 管道 DACL：SYSTEM 与 Administrators 完全控制，交互用户可读写（不能改 DACL/删除）。
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

struct ServerPipe(HANDLE);

unsafe impl Send for ServerPipe {}

impl Drop for ServerPipe {
    fn drop(&mut self) {
        // SAFETY: 句柄来自 CreateNamedPipeW，且仅此处关闭一次。
        unsafe {
            DisconnectNamedPipe(self.0);
            CloseHandle(self.0);
        }
    }
}

impl Read for ServerPipe {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut read = 0u32;
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: buf 有效，OVERLAPPED 为空表示同步读取。
        let ok = unsafe { ReadFile(self.0, buf.as_mut_ptr(), len, &mut read, null_mut()) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(read as usize)
    }
}

impl Write for ServerPipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut written = 0u32;
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: buf 有效。
        let ok = unsafe { WriteFile(self.0, buf.as_ptr(), len, &mut written, null_mut()) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // SAFETY: 句柄有效；FlushFileBuffers 等待客户端读走已写数据。
        unsafe {
            FlushFileBuffers(self.0);
        }
        Ok(())
    }
}

/// 控制面命名管道服务器：接受连接、每连接一个线程处理一帧请求/响应。
pub struct ControlPlaneServer {
    pipe_name: String,
    stop: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
}

impl ControlPlaneServer {
    pub fn start(
        pipe_name: impl Into<String>,
        router: Arc<CommandRouter>,
        log: FileLog,
    ) -> Result<Self, String> {
        let pipe_name = pipe_name.into();
        let sd = parse_sddl(PIPE_SDDL).ok_or_else(|| "无法构造控制面管道安全描述符".to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));

        let thread_pipe = pipe_name.clone();
        let thread_stop = stop.clone();
        let thread_finished = finished.clone();
        let handle = thread::Builder::new()
            .name("wag-ipc-accept".to_string())
            .spawn(move || {
                accept_loop(thread_pipe, sd, router, log, thread_stop, thread_finished);
            })
            .map_err(|e| format!("创建控制面接收线程失败: {e}"))?;

        Ok(Self {
            pipe_name,
            stop,
            finished,
            accept_thread: Mutex::new(Some(handle)),
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        wake_accept(&self.pipe_name, &self.finished);
        let handle = self
            .accept_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

impl Drop for ControlPlaneServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(
    pipe_name: String,
    sd: OwnedSecurityDescriptor,
    router: Arc<CommandRouter>,
    log: FileLog,
    stop: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
) {
    let wide = to_wide(&pipe_name);
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };

    while !stop.load(Ordering::SeqCst) {
        // SAFETY: 名称与安全属性在调用期间有效；句柄所有权交给 ServerPipe 或在此关闭。
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                0,
                &sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let err = unsafe { GetLastError() };
            log.error(
                "WAG-IPC-001",
                format!("创建命名管道实例失败 win32={err}，200ms 后重试"),
            );
            thread::sleep(Duration::from_millis(200));
            continue;
        }

        // SAFETY: handle 有效；OVERLAPPED 为空表示同步等待。
        let ok = unsafe { ConnectNamedPipe(handle, null_mut()) };
        let err = if ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };

        if stop.load(Ordering::SeqCst) {
            unsafe {
                CloseHandle(handle);
            }
            break;
        }

        if ok == 0 && err == ERROR_NO_DATA {
            unsafe {
                CloseHandle(handle);
            }
            continue;
        }
        if ok == 0 && err != ERROR_PIPE_CONNECTED {
            unsafe {
                CloseHandle(handle);
            }
            log.warn("WAG-IPC-003", format!("ConnectNamedPipe 失败 win32={err}"));
            thread::sleep(Duration::from_millis(20));
            continue;
        }

        let pipe = ServerPipe(handle);
        let worker_router = router.clone();
        let worker_log = log.clone();
        if let Err(spawn_err) = thread::Builder::new()
            .name("wag-ipc-conn".to_string())
            .spawn(move || handle_connection(pipe, &worker_router, &worker_log))
        {
            log.error("WAG-IPC-004", format!("创建连接处理线程失败: {spawn_err}"));
        }
    }

    finished.store(true, Ordering::SeqCst);
}

fn handle_connection(mut pipe: ServerPipe, router: &CommandRouter, log: &FileLog) {
    let permissions = client_permissions(pipe.0, log);
    match read_frame::<_, ServiceRequest>(&mut pipe) {
        Ok(request) => {
            let response = router.dispatch_with_permissions(&request, permissions);
            if let Err(err) = write_frame(&mut pipe, &response) {
                log.warn("WAG-IPC-005", format!("写回响应失败: {err}"));
            }
        }
        Err(FrameError::Io(io_err))
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            // 客户端未发送数据就断开：忽略。
        }
        Err(err) => {
            log.warn("WAG-IPC-002", format!("请求帧解析失败: {err}"));
            let response = ServiceResponse::error(
                0,
                ErrorCode::InvalidRequest,
                format!("请求帧格式错误: {err}"),
            );
            let _ = write_frame::<_, ServiceResponse>(&mut pipe, &response);
        }
    }
}

fn client_permissions(pipe: HANDLE, log: &FileLog) -> ClientPermissions {
    let mut pid: u32 = 0;
    // SAFETY: pipe 有效，pid 可写。
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 || pid == 0 {
        log.warn(
            "WAG-AUTH-001",
            "无法获取管道客户端 PID，按普通交互用户降级处理。",
        );
        return ClientPermissions::interactive_user();
    }
    // SAFETY: pid 有效；只请求受限查询权限。
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        log.warn(
            "WAG-AUTH-001",
            format!("无法打开客户端进程 {pid}，按普通交互用户降级处理。"),
        );
        return ClientPermissions::interactive_user();
    }
    let mut token: HANDLE = null_mut();
    // SAFETY: process/token 输出有效。
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    // SAFETY: process 来自 OpenProcess。
    unsafe {
        CloseHandle(process);
    }
    if opened == 0 || token.is_null() {
        log.warn(
            "WAG-AUTH-001",
            format!("无法读取客户端进程 {pid} 令牌，按普通交互用户降级处理。"),
        );
        return ClientPermissions::interactive_user();
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned: u32 = 0;
    // SAFETY: token 有效，缓冲区大小与类型匹配。
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    // SAFETY: token 由 OpenProcessToken 返回。
    unsafe {
        CloseHandle(token);
    }
    let elevated = ok != 0 && elevation.TokenIsElevated != 0;
    ClientPermissions {
        interactive: true,
        elevated,
        // 提权助手/管理员可调用 OwnerTemporaryWfp 命令（INV 文档后续处理）。
        owner: elevated,
    }
}

fn wake_accept(pipe_name: &str, finished: &AtomicBool) {
    let wide = to_wide(pipe_name);
    for _ in 0..200 {
        if finished.load(Ordering::SeqCst) {
            return;
        }
        // SAFETY: 作为客户端连接一次以唤醒阻塞中的 ConnectNamedPipe。
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_NONE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            unsafe {
                CloseHandle(handle);
            }
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module::{HostConfig, ModuleHost, ServiceModule, ServiceShared};
    use crate::router::CommandRouter;
    use contracts::commands::{PING, STATUS};
    use contracts::{PipeClient, PROTOCOL_VERSION};
    use corelib::AppPaths;
    use serde_json::{json, Value};
    use std::time::Instant;

    struct Dummy;
    impl ServiceModule for Dummy {
        fn name(&self) -> &'static str {
            "dummy"
        }
        fn order(&self) -> u32 {
            1
        }
        fn start(&self, _shared: &Arc<ServiceShared>) -> Result<String, String> {
            Ok("ok".to_string())
        }
        fn stop(&self) {}
    }

    struct Fixture {
        server: ControlPlaneServer,
        host: Arc<ModuleHost>,
        base: std::path::PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.server.stop();
            self.host.stop_all();
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn start_fixture() -> (Fixture, String) {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("cp-test-{}-{seq}", std::process::id()));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let shared = ServiceShared::new(paths, log.clone());
        let host = Arc::new(ModuleHost::new(
            vec![Arc::new(Dummy) as Arc<dyn ServiceModule>],
            shared.clone(),
            HostConfig {
                max_restarts: 0,
                retry_interval: Duration::from_millis(5),
            },
        ));
        shared.bind_host(&host);
        host.start();
        let router = Arc::new(CommandRouter::new(shared).expect("router"));
        let pipe_name = format!(r"\\.\pipe\WinAppGuard.Test.{}.{seq}", std::process::id());
        let server = ControlPlaneServer::start(pipe_name.clone(), router, log).expect("server");
        (Fixture { server, host, base }, pipe_name)
    }

    #[test]
    fn serves_status_ping_and_rejects_unknown() {
        let (fixture, pipe_name) = start_fixture();
        let client = PipeClient::with_pipe_name(pipe_name);
        let deadline = Instant::now() + Duration::from_secs(3);
        let status = loop {
            match client.status(Duration::from_millis(300)) {
                Ok(status) => break status,
                Err(err) if Instant::now() < deadline => {
                    let _ = err;
                    thread::sleep(Duration::from_millis(20));
                }
                Err(err) => panic!("status 请求失败: {err}"),
            }
        };
        assert_eq!(status.protocol_version, PROTOCOL_VERSION);
        assert_eq!(status.modules.len(), 1);

        let ping = ServiceRequest::new(PING, Value::Null);
        let resp = client.request(&ping, Duration::from_secs(2)).expect("ping");
        assert!(resp.ok);
        assert_eq!(resp.data["pong"], true);

        let unknown = ServiceRequest::new("nope", json!({}));
        let resp = client
            .request(&unknown, Duration::from_secs(2))
            .expect("unknown");
        assert!(!resp.ok);
        assert_eq!(resp.error_code.as_deref(), Some("unknown_command"));

        // 连续请求（多实例）
        for _ in 0..5 {
            let resp = client
                .request(
                    &ServiceRequest::new(STATUS, Value::Null),
                    Duration::from_secs(2),
                )
                .expect("second status");
            assert!(resp.ok);
        }
        drop(fixture);
    }

    #[test]
    fn stop_unblocks_accept_and_closes_pipe() {
        let (fixture, pipe_name) = start_fixture();
        let client = PipeClient::with_pipe_name(pipe_name.clone());
        assert!(client.status(Duration::from_secs(2)).is_ok());

        let start = Instant::now();
        fixture.server.stop();
        assert!(start.elapsed() < Duration::from_secs(2), "stop 阻塞过久");

        let after = client.status(Duration::from_millis(200));
        assert!(after.is_err(), "停止后不应仍可连接: {after:?}");
    }
}
