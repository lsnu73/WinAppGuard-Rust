use crate::builtin::{
    AntiScanModule, AuditModule, ConfigIntegrityModule, ControlPlaneModule, DnsModule,
    DnsMonitorModule, FirstRequestGuardModule, IdsModule, IncidentModule, LanModule,
    NetworkBlockModule, NetworkDetectionModule, NewProgramGuardModule, ProcessModule, RulesModule,
    StorageModule, TrafficModule, WfpModule,
};
use crate::module::{HostConfig, ModuleHost, ServiceModule, ServiceShared};
use crate::router::CommandRouter;
use contracts::{ModuleStatus, PIPE_NAME};
use corelib::{AppPaths, FileLog, SingleInstance};
use std::ptr::null;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_SHUTDOWN_EVENT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};

const INFINITE: u32 = u32::MAX;

struct StopEvent(HANDLE);

unsafe impl Send for StopEvent {}
unsafe impl Sync for StopEvent {}

impl StopEvent {
    fn new() -> Result<Self, String> {
        // SAFETY: 匿名手动重置事件，初始未触发。
        let handle = unsafe { CreateEventW(null(), 1, 0, null()) };
        if handle.is_null() {
            Err(format!("CreateEventW 失败 win32={}", unsafe {
                GetLastError()
            }))
        } else {
            Ok(Self(handle))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }

    fn signal(&self) {
        // SAFETY: 句柄有效。
        unsafe {
            SetEvent(self.0);
        }
    }

    fn wait(&self) {
        // SAFETY: 句柄有效，无限等待直到被 SetEvent 唤醒。
        unsafe {
            WaitForSingleObject(self.0, INFINITE);
        }
    }
}

impl Drop for StopEvent {
    fn drop(&mut self) {
        // SAFETY: 句柄来自 CreateEventW，仅此处关闭。
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// 服务运行时：组装内置模块、启动模块宿主、提供停止事件。
pub struct ServiceRuntime {
    pub shared: Arc<ServiceShared>,
    pub host: Arc<ModuleHost>,
    stop_event: StopEvent,
    stopped: AtomicBool,
    _instance: Option<SingleInstance>,
}

enum InstanceError {
    AlreadyRunning(String),
    Failed(String),
}

impl InstanceError {
    fn message(&self) -> &str {
        match self {
            InstanceError::AlreadyRunning(message) | InstanceError::Failed(message) => message,
        }
    }
}

fn acquire_service_instance() -> Result<SingleInstance, InstanceError> {
    let guard = match SingleInstance::acquire_global("WinAppGuardSvc") {
        Ok(guard) => guard,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(InstanceError::AlreadyRunning(
                "服务实例已在运行（单实例互斥体 WinAppGuardSvc 已存在）。".to_string(),
            ));
        }
        // 非管理员会话可能没有创建全局对象的权限，退回会话内互斥体，再由管道探测兜底。
        Err(_) => SingleInstance::acquire("WinAppGuardSvc").map_err(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                InstanceError::AlreadyRunning(
                    "服务实例已在运行（单实例互斥体 WinAppGuardSvc 已存在）。".to_string(),
                )
            } else {
                InstanceError::Failed(format!("创建单实例互斥体失败: {err}"))
            }
        })?,
    };
    if contracts::PipeClient::new().is_pipe_available() {
        return Err(InstanceError::AlreadyRunning(format!(
            "服务实例已在运行：控制面管道 {PIPE_NAME} 已存在。"
        )));
    }
    Ok(guard)
}

impl ServiceRuntime {
    pub fn start(paths: AppPaths, log: FileLog) -> Result<Self, String> {
        let instance = acquire_service_instance().map_err(|err| err.message().to_string())?;
        Self::start_with_pipe_inner(paths, log, PIPE_NAME, Some(instance))
    }

    pub fn start_with_pipe(paths: AppPaths, log: FileLog, pipe_name: &str) -> Result<Self, String> {
        Self::start_with_pipe_inner(paths, log, pipe_name, None)
    }

    fn start_with_pipe_inner(
        paths: AppPaths,
        log: FileLog,
        pipe_name: &str,
        instance: Option<SingleInstance>,
    ) -> Result<Self, String> {
        let shared = ServiceShared::new(paths, log.clone());
        let router = Arc::new(CommandRouter::new(shared.clone())?);
        let modules: Vec<Arc<dyn ServiceModule>> = vec![
            Arc::new(StorageModule::new()),
            Arc::new(WfpModule::default()),
            Arc::new(ProcessModule::new()),
            Arc::new(RulesModule::new()),
            Arc::new(AuditModule::new()),
            Arc::new(DnsModule::new()),
            Arc::new(DnsMonitorModule::with_service(shared.dns_monitor.clone())),
            Arc::new(ConfigIntegrityModule::new()),
            Arc::new(TrafficModule::new()),
            Arc::new(NewProgramGuardModule::new()),
            Arc::new(AntiScanModule::new()),
            Arc::new(LanModule::new()),
            Arc::new(NetworkBlockModule::new()),
            Arc::new(FirstRequestGuardModule::new()),
            Arc::new(IdsModule::new()),
            Arc::new(NetworkDetectionModule::new()),
            Arc::new(IncidentModule::new()),
            Arc::new(ControlPlaneModule::new(pipe_name.to_string(), router)),
        ];
        let host = Arc::new(ModuleHost::new(
            modules,
            shared.clone(),
            HostConfig::default(),
        ));
        shared.bind_host(&host);
        let stop_event = StopEvent::new()?;

        host.start();
        log.info(
            "WAG-SVC-001",
            format!(
                "服务运行时已启动（pid={}, pipe={pipe_name}）",
                std::process::id()
            ),
        );
        Ok(Self {
            shared,
            host,
            stop_event,
            stopped: AtomicBool::new(false),
            _instance: instance,
        })
    }

    pub fn wait_for_stop(&self) {
        self.stop_event.wait();
    }

    pub fn signal_stop(&self) {
        self.stop_event.signal();
    }

    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        self.host.stop_all();
        self.shared.log.info("WAG-SVC-002", "服务运行时已停止");
    }

    pub fn snapshot(&self) -> Vec<ModuleStatus> {
        self.host.snapshot()
    }
}

impl Drop for ServiceRuntime {
    fn drop(&mut self) {
        self.stop();
    }
}

static CONSOLE_STOP_EVENT: AtomicIsize = AtomicIsize::new(0);

unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT => {
            let raw = CONSOLE_STOP_EVENT.load(Ordering::SeqCst);
            if raw != 0 {
                SetEvent(raw as HANDLE);
            }
            if ctrl_type == CTRL_CLOSE_EVENT {
                0
            } else {
                1
            }
        }
        _ => 0,
    }
}

/// 控制台模式：前台运行服务运行时，Ctrl+C 优雅停止。
pub fn run_console() -> i32 {
    let instance = match acquire_service_instance() {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("{}", err.message());
            return match err {
                InstanceError::AlreadyRunning(_) => 2,
                InstanceError::Failed(_) => 1,
            };
        }
    };

    let paths = AppPaths::from_env();
    let log = FileLog::new("service", paths.service_logs_dir(), 14).with_stderr();
    let console_event = match StopEvent::new() {
        Ok(event) => event,
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    };
    CONSOLE_STOP_EVENT.store(console_event.raw() as isize, Ordering::SeqCst);
    // SAFETY: 注册进程级控制台处理回调。
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }

    println!("WinAppGuard 服务 {} 控制台模式", env!("CARGO_PKG_VERSION"));
    println!("数据目录: {}", paths.service_data_dir().display());

    let runtime = match ServiceRuntime::start_with_pipe_inner(
        paths,
        log.clone(),
        PIPE_NAME,
        Some(instance),
    ) {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("服务运行时启动失败: {err}");
            log.error("WAG-SVC-003", format!("服务运行时启动失败: {err}"));
            return 1;
        }
    };

    for module in runtime.snapshot() {
        print_module_line(&module);
    }
    println!("控制面管道: {PIPE_NAME}");
    println!("按 Ctrl+C 停止服务。");

    loop {
        // SAFETY: 句柄有效，250ms 轮询以便响应停止信号。
        let rc = unsafe { WaitForSingleObject(console_event.raw(), 250) };
        if rc == 0 {
            break;
        }
    }

    runtime.stop();
    for module in runtime.snapshot() {
        print_module_line(&module);
    }
    println!("服务已停止。");
    0
}

fn print_module_line(module: &ModuleStatus) {
    let restarts = if module.restarts > 0 {
        format!(" (restarts={})", module.restarts)
    } else {
        String::new()
    };
    println!(
        "  [{:8}] {:14} {}{}",
        module.state.as_str(),
        module.name,
        module.detail,
        restarts
    );
}
