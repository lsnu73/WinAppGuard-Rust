use crate::runtime::ServiceRuntime;
use contracts::{SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME};
use corelib::{AppPaths, FileLog};
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    ERROR_SERVICE_NOT_ACTIVE, HANDLE,
};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
    RegisterServiceCtrlHandlerExW, SetServiceObjectSecurity, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE,
    SC_MANAGER_ALL_ACCESS, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
    SERVICE_NO_CHANGE, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};

const INFINITE: u32 = u32::MAX;
const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;

static SERVICE_STOP_EVENT: AtomicIsize = AtomicIsize::new(0);

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn win32_error(code: u32) -> String {
    format!(
        "Win32 错误 {code}: {}",
        std::io::Error::from_raw_os_error(code as i32)
    )
}

fn admin_hint() -> &'static str {
    "请确认以管理员身份运行。"
}

fn report_status(handle: *mut c_void, status: SERVICE_STATUS) {
    // SAFETY: handle 来自 RegisterServiceCtrlHandlerExW，status 在调用期间有效。
    unsafe {
        SetServiceStatus(handle, &status);
    }
}

fn service_status(
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    wait_hint: u32,
) -> SERVICE_STATUS {
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: current_state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: service_specific_exit_code,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    }
}

unsafe extern "system" fn service_ctrl_handler(
    dw_control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match dw_control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            let raw = SERVICE_STOP_EVENT.load(Ordering::SeqCst);
            if raw != 0 {
                SetEvent(raw as HANDLE);
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 0,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let event = CreateEventW(null(), 1, 0, null());
    if event.is_null() {
        return;
    }
    SERVICE_STOP_EVENT.store(event as isize, Ordering::SeqCst);

    let name_wide = to_wide(SERVICE_NAME);
    let status_handle = RegisterServiceCtrlHandlerExW(
        name_wide.as_ptr(),
        Some(service_ctrl_handler),
        null::<c_void>(),
    );
    if status_handle.is_null() {
        SERVICE_STOP_EVENT.store(0, Ordering::SeqCst);
        CloseHandle(event);
        return;
    }
    report_status(
        status_handle,
        service_status(SERVICE_START_PENDING, 0, 0, 0, 3000),
    );

    let paths = AppPaths::from_env();
    let log = FileLog::new("service", paths.service_logs_dir(), 14);
    log.info("WAG-SVC-010", "服务控制管理器已启动服务入口");

    match ServiceRuntime::start(paths, log.clone()) {
        Ok(runtime) => {
            report_status(
                status_handle,
                service_status(
                    SERVICE_RUNNING,
                    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                    0,
                    0,
                    0,
                ),
            );
            log.info("WAG-SVC-011", "服务已进入 RUNNING 状态");
            WaitForSingleObject(event, INFINITE);
            log.info("WAG-SVC-012", "收到 SCM 停止请求");
            report_status(
                status_handle,
                service_status(SERVICE_STOP_PENDING, 0, 0, 0, 3000),
            );
            runtime.stop();
            report_status(status_handle, service_status(SERVICE_STOPPED, 0, 0, 0, 0));
            log.info("WAG-SVC-013", "服务已停止");
        }
        Err(err) => {
            log.error("WAG-SVC-014", format!("服务运行时启动失败: {err}"));
            report_status(
                status_handle,
                service_status(SERVICE_STOPPED, 0, ERROR_SERVICE_SPECIFIC_ERROR, 1, 0),
            );
        }
    }

    SERVICE_STOP_EVENT.store(0, Ordering::SeqCst);
    CloseHandle(event);
}

/// 服务分派结果：正常结束 / 非 SCM 启动（可回退控制台）/ 启动失败。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatcherOutcome {
    Finished,
    NotUnderScm(u32),
    Failed(u32),
}

pub fn run_service_dispatcher() -> DispatcherOutcome {
    let mut name_wide = to_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name_wide.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: table 及其中的服务名在调用期间有效，End 哨兵以空指针结尾。
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok != 0 {
        return DispatcherOutcome::Finished;
    }
    // SAFETY: 无前置条件。
    let code = unsafe { GetLastError() };
    if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
        DispatcherOutcome::NotUnderScm(code)
    } else {
        DispatcherOutcome::Failed(code)
    }
}

struct ScHandle(SC_HANDLE);

impl ScHandle {
    fn new(handle: SC_HANDLE) -> Option<Self> {
        if handle.is_null() {
            None
        } else {
            Some(Self(handle))
        }
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: 句柄来自 SCM API，仅此处关闭。
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn open_scm() -> Result<ScHandle, String> {
    // SAFETY: 本机 SCM，空机器名/数据库名。
    let handle = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    ScHandle::new(handle).ok_or_else(|| {
        // SAFETY: 无前置条件。
        let code = unsafe { GetLastError() };
        format!(
            "打开服务控制管理器失败: {}。{}",
            win32_error(code),
            admin_hint()
        )
    })
}

fn open_service(scm: &ScHandle, access: u32) -> Result<ScHandle, String> {
    let name_wide = to_wide(SERVICE_NAME);
    // SAFETY: scm 有效，name_wide 以 NUL 结尾。
    let handle = unsafe { OpenServiceW(scm.0, name_wide.as_ptr(), access) };
    ScHandle::new(handle).ok_or_else(|| {
        // SAFETY: 无前置条件。
        let code = unsafe { GetLastError() };
        if code == ERROR_SERVICE_DOES_NOT_EXIST {
            format!("服务 {SERVICE_NAME} 未安装，请先执行 --install-service。")
        } else {
            format!(
                "打开服务 {SERVICE_NAME} 失败: {}。{}",
                win32_error(code),
                admin_hint()
            )
        }
    })
}

fn wait_for_state(svc: &ScHandle, desired: u32, timeout: Duration) -> Result<bool, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: svc 有效，status 为有效可写指针。
        let ok = unsafe { QueryServiceStatus(svc.0, &mut status) };
        if ok == 0 {
            // SAFETY: 无前置条件。
            let code = unsafe { GetLastError() };
            return Err(format!("查询服务状态失败: {}", win32_error(code)));
        }
        if status.dwCurrentState == desired {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(200));
    }
}

pub fn install_service() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let bin = format!("\"{}\"", exe.display());
    let scm = open_scm()?;

    let name_wide = to_wide(SERVICE_NAME);
    let display_wide = to_wide(SERVICE_DISPLAY_NAME);
    let bin_wide = to_wide(&bin);
    let mut desc_wide = to_wide(SERVICE_DESCRIPTION);

    // SAFETY: 所有字符串指针以 NUL 结尾且在调用期间存活；可选指针传空。
    let handle = unsafe {
        CreateServiceW(
            scm.0,
            name_wide.as_ptr(),
            display_wide.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin_wide.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
        )
    };
    let svc = match ScHandle::new(handle) {
        Some(svc) => svc,
        None => {
            // SAFETY: 无前置条件。
            let code = unsafe { GetLastError() };
            if code == ERROR_SERVICE_EXISTS {
                return Err(format!(
                    "服务 {SERVICE_NAME} 已存在，如需重装请先执行 --uninstall-service。"
                ));
            }
            return Err(format!(
                "创建服务失败: {}。{}",
                win32_error(code),
                admin_hint()
            ));
        }
    };

    let description = SERVICE_DESCRIPTIONW {
        lpDescription: desc_wide.as_mut_ptr(),
    };
    // SAFETY: svc 有效，description 指向有效宽字符串。
    let ok = unsafe {
        ChangeServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_DESCRIPTION,
            &description as *const _ as *const c_void,
        )
    };
    if ok == 0 {
        // 描述设置失败不影响服务本体，仅记录返回值。
        let _ = ok;
    }

    // 失败重启策略（5s / 30s / 60s）。
    let _ = apply_failure_actions(&svc);

    Ok(format!("服务 {SERVICE_NAME} 安装成功，二进制路径: {bin}"))
}

/// 为服务设置失败重启动作：5s、30s、60s 后重启，重置周期 1 天。
fn apply_failure_actions(svc: &ScHandle) -> Result<(), String> {
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 30_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 60_000,
        },
    ];
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    // SAFETY: svc 有效，failure 及 actions 在调用期间有效。
    let ok = unsafe {
        ChangeServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            &failure as *const _ as *const c_void,
        )
    };
    if ok == 0 {
        // SAFETY: 无前置条件。
        let code = unsafe { GetLastError() };
        return Err(format!("设置服务失败重启策略失败: {}", win32_error(code)));
    }
    Ok(())
}

/// 修复/更新已安装服务的二进制路径为当前可执行文件。
pub fn update_service_image_path() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let bin = format!("\"{}\"", exe.display());
    let scm = open_scm()?;
    let svc = open_service(&scm, SERVICE_CHANGE_CONFIG)?;
    let bin_wide = to_wide(&bin);
    // SAFETY: 所有指针在调用期间有效，可选参数传空。
    let ok = unsafe {
        ChangeServiceConfigW(
            svc.0,
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            bin_wide.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
            null(),
        )
    };
    if ok == 0 {
        // SAFETY: 无前置条件。
        let code = unsafe { GetLastError() };
        return Err(format!(
            "更新服务二进制路径失败: {}。{}",
            win32_error(code),
            admin_hint()
        ));
    }
    let _ = apply_failure_actions(&svc);
    let mut desc_wide = to_wide(SERVICE_DESCRIPTION);
    let description = SERVICE_DESCRIPTIONW {
        lpDescription: desc_wide.as_mut_ptr(),
    };
    // SAFETY: svc 有效，description 指向有效宽字符串。
    unsafe {
        let _ = ChangeServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_DESCRIPTION,
            &description as *const _ as *const c_void,
        );
    }
    Ok(format!("服务 {SERVICE_NAME} 二进制路径已更新为: {bin}"))
}

/// 将服务对象 DACL 设置为仅 SYSTEM 与所有者完全控制（受保护模式安装/修复用）。
pub fn set_service_owner_only_dacl(owner_sid: &str) -> Result<String, String> {
    let owner = owner_sid.trim();
    if owner.is_empty() {
        return Err("所有者 SID 不能为空。".to_string());
    }
    let scm = open_scm()?;
    // SERVICE_CHANGE_CONFIG + WRITE_DAC
    let svc = open_service(&scm, SERVICE_CHANGE_CONFIG | 0x0004_0000)?;
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{owner})");
    let sd = wfp::dacl::parse_sddl(&sddl).ok_or_else(|| "无法构造服务安全描述符".to_string())?;
    // SAFETY: svc 有效，sd 在调用期间存活。
    let ok = unsafe { SetServiceObjectSecurity(svc.0, DACL_SECURITY_INFORMATION, sd.as_ptr()) };
    if ok == 0 {
        // SAFETY: 无前置条件。
        let code = unsafe { GetLastError() };
        return Err(format!(
            "设置服务 DACL 失败: {}。{}",
            win32_error(code),
            admin_hint()
        ));
    }
    Ok(format!(
        "服务 {SERVICE_NAME} DACL 已限制为 SYSTEM 与所有者 {owner}"
    ))
}

pub fn uninstall_service() -> Result<String, String> {
    let scm = open_scm()?;
    let svc = open_service(&scm, SERVICE_ALL_ACCESS)?;
    let mut status = SERVICE_STATUS::default();
    // SAFETY: svc 有效，status 可写；先尝试停止，失败（如未运行）忽略。
    unsafe {
        ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status);
    }
    // SAFETY: svc 有效。
    if unsafe { DeleteService(svc.0) } == 0 {
        // SAFETY: 无前置条件。
        let code = unsafe { GetLastError() };
        return Err(format!(
            "删除服务失败: {}。{}",
            win32_error(code),
            admin_hint()
        ));
    }
    Ok(format!("服务 {SERVICE_NAME} 已标记为删除。"))
}

pub fn start_service() -> Result<String, String> {
    let scm = open_scm()?;
    let svc = open_service(&scm, SERVICE_ALL_ACCESS)?;
    // SAFETY: svc 有效，无启动参数。
    let ok = unsafe { StartServiceW(svc.0, 0, null()) };
    if ok == 0 {
        // SAFETY: 无前置条件。
        let code = unsafe { GetLastError() };
        if code == ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!("服务 {SERVICE_NAME} 已在运行。"));
        }
        return Err(format!(
            "启动服务失败: {}。{}",
            win32_error(code),
            admin_hint()
        ));
    }
    if !wait_for_state(&svc, SERVICE_RUNNING, Duration::from_secs(10))? {
        return Err("等待服务进入 RUNNING 超时，请检查服务日志。".to_string());
    }
    Ok(format!("服务 {SERVICE_NAME} 已启动。"))
}

pub fn stop_service() -> Result<String, String> {
    let scm = open_scm()?;
    let svc = open_service(&scm, SERVICE_ALL_ACCESS)?;
    let mut status = SERVICE_STATUS::default();
    // SAFETY: svc 有效，status 可写。
    let ok = unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status) };
    if ok == 0 {
        // SAFETY: 无前置条件。
        let code = unsafe { GetLastError() };
        if code == ERROR_SERVICE_NOT_ACTIVE {
            return Err(format!("服务 {SERVICE_NAME} 当前未运行。"));
        }
        return Err(format!(
            "停止服务失败: {}。{}",
            win32_error(code),
            admin_hint()
        ));
    }
    if !wait_for_state(&svc, SERVICE_STOPPED, Duration::from_secs(10))? {
        return Err("等待服务进入 STOPPED 超时，请检查服务日志。".to_string());
    }
    Ok(format!("服务 {SERVICE_NAME} 已停止。"))
}
