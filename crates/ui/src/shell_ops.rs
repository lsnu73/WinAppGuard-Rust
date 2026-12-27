//! 系统外壳调用：打开链接、以管理员身份启动安装包或程序。

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, WaitForSingleObject, CREATE_NO_WINDOW,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, ShellExecuteW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC,
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub(crate) enum ShellLaunchError {
    Cancelled,
    Failed(String),
}

pub(crate) fn open_url(url: &str) -> Result<(), String> {
    let operation = wide("open");
    let file = wide(url);
    // SAFETY: 所有字符串均以 NUL 结尾，空指针表示无父窗口/无参数。
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            null(),
            null(),
            1,
        )
    };
    if (result as isize) <= 32 {
        Err(format!(
            "无法打开下载链接: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

/// 以 `runas` 动词启动程序并返回进程句柄；调用方负责等待/关闭句柄。
pub(crate) fn shell_execute_runas(
    file: &Path,
    parameters: Option<&str>,
    directory: Option<&Path>,
    show: i32,
) -> Result<HANDLE, ShellLaunchError> {
    let verb = wide("runas");
    let file_wide = wide(&file.to_string_lossy());
    let params_wide = parameters.map(wide);
    let dir_wide = directory.map(|path| wide(&path.to_string_lossy()));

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

    // SAFETY: 宽字符串在调用期间存活；runas 走系统 UAC。
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_CANCELLED {
            return Err(ShellLaunchError::Cancelled);
        }
        return Err(ShellLaunchError::Failed(format!(
            "启动管理员进程失败: {}",
            std::io::Error::from_raw_os_error(code as i32)
        )));
    }
    Ok(info.hProcess)
}

/// 以管理员权限执行同目录 `svc.exe <arg>`（用于受保护模式开关等维护操作）。
/// 已在管理员进程内时直接运行并截获输出，普通权限时经 UAC 拉起并等待退出。
pub(crate) fn run_svc_command(arg: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|err| format!("取当前程序路径失败: {err}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| "无法定位程序目录".to_string())?;
    let svc = dir.join("svc.exe");
    if !svc.is_file() {
        return Err(format!(
            "找不到服务程序 {}，请重新运行 WinAppGuard 安装程序。",
            svc.display()
        ));
    }
    if protected::is_current_process_elevated() {
        let output = std::process::Command::new(&svc)
            .arg(arg)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|err| format!("执行 {arg} 失败: {err}"))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("退出码 {}", output.status.code().unwrap_or(-1))
        };
        return Err(detail);
    }
    let process = match shell_execute_runas(&svc, Some(arg), Some(dir), SW_HIDE) {
        Ok(handle) => handle,
        Err(ShellLaunchError::Cancelled) => return Err("已取消管理员授权".to_string()),
        Err(ShellLaunchError::Failed(message)) => return Err(message),
    };
    if process.is_null() {
        return Err("未能启动提权服务进程".to_string());
    }
    // SAFETY: 句柄由 ShellExecuteExW 返回且仅在此等待并关闭一次。
    let wait = unsafe { WaitForSingleObject(process, 30_000) };
    let result = if wait == WAIT_OBJECT_0 {
        let mut exit_code = 0u32;
        // SAFETY: process 有效，exit_code 可写。
        let ok = unsafe { GetExitCodeProcess(process, &mut exit_code) };
        if ok == 0 {
            Err(format!(
                "读取操作结果失败: {}",
                std::io::Error::last_os_error()
            ))
        } else if exit_code == 0 {
            Ok(())
        } else {
            Err(format!("操作失败（退出码 {exit_code}）"))
        }
    } else if wait == WAIT_TIMEOUT {
        Err("等待服务操作超时，请稍后重试。".to_string())
    } else {
        Err(format!(
            "等待服务操作失败: {}",
            std::io::Error::last_os_error()
        ))
    };
    // SAFETY: 句柄由本函数接管且仅关闭一次。
    unsafe {
        CloseHandle(process);
    }
    result
}

/// 启动 WinAppGuardSvc 服务：优先直接执行同目录 svc.exe --start-service，
/// 普通权限下经 UAC 以管理员身份拉起并等待其退出。
pub(crate) fn start_service_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|err| format!("取当前程序路径失败: {err}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| "无法定位程序目录".to_string())?;
    let svc = dir.join("svc.exe");
    if !svc.is_file() {
        return Err(format!(
            "找不到服务程序 {}，请重新运行 WinAppGuard 安装程序。",
            svc.display()
        ));
    }
    if protected::is_current_process_elevated() {
        let output = std::process::Command::new(&svc)
            .arg("--start-service")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|err| format!("启动服务失败: {err}"))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("退出码 {}", output.status.code().unwrap_or(-1))
        };
        if detail.contains("已在运行") {
            return Ok(());
        }
        return Err(detail);
    }
    let process = match shell_execute_runas(&svc, Some("--start-service"), Some(dir), SW_HIDE) {
        Ok(handle) => handle,
        Err(ShellLaunchError::Cancelled) => return Err("已取消管理员授权".to_string()),
        Err(ShellLaunchError::Failed(message)) => return Err(message),
    };
    if process.is_null() {
        return Err("未能启动提权服务进程".to_string());
    }
    // SAFETY: 句柄由 ShellExecuteExW 返回且仅在此等待并关闭一次。
    let wait = unsafe { WaitForSingleObject(process, 15_000) };
    let result = if wait == WAIT_OBJECT_0 {
        let mut exit_code = 0u32;
        // SAFETY: process 有效，exit_code 可写。
        let ok = unsafe { GetExitCodeProcess(process, &mut exit_code) };
        if ok == 0 {
            Err(format!(
                "读取服务启动结果失败: {}",
                std::io::Error::last_os_error()
            ))
        } else if exit_code == 0 {
            Ok(())
        } else {
            Err(format!(
                "启动服务失败（退出码 {exit_code}），请确认服务已正确安装。"
            ))
        }
    } else if wait == WAIT_TIMEOUT {
        Err("启动服务超时，请稍后在服务管理器中重试。".to_string())
    } else {
        Err(format!(
            "等待服务启动失败: {}",
            std::io::Error::last_os_error()
        ))
    };
    // SAFETY: 句柄由本函数接管且仅关闭一次。
    unsafe {
        CloseHandle(process);
    }
    result
}

/// 以管理员身份启动下载好的更新安装包；不等待安装程序退出。
pub(crate) fn launch_installer(path: &Path) -> Result<(), String> {
    match shell_execute_runas(path, None, path.parent(), SW_SHOWNORMAL) {
        Ok(process) => {
            if !process.is_null() {
                // SAFETY: 句柄由 ShellExecuteExW 返回且仅在此关闭一次。
                unsafe {
                    CloseHandle(process);
                }
            }
            Ok(())
        }
        Err(ShellLaunchError::Cancelled) => Err("已取消管理员授权".to_string()),
        Err(ShellLaunchError::Failed(message)) => Err(message),
    }
}
