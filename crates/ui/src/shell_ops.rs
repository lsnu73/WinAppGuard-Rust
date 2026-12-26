//! 系统外壳调用：打开链接、以管理员身份启动安装包或程序。

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, ShellExecuteW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC,
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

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
