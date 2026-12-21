//! 调用系统外壳打开下载链接。

use std::ptr;
use windows_sys::Win32::UI::Shell::ShellExecuteW;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn open_url(url: &str) -> Result<(), String> {
    let operation = wide("open");
    let file = wide(url);
    // SAFETY: 所有字符串均以 NUL 结尾，空指针表示无父窗口/无参数。
    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            ptr::null(),
            ptr::null(),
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
