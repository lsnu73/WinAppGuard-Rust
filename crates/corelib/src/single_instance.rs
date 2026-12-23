use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Threading::CreateMutexW;

/// 基于命名互斥体的单实例守卫；句柄存活期间阻止第二个实例获取同名实例。
pub struct SingleInstance {
    handle: HANDLE,
}

// 句柄仅在 Drop 中关闭，跨线程移动安全。
unsafe impl Send for SingleInstance {}

impl SingleInstance {
    pub fn acquire(name: &str) -> io::Result<Self> {
        Self::acquire_in_namespace("Local", name)
    }

    /// 跨会话单实例（服务与不同会话/提权终端共享），创建全局命名互斥体。
    pub fn acquire_global(name: &str) -> io::Result<Self> {
        Self::acquire_in_namespace("Global", name)
    }

    fn acquire_in_namespace(namespace: &str, name: &str) -> io::Result<Self> {
        let full_name = format!("{namespace}\\{name}");
        let wide: Vec<u16> = OsStr::new(&full_name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: wide 以 NUL 结尾且仅在调用期间借用；句柄所有权归 Self。
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, wide.as_ptr());
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let last = GetLastError();
            if last == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("实例已存在: {full_name}"),
                ));
            }
            Ok(Self { handle })
        }
    }
}

impl Drop for SingleInstance {
    fn drop(&mut self) {
        // SAFETY: handle 来自 CreateMutexW 且仅在此处关闭一次。
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_instance_is_rejected_until_first_drops() {
        let name = format!(
            "wag-single-test-{}-{}",
            std::process::id(),
            crate::clock::compact_timestamp()
        );
        let first = SingleInstance::acquire(&name).expect("first acquire");
        let second = SingleInstance::acquire(&name);
        assert!(second.is_err());
        assert_eq!(second.err().unwrap().kind(), io::ErrorKind::AlreadyExists);
        drop(first);

        let third = SingleInstance::acquire(&name).expect("after drop");
        drop(third);
    }

    #[test]
    fn distinct_names_can_coexist() {
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            crate::clock::compact_timestamp()
        );
        let a = SingleInstance::acquire(&format!("wag-single-a-{suffix}")).expect("a");
        let b = SingleInstance::acquire(&format!("wag-single-b-{suffix}")).expect("b");
        drop(a);
        drop(b);
    }
}
