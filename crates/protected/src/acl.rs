//! 当前用户 SID/名称查询、文件/目录保护性 ACL 与命名管道 SDDL。

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, LookupAccountSidW, TokenUser, ACL,
    DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SID_NAME_USE, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::ProtectedError;

fn last_error() -> u32 {
    // SAFETY: GetLastError 无副作用；需在失败调用后立即读取。
    unsafe { GetLastError() }
}

fn wide_str(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_os(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 句柄来自 OpenProcessToken 且未重复关闭。
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 安全描述符由 ConvertStringSecurityDescriptorToSecurityDescriptorW 分配（LocalAlloc）。
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: 指针指向以 NUL 结尾的 UTF-16 字符串。
    unsafe {
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

fn sid_to_string(sid: PSID) -> Result<String, ProtectedError> {
    if sid.is_null() {
        return Err(ProtectedError::Acl("SID 指针为空".to_string()));
    }
    let mut text: windows_sys::core::PWSTR = null_mut();
    // SAFETY: sid 为有效 PSID；text 由 ConvertSidToStringSidW 分配（LocalAlloc）。
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut text) };
    if ok == 0 || text.is_null() {
        return Err(ProtectedError::Acl(format!(
            "ConvertSidToStringSidW 失败（Win32 错误 {}）",
            last_error()
        )));
    }
    let result = wide_ptr_to_string(text);
    // SAFETY: text 来自 ConvertSidToStringSidW，由 LocalFree 释放。
    unsafe {
        LocalFree(text as HLOCAL);
    }
    Ok(result)
}

/// 校验 SID 字符串是否合法（`S-1-...` 且能被 Windows 解析）。
pub(crate) fn validate_sid(sid: &str) -> Result<(), ProtectedError> {
    if sid.is_empty() || sid.trim() != sid {
        return Err(ProtectedError::InvalidSid(format!(
            "SID 不能为空或包含首尾空白：{sid:?}"
        )));
    }
    let wide = wide_str(sid);
    let mut parsed: PSID = null_mut();
    // SAFETY: wide 以 NUL 结尾；parsed 由 ConvertStringSidToSidW 分配（LocalAlloc）。
    let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut parsed) };
    if ok == 0 || parsed.is_null() {
        return Err(ProtectedError::InvalidSid(format!(
            "{sid}（Win32 错误 {}）",
            last_error()
        )));
    }
    // SAFETY: parsed 来自 ConvertStringSidToSidW，由 LocalFree 释放。
    unsafe {
        LocalFree(parsed as HLOCAL);
    }
    Ok(())
}

fn with_current_user_sid<T>(
    callback: impl FnOnce(PSID) -> Result<T, ProtectedError>,
) -> Result<T, ProtectedError> {
    // SAFETY: GetCurrentProcess 返回伪句柄，无需关闭。
    let process = unsafe { GetCurrentProcess() };
    let mut token: HANDLE = null_mut();
    // SAFETY: token 输出指针有效，句柄由 HandleGuard 关闭。
    let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return Err(ProtectedError::Acl(format!(
            "OpenProcessToken 失败（Win32 错误 {}）",
            last_error()
        )));
    }
    let token = HandleGuard(token);

    let mut needed: u32 = 0;
    // SAFETY: 第一次调用仅查询所需缓冲区长度（输出指针为 NULL）。
    let ok = unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed) };
    if needed == 0 {
        let code = last_error();
        let detail = if ok == 0 {
            format!("Win32 错误 {code}")
        } else {
            "返回长度为 0".to_string()
        };
        return Err(ProtectedError::Acl(format!(
            "GetTokenInformation 查询长度失败（{detail}）"
        )));
    }

    // 用 usize 数组保证内存对齐满足 TOKEN_USER（含指针字段）的要求。
    let word_size = std::mem::size_of::<usize>();
    let words = (needed as usize).div_ceil(word_size);
    let mut buffer = vec![0usize; words];
    let byte_len = (words * word_size) as u32;
    // SAFETY: buffer 长度不小于 needed 且对齐；needed 为有效栈上 u32。
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            byte_len,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(ProtectedError::Acl(format!(
            "GetTokenInformation(TokenUser) 失败（Win32 错误 {}）",
            last_error()
        )));
    }
    // SAFETY: 系统已写入 TOKEN_USER 结构；buffer 在回调期间存活且对齐。
    let sid = unsafe { (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
    callback(sid)
}

/// 返回当前进程用户的 SID 字符串（例如 `S-1-5-21-...`）。
pub fn current_user_sid() -> Result<String, ProtectedError> {
    with_current_user_sid(sid_to_string)
}

fn lookup_account_sid(sid: PSID) -> Result<String, ProtectedError> {
    let mut name_len: u32 = 0;
    let mut domain_len: u32 = 0;
    let mut sid_type: SID_NAME_USE = 0;
    // SAFETY: 第一次调用查询所需名称/域缓冲区长度（缓冲区为 NULL）。
    unsafe {
        LookupAccountSidW(
            null(),
            sid,
            null_mut(),
            &mut name_len,
            null_mut(),
            &mut domain_len,
            &mut sid_type,
        );
    }
    if name_len == 0 {
        return Err(ProtectedError::Acl(format!(
            "LookupAccountSidW 查询长度失败（Win32 错误 {}）",
            last_error()
        )));
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len as usize];
    let domain_ptr = if domain_len == 0 {
        null_mut()
    } else {
        domain.as_mut_ptr()
    };
    // SAFETY: 缓冲区按查询到的长度分配；输出长度会写回 name_len/domain_len。
    let ok = unsafe {
        LookupAccountSidW(
            null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain_ptr,
            &mut domain_len,
            &mut sid_type,
        )
    };
    if ok == 0 {
        return Err(ProtectedError::Acl(format!(
            "LookupAccountSidW 失败（Win32 错误 {}）",
            last_error()
        )));
    }
    let name_chars = (name_len as usize).min(name.len());
    let domain_chars = (domain_len as usize).min(domain.len());
    let name = String::from_utf16_lossy(&name[..name_chars]);
    let domain = String::from_utf16_lossy(&domain[..domain_chars]);
    if domain.is_empty() {
        Ok(name)
    } else if name.is_empty() {
        Ok(domain)
    } else {
        Ok(format!("{domain}\\{name}"))
    }
}

/// 返回当前进程用户的显示名（优先 `LookupAccountSidW`，回退到 `USERNAME`/`USER` 环境变量）。
pub fn current_user_name() -> Result<String, ProtectedError> {
    if let Ok(name) = with_current_user_sid(lookup_account_sid) {
        if !name.is_empty() {
            return Ok(name);
        }
    }
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .map_err(|_| {
            ProtectedError::Acl("无法确定当前用户名（环境变量 USERNAME 未设置）".to_string())
        })
}

/// 对文件或目录设置仅 SYSTEM + 所有者完全控制的保护性 DACL（关闭继承）。
///
/// - 目录：`D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;{owner_sid})`，ACE 可被目录内新建对象继承；
/// - 文件：`D:P(A;;GA;;;SY)(A;;GA;;;{owner_sid})`；
/// - 对象类型统一使用 `SE_FILE_OBJECT`。
///
/// 需要调用者对目标拥有 `WRITE_DAC` 权限（所有者或管理员）。失败返回
/// [`ProtectedError::Acl`]。
pub fn apply_owner_only_acl(
    path: &Path,
    owner_sid: &str,
    is_dir: bool,
) -> Result<(), ProtectedError> {
    let owner = owner_sid.trim();
    if owner.is_empty() {
        return Err(ProtectedError::InvalidSid(
            "所有者 SID 不能为空".to_string(),
        ));
    }
    let flags = if is_dir { "OICI" } else { "" };
    let sddl = format!("D:P(A;{flags};GA;;;SY)(A;{flags};GA;;;{owner})");
    let wide_sddl = wide_str(&sddl);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: wide_sddl 以 NUL 结尾；sd 由 SecurityDescriptorGuard 释放。
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(ProtectedError::Acl(format!(
            "构造安全描述符失败（SID {owner}，Win32 错误 {}）",
            last_error()
        )));
    }
    let sd_guard = SecurityDescriptorGuard(sd);

    let mut dacl_present: i32 = 0;
    let mut dacl: *mut ACL = null_mut();
    let mut dacl_defaulted: i32 = 0;
    // SAFETY: sd_guard.0 为有效安全描述符；输出指针有效。
    let ok = unsafe {
        GetSecurityDescriptorDacl(
            sd_guard.0,
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        )
    };
    if ok == 0 || dacl_present == 0 || dacl.is_null() {
        return Err(ProtectedError::Acl(format!(
            "安全描述符缺少 DACL（Win32 错误 {}）",
            last_error()
        )));
    }

    let wide_path = wide_os(path.as_os_str());
    // SAFETY: wide_path 以 NUL 结尾；dacl 在 sd_guard 生命周期内有效。
    let result = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if result != ERROR_SUCCESS {
        return Err(ProtectedError::Acl(format!(
            "设置 ACL 失败：{}（Win32 错误 {result}）",
            path.display()
        )));
    }
    Ok(())
}

/// 生成控制面命名管道的安全描述符 SDDL：
/// `D:P(A;;GA;;;SY)(A;;GRGW;;;{owner_sid})`。
pub fn owner_pipe_sddl(owner_sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{})", owner_sid.trim())
}
