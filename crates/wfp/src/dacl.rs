use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;

pub const SDDL_REVISION_1: u32 = 1;

/// 创建 WFP 子层/过滤器时附带的保护性 DACL：仅 SYSTEM 与 Administrators 完全控制。
pub const PROTECTIVE_SDDL: &str = "D:P(A;;0xF01FF;;;SY)(A;;0xF01FF;;;BA)";

pub struct OwnedSecurityDescriptor {
    ptr: PSECURITY_DESCRIPTOR,
}

unsafe impl Send for OwnedSecurityDescriptor {}

impl OwnedSecurityDescriptor {
    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.ptr
    }
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: 指针来自 ConvertStringSecurityDescriptorToSecurityDescriptorW（LocalAlloc）。
            unsafe {
                LocalFree(self.ptr as HLOCAL);
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn parse_sddl(sddl: &str) -> Option<OwnedSecurityDescriptor> {
    let wide = to_wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let mut size: u32 = 0;
    // SAFETY: wide 以 NUL 结尾且调用期间存活；输出由 Drop 释放。
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            &mut size,
        )
    };
    if ok != 0 && !sd.is_null() {
        Some(OwnedSecurityDescriptor { ptr: sd })
    } else {
        None
    }
}

/// 保护性安全描述符；失败返回 None（调用方退回系统默认 SD）。
pub fn protective_security_descriptor() -> Option<OwnedSecurityDescriptor> {
    parse_sddl(PROTECTIVE_SDDL)
}

/// 巡检辅助：DACL 是否带保护标记（SDDL 中的 `D:P...`）。
pub fn sddl_is_protected(sddl: &str) -> bool {
    sddl.contains("D:P")
}

fn has_allow_ace_for(sddl: &str, trustee: &str) -> bool {
    let suffix = format!(";{trustee}");
    sddl.split('(').any(|segment| {
        let body = segment.trim_end_matches(')');
        (body.starts_with("A;") || body.starts_with("OA;")) && body.ends_with(&suffix)
    })
}

pub fn sddl_allows_system_full_control(sddl: &str) -> bool {
    has_allow_ace_for(sddl, "SY")
}

pub fn sddl_allows_administrators_full_control(sddl: &str) -> bool {
    has_allow_ace_for(sddl, "BA")
}

/// 巡检结论：DACL 受保护且只授予 SYSTEM / Administrators。
pub fn sddl_is_hardened(sddl: &str) -> bool {
    sddl_is_protected(sddl)
        && sddl_allows_system_full_control(sddl)
        && sddl_allows_administrators_full_control(sddl)
}

pub(crate) fn free_wfp_security_descriptor(sd: PSECURITY_DESCRIPTOR) {
    if !sd.is_null() {
        let mut raw = sd;
        // SAFETY: WFP 返回的安全描述符由 FwpmFreeMemory0 释放。
        unsafe {
            windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmFreeMemory0(
                &mut raw,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_frees_protective_sddl() {
        let sd = protective_security_descriptor().expect("valid SDDL");
        assert!(!sd.as_ptr().is_null());
    }

    #[test]
    fn inspects_sddl_ace_trustees() {
        let hardened = "O:SYG:SYD:P(A;;0xF01FF;;;SY)(A;;0xF01FF;;;BA)";
        assert!(sddl_is_protected(hardened));
        assert!(sddl_allows_system_full_control(hardened));
        assert!(sddl_allows_administrators_full_control(hardened));
        assert!(sddl_is_hardened(hardened));

        let user_only = "D:P(A;;FA;;;SY)(A;;GA;;;IU)";
        assert!(sddl_allows_system_full_control(user_only));
        assert!(!sddl_allows_administrators_full_control(user_only));
        assert!(!sddl_is_hardened(user_only));

        let unprotected = "D:(A;;FA;;;SY)(A;;FA;;;BA)";
        assert!(!sddl_is_protected(unprotected));
        assert!(!sddl_is_hardened(unprotected));
    }

    #[test]
    fn invalid_sddl_returns_none() {
        assert!(parse_sddl("not-a-valid-sddl").is_none());
    }

    #[test]
    fn hardening_requires_protected_dacl_and_allow_aces_for_both_trustees() {
        // 拒绝 ACE 不能算作授权，其他用户的允许 ACE 不能满足要求
        let deny_admin = "D:P(D;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;IU)";
        assert!(!sddl_allows_administrators_full_control(deny_admin));
        assert!(!sddl_is_hardened(deny_admin));

        let mut user = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
        assert!(sddl_is_hardened(user));
        user = "D:(A;;FA;;;SY)(A;;FA;;;BA)";
        assert!(!sddl_is_hardened(user));

        let object_allow = "D:P(OA;;FA;;;BA)(OA;;FA;;;SY)";
        assert!(sddl_allows_system_full_control(object_allow));
        assert!(sddl_allows_administrators_full_control(object_allow));
        assert!(sddl_is_hardened(object_allow));
    }
}
