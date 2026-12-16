use std::ffi::OsStr;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{
    TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    Verified,
    Unsigned,
    Invalid(i32),
    Error(i32),
}

impl SignatureStatus {
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Verified => "已签名",
            Self::Unsigned => "未签名",
            Self::Invalid(_) => "签名无效",
            Self::Error(_) => "无法检查",
        }
    }

    pub const fn label_en(self) -> &'static str {
        match self {
            Self::Verified => "Signed",
            Self::Unsigned => "Unsigned",
            Self::Invalid(_) => "Invalid",
            Self::Error(_) => "Error",
        }
    }

    pub const fn is_signed(self) -> bool {
        matches!(self, Self::Verified)
    }
}

/// 用 WinVerifyTrust 校验文件的 Authenticode 签名；不做联网吊销检查。
pub fn verify_authenticode(path: &str) -> SignatureStatus {
    if path.trim().is_empty() || !std::path::Path::new(path).is_file() {
        return SignatureStatus::Error(-1);
    }
    let wide: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: std::ptr::null_mut(),
        pwszURLReference: std::ptr::null_mut(),
        dwProvFlags: 0,
        dwUIContext: 0,
        pSignatureSettings: std::ptr::null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: 所有指针在调用期间有效；动作 GUID 可写。
    let status = unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };
    // 释放 WinVerifyTrust 分配的状态数据。
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: 同上，第二次调用只释放状态。
    unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        );
    }
    if status == 0 {
        return SignatureStatus::Verified;
    }
    let unsigned_codes = [
        TRUST_E_NOSIGNATURE,
        TRUST_E_PROVIDER_UNKNOWN,
        TRUST_E_SUBJECT_FORM_UNKNOWN,
    ];
    if unsigned_codes.contains(&status) {
        SignatureStatus::Unsigned
    } else {
        SignatureStatus::Invalid(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_file(tag: &str, bytes: &[u8]) -> (std::path::PathBuf, String) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wag-signature-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("Tool.exe");
        std::fs::write(&path, bytes).unwrap();
        (dir, path.to_string_lossy().into_owned())
    }

    #[test]
    fn missing_file_reports_error() {
        assert!(matches!(
            verify_authenticode(r"C:\definitely\missing\app.exe"),
            SignatureStatus::Error(_)
        ));
        assert!(matches!(verify_authenticode(""), SignatureStatus::Error(_)));
    }

    #[test]
    fn unsigned_temp_exe_is_not_signed() {
        let (dir, path) = temp_file("unsigned", b"MZ-not-signed");
        let status = verify_authenticode(&path);
        assert!(
            matches!(
                status,
                SignatureStatus::Unsigned | SignatureStatus::Invalid(_)
            ),
            "unexpected signature status: {status:?}"
        );
        assert!(!status.is_signed());
        let _ = std::fs::remove_dir_all(dir);
    }
}
