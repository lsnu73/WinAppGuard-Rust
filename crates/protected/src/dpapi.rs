//! 用户级 DPAPI 加解密（`CryptProtectData` / `CryptUnprotectData`）。
//!
//! 只使用用户级 DPAPI（不带 `CRYPTPROTECT_LOCAL_MACHINE`）：密文只能由同一
//! Windows 用户解密。entropy 用来把密文绑定到本次安装，它本身不是机密。

use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HLOCAL};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

use crate::ProtectedError;

fn blob_for(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: if data.is_empty() {
            null_mut()
        } else {
            data.as_ptr() as *mut u8
        },
    }
}

fn win32_error(operation: &str) -> ProtectedError {
    // SAFETY: GetLastError 无副作用；必须在失败调用后立即读取。
    let code = unsafe { GetLastError() };
    let io = std::io::Error::from_raw_os_error(code as i32);
    ProtectedError::Dpapi(format!("{operation}失败（Win32 错误 {code}：{io}）"))
}

fn take_output(output: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    if output.pbData.is_null() {
        return Vec::new();
    }
    let len = output.cbData as usize;
    let data = if len == 0 {
        Vec::new()
    } else {
        // SAFETY: DPAPI 返回的缓冲区长度为 cbData 且指针有效。
        unsafe { std::slice::from_raw_parts(output.pbData, len) }.to_vec()
    };
    // 解密输出可能包含私钥明文：释放前先清零。
    // SAFETY: pbData 来自 DPAPI（LocalAlloc），由 LocalFree 释放。
    unsafe {
        if len > 0 {
            std::ptr::write_bytes(output.pbData, 0, len);
        }
        LocalFree(output.pbData as HLOCAL);
    }
    data
}

/// 使用当前用户的 DPAPI 保护数据（带可选 entropy，禁止 UI）。
pub fn dpapi_protect(data: &[u8], entropy: &[u8]) -> Result<Vec<u8>, ProtectedError> {
    if data.is_empty() {
        return Err(ProtectedError::Dpapi("不能加密空数据".to_string()));
    }
    let input = blob_for(data);
    let entropy_blob = blob_for(entropy);
    let entropy_ptr = if entropy.is_empty() {
        null()
    } else {
        &entropy_blob as *const CRYPT_INTEGER_BLOB
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input/entropy 在调用期间存活；output 由 DPAPI 分配并由 take_output 释放。
    let ok = unsafe {
        CryptProtectData(
            &input,
            null(),
            entropy_ptr,
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(win32_error("DPAPI 加密"));
    }
    Ok(take_output(output))
}

/// 使用当前用户的 DPAPI 解密数据（必须提供加密时的相同 entropy）。
pub fn dpapi_unprotect(data: &[u8], entropy: &[u8]) -> Result<Vec<u8>, ProtectedError> {
    if data.is_empty() {
        return Err(ProtectedError::Dpapi("不能解密空数据".to_string()));
    }
    let input = blob_for(data);
    let entropy_blob = blob_for(entropy);
    let entropy_ptr = if entropy.is_empty() {
        null()
    } else {
        &entropy_blob as *const CRYPT_INTEGER_BLOB
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input/entropy 在调用期间存活；output 由 DPAPI 分配并由 take_output 清零后释放。
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            null_mut(),
            entropy_ptr,
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(win32_error("DPAPI 解密"));
    }
    Ok(take_output(output))
}
