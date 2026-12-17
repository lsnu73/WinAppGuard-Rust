//! 读取 Windows PE 文件版本资源中的公司名称。

use std::ffi::c_void;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 读取文件版本资源中的 CompanyName；没有版本资源或字段为空时返回 None。
pub fn file_company_name(path: &str) -> Option<String> {
    let path = path.trim();
    if path.is_empty() || !std::path::Path::new(path).is_file() {
        return None;
    }
    let wide_path = to_wide(path);
    let mut handle = 0u32;
    // SAFETY: wide_path 以 NUL 结尾，handle 为有效输出指针。
    let size = unsafe { GetFileVersionInfoSizeW(wide_path.as_ptr(), &mut handle) };
    if size == 0 {
        return None;
    }
    let mut data = vec![0u8; size as usize];
    // SAFETY: data 缓冲区长度与 size 一致，wide_path 有效。
    let ok = unsafe {
        GetFileVersionInfoW(
            wide_path.as_ptr(),
            0,
            size,
            data.as_mut_ptr() as *mut c_void,
        )
    };
    if ok == 0 {
        return None;
    }
    let mut translations = query_translations(&data);
    if translations.is_empty() {
        translations = vec![(0x0409, 0x04B0), (0x0409, 0x04E4)];
    }
    for (lang, codepage) in translations {
        let sub_block = company_sub_block(lang, codepage);
        if let Some(company) = query_version_string(&data, &sub_block) {
            return Some(company);
        }
    }
    None
}

fn company_sub_block(lang: u16, codepage: u16) -> String {
    format!("\\StringFileInfo\\{lang:04X}{codepage:04X}\\CompanyName")
}

fn query_translations(data: &[u8]) -> Vec<(u16, u16)> {
    let sub_block = to_wide("\\VarFileInfo\\Translation");
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: data 是已加载的版本信息块，sub_block 以 NUL 结尾。
    let ok = unsafe {
        VerQueryValueW(
            data.as_ptr() as *const c_void,
            sub_block.as_ptr(),
            &mut ptr,
            &mut len,
        )
    };
    if ok == 0 || ptr.is_null() || len < 4 {
        return Vec::new();
    }
    let base = data.as_ptr() as usize;
    let addr = ptr as usize;
    if addr < base || addr >= base + data.len() {
        return Vec::new();
    }
    let available = (base + data.len() - addr) / 4;
    let count = ((len as usize) / 4).min(available);
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        // SAFETY: 指针位于 data 范围内；按 4 字节读取语言/代码页 DWORD。
        let value = unsafe { (ptr as *const u32).add(index).read_unaligned() };
        out.push(((value & 0xFFFF) as u16, ((value >> 16) & 0xFFFF) as u16));
    }
    out
}

fn query_version_string(data: &[u8], sub_block: &str) -> Option<String> {
    let sub_block = to_wide(sub_block);
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: data 是已加载的版本信息块，sub_block 以 NUL 结尾。
    let ok = unsafe {
        VerQueryValueW(
            data.as_ptr() as *const c_void,
            sub_block.as_ptr(),
            &mut ptr,
            &mut len,
        )
    };
    if ok == 0 || ptr.is_null() || len == 0 {
        return None;
    }
    let base = data.as_ptr() as usize;
    let addr = ptr as usize;
    if addr < base || addr >= base + data.len() {
        return None;
    }
    let max_units = (base + data.len() - addr) / 2;
    let units_ptr = ptr as *const u16;
    let mut units = Vec::new();
    for index in 0..max_units {
        // SAFETY: 指针位于 data 范围内，按 UTF-16 码元读取直到 NUL。
        let unit = unsafe { units_ptr.add(index).read_unaligned() };
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    let text = String::from_utf16_lossy(&units);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_company_sub_block_path() {
        assert_eq!(
            company_sub_block(0x0409, 0x04B0),
            "\\StringFileInfo\\040904B0\\CompanyName"
        );
        assert_eq!(
            company_sub_block(0x0804, 0x04E4),
            "\\StringFileInfo\\080404E4\\CompanyName"
        );
    }

    #[test]
    fn missing_or_empty_paths_return_none_without_panicking() {
        assert_eq!(file_company_name(""), None);
        assert_eq!(file_company_name("   "), None);
        assert_eq!(file_company_name(r"C:\definitely\missing\app.exe"), None);
        let _ = file_company_name(
            &std::env::current_exe()
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
    }
}
