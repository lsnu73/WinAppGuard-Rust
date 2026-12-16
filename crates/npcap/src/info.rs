//! Npcap 安装探测：wpcap.dll 路径与注册表版本读取。

use std::path::Path;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};

/// Npcap 支持状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpcapState {
    /// 未找到 wpcap.dll。
    Missing,
    /// wpcap.dll 存在，但注册表版本低于最低要求（1.80）。
    TooOld,
    /// wpcap.dll 存在且版本满足要求。
    Ok,
    /// wpcap.dll 存在但版本无法读取/解析。
    Unknown,
}

/// Npcap 探测结果快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpcapInfo {
    pub state: NpcapState,
    pub available: bool,
    pub wpcap_path: Option<String>,
    pub version: Option<String>,
    pub error: Option<String>,
}

/// 最低支持的 Npcap 版本：1.80。
pub(crate) const MIN_VERSION: (u32, u32) = (1, 80);

const REGISTRY_SUBKEYS: [&str; 2] = [
    r"SOFTWARE\Npcap\NpcapInst",
    r"SOFTWARE\WOW6432Node\Npcap\NpcapInst",
];

/// 查找 `wpcap.dll` 路径。
///
/// 优先 `%SystemRoot%\System32\Npcap\wpcap.dll`，其次 `%SystemRoot%\System32\wpcap.dll`
/// （旧版 WinPcap 布局），再回退到 `C:\Windows\...` 下的相同位置。
pub fn find_wpcap_path() -> Option<String> {
    let system_root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "C:\\Windows".to_string());
    let root = system_root.trim().trim_end_matches(['\\', '/']).to_string();

    let mut candidates: Vec<String> = Vec::with_capacity(4);
    for base in [root.as_str(), "C:\\Windows"] {
        candidates.push(format!("{base}\\System32\\Npcap\\wpcap.dll"));
        candidates.push(format!("{base}\\System32\\wpcap.dll"));
    }

    candidates
        .into_iter()
        .find(|candidate| Path::new(candidate).is_file())
}

/// 从注册表读取 Npcap 的 `DisplayVersion`（不读取 dll 文件版本）。
///
/// 依次尝试 `HKLM\SOFTWARE\Npcap\NpcapInst` 与
/// `HKLM\SOFTWARE\WOW6432Node\Npcap\NpcapInst`。
pub fn read_version() -> Option<String> {
    REGISTRY_SUBKEYS
        .iter()
        .find_map(|subkey| read_display_version(subkey))
}

/// 生成 Npcap 探测结果。
///
/// 判定规则：
/// - 找不到 wpcap.dll → `Missing`，`available = false`；
/// - 找到 dll 且版本 >= 1.80 → `Ok`，`available = true`；
/// - 找到 dll 且版本 < 1.80 → `TooOld`，`available = false`；
/// - 找到 dll 但版本读不到/无法解析 → `Unknown`，`available = true`。
pub fn npcap_info() -> NpcapInfo {
    let wpcap_path = find_wpcap_path();
    let version = read_version();
    let state = classify_state(version.as_deref(), wpcap_path.is_some());
    let available = matches!(state, NpcapState::Ok | NpcapState::Unknown);
    let error = match state {
        NpcapState::Ok | NpcapState::Unknown => None,
        NpcapState::Missing => Some(
            "未找到 Npcap 的 wpcap.dll，请安装 Npcap 1.80 或更高版本（需勾选 WinPcap API 兼容模式）"
                .to_string(),
        ),
        NpcapState::TooOld => Some(format!(
            "Npcap 版本过低（当前 {}，最低要求 {}.{:02}）",
            version.as_deref().unwrap_or("未知"),
            MIN_VERSION.0,
            MIN_VERSION.1
        )),
    };

    NpcapInfo {
        state,
        available,
        wpcap_path,
        version,
        error,
    }
}

/// 纯逻辑：根据版本字符串与 dll 是否存在判定状态。
pub(crate) fn classify_state(version: Option<&str>, dll_found: bool) -> NpcapState {
    if !dll_found {
        return NpcapState::Missing;
    }
    match version.map(version_meets_minimum) {
        Some(Some(true)) => NpcapState::Ok,
        Some(Some(false)) => NpcapState::TooOld,
        // 版本缺失或无法解析：dll 存在但版本未知。
        Some(None) | None => NpcapState::Unknown,
    }
}

/// 纯逻辑：判断版本字符串是否满足最低要求。
///
/// 返回 `None` 表示无法解析版本字符串。
pub(crate) fn version_meets_minimum(version: &str) -> Option<bool> {
    let parsed = parse_version(version)?;
    Some(parsed >= MIN_VERSION)
}

/// 纯逻辑：解析形如 `"1.80"`、`"1.80.0"`、`"v1.81"` 的版本号为 `(major, minor)`。
///
/// 每段只取前导数字（例如 `"80-beta"` 视为 80），无法解析时返回 `None`。
pub(crate) fn parse_version(raw: &str) -> Option<(u32, u32)> {
    let s = raw.trim();
    let s = s.strip_prefix(['v', 'V']).unwrap_or(s).trim_start();
    let mut parts = s.split('.');
    let major = leading_u32(parts.next()?)?;
    let minor = match parts.next() {
        Some(part) => leading_u32(part)?,
        None => 0,
    };
    Some((major, minor))
}

fn leading_u32(segment: &str) -> Option<u32> {
    let digits: String = segment
        .trim()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

fn read_display_version(subkey: &str) -> Option<String> {
    let wide_subkey = wide_null(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: wide_subkey 以 NUL 结尾；hkey 为有效输出指针。
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }
    let value = query_string_value(hkey, "DisplayVersion");
    // SAFETY: hkey 由 RegOpenKeyExW 成功打开，只关闭一次。
    unsafe {
        RegCloseKey(hkey);
    }
    value
}

fn query_string_value(hkey: HKEY, name: &str) -> Option<String> {
    // 版本字符串很短，固定 512 个 UTF-16 单元足够。
    const MAX_UNITS: usize = 512;

    let wide_name = wide_null(name);
    let mut value_type: REG_VALUE_TYPE = 0;
    let mut buf = vec![0u16; MAX_UNITS];
    let mut byte_len: u32 = (MAX_UNITS * 2) as u32;
    // SAFETY: hkey 有效；wide_name 以 NUL 结尾；buf 对齐且字节容量等于 byte_len；
    // RegQueryValueExW 以字节为单位写入 u16 缓冲区。
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut byte_len,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
        return None;
    }
    let unit_len = ((byte_len as usize).min(buf.len() * 2)) / 2;
    let value = String::from_utf16_lossy(&buf[..unit_len]);
    let value = value.trim_matches('\0').trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_version_handles_common_formats() {
        assert_eq!(parse_version("1.80"), Some((1, 80)));
        assert_eq!(parse_version("1.80.0"), Some((1, 80)));
        assert_eq!(parse_version(" 1.80 "), Some((1, 80)));
        assert_eq!(parse_version("v1.81"), Some((1, 81)));
        assert_eq!(parse_version("V2.0"), Some((2, 0)));
        assert_eq!(parse_version("1.8"), Some((1, 8)));
        assert_eq!(parse_version("1.80-beta"), Some((1, 80)));
        assert_eq!(parse_version("1"), Some((1, 0)));
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("abc"), None);
        assert_eq!(parse_version("1."), None);
        assert_eq!(parse_version(".80"), None);
    }

    #[test]
    fn version_minimum_is_one_eighty() {
        assert_eq!(version_meets_minimum("1.80"), Some(true));
        assert_eq!(version_meets_minimum("1.80.1"), Some(true));
        assert_eq!(version_meets_minimum("1.81"), Some(true));
        assert_eq!(version_meets_minimum("2.0"), Some(true));
        assert_eq!(version_meets_minimum("1.79"), Some(false));
        assert_eq!(version_meets_minimum("1.8"), Some(false));
        assert_eq!(version_meets_minimum("0.999"), Some(false));
        assert_eq!(version_meets_minimum("unknown"), None);
        assert_eq!(version_meets_minimum(""), None);
    }

    #[test]
    fn classify_state_covers_all_states() {
        assert_eq!(classify_state(None, false), NpcapState::Missing);
        assert_eq!(
            classify_state(Some("1.80"), false),
            NpcapState::Missing,
            "dll 缺失时优先判定 Missing"
        );
        assert_eq!(classify_state(Some("1.80"), true), NpcapState::Ok);
        assert_eq!(classify_state(Some("1.81"), true), NpcapState::Ok);
        assert_eq!(classify_state(Some("2.0"), true), NpcapState::Ok);
        assert_eq!(classify_state(Some("1.79"), true), NpcapState::TooOld);
        assert_eq!(classify_state(Some("1.8"), true), NpcapState::TooOld);
        assert_eq!(classify_state(None, true), NpcapState::Unknown);
        assert_eq!(classify_state(Some("garbage"), true), NpcapState::Unknown);
    }

    #[test]
    fn find_wpcap_path_points_to_existing_file() {
        if let Some(path) = find_wpcap_path() {
            assert!(
                Path::new(&path).is_file(),
                "find_wpcap_path 返回的路径必须真实存在: {path}"
            );
            assert!(path.to_ascii_lowercase().ends_with("wpcap.dll"));
        }
    }

    #[test]
    fn read_version_is_non_empty_when_present() {
        if let Some(version) = read_version() {
            assert!(!version.trim().is_empty());
        }
    }

    #[test]
    fn npcap_info_fields_are_consistent() {
        let info = npcap_info();
        assert_eq!(
            info.available,
            matches!(info.state, NpcapState::Ok | NpcapState::Unknown)
        );
        assert_eq!(info.available, info.wpcap_path.is_some());
        if let Some(path) = &info.wpcap_path {
            assert!(Path::new(path).is_file());
        }
        match info.state {
            NpcapState::Missing => {
                assert!(!info.available);
                assert!(info.wpcap_path.is_none());
                assert!(info.error.is_some());
            }
            NpcapState::TooOld => {
                assert!(!info.available);
                assert!(info.error.is_some());
                let version = info.version.as_deref().expect("TooOld 必须读到版本");
                assert_eq!(version_meets_minimum(version), Some(false));
            }
            NpcapState::Ok => {
                assert!(info.available);
                assert!(info.error.is_none());
                let version = info.version.as_deref().expect("Ok 必须读到版本");
                assert_eq!(version_meets_minimum(version), Some(true));
            }
            NpcapState::Unknown => {
                assert!(info.available);
                assert!(info.error.is_none());
                assert!(info.wpcap_path.is_some());
                assert!(
                    info.version.is_none()
                        || parse_version(info.version.as_deref().unwrap_or("")).is_none()
                );
            }
        }
    }
}
