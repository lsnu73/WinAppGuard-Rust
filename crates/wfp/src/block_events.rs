//! 订阅 WFP `CLASSIFY_DROP` 网络事件，为审计提供被本程序拦截的连接。

use crate::error::{map_error, WfpResult};
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;
use std::sync::OnceLock;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmEngineSetOption0, FwpmNetEventSubscribe4,
    FwpmNetEventUnsubscribe0, FWPM_ENGINE_COLLECT_NET_EVENTS, FWPM_NET_EVENT5,
    FWPM_NET_EVENT_SUBSCRIPTION0, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWPM_SESSION0,
    FWP_IP_VERSION_V4, FWP_UINT32, FWP_VALUE0, FWP_VALUE0_0,
};

const RPC_C_AUTHN_WINNT: u32 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockEvent {
    pub time_unix_ms: i64,
    pub process_path: String,
    pub remote_address: String,
    pub remote_port: u16,
    pub protocol: u8,
    pub filter_id: u64,
    pub layer_id: u16,
}

struct CallbackHolder {
    callback: Box<dyn Fn(BlockEvent) + Send + Sync>,
}

/// 活动的 WFP 拦截事件订阅；Drop 时取消订阅并关闭引擎。
pub struct BlockSubscription {
    engine: HANDLE,
    subscription: HANDLE,
    context: *mut CallbackHolder,
}

unsafe impl Send for BlockSubscription {}
unsafe impl Sync for BlockSubscription {}

impl Drop for BlockSubscription {
    fn drop(&mut self) {
        // SAFETY: engine/subscription 来自 FwpmEngineOpen0/FwpmNetEventSubscribe4。
        unsafe {
            if !self.subscription.is_null() {
                FwpmNetEventUnsubscribe0(self.engine, self.subscription);
            }
            if !self.engine.is_null() {
                FwpmEngineClose0(self.engine);
            }
            if !self.context.is_null() {
                drop(Box::from_raw(self.context));
            }
        }
    }
}

/// 打开独立 WFP 引擎并订阅全部网络事件回调；需要在 SYSTEM/管理员下调用。
pub fn subscribe_block_events<F>(callback: F) -> WfpResult<BlockSubscription>
where
    F: Fn(BlockEvent) + Send + Sync + 'static,
{
    let session_key = session_key();
    let session = FWPM_SESSION0 {
        sessionKey: session_key,
        flags: 0,
        ..Default::default()
    };
    let mut engine: HANDLE = std::ptr::null_mut();
    // SAFETY: session 在调用期间有效，engine 输出有效。
    let rc = unsafe {
        FwpmEngineOpen0(
            std::ptr::null(),
            RPC_C_AUTHN_WINNT,
            std::ptr::null(),
            &session,
            &mut engine,
        )
    };
    if rc != 0 {
        return Err(map_error("FwpmEngineOpen0", rc));
    }

    let collect = collect_net_events_value();
    // SAFETY: engine 有效，collect 在调用期间有效。
    let rc = unsafe { FwpmEngineSetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &collect) };
    if rc != 0 {
        // SAFETY: 设置选项失败，关闭引擎会话。
        unsafe {
            FwpmEngineClose0(engine);
        }
        return Err(map_error("FwpmEngineSetOption0", rc));
    }

    let context = Box::into_raw(Box::new(CallbackHolder {
        callback: Box::new(callback),
    }));
    let subscription_desc = FWPM_NET_EVENT_SUBSCRIPTION0 {
        enumTemplate: std::ptr::null_mut(),
        flags: 0,
        sessionKey: session_key,
    };
    let mut subscription: HANDLE = std::ptr::null_mut();
    // SAFETY: context 指向堆上的 CallbackHolder，生命周期覆盖整个订阅。
    let rc = unsafe {
        FwpmNetEventSubscribe4(
            engine,
            &subscription_desc,
            Some(net_event_callback),
            context as *const c_void,
            &mut subscription,
        )
    };
    if rc != 0 {
        // SAFETY: 订阅失败，回收 context 并关闭引擎。
        unsafe {
            drop(Box::from_raw(context));
            FwpmEngineClose0(engine);
        }
        return Err(map_error("FwpmNetEventSubscribe4", rc));
    }
    Ok(BlockSubscription {
        engine,
        subscription,
        context,
    })
}

unsafe extern "system" fn net_event_callback(context: *mut c_void, event: *const FWPM_NET_EVENT5) {
    if context.is_null() || event.is_null() {
        return;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let holder = &*(context as *const CallbackHolder);
        if let Some(parsed) = parse_net_event(&*event) {
            (holder.callback)(parsed);
        }
    }));
    let _ = result;
}

fn parse_net_event(event: &FWPM_NET_EVENT5) -> Option<BlockEvent> {
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return None;
    }
    let header = &event.header;
    let drop_info = unsafe { event.Anonymous.classifyDrop.as_ref() }?;
    let (remote_address, process_path, time_unix_ms) = unsafe {
        let ip = if header.ipVersion == FWP_IP_VERSION_V4 {
            Ipv4Addr::from(header.Anonymous2.remoteAddrV4.to_ne_bytes()).to_string()
        } else {
            Ipv6Addr::from(header.Anonymous2.remoteAddrV6.byteArray16).to_string()
        };
        let path = if header.appId.size > 0 && !header.appId.data.is_null() {
            let bytes =
                slice::from_raw_parts(header.appId.data, (header.appId.size / 2 * 2) as usize);
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect();
            let raw = String::from_utf16_lossy(&units);
            normalize_process_path(&raw)
        } else {
            String::new()
        };
        let stamp = ((header.timeStamp.dwHighDateTime as u64) << 32)
            | header.timeStamp.dwLowDateTime as u64;
        let time_unix_ms = filetime_to_unix_ms(stamp);
        (ip, path, time_unix_ms)
    };
    if drop_info.filterId == 0 {
        return None;
    }
    Some(BlockEvent {
        time_unix_ms,
        process_path,
        remote_address,
        remote_port: u16::from_be(header.remotePort),
        protocol: header.ipProtocol,
        filter_id: drop_info.filterId,
        layer_id: drop_info.layerId,
    })
}

pub(crate) fn filetime_to_unix_ms(filetime: u64) -> i64 {
    const EPOCH_DIFF_MS: i64 = 11_644_473_600_000;
    (filetime / 10_000) as i64 - EPOCH_DIFF_MS
}

fn collect_net_events_value() -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT32,
        Anonymous: FWP_VALUE0_0 { uint32: 1 },
    }
}

fn session_key() -> GUID {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // 始终置最低位，确保 key 非零。
    let value = (nanos ^ ((std::process::id() as u128) << 64)) | 1;
    GUID::from_u128(value)
}

/// 盘符到 NT 设备路径的映射，例如 `\Device\HarddiskVolume3` -> `C:\`。
fn dos_device_mapping() -> &'static [(String, String)] {
    static MAPPING: OnceLock<Vec<(String, String)>> = OnceLock::new();
    MAPPING.get_or_init(|| {
        use windows_sys::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};

        let mut drives = vec![0u16; 512];
        // SAFETY: drives 缓冲区可写且长度以 u16 个数传入。
        let len = unsafe {
            GetLogicalDriveStringsW(drives.len() as u32, drives.as_mut_ptr())
        };
        if len == 0 || len as usize >= drives.len() {
            return Vec::new();
        }
        let mut mapping = Vec::new();
        let mut cursor = 0usize;
        while cursor < len as usize {
            let start = cursor;
            while cursor < len as usize && drives[cursor] != 0 {
                cursor += 1;
            }
            if cursor == start {
                break;
            }
            let root = String::from_utf16_lossy(&drives[start..cursor]);
            cursor += 1;
            let device_name = root.trim_end_matches('\\');
            if device_name.is_empty() {
                continue;
            }
            let wide: Vec<u16> = device_name
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut target = vec![0u16; 1024];
            // SAFETY: wide 以 NUL 结尾，target 可写且容量以 u16 个数传入。
            let written =
                unsafe { QueryDosDeviceW(wide.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
            if written == 0 {
                continue;
            }
            let first = &target[..written as usize];
            let end = first.iter().position(|&c| c == 0).unwrap_or(first.len());
            if end == 0 {
                continue;
            }
            let device = String::from_utf16_lossy(&first[..end]);
            mapping.push((device, root));
        }
        mapping
    })
}

fn strip_drive_before_device(path: &str) -> Option<&str> {
    let bytes = path.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    if bytes[2] != b'\\' && bytes[2] != b'/' {
        return None;
    }
    let rest = &path[2..];
    if rest.to_ascii_lowercase().starts_with(r"\device\") {
        Some(rest)
    } else {
        None
    }
}

/// 纯函数：按设备映射把 NT 设备路径转换为盘符路径；无法识别时返回 None。
fn device_path_to_dos(path: &str, mapping: &[(String, String)]) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let prefixed = trimmed
        .strip_prefix(r"\\?\GLOBALROOT")
        .or_else(|| trimmed.strip_prefix(r"\??\"));
    let candidate = prefixed.unwrap_or(trimmed);
    // 兼容旧版本把 `\device\...` 交给 std::path::absolute 后得到的 `C:\device\...`。
    let legacy_stripped = strip_drive_before_device(candidate);
    let candidate = legacy_stripped.unwrap_or(candidate);
    let lower = candidate.to_ascii_lowercase();
    for (device, drive) in mapping {
        let device_lower = device.trim_end_matches('\\').to_ascii_lowercase();
        if device_lower.is_empty() {
            continue;
        }
        let Some(rest_lower) = lower.strip_prefix(&device_lower) else {
            continue;
        };
        if !rest_lower.is_empty() && !rest_lower.starts_with('\\') {
            continue;
        }
        let rest = &candidate[device_lower.len()..];
        let drive = drive.trim_end_matches('\\');
        return Some(format!("{drive}{rest}"));
    }
    if prefixed.is_some() || legacy_stripped.is_some() {
        return Some(candidate.to_string());
    }
    None
}

/// 将 WFP 事件中的 `appId` 路径规范化为盘符路径；已是盘符路径时原样保留。
pub fn normalize_process_path(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('\0').trim();
    if trimmed.is_empty() {
        return String::new();
    }
    device_path_to_dos(trimmed, dos_device_mapping())
        .unwrap_or_else(|| trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_epoch_matches_unix_epoch() {
        // 1970-01-01T00:00:00Z = 116444736000000000 (100ns)
        assert_eq!(filetime_to_unix_ms(116_444_736_000_000_000), 0);
        assert_eq!(
            filetime_to_unix_ms(116_444_736_000_000_000 + 1_700_000_000 * 10_000_000),
            1_700_000_000_000
        );
    }

    #[test]
    fn session_keys_are_nonzero() {
        assert!(!crate::guid::guid_is_zero(&session_key()));
    }

    #[test]
    fn collect_net_events_value_enables_collection() {
        let value = collect_net_events_value();
        assert_eq!(value.r#type, FWP_UINT32);
        // SAFETY: 刚刚构造的值类型为 FWP_UINT32。
        assert_eq!(unsafe { value.Anonymous.uint32 }, 1);
    }

    #[test]
    fn device_paths_map_to_drive_letters() {
        let mapping = vec![
            (r"\Device\HarddiskVolume3".to_string(), r"C:\".to_string()),
            (r"\Device\HarddiskVolume4".to_string(), r"D:\".to_string()),
        ];
        assert_eq!(
            device_path_to_dos(
                r"\device\harddiskvolume3\users\wang\appdata\local\programs\qoder cn\qoder cn.exe",
                &mapping
            )
            .as_deref(),
            Some(r"C:\users\wang\appdata\local\programs\qoder cn\qoder cn.exe")
        );
        assert_eq!(
            device_path_to_dos(r"\Device\HarddiskVolume4\Apps\a.exe", &mapping).as_deref(),
            Some(r"D:\Apps\a.exe")
        );
        assert_eq!(
            device_path_to_dos(
                r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows\lsass.exe",
                &mapping
            )
            .as_deref(),
            Some(r"C:\Windows\lsass.exe")
        );
        assert_eq!(
            device_path_to_dos(r"\??\D:\Apps\b.exe", &mapping).as_deref(),
            Some(r"D:\Apps\b.exe")
        );
        assert_eq!(
            device_path_to_dos(
                r"C:\device\harddiskvolume3\program files\keylink\resources\bin\keylinkcore.exe",
                &mapping
            )
            .as_deref(),
            Some(r"C:\program files\keylink\resources\bin\keylinkcore.exe")
        );
    }

    #[test]
    fn dos_paths_and_unknown_devices_are_left_unchanged() {
        let mapping = vec![(r"\Device\HarddiskVolume3".to_string(), r"C:\".to_string())];
        assert_eq!(device_path_to_dos(r"C:\Apps\app.exe", &mapping), None);
        assert_eq!(
            device_path_to_dos(r"\Device\HarddiskVolume9\app.exe", &mapping),
            None
        );
        assert_eq!(
            device_path_to_dos(r"\Device\HarddiskVolume30\app.exe", &mapping),
            None
        );
        assert_eq!(device_path_to_dos("  ", &mapping), None);
        assert_eq!(normalize_process_path(r"C:\Apps\app.exe"), r"C:\Apps\app.exe");
        assert_eq!(normalize_process_path("  \0"), "");
    }

    #[test]
    fn subscribing_without_admin_fails_or_succeeds_but_cleans_up() {
        // 非管理员下应返回访问拒绝；若环境允许则立即释放订阅。
        match subscribe_block_events(|_event| {}) {
            Ok(subscription) => drop(subscription),
            Err(err) => assert!(
                err.is_access_denied() || matches!(err, crate::WfpError::Api { .. }),
                "unexpected subscribe error: {err}"
            ),
        }
    }
}
