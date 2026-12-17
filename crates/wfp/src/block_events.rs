//! 订阅 WFP `CLASSIFY_DROP` 网络事件，为审计提供被本程序拦截的连接。

use crate::error::{map_error, WfpResult};
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;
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
            String::from_utf16_lossy(&units)
                .trim_end_matches('\0')
                .to_string()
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
