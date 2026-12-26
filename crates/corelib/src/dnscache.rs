//! 读取 Windows DNS 客户端缓存用于审计的域名推测；不发送任何网络请求。
//!
//! 数据源是 WMI 类 `MSFT_DnsClientCache`（即 `Get-DnsClientCache` 的底层接口），只返回缓存中
//! 仍然有效（未过期）的记录。`DnsQuery_W(..., DNS_QUERY_NO_WIRE_QUERY)` 只会查调用进程本地
//! 缓存、读不到 DNS 客户端服务缓存；而标准 `DnsQuery_W` 对过期记录会回源并阻塞。

use std::ffi::c_void;
use std::net::IpAddr;
use std::ptr::null_mut;
use windows_sys::core::{GUID, PCWSTR, BSTR};
use windows_sys::Win32::Foundation::{SysAllocString, SysFreeString};
use windows_sys::Win32::NetworkManagement::Dns::{DNS_TYPE_A, DNS_TYPE_AAAA};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, CLSCTX_INPROC_SERVER,
    RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, SAFEARRAY,
};
use windows_sys::Win32::System::Ole::{
    SafeArrayAccessData, SafeArrayGetLBound, SafeArrayGetUBound, SafeArrayUnaccessData,
};
use windows_sys::Win32::System::Variant::{
    VariantClear, VARIANT, VT_ARRAY, VT_BSTR, VT_I4, VT_I2, VT_UI2, VT_UI4,
};

const CLSID_WBEM_LOCATOR: GUID = GUID::from_u128(0x4590f811_1d3a_11d0_891f_00aa004b2e24);
const IID_IWBEM_LOCATOR: GUID = GUID::from_u128(0xdc12a687_737f_11cf_884d_00aa004b2e24);
const COINIT_MULTITHREADED: u32 = 0;
const WBEM_FLAG_RETURN_IMMEDIATELY: u32 = 0x10;
const WBEM_FLAG_FORWARD_ONLY: u32 = 0x20;
const WBEM_INFINITE: i32 = -1;
const RPC_C_AUTHN_WINNT: u32 = 10;
const RPC_C_AUTHZ_NONE: u32 = 0;
const EOAC_NONE: u32 = 0;

// IWbemLocator / IWbemServices / IEnumWbemClassObject / IWbemClassObject 的 vtable 槽位。
const SLOT_RELEASE: usize = 2;
const SLOT_CONNECT_SERVER: usize = 3;
const SLOT_EXEC_QUERY: usize = 20;
const SLOT_ENUM_NEXT: usize = 4;
const SLOT_OBJECT_GET: usize = 4;

type ReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;
type ConnectServerFn = unsafe extern "system" fn(
    *mut c_void,
    BSTR,
    BSTR,
    BSTR,
    BSTR,
    i32,
    BSTR,
    *mut c_void,
    *mut *mut c_void,
) -> i32;
type ExecQueryFn = unsafe extern "system" fn(
    *mut c_void,
    BSTR,
    BSTR,
    u32,
    *mut c_void,
    *mut *mut c_void,
) -> i32;
type EnumNextFn =
    unsafe extern "system" fn(*mut c_void, i32, u32, *mut *mut c_void, *mut u32) -> i32;
type ObjectGetFn = unsafe extern "system" fn(
    *mut c_void,
    PCWSTR,
    i32,
    *mut VARIANT,
    *mut i32,
    *mut i32,
) -> i32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCacheRecord {
    pub name: String,
    pub address: String,
    pub ttl_seconds: u32,
}

/// 读取当前 DNS 客户端缓存中仍然有效的 A/AAAA 记录。
pub fn read_dns_cache_snapshot() -> Vec<DnsCacheRecord> {
    try_read_dns_cache_snapshot().unwrap_or_default()
}

/// 与 `read_dns_cache_snapshot` 相同，但区分“WMI 查询失败（None）”与“缓存为空（Some(vec![])）”。
pub(crate) fn try_read_dns_cache_snapshot() -> Option<Vec<DnsCacheRecord>> {
    // SAFETY: 每次调用自成一次 COM 初始化/反初始化；查询过程不发起网络请求。
    unsafe {
        let init = CoInitializeEx(null_mut(), COINIT_MULTITHREADED);
        if init < 0 {
            return None;
        }
        let records = query_dns_client_cache();
        CoUninitialize();
        records
    }
}

unsafe fn query_dns_client_cache() -> Option<Vec<DnsCacheRecord>> {
    let mut locator: *mut c_void = null_mut();
    let hr = CoCreateInstance(
        &CLSID_WBEM_LOCATOR,
        null_mut(),
        CLSCTX_INPROC_SERVER,
        &IID_IWBEM_LOCATOR,
        &mut locator,
    );
    if hr < 0 || locator.is_null() {
        return None;
    }
    let locator = ComPtr(locator);

    let namespace = alloc_bstr("ROOT\\StandardCimv2");
    let mut services: *mut c_void = null_mut();
    let connect: ConnectServerFn = com_call(locator.0, SLOT_CONNECT_SERVER);
    let hr = connect(
        locator.0,
        namespace,
        null_mut(),
        null_mut(),
        null_mut(),
        0,
        null_mut(),
        null_mut(),
        &mut services,
    );
    free_bstr(namespace);
    if hr < 0 || services.is_null() {
        return None;
    }
    let services = ComPtr(services);
    // 本地 WMI 连接默认不带身份信息，设置代理空白（模拟调用者）后 ExecQuery 才被允许。
    let hr = CoSetProxyBlanket(
        services.0,
        RPC_C_AUTHN_WINNT,
        RPC_C_AUTHZ_NONE,
        std::ptr::null(),
        RPC_C_AUTHN_LEVEL_CALL,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        std::ptr::null(),
        EOAC_NONE,
    );
    if hr < 0 {
        return None;
    }

    let language = alloc_bstr("WQL");
    let query = alloc_bstr("SELECT Entry, Type, TimeToLive, Data FROM MSFT_DnsClientCache");
    let mut enumerator: *mut c_void = null_mut();
    let exec_query: ExecQueryFn = com_call(services.0, SLOT_EXEC_QUERY);
    let hr = exec_query(
        services.0,
        language,
        query,
        WBEM_FLAG_RETURN_IMMEDIATELY | WBEM_FLAG_FORWARD_ONLY,
        null_mut(),
        &mut enumerator,
    );
    free_bstr(language);
    free_bstr(query);
    if hr < 0 || enumerator.is_null() {
        return None;
    }
    let enumerator = ComPtr(enumerator);

    let next: EnumNextFn = com_call(enumerator.0, SLOT_ENUM_NEXT);
    let mut records = Vec::new();
    loop {
        let mut object: *mut c_void = null_mut();
        let mut returned: u32 = 0;
        let hr = next(
            enumerator.0,
            WBEM_INFINITE,
            1,
            &mut object,
            &mut returned,
        );
        if hr < 0 || returned == 0 || object.is_null() {
            break;
        }
        let object = ComPtr(object);
        read_cache_object(object.0, &mut records);
    }
    Some(records)
}

unsafe fn read_cache_object(object: *mut c_void, out: &mut Vec<DnsCacheRecord>) {
    let entry = take_string_property(object, "Entry");
    let type_code = take_u32_property(object, "Type");
    let ttl = take_u32_property(object, "TimeToLive");
    if !(type_code == u32::from(DNS_TYPE_A) || type_code == u32::from(DNS_TYPE_AAAA)) || ttl == 0 {
        return;
    }
    for data in take_string_list_property(object, "Data") {
        let trimmed = data.trim();
        let Ok(address) = trimmed.parse::<IpAddr>() else {
            continue;
        };
        out.push(DnsCacheRecord {
            name: entry.clone(),
            address: address.to_string(),
            ttl_seconds: ttl,
        });
    }
}

unsafe fn get_property(object: *mut c_void, name: &str) -> Option<VARIANT> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut variant = VARIANT::default();
    let get: ObjectGetFn = com_call(object, SLOT_OBJECT_GET);
    let hr = get(
        object,
        wide.as_ptr(),
        0,
        &mut variant,
        null_mut(),
        null_mut(),
    );
    if hr < 0 {
        None
    } else {
        Some(variant)
    }
}

unsafe fn take_string_property(object: *mut c_void, name: &str) -> String {
    let Some(mut variant) = get_property(object, name) else {
        return String::new();
    };
    let value = variant_as_bstr(&variant)
        .map(bstr_to_string)
        .unwrap_or_default();
    VariantClear(&mut variant);
    value
}

unsafe fn take_u32_property(object: *mut c_void, name: &str) -> u32 {
    let Some(mut variant) = get_property(object, name) else {
        return 0;
    };
    let value = variant_as_u32(&variant);
    VariantClear(&mut variant);
    value
}

unsafe fn take_string_list_property(object: *mut c_void, name: &str) -> Vec<String> {
    let Some(mut variant) = get_property(object, name) else {
        return Vec::new();
    };
    let mut values = Vec::new();
    let inner = variant.Anonymous.Anonymous;
    if inner.vt == VT_BSTR {
        if let Some(bstr) = variant_as_bstr(&variant) {
            values.push(bstr_to_string(bstr));
        }
    } else if inner.vt == (VT_ARRAY | VT_BSTR) && !inner.Anonymous.parray.is_null() {
        let array = inner.Anonymous.parray as *const SAFEARRAY;
        let mut lower: i32 = 0;
        let mut upper: i32 = -1;
        if SafeArrayGetLBound(array, 1, &mut lower) >= 0
            && SafeArrayGetUBound(array, 1, &mut upper) >= 0
            && upper >= lower
        {
            let mut data: *mut c_void = null_mut();
            if SafeArrayAccessData(array, &mut data) >= 0 {
                let items = data as *const BSTR;
                for index in lower..=upper {
                    let bstr = *items.offset((index - lower) as isize);
                    if !bstr.is_null() {
                        values.push(bstr_to_string(bstr));
                    }
                }
                SafeArrayUnaccessData(array);
            }
        }
    }
    VariantClear(&mut variant);
    values
}

unsafe fn variant_as_bstr(variant: &VARIANT) -> Option<BSTR> {
    let inner = variant.Anonymous.Anonymous;
    if inner.vt == VT_BSTR && !inner.Anonymous.bstrVal.is_null() {
        Some(inner.Anonymous.bstrVal as BSTR)
    } else {
        None
    }
}

unsafe fn variant_as_u32(variant: &VARIANT) -> u32 {
    let inner = variant.Anonymous.Anonymous;
    match inner.vt {
        VT_UI4 | VT_I4 => inner.Anonymous.lVal as u32,
        VT_UI2 => (inner.Anonymous.lVal as u32) & 0xFFFF,
        VT_I2 => (inner.Anonymous.iVal as u16) as u32,
        _ => 0,
    }
}

fn bstr_to_string(bstr: BSTR) -> String {
    if bstr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: BSTR 以 NUL 结尾，长度上限防止异常数据导致越界扫描。
    while len < 4096 {
        let unit = unsafe { *bstr.add(len) };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(bstr, len) };
    String::from_utf16_lossy(slice)
}

fn alloc_bstr(text: &str) -> BSTR {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: wide 以 NUL 结尾；返回值由 free_bstr 释放。
    unsafe { SysAllocString(wide.as_ptr()) }
}

fn free_bstr(bstr: BSTR) {
    if !bstr.is_null() {
        // SAFETY: 仅释放由 alloc_bstr 分配的 BSTR。
        unsafe { SysFreeString(bstr) };
    }
}

unsafe fn com_call<T: Copy>(object: *mut c_void, slot: usize) -> T {
    let vtable = *(object as *const *const usize);
    std::mem::transmute_copy(&*vtable.add(slot))
}

struct ComPtr(*mut c_void);

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 指针来自成功的 COM 创建/查询调用，仅在此处释放一次。
            unsafe {
                let release: ReleaseFn = com_call(self.0, SLOT_RELEASE);
                release(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn snapshot_reads_windows_client_cache_entries() {
        // 回归：WMI 查询 MSFT_DnsClientCache 必须成功，且返回的每条记录都是有效 A/AAAA 记录。
        // 不断言某条特定记录（如 localhost）存在：干净环境或 CI runner 的 DNS 缓存内容不可控。
        let Some(snapshot) = try_read_dns_cache_snapshot() else {
            panic!("无法通过 WMI 读取 MSFT_DnsClientCache");
        };
        for record in &snapshot {
            assert!(
                record.ttl_seconds > 0
                    && !record.name.is_empty()
                    && record.address.parse::<IpAddr>().is_ok(),
                "快照包含无效记录：{record:?}"
            );
        }
    }

    #[test]
    fn snapshot_does_not_block_on_network() {
        let start = Instant::now();
        let _ = read_dns_cache_snapshot();
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "快照耗时 {:?}，疑似触发了网络查询",
            start.elapsed()
        );
    }
}
