use crate::dacl::{free_wfp_security_descriptor, protective_security_descriptor, SDDL_REVISION_1};
use crate::error::{map_error, WfpError, WfpResult};
use crate::guid::{
    build_filter_key, format_guid, guid_eq, SUBLAYER_KEY, SUBLAYER_WEIGHT, WEIGHT_BLOCK,
};
use crate::naming::{display_name, filter_description};
use crate::protection::validate_program_path;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};
use windows_sys::core::{GUID, PCWSTR, PWSTR};
use windows_sys::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0,
    FwpmFilterGetByKey0, FwpmFilterGetSecurityInfoByKey0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmSubLayerGetByKey0,
    FwpmSubLayerGetSecurityInfoByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_PERSISTENT,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_RANGE, FWP_RANGE0,
    FWP_RANGE_TYPE, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_UINT8, FWP_VALUE0, FWP_VALUE0_0,
};
use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};

const RPC_C_AUTHN_WINNT: u32 = 10;
const SUBLAYER_DISPLAY_NAME: &str = "WinAppGuard";
const SUBLAYER_DESCRIPTION: &str = "WinAppGuard 防火墙子层";

/// 出站授权层：V4 与 V6 必须成对写入。
pub const OUTBOUND_LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
];

/// 入站接受授权层：V4 与 V6 分别按地址族单层写入（反扫描封禁等）。
pub const INBOUND_LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Block,
    Permit,
}

impl FilterAction {
    pub fn to_wfp_type(self) -> u32 {
        match self {
            FilterAction::Block => FWP_ACTION_BLOCK,
            FilterAction::Permit => FWP_ACTION_PERMIT,
        }
    }

    pub fn token(self) -> &'static str {
        match self {
            FilterAction::Block => "Block",
            FilterAction::Permit => "Allow",
        }
    }
}

#[derive(Clone)]
pub struct FilterSpec {
    pub key: GUID,
    pub name: String,
    pub description: Option<String>,
    pub layer_key: GUID,
    pub action: FilterAction,
    pub weight: u64,
    pub persistent: bool,
    pub app_path: Option<String>,
    pub ip_address: Option<IpAddr>,
    pub ip_range: Option<(IpAddr, IpAddr)>,
    pub protocol: Option<u8>,
    pub port_range: Option<(u16, u16)>,
}

impl FilterSpec {
    pub fn new(
        key: GUID,
        name: impl Into<String>,
        layer_key: GUID,
        action: FilterAction,
        weight: u64,
    ) -> Self {
        Self {
            key,
            name: name.into(),
            description: None,
            layer_key,
            action,
            weight,
            persistent: false,
            app_path: None,
            ip_address: None,
            ip_range: None,
            protocol: None,
            port_range: None,
        }
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn with_app_path(mut self, app_path: impl Into<String>) -> Self {
        self.app_path = Some(app_path.into());
        self
    }

    pub fn with_persistent(mut self, persistent: bool) -> Self {
        self.persistent = persistent;
        self
    }

    pub fn with_ip_address(mut self, ip_address: IpAddr) -> Self {
        self.ip_address = Some(ip_address);
        self
    }

    pub fn with_ip_range(mut self, low: IpAddr, high: IpAddr) -> Self {
        self.ip_range = Some((low, high));
        self
    }

    pub fn with_scope(mut self, protocol: Option<u8>, port_range: Option<(u16, u16)>) -> Self {
        self.protocol = protocol;
        self.port_range = port_range;
        self
    }
}

#[derive(Clone)]
pub struct SublayerInfo {
    pub key: GUID,
    pub weight: u16,
    pub persistent: bool,
}

#[derive(Clone)]
pub struct FilterInfo {
    pub key: GUID,
    pub filter_id: u64,
    pub name: String,
    pub description: String,
    pub layer_key: GUID,
    pub action_type: u32,
    pub weight: u64,
    pub persistent: bool,
}

pub struct WfpEngine {
    handle: HANDLE,
    dynamic: bool,
}

// 句柄在线程间移动是安全的：引擎自身不做内部并发，调用方通过互斥保护。
unsafe impl Send for WfpEngine {}

struct AppIdGuard(*mut FWP_BYTE_BLOB);

impl Drop for AppIdGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut raw = self.0 as *mut c_void;
            // SAFETY: AppID 由 FwpmGetAppIdFromFileName0 分配，必须用 FwpmFreeMemory0 释放。
            unsafe {
                FwpmFreeMemory0(&mut raw);
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn free_wfp_memory(ptr: *mut c_void) {
    if !ptr.is_null() {
        let mut raw = ptr;
        FwpmFreeMemory0(&mut raw);
    }
}

unsafe fn pcwstr_to_string(ptr: PCWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

fn convert_sd_to_sddl(sd: PSECURITY_DESCRIPTOR) -> Option<String> {
    if sd.is_null() {
        return None;
    }
    let mut text: PWSTR = null_mut();
    let mut len: u32 = 0;
    // SAFETY: sd 是有效的安全描述符；输出字符串由 LocalFree 释放。
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut text,
            &mut len,
        )
    };
    if ok == 0 || text.is_null() {
        return None;
    }
    let result = unsafe { pcwstr_to_string(text) };
    // SAFETY: text 由 ConvertSecurityDescriptorToStringSecurityDescriptorW 通过 LocalAlloc 分配。
    unsafe {
        LocalFree(text as HLOCAL);
    }
    Some(result)
}

impl WfpEngine {
    /// 打开 WFP 引擎会话。`dynamic = true` 时进程退出/会话关闭会自动清除会话内对象。
    pub fn open(dynamic: bool) -> WfpResult<Self> {
        let mut session = FWPM_SESSION0::default();
        if dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
        let mut handle: HANDLE = null_mut();
        // SAFETY: 本地引擎，无认证身份；session 在调用期间有效。
        let rc =
            unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle) };
        if rc != 0 {
            return Err(map_error("FwpmEngineOpen0", rc));
        }
        Ok(Self { handle, dynamic })
    }

    pub fn is_dynamic(&self) -> bool {
        self.dynamic
    }

    /// 读取本程序子层的真实状态；不存在时返回 NotFound。
    pub fn read_sublayer(&self) -> WfpResult<SublayerInfo> {
        let mut ptr: *mut FWPM_SUBLAYER0 = null_mut();
        let key = SUBLAYER_KEY;
        // SAFETY: handle 有效；ptr 由 WFP 分配，读取后释放。
        let rc = unsafe { FwpmSubLayerGetByKey0(self.handle, &key, &mut ptr) };
        if rc != 0 {
            return Err(map_error("FwpmSubLayerGetByKey0", rc));
        }
        if ptr.is_null() {
            return Err(map_error("FwpmSubLayerGetByKey0", 0x8032_0007));
        }
        let info = unsafe {
            let sub = &*ptr;
            SublayerInfo {
                key: sub.subLayerKey,
                weight: sub.weight,
                persistent: (sub.flags & FWPM_SUBLAYER_FLAG_PERSISTENT) != 0,
            }
        };
        // SAFETY: ptr 来自 FwpmSubLayerGetByKey0。
        unsafe {
            free_wfp_memory(ptr as *mut c_void);
        }
        Ok(info)
    }

    /// 确保本程序子层存在；已存在时返回其真实持久化状态，不修改已有权重。
    pub fn ensure_sublayer(&self, persistent: bool) -> WfpResult<SublayerInfo> {
        if let Ok(info) = self.read_sublayer() {
            return Ok(info);
        }
        if self.dynamic && persistent {
            return Err(WfpError::DynamicSessionPersistentObject("sublayer"));
        }

        let name_wide = to_wide(SUBLAYER_DISPLAY_NAME);
        let desc_wide = to_wide(SUBLAYER_DESCRIPTION);
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name_wide.as_ptr() as PWSTR,
                description: desc_wide.as_ptr() as PWSTR,
            },
            flags: if persistent {
                FWPM_SUBLAYER_FLAG_PERSISTENT
            } else {
                0
            },
            weight: SUBLAYER_WEIGHT,
            ..Default::default()
        };

        let sd = protective_security_descriptor();
        let sd_ptr = sd.as_ref().map(|s| s.as_ptr()).unwrap_or(null_mut());
        // SAFETY: sublayer 及字符串缓冲区/安全描述符在调用期间有效。
        let mut rc = unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, sd_ptr) };
        if rc != 0 && !sd_ptr.is_null() && rc != 0x8032_0009 {
            rc = unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, null_mut()) };
        }
        if rc == 0 || rc == 0x8032_0009 {
            return self.read_sublayer();
        }
        Err(map_error("FwpmSubLayerAdd0", rc))
    }

    /// 删除本程序子层（不存在视为成功）。子层下仍有过滤器时会返回 InUse 类错误。
    pub fn delete_sublayer(&self) -> WfpResult<()> {
        let key = SUBLAYER_KEY;
        // SAFETY: handle/key 有效。
        let rc = unsafe { FwpmSubLayerDeleteByKey0(self.handle, &key) };
        if rc == 0 || rc == 0x8032_0007 {
            Ok(())
        } else {
            Err(map_error("FwpmSubLayerDeleteByKey0", rc))
        }
    }

    fn ensure_persistent_allowed(&self, persistent: bool) -> WfpResult<()> {
        if !persistent {
            return Ok(());
        }
        if self.dynamic {
            return Err(WfpError::DynamicSessionPersistentObject("filter"));
        }
        let sub = self
            .read_sublayer()
            .map_err(|_| WfpError::InvalidFilter("持久化过滤器要求先创建持久化子层".to_string()))?;
        if !sub.persistent {
            return Err(WfpError::InvalidFilter(
                "持久化过滤器不能挂在非持久化子层上".to_string(),
            ));
        }
        Ok(())
    }

    fn run_in_transaction<T>(&self, op: impl FnOnce(&Self) -> WfpResult<T>) -> WfpResult<T> {
        // SAFETY: handle 有效。
        let rc = unsafe { FwpmTransactionBegin0(self.handle, 0) };
        if rc != 0 {
            return Err(map_error("FwpmTransactionBegin0", rc));
        }
        match op(self) {
            Ok(value) => {
                let rc = unsafe { FwpmTransactionCommit0(self.handle) };
                if rc != 0 {
                    unsafe {
                        FwpmTransactionAbort0(self.handle);
                    }
                    return Err(map_error("FwpmTransactionCommit0", rc));
                }
                Ok(value)
            }
            Err(err) => {
                unsafe {
                    FwpmTransactionAbort0(self.handle);
                }
                Err(err)
            }
        }
    }

    /// 添加一条过滤器（幂等：同一 key 的旧过滤器会先被删除；整个过程在一个事务内）。
    pub fn add_filter(&self, spec: &FilterSpec) -> WfpResult<u64> {
        self.validate_spec(spec)?;
        self.run_in_transaction(|engine| {
            let _ = engine.delete_filter_by_key(&spec.key)?;
            engine.add_filter_raw(spec)
        })
    }

    fn validate_spec(&self, spec: &FilterSpec) -> WfpResult<()> {
        validate_spec_fields(spec)?;
        self.ensure_persistent_allowed(spec.persistent)
    }

    fn add_filter_raw(&self, spec: &FilterSpec) -> WfpResult<u64> {
        let name_wide = to_wide(&spec.name);
        let desc_wide = spec.description.as_ref().map(|d| to_wide(d));
        let app_wide = spec.app_path.as_ref().map(|p| to_wide(p));

        let mut weight_value: u64 = spec.weight;
        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        let app_id_guard = if let Some(ref wide) = app_wide {
            let mut app_id: *mut FWP_BYTE_BLOB = null_mut();
            // SAFETY: wide 以 NUL 结尾；app_id 由 WFP 分配并由 AppIdGuard 释放。
            let rc = unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut app_id) };
            if rc != 0 || app_id.is_null() {
                return Err(map_error(
                    "FwpmGetAppIdFromFileName0",
                    if rc == 0 { 0x8032_0002 } else { rc },
                ));
            }
            let guard = AppIdGuard(app_id);
            let cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: guard.0 },
                },
            };
            conditions.push(cond);
            Some(guard)
        } else {
            None
        };

        let mut byte_arrays: Vec<FWP_BYTE_ARRAY16> = Vec::with_capacity(4);
        let mut range_values: Vec<FWP_RANGE0> = Vec::with_capacity(4);

        if let Some(ip) = spec.ip_address {
            match ip {
                IpAddr::V4(v4) => {
                    conditions.push(FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                uint32: ipv4_wfp_value(v4),
                            },
                        },
                    });
                }
                IpAddr::V6(v6) => {
                    let addr = Ipv6Addr::from(v6.octets());
                    byte_arrays.push(FWP_BYTE_ARRAY16 {
                        byteArray16: addr.octets(),
                    });
                    let last = byte_arrays.last_mut().unwrap();
                    conditions.push(FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_BYTE_ARRAY16_TYPE,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                byteArray16: last as *mut FWP_BYTE_ARRAY16,
                            },
                        },
                    });
                }
            }
        }

        if let Some((low, high)) = spec.ip_range {
            match (low, high) {
                (IpAddr::V4(low), IpAddr::V4(high)) => {
                    range_values.push(FWP_RANGE0 {
                        valueLow: FWP_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_VALUE0_0 {
                                uint32: ipv4_wfp_value(low),
                            },
                        },
                        valueHigh: FWP_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_VALUE0_0 {
                                uint32: ipv4_wfp_value(high),
                            },
                        },
                    });
                }
                (IpAddr::V6(low), IpAddr::V6(high)) => {
                    byte_arrays.push(FWP_BYTE_ARRAY16 {
                        byteArray16: low.octets(),
                    });
                    let low_ptr = byte_arrays.last_mut().unwrap() as *mut FWP_BYTE_ARRAY16;
                    byte_arrays.push(FWP_BYTE_ARRAY16 {
                        byteArray16: high.octets(),
                    });
                    let high_ptr = byte_arrays.last_mut().unwrap() as *mut FWP_BYTE_ARRAY16;
                    range_values.push(FWP_RANGE0 {
                        valueLow: FWP_VALUE0 {
                            r#type: FWP_BYTE_ARRAY16_TYPE,
                            Anonymous: FWP_VALUE0_0 {
                                byteArray16: low_ptr,
                            },
                        },
                        valueHigh: FWP_VALUE0 {
                            r#type: FWP_BYTE_ARRAY16_TYPE,
                            Anonymous: FWP_VALUE0_0 {
                                byteArray16: high_ptr,
                            },
                        },
                    });
                }
                _ => {
                    return Err(WfpError::InvalidFilter(
                        "IP 范围两端地址族必须一致".to_string(),
                    ));
                }
            }
            let last = range_values.last_mut().unwrap();
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_RANGE,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_RANGE_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        rangeValue: last as *mut FWP_RANGE0,
                    },
                },
            });
        }

        if let Some(protocol) = spec.protocol {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protocol },
                },
            });
        }

        if let Some((from, to)) = spec.port_range {
            if from == to {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: from },
                    },
                });
            } else {
                range_values.push(FWP_RANGE0 {
                    valueLow: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: from },
                    },
                    valueHigh: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: to },
                    },
                });
                let last = range_values.last_mut().unwrap();
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_RANGE,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_RANGE_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            rangeValue: last as *mut FWP_RANGE0,
                        },
                    },
                });
            }
        }

        let action = FWPM_ACTION0 {
            r#type: spec.action.to_wfp_type(),
            ..Default::default()
        };

        let filter = FWPM_FILTER0 {
            filterKey: spec.key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name_wide.as_ptr() as PWSTR,
                description: desc_wide
                    .as_ref()
                    .map(|w| w.as_ptr() as PWSTR)
                    .unwrap_or(null_mut()),
            },
            flags: if spec.persistent {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                0
            },
            layerKey: spec.layer_key,
            subLayerKey: SUBLAYER_KEY,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight_value as *mut u64,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action,
            ..Default::default()
        };

        let sd = protective_security_descriptor();
        let sd_ptr = sd.as_ref().map(|s| s.as_ptr()).unwrap_or(null_mut());
        let mut filter_id: u64 = 0;
        // SAFETY: 所有指针在调用期间有效。
        let mut rc = unsafe { FwpmFilterAdd0(self.handle, &filter, sd_ptr, &mut filter_id) };
        if rc != 0 && !sd_ptr.is_null() {
            // 安全描述符被拒绝时退回系统默认 SD，保证功能可用。
            rc = unsafe { FwpmFilterAdd0(self.handle, &filter, null_mut(), &mut filter_id) };
        }
        drop(app_id_guard);
        if rc != 0 {
            return Err(map_error("FwpmFilterAdd0", rc));
        }
        Ok(filter_id)
    }

    /// 按 key 删除过滤器；不存在返回 `Ok(false)`。
    pub fn delete_filter_by_key(&self, key: &GUID) -> WfpResult<bool> {
        // SAFETY: handle/key 有效。
        let rc = unsafe { FwpmFilterDeleteByKey0(self.handle, key) };
        if rc == 0 {
            Ok(true)
        } else if rc == 0x8032_0003 || rc == 0x8032_0008 {
            Ok(false)
        } else {
            Err(map_error("FwpmFilterDeleteByKey0", rc))
        }
    }

    /// 按 filterId 删除过滤器；不存在返回 `Ok(false)`。
    pub fn delete_filter_by_id(&self, id: u64) -> WfpResult<bool> {
        // SAFETY: handle 有效。
        let rc = unsafe { FwpmFilterDeleteById0(self.handle, id) };
        if rc == 0 {
            Ok(true)
        } else if rc == 0x8032_0003 || rc == 0x8032_0008 {
            Ok(false)
        } else {
            Err(map_error("FwpmFilterDeleteById0", rc))
        }
    }

    pub fn filter_exists(&self, key: &GUID) -> WfpResult<bool> {
        let mut ptr: *mut FWPM_FILTER0 = null_mut();
        // SAFETY: handle/key 有效；ptr 若分配则由 WFP 管理。
        let rc = unsafe { FwpmFilterGetByKey0(self.handle, key, &mut ptr) };
        if !ptr.is_null() {
            unsafe {
                free_wfp_memory(ptr as *mut c_void);
            }
        }
        if rc == 0 {
            Ok(true)
        } else if rc == 0x8032_0003 || rc == 0x8032_0008 {
            Ok(false)
        } else {
            Err(map_error("FwpmFilterGetByKey0", rc))
        }
    }

    /// 枚举本程序子层下的全部过滤器。
    pub fn list_our_filters(&self) -> WfpResult<Vec<FilterInfo>> {
        let mut enum_handle: HANDLE = null_mut();
        // SAFETY: NULL 模板枚举全部过滤器。
        let rc = unsafe { FwpmFilterCreateEnumHandle0(self.handle, null(), &mut enum_handle) };
        if rc != 0 {
            return Err(map_error("FwpmFilterCreateEnumHandle0", rc));
        }

        let mut filters = Vec::new();
        let result = loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut returned: u32 = 0;
            // SAFETY: enum_handle 有效；entries 由 WFP 分配，处理后释放。
            let rc = unsafe {
                FwpmFilterEnum0(self.handle, enum_handle, 64, &mut entries, &mut returned)
            };
            if !entries.is_null() {
                if rc == 0 {
                    let slice = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
                    for &ptr in slice {
                        if ptr.is_null() {
                            continue;
                        }
                        let filter = unsafe { &*ptr };
                        if !guid_eq(&filter.subLayerKey, &SUBLAYER_KEY) {
                            continue;
                        }
                        let (name, description) = unsafe {
                            (
                                pcwstr_to_string(filter.displayData.name),
                                pcwstr_to_string(filter.displayData.description),
                            )
                        };
                        filters.push(FilterInfo {
                            key: filter.filterKey,
                            filter_id: filter.filterId,
                            name,
                            description,
                            layer_key: filter.layerKey,
                            action_type: filter.action.r#type,
                            weight: fwp_weight(&filter.effectiveWeight),
                            persistent: (filter.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0,
                        });
                    }
                }
                unsafe {
                    free_wfp_memory(entries as *mut c_void);
                }
            }
            if rc != 0 {
                break Err(map_error("FwpmFilterEnum0", rc));
            }
            if returned == 0 {
                break Ok(());
            }
        };

        // SAFETY: enum_handle 来自 FwpmFilterCreateEnumHandle0。
        unsafe {
            FwpmFilterDestroyEnumHandle0(self.handle, enum_handle);
        }
        result.map(|()| filters)
    }

    pub fn filters_with_prefix(&self, prefix: &str) -> WfpResult<Vec<FilterInfo>> {
        let mut filters = self.list_our_filters()?;
        filters.retain(|f| f.description.starts_with(prefix));
        Ok(filters)
    }

    /// 删除本程序子层下描述字段以 `prefix` 开头的过滤器，返回实际删除条数。
    pub fn remove_filters_with_prefix(&self, prefix: &str) -> WfpResult<usize> {
        let mut removed = 0usize;
        for filter in self.list_our_filters()? {
            if filter.description.starts_with(prefix) && self.delete_filter_by_key(&filter.key)? {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// 删除本程序子层下的全部过滤器，返回实际删除条数。
    pub fn delete_all_our_filters(&self) -> WfpResult<usize> {
        let mut removed = 0usize;
        for filter in self.list_our_filters()? {
            if self.delete_filter_by_key(&filter.key)? {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// 在一个事务里先删指定 key，再按顺序写入新过滤器（严格模式重建用）。
    pub fn replace_filters(
        &self,
        delete_keys: &[GUID],
        specs: &[FilterSpec],
    ) -> WfpResult<Vec<u64>> {
        for spec in specs {
            self.validate_spec(spec)?;
        }
        self.run_in_transaction(|engine| {
            for key in delete_keys {
                let _ = engine.delete_filter_by_key(key)?;
            }
            let mut ids = Vec::with_capacity(specs.len());
            for spec in specs {
                ids.push(engine.add_filter_raw(spec)?);
            }
            Ok(ids)
        })
    }

    /// 添加一条封禁 IP 的出站过滤器（IPv4 走 V4 层，IPv6 走 V6 层）。
    pub fn add_ip_block(
        &self,
        feature: &str,
        address: IpAddr,
        persistent: bool,
        detail: &str,
    ) -> WfpResult<u64> {
        let layer = if address.is_ipv4() {
            OUTBOUND_LAYERS[0]
        } else {
            OUTBOUND_LAYERS[1]
        };
        let addr = address.to_string();
        let payload = if detail.trim().is_empty() {
            addr.clone()
        } else {
            format!("{detail}|{addr}")
        };
        let key = ip_filter_key(feature, &addr, &layer);
        let spec = FilterSpec::new(
            key,
            display_name(feature),
            layer,
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_description(filter_description(feature, &payload))
        .with_ip_address(address)
        .with_persistent(persistent);
        self.add_filter(&spec)
    }

    pub fn delete_ip_filter(&self, feature: &str, address: IpAddr) -> WfpResult<bool> {
        let layer = if address.is_ipv4() {
            OUTBOUND_LAYERS[0]
        } else {
            OUTBOUND_LAYERS[1]
        };
        let key = ip_filter_key(feature, &address.to_string(), &layer);
        self.delete_filter_by_key(&key)
    }

    /// 添加一条封禁 IP 的入站过滤器：仅写对应地址族的一层、非持久。
    pub fn add_inbound_ip_block(
        &self,
        feature: &str,
        address: IpAddr,
        weight: u64,
        detail: &str,
    ) -> WfpResult<u64> {
        let layer = if address.is_ipv4() {
            INBOUND_LAYERS[0]
        } else {
            INBOUND_LAYERS[1]
        };
        let addr = address.to_string();
        let payload = if detail.trim().is_empty() {
            addr.clone()
        } else {
            format!("{detail}|{addr}")
        };
        let key = inbound_ip_filter_key(feature, &addr, &layer);
        let spec = FilterSpec::new(
            key,
            display_name(feature),
            layer,
            FilterAction::Block,
            weight,
        )
        .with_description(filter_description(feature, &payload))
        .with_ip_address(address)
        .with_persistent(false);
        self.add_filter(&spec)
    }

    /// 添加程序级出站过滤器（V4 + V6 成对，事务保证原子性）。
    /// 返回 `[v4_filter_id, v6_filter_id]`。
    pub fn add_program_filter(
        &self,
        feature: &str,
        program_path: &str,
        action: FilterAction,
        weight: u64,
        persistent: bool,
        detail: &str,
    ) -> WfpResult<[u64; 2]> {
        let specs =
            program_filter_specs(feature, program_path, action, weight, persistent, detail)?;
        if persistent {
            self.ensure_persistent_allowed(true)?;
        }

        self.run_in_transaction(|engine| {
            let mut ids = [0u64; 2];
            for (index, spec) in specs.iter().enumerate() {
                let _ = engine.delete_filter_by_key(&spec.key)?;
                ids[index] = engine.add_filter_raw(spec)?;
            }
            Ok(ids)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_program_filter_scoped(
        &self,
        feature: &str,
        program_path: &str,
        action: FilterAction,
        weight: u64,
        persistent: bool,
        detail: &str,
        protocol: Option<u8>,
        port_range: Option<(u16, u16)>,
    ) -> WfpResult<[u64; 2]> {
        let specs = program_filter_specs_scoped(
            feature,
            program_path,
            action,
            weight,
            persistent,
            detail,
            protocol,
            port_range,
        )?;
        if persistent {
            self.ensure_persistent_allowed(true)?;
        }
        self.run_in_transaction(|engine| {
            let mut ids = [0u64; 2];
            for (index, spec) in specs.iter().enumerate() {
                let _ = engine.delete_filter_by_key(&spec.key)?;
                ids[index] = engine.add_filter_raw(spec)?;
            }
            Ok(ids)
        })
    }

    /// 添加“程序路径 + 远端目标 IP”的出站过滤器：只写目标 IP 协议族对应的一层。
    /// 返回 `(filter_id, layer_key)`。
    #[allow(clippy::too_many_arguments)]
    pub fn add_program_target_filter_scoped(
        &self,
        feature: &str,
        program_path: &str,
        remote_ip: &str,
        action: FilterAction,
        weight: u64,
        persistent: bool,
        detail: &str,
        protocol: Option<u8>,
        port_range: Option<(u16, u16)>,
    ) -> WfpResult<(u64, GUID)> {
        if feature.trim().is_empty() {
            return Err(WfpError::InvalidFilter("特性名不能为空".to_string()));
        }
        let full_path = validate_program_path(program_path, action == FilterAction::Block)?;
        let ip = parse_target_ip(remote_ip)?;
        let layer = if ip.is_ipv4() {
            OUTBOUND_LAYERS[0]
        } else {
            OUTBOUND_LAYERS[1]
        };
        let ip_text = ip.to_string();
        let base_payload = if detail.trim().is_empty() {
            full_path.clone()
        } else {
            format!("{detail}|{full_path}")
        };
        let payload = format!("{base_payload}|{ip_text}");
        let key = program_target_filter_key(feature, &full_path, &ip_text, &layer);
        let spec = FilterSpec::new(key, display_name(feature), layer, action, weight)
            .with_description(filter_description(feature, &payload))
            .with_app_path(full_path)
            .with_ip_address(ip)
            .with_scope(protocol, port_range)
            .with_persistent(persistent);
        validate_spec_fields(&spec)?;
        if persistent {
            self.ensure_persistent_allowed(true)?;
        }
        self.run_in_transaction(|engine| {
            let _ = engine.delete_filter_by_key(&spec.key)?;
            let id = engine.add_filter_raw(&spec)?;
            Ok((id, layer))
        })
    }

    /// 删除“程序路径 + 远端目标 IP”的出站过滤器（按目标 IP 协议族选层）。
    pub fn delete_program_target_filter(
        &self,
        feature: &str,
        program_path: &str,
        remote_ip: &str,
    ) -> WfpResult<bool> {
        let ip: IpAddr = remote_ip
            .trim()
            .parse()
            .map_err(|_| WfpError::InvalidFilter(format!("目标 IP 地址不合法: {remote_ip}")))?;
        let layer = if ip.is_ipv4() {
            OUTBOUND_LAYERS[0]
        } else {
            OUTBOUND_LAYERS[1]
        };
        let key = program_target_filter_key(feature, program_path, &ip.to_string(), &layer);
        self.delete_filter_by_key(&key)
    }

    /// 临时/普通程序阻断便捷入口：V4+V6、权重 `WEIGHT_BLOCK`。
    pub fn add_program_block(
        &self,
        feature: &str,
        program_path: &str,
        persistent: bool,
        detail: &str,
    ) -> WfpResult<[u64; 2]> {
        self.add_program_filter(
            feature,
            program_path,
            FilterAction::Block,
            WEIGHT_BLOCK,
            persistent,
            detail,
        )
    }

    /// 读取本程序子层的 SDDL（巡检/排障）。
    pub fn read_sublayer_sddl(&self) -> WfpResult<String> {
        self.read_security_sddl(true, &SUBLAYER_KEY)
    }

    /// 读取指定过滤器的 SDDL（巡检/排障）。
    pub fn read_filter_sddl(&self, key: &GUID) -> WfpResult<String> {
        self.read_security_sddl(false, key)
    }

    fn read_security_sddl(&self, sublayer: bool, key: &GUID) -> WfpResult<String> {
        let mut owner: PSID = null_mut();
        let mut group: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        // SAFETY: handle/key 有效，输出指针由 WFP 分配。
        let rc = unsafe {
            if sublayer {
                FwpmSubLayerGetSecurityInfoByKey0(
                    self.handle,
                    key,
                    info,
                    &mut owner,
                    &mut group,
                    &mut dacl,
                    &mut sacl,
                    &mut sd,
                )
            } else {
                FwpmFilterGetSecurityInfoByKey0(
                    self.handle,
                    key,
                    info,
                    &mut owner,
                    &mut group,
                    &mut dacl,
                    &mut sacl,
                    &mut sd,
                )
            }
        };
        if rc != 0 {
            return Err(map_error("FwpmGetSecurityInfoByKey0", rc));
        }
        let sddl = convert_sd_to_sddl(sd);
        free_wfp_security_descriptor(sd);
        sddl.ok_or_else(|| WfpError::Api {
            op: "ConvertSecurityDescriptorToStringSecurityDescriptorW",
            code: 0,
            message: "无法将安全描述符转换为 SDDL".to_string(),
        })
    }
}

/// 程序规则过滤器的确定性 key：`feature|规范化路径|层 GUID`。
pub fn program_filter_key(feature: &str, full_path: &str, layer: &GUID) -> GUID {
    build_filter_key(&format!("{feature}|{full_path}|{}", format_guid(layer)))
}

/// 程序 + 目标 IP 规则过滤器的确定性 key：`feature|规范化路径|规范化 IP|层 GUID`。
pub fn program_target_filter_key(
    feature: &str,
    program_path: &str,
    remote_ip: &str,
    layer: &GUID,
) -> GUID {
    let normalized_path = program_path.trim().to_ascii_lowercase();
    let normalized_ip = match remote_ip.trim().parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => remote_ip.trim().to_ascii_lowercase(),
    };
    build_filter_key(&format!(
        "{feature}|{normalized_path}|{normalized_ip}|{}",
        format_guid(layer)
    ))
}

/// 解析并校验目标 IP：拒绝回环、组播与未指定地址。
fn parse_target_ip(raw: &str) -> WfpResult<IpAddr> {
    let ip: IpAddr = raw
        .trim()
        .parse()
        .map_err(|_| WfpError::InvalidFilter(format!("目标 IP 地址不合法: {raw}")))?;
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
        return Err(WfpError::InvalidFilter(format!(
            "目标 IP 不能是回环、组播或未指定地址: {ip}"
        )));
    }
    Ok(ip)
}

/// IP 规则的确定性 key：`feature|地址|层 GUID`。
pub fn ip_filter_key(feature: &str, address: &str, layer: &GUID) -> GUID {
    build_filter_key(&format!("{feature}|{address}|{}", format_guid(layer)))
}

/// 入站 IP 规则的确定性 key：`feature|地址|层 GUID`（与出站 key 同构）。
pub fn inbound_ip_filter_key(feature: &str, address: &str, layer: &GUID) -> GUID {
    build_filter_key(&format!("{feature}|{address}|{}", format_guid(layer)))
}

/// IP 条件只允许挂在同协议族的出站或入站授权层上。
fn ip_layer_matches_family(ip: IpAddr, layer: &GUID) -> bool {
    if ip.is_ipv4() {
        guid_eq(layer, &OUTBOUND_LAYERS[0]) || guid_eq(layer, &INBOUND_LAYERS[0])
    } else {
        guid_eq(layer, &OUTBOUND_LAYERS[1]) || guid_eq(layer, &INBOUND_LAYERS[1])
    }
}

fn validate_spec_fields(spec: &FilterSpec) -> WfpResult<()> {
    if spec.name.trim().is_empty() {
        return Err(WfpError::InvalidFilter("显示名称不能为空".to_string()));
    }
    if let Some(path) = &spec.app_path {
        if path.trim().is_empty() {
            return Err(WfpError::InvalidFilter("程序路径不能为空".to_string()));
        }
    }
    if let Some(ip) = spec.ip_address {
        if !ip_layer_matches_family(ip, &spec.layer_key) {
            return Err(WfpError::InvalidFilter(
                "IP 地址与过滤器层协议族不匹配".to_string(),
            ));
        }
    }
    if let Some((low, high)) = spec.ip_range {
        if spec.ip_address.is_some() {
            return Err(WfpError::InvalidFilter(
                "不能同时指定单一远端 IP 与远端 IP 范围".to_string(),
            ));
        }
        if low.is_ipv4() != high.is_ipv4() {
            return Err(WfpError::InvalidFilter(
                "IP 范围两端地址族必须一致".to_string(),
            ));
        }
        let numeric = |ip: IpAddr| match ip {
            IpAddr::V4(v4) => u32::from(v4) as u128,
            IpAddr::V6(v6) => u128::from(v6),
        };
        if numeric(low) > numeric(high) {
            return Err(WfpError::InvalidFilter(
                "IP 范围起点不能大于终点".to_string(),
            ));
        }
        if !ip_layer_matches_family(low, &spec.layer_key) {
            return Err(WfpError::InvalidFilter(
                "IP 范围与过滤器层协议族不匹配".to_string(),
            ));
        }
    }
    if let Some((from, to)) = spec.port_range {
        if from == 0 || to == 0 || from > to {
            return Err(WfpError::InvalidFilter("端口范围不合法".to_string()));
        }
        if spec.protocol.is_none() {
            return Err(WfpError::InvalidFilter(
                "指定端口范围时必须指定协议".to_string(),
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn program_filter_specs_scoped(
    feature: &str,
    program_path: &str,
    action: FilterAction,
    weight: u64,
    persistent: bool,
    detail: &str,
    protocol: Option<u8>,
    port_range: Option<(u16, u16)>,
) -> WfpResult<Vec<FilterSpec>> {
    let mut specs =
        program_filter_specs(feature, program_path, action, weight, persistent, detail)?;
    for spec in &mut specs {
        spec.protocol = protocol;
        spec.port_range = port_range;
    }
    Ok(specs)
}

fn program_filter_specs(
    feature: &str,
    program_path: &str,
    action: FilterAction,
    weight: u64,
    persistent: bool,
    detail: &str,
) -> WfpResult<Vec<FilterSpec>> {
    if feature.trim().is_empty() {
        return Err(WfpError::InvalidFilter("特性名不能为空".to_string()));
    }
    let full_path = validate_program_path(program_path, action == FilterAction::Block)?;

    let name = display_name(feature);
    let payload = if detail.trim().is_empty() {
        full_path.clone()
    } else {
        format!("{detail}|{full_path}")
    };
    let description = filter_description(feature, &payload);

    let specs = OUTBOUND_LAYERS
        .iter()
        .map(|layer| {
            let key = program_filter_key(feature, &full_path, layer);
            FilterSpec::new(key, name.clone(), *layer, action, weight)
                .with_description(description.clone())
                .with_app_path(full_path.clone())
                .with_persistent(persistent)
        })
        .collect();
    Ok(specs)
}

/// WFP 的 FWP_UINT32 IPv4 条件值按网络序数值存放（如 192.168.0.0 -> 0xC0A80000）。
fn ipv4_wfp_value(addr: Ipv4Addr) -> u32 {
    u32::from_be_bytes(addr.octets())
}

fn fwp_weight(value: &FWP_VALUE0) -> u64 {
    // SAFETY: 仅在 type 指示有效时读取对应 union 字段。
    unsafe {
        match value.r#type {
            FWP_UINT64 => {
                if value.Anonymous.uint64.is_null() {
                    0
                } else {
                    *value.Anonymous.uint64
                }
            }
            FWP_UINT32 => value.Anonymous.uint32 as u64,
            _ => 0,
        }
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        // SAFETY: handle 来自 FwpmEngineOpen0，仅此处关闭。
        unsafe {
            FwpmEngineClose0(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guid::WEIGHT_ALLOW;

    #[test]
    fn filter_spec_builder_sets_fields() {
        let key = build_filter_key("spec");
        let spec = FilterSpec::new(
            key,
            "AppGuard_Test",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_description("AppGuard|1|Test|x")
        .with_app_path(r"C:\Tools\a.exe")
        .with_persistent(true);
        assert_eq!(spec.name, "AppGuard_Test");
        assert_eq!(spec.action.to_wfp_type(), FWP_ACTION_BLOCK);
        assert_eq!(spec.action.token(), "Block");
        assert_eq!(FilterAction::Permit.token(), "Allow");
        assert_eq!(FilterAction::Permit.to_wfp_type(), FWP_ACTION_PERMIT);
        assert!(spec.persistent);
        assert_eq!(spec.description.as_deref(), Some("AppGuard|1|Test|x"));
        assert_eq!(spec.app_path.as_deref(), Some(r"C:\Tools\a.exe"));
    }

    #[test]
    fn open_and_sublayer_fail_cleanly_without_admin() {
        // 非管理员环境下：打开引擎可能成功，但写入/枚举操作应返回 AccessDenied 而不是 panic。
        match WfpEngine::open(false) {
            Err(err) => {
                assert!(err.is_access_denied(), "unexpected error: {err}");
            }
            Ok(engine) => match engine.ensure_sublayer(false) {
                Ok(info) => {
                    assert!(guid_eq(&info.key, &SUBLAYER_KEY));
                    assert_eq!(info.weight, SUBLAYER_WEIGHT);
                    match engine.list_our_filters() {
                        Ok(_) => {}
                        Err(err) => assert!(
                            err.is_access_denied(),
                            "unexpected list filters error: {err}"
                        ),
                    }
                }
                Err(err) => {
                    assert!(
                        err.is_access_denied(),
                        "unexpected ensure sublayer error: {err}"
                    );
                }
            },
        }
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wag-wfp-spec-{tag}-{}-{}",
            std::process::id(),
            crate::guid::format_guid(&build_filter_key(tag))
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn program_filter_specs_pair_v4_v6_and_encode_description() {
        let dir = temp_dir("pair");
        let exe = dir.join("Tool.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let raw = exe.to_str().unwrap().to_string();
        let full_path = validate_program_path(&raw, true).unwrap();

        let specs = program_filter_specs(
            "Block",
            &raw,
            FilterAction::Block,
            WEIGHT_BLOCK,
            true,
            "detail",
        )
        .unwrap();
        assert_eq!(specs.len(), 2);
        assert!(guid_eq(&specs[0].layer_key, &OUTBOUND_LAYERS[0]));
        assert!(guid_eq(&specs[1].layer_key, &OUTBOUND_LAYERS[1]));
        assert!(!guid_eq(&specs[0].key, &specs[1].key));
        for spec in &specs {
            assert_eq!(spec.name, "AppGuard_Block");
            assert_eq!(
                spec.description.as_deref(),
                Some(format!("AppGuard|1|Block|detail|{full_path}").as_str())
            );
            assert_eq!(spec.app_path.as_deref(), Some(full_path.as_str()));
            assert_eq!(spec.action, FilterAction::Block);
            assert_eq!(spec.weight, WEIGHT_BLOCK);
            assert!(spec.persistent);
        }

        // 相同输入生成确定性 key；空 detail 时 payload 只有路径
        let again = program_filter_specs(
            "Block",
            &raw,
            FilterAction::Block,
            WEIGHT_BLOCK,
            true,
            "detail",
        )
        .unwrap();
        assert!(guid_eq(&specs[0].key, &again[0].key));
        let plain = program_filter_specs(
            "Allow",
            &raw,
            FilterAction::Permit,
            WEIGHT_ALLOW,
            false,
            "  ",
        )
        .unwrap();
        assert_eq!(plain.len(), 2);
        assert_eq!(
            plain[0].description.as_deref(),
            Some(format!("AppGuard|1|Allow|{full_path}").as_str())
        );
        assert!(!plain[0].persistent);
        assert_eq!(plain[0].action, FilterAction::Permit);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn program_filter_specs_reject_invalid_inputs() {
        let dir = temp_dir("invalid");
        let exe = dir.join("Tool.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let raw = exe.to_str().unwrap().to_string();

        assert!(matches!(
            program_filter_specs("  ", &raw, FilterAction::Block, WEIGHT_BLOCK, false, ""),
            Err(WfpError::InvalidFilter(_))
        ));
        assert!(matches!(
            program_filter_specs(
                "Block",
                dir.join("missing.exe").to_str().unwrap(),
                FilterAction::Block,
                WEIGHT_BLOCK,
                false,
                ""
            ),
            Err(WfpError::InvalidProgramPath(_))
        ));

        let lsass = dir.join("lsass.exe");
        std::fs::write(&lsass, b"MZ").unwrap();
        let lsass_raw = lsass.to_str().unwrap();
        assert!(matches!(
            program_filter_specs(
                "Block",
                lsass_raw,
                FilterAction::Block,
                WEIGHT_BLOCK,
                false,
                ""
            ),
            Err(WfpError::ProtectedProcess(_))
        ));
        // 允许规则仍可为受保护进程生成规格
        assert!(program_filter_specs(
            "Allow",
            lsass_raw,
            FilterAction::Permit,
            WEIGHT_ALLOW,
            false,
            ""
        )
        .is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dynamic_session_rejects_persistent_filter_before_writing() {
        let engine = match WfpEngine::open(true) {
            Ok(engine) => engine,
            Err(err) if err.is_access_denied() => return,
            Err(err) => panic!("unexpected open error: {err}"),
        };
        let blank = FilterSpec::new(
            build_filter_key("blank-name"),
            "   ",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FilterAction::Block,
            WEIGHT_BLOCK,
        );
        assert!(matches!(
            engine.add_filter(&blank),
            Err(WfpError::InvalidFilter(_))
        ));

        let persistent = FilterSpec::new(
            build_filter_key("dynamic-persistent"),
            "Valid_Name",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_persistent(true);
        assert!(matches!(
            engine.add_filter(&persistent),
            Err(WfpError::DynamicSessionPersistentObject("filter"))
        ));
    }

    #[test]
    fn inbound_ip_filter_key_is_deterministic_and_layer_scoped() {
        let v4 = "198.51.100.88";
        let v6 = "2001:db8::88";
        let key = inbound_ip_filter_key("AntiScan", v4, &INBOUND_LAYERS[0]);
        let again = inbound_ip_filter_key("AntiScan", v4, &INBOUND_LAYERS[0]);
        let expected = build_filter_key(&format!(
            "AntiScan|{v4}|{}",
            crate::guid::format_guid(&INBOUND_LAYERS[0])
        ));
        assert!(guid_eq(&key, &again));
        assert!(guid_eq(&key, &expected));
        // 与出站 key、其他层、其他 feature、其他地址均不同
        assert!(!guid_eq(
            &key,
            &ip_filter_key("AntiScan", v4, &OUTBOUND_LAYERS[0])
        ));
        assert!(!guid_eq(
            &key,
            &inbound_ip_filter_key("AntiScan", v4, &INBOUND_LAYERS[1])
        ));
        assert!(!guid_eq(
            &key,
            &inbound_ip_filter_key("Other", v4, &INBOUND_LAYERS[0])
        ));
        let key_v6 = inbound_ip_filter_key("AntiScan", v6, &INBOUND_LAYERS[1]);
        assert!(!guid_eq(&key, &key_v6));
        assert!(guid_eq(
            &key_v6,
            &inbound_ip_filter_key("AntiScan", v6, &INBOUND_LAYERS[1])
        ));
        for index in 0..2 {
            assert!(!guid_eq(&INBOUND_LAYERS[index], &OUTBOUND_LAYERS[index]));
        }
    }

    #[test]
    fn ip_layer_matches_family_for_outbound_and_inbound_layers() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 7));
        assert!(ip_layer_matches_family(v4, &OUTBOUND_LAYERS[0]));
        assert!(ip_layer_matches_family(v4, &INBOUND_LAYERS[0]));
        assert!(!ip_layer_matches_family(v4, &OUTBOUND_LAYERS[1]));
        assert!(!ip_layer_matches_family(v4, &INBOUND_LAYERS[1]));
        assert!(ip_layer_matches_family(v6, &OUTBOUND_LAYERS[1]));
        assert!(ip_layer_matches_family(v6, &INBOUND_LAYERS[1]));
        assert!(!ip_layer_matches_family(v6, &OUTBOUND_LAYERS[0]));
        assert!(!ip_layer_matches_family(v6, &INBOUND_LAYERS[0]));
        let foreign = build_filter_key("foreign-layer");
        assert!(!ip_layer_matches_family(v4, &foreign));
        assert!(!ip_layer_matches_family(v6, &foreign));
    }

    #[test]
    fn validate_spec_fields_accepts_inbound_and_rejects_family_mismatch() {
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));

        let inbound_v4 = FilterSpec::new(
            inbound_ip_filter_key("AntiScan", &v4.to_string(), &INBOUND_LAYERS[0]),
            display_name("AntiScan"),
            INBOUND_LAYERS[0],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_description("AppGuard|1|AntiScan|detail|198.51.100.1")
        .with_ip_address(v4);
        assert!(validate_spec_fields(&inbound_v4).is_ok());

        let inbound_v6 = FilterSpec::new(
            inbound_ip_filter_key("AntiScan", &v6.to_string(), &INBOUND_LAYERS[1]),
            display_name("AntiScan"),
            INBOUND_LAYERS[1],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_ip_address(v6);
        assert!(validate_spec_fields(&inbound_v6).is_ok());

        // 出站层行为保持不变
        let outbound_v4 = FilterSpec::new(
            ip_filter_key("RuleIp", &v4.to_string(), &OUTBOUND_LAYERS[0]),
            display_name("RuleIp"),
            OUTBOUND_LAYERS[0],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_ip_address(v4);
        assert!(validate_spec_fields(&outbound_v4).is_ok());
        let outbound_v6 = FilterSpec::new(
            ip_filter_key("RuleIp", &v6.to_string(), &OUTBOUND_LAYERS[1]),
            display_name("RuleIp"),
            OUTBOUND_LAYERS[1],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_ip_address(v6);
        assert!(validate_spec_fields(&outbound_v6).is_ok());

        // 交叉协议族与非授权层必须被拒绝
        for (ip, layer) in [
            (v4, INBOUND_LAYERS[1]),
            (v6, INBOUND_LAYERS[0]),
            (v4, OUTBOUND_LAYERS[1]),
            (v6, OUTBOUND_LAYERS[0]),
            (v4, build_filter_key("foreign-layer-v4")),
            (v6, build_filter_key("foreign-layer-v6")),
        ] {
            let spec = FilterSpec::new(
                build_filter_key("mismatch"),
                "AppGuard_Test",
                layer,
                FilterAction::Block,
                WEIGHT_BLOCK,
            )
            .with_ip_address(ip);
            assert!(
                matches!(validate_spec_fields(&spec), Err(WfpError::InvalidFilter(_))),
                "expected mismatch rejection for {ip} on layer {}",
                crate::guid::format_guid(&layer)
            );
        }

        // 基础字段校验保持有效
        let blank = FilterSpec::new(
            build_filter_key("blank"),
            "   ",
            INBOUND_LAYERS[0],
            FilterAction::Block,
            WEIGHT_BLOCK,
        );
        assert!(matches!(
            validate_spec_fields(&blank),
            Err(WfpError::InvalidFilter(_))
        ));
        let both = FilterSpec::new(
            build_filter_key("both"),
            "AppGuard_Test",
            INBOUND_LAYERS[0],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_app_path(r"C:\Tools\a.exe")
        .with_ip_address(v4);
        assert!(
            validate_spec_fields(&both).is_ok(),
            "允许同时指定程序路径与同协议族远端 IP"
        );

        // 同时指定程序路径与跨协议族 IP 仍被拒绝
        let both_mismatch = FilterSpec::new(
            build_filter_key("both-mismatch"),
            "AppGuard_Test",
            INBOUND_LAYERS[1],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_app_path(r"C:\Tools\a.exe")
        .with_ip_address(v4);
        assert!(matches!(
            validate_spec_fields(&both_mismatch),
            Err(WfpError::InvalidFilter(_))
        ));

        // 端口范围仍要求同时指定协议
        let port_without_protocol = FilterSpec::new(
            build_filter_key("port-no-proto"),
            "AppGuard_Test",
            OUTBOUND_LAYERS[0],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_app_path(r"C:\Tools\a.exe")
        .with_ip_address(v4)
        .with_scope(None, Some((443, 443)));
        assert!(matches!(
            validate_spec_fields(&port_without_protocol),
            Err(WfpError::InvalidFilter(_))
        ));
    }

    #[test]
    fn program_target_filter_key_is_deterministic_and_scoped() {
        let path = r"C:\Tools\App.exe";
        let layer_v4 = OUTBOUND_LAYERS[0];
        let layer_v6 = OUTBOUND_LAYERS[1];

        let base = program_target_filter_key("RuleAllow", path, "203.0.113.9", &layer_v4);
        let again =
            program_target_filter_key("ruleallow", r"c:\tools\app.exe", " 203.0.113.9 ", &layer_v4);
        assert!(guid_eq(&base, &again), "feature/路径大小写与 IP 空白应稳定");

        let other_ip = program_target_filter_key("RuleAllow", path, "203.0.113.10", &layer_v4);
        assert!(!guid_eq(&base, &other_ip));

        let other_layer = program_target_filter_key("RuleAllow", path, "203.0.113.9", &layer_v6);
        assert!(!guid_eq(&base, &other_layer));

        let plain = program_filter_key("RuleAllow", path, &layer_v4);
        assert!(!guid_eq(&base, &plain), "不得与普通程序规则 key 冲突");

        let v6_lower = program_target_filter_key("RuleBlock", path, "2001:db8::1", &layer_v6);
        let v6_upper = program_target_filter_key("RuleBlock", path, "2001:DB8::1", &layer_v6);
        assert!(guid_eq(&v6_lower, &v6_upper), "IPv6 大小写规范化后应一致");
        let v6_other = program_target_filter_key("RuleBlock", path, "2001:db8::2", &layer_v6);
        assert!(!guid_eq(&v6_lower, &v6_other));
    }

    #[test]
    fn program_target_filter_validates_inputs_before_writing() {
        let dir = temp_dir("target-invalid");
        let exe = dir.join("Tool.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let raw = exe.to_str().unwrap().to_string();
        let engine = match WfpEngine::open(true) {
            Ok(engine) => engine,
            Err(err) if err.is_access_denied() => return,
            Err(err) => panic!("unexpected open error: {err}"),
        };

        assert!(matches!(
            engine.add_program_target_filter_scoped(
                "  ",
                &raw,
                "203.0.113.9",
                FilterAction::Permit,
                0,
                false,
                "",
                None,
                None
            ),
            Err(WfpError::InvalidFilter(_))
        ));
        assert!(matches!(
            engine.add_program_target_filter_scoped(
                "RuleAllow",
                dir.join("missing.exe").to_str().unwrap(),
                "203.0.113.9",
                FilterAction::Permit,
                0,
                false,
                "",
                None,
                None
            ),
            Err(WfpError::InvalidProgramPath(_))
        ));
        for bad in [
            "not-an-ip",
            "127.0.0.1",
            "::1",
            "224.0.0.1",
            "0.0.0.0",
            "::",
        ] {
            assert!(
                matches!(
                    engine.add_program_target_filter_scoped(
                        "RuleAllow",
                        &raw,
                        bad,
                        FilterAction::Permit,
                        0,
                        false,
                        "",
                        None,
                        None
                    ),
                    Err(WfpError::InvalidFilter(_))
                ),
                "expected rejection for target ip {bad}"
            );
        }
        assert!(matches!(
            engine.delete_program_target_filter("RuleAllow", &raw, "not-an-ip"),
            Err(WfpError::InvalidFilter(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn program_target_filter_writes_single_matching_family_layer() {
        let dir = temp_dir("target-layer");
        let exe = dir.join("Tool.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let raw = exe.to_str().unwrap().to_string();
        let engine = match WfpEngine::open(false) {
            Ok(engine) => engine,
            Err(err) if err.is_access_denied() => return,
            Err(err) => panic!("unexpected open error: {err}"),
        };
        let sublayer = match engine.ensure_sublayer(false) {
            Ok(info) => info,
            Err(err) if err.is_access_denied() => return,
            Err(err) => panic!("unexpected ensure sublayer error: {err}"),
        };
        // 持久化请求在非持久子层上应直接被拒绝（不会写入）
        if !sublayer.persistent {
            assert!(matches!(
                engine.add_program_target_filter_scoped(
                    "RuleAllowTarget",
                    &raw,
                    "203.0.113.9",
                    FilterAction::Permit,
                    0x3000,
                    true,
                    "detail",
                    Some(6),
                    Some((443, 443))
                ),
                Err(WfpError::InvalidFilter(_))
            ));
        }
        match engine.add_program_target_filter_scoped(
            "RuleAllowTarget",
            &raw,
            "203.0.113.9",
            FilterAction::Permit,
            0x3000,
            false,
            "detail",
            Some(6),
            Some((443, 443)),
        ) {
            Ok((filter_id, layer)) => {
                assert_ne!(filter_id, 0);
                assert!(crate::guid::guid_eq(&layer, &OUTBOUND_LAYERS[0]));
                let full_path = validate_program_path(&raw, false).unwrap();
                let v4_key = program_target_filter_key(
                    "RuleAllowTarget",
                    &full_path,
                    "203.0.113.9",
                    &OUTBOUND_LAYERS[0],
                );
                let v6_key = program_target_filter_key(
                    "RuleAllowTarget",
                    &full_path,
                    "203.0.113.9",
                    &OUTBOUND_LAYERS[1],
                );
                assert!(engine.filter_exists(&v4_key).unwrap());
                assert!(!engine.filter_exists(&v6_key).unwrap());
                assert!(engine
                    .delete_program_target_filter("RuleAllowTarget", &raw, "203.0.113.9")
                    .unwrap());
                assert!(!engine.filter_exists(&v4_key).unwrap());
            }
            Err(err) => assert!(
                err.is_access_denied(),
                "unexpected add target filter error: {err}"
            ),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ipv4_filter_values_use_network_order_numbers() {
        assert_eq!(
            ipv4_wfp_value(Ipv4Addr::new(192, 168, 0, 0)),
            0xC0A8_0000
        );
        let low = ipv4_wfp_value(Ipv4Addr::new(10, 0, 0, 0));
        let high = ipv4_wfp_value(Ipv4Addr::new(10, 255, 255, 255));
        assert_eq!((low, high), (0x0A00_0000, 0x0AFF_FFFF));
        let public = ipv4_wfp_value(Ipv4Addr::new(47, 102, 128, 206));
        assert!(!(low..=high).contains(&public), "公网 IP 不应落入 10/8 范围");
        let lan = ipv4_wfp_value(Ipv4Addr::new(192, 168, 30, 57));
        assert!((0xC0A8_0000..=0xC0A8_FFFF).contains(&lan));
    }

    #[test]
    fn validate_spec_fields_checks_ip_range_family_and_order() {
        let low = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0));
        let high = IpAddr::V4(Ipv4Addr::new(192, 168, 255, 255));
        let ok = FilterSpec::new(
            build_filter_key("lan-range-ok"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[0],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_range(low, high);
        assert!(validate_spec_fields(&ok).is_ok());

        let wrong_layer = FilterSpec::new(
            build_filter_key("lan-range-layer"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[1],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_range(low, high);
        assert!(matches!(
            validate_spec_fields(&wrong_layer),
            Err(WfpError::InvalidFilter(_))
        ));

        let reversed = FilterSpec::new(
            build_filter_key("lan-range-reversed"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[0],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_range(high, low);
        assert!(matches!(
            validate_spec_fields(&reversed),
            Err(WfpError::InvalidFilter(_))
        ));

        let mixed_family = FilterSpec::new(
            build_filter_key("lan-range-mixed"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[0],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_range(low, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(matches!(
            validate_spec_fields(&mixed_family),
            Err(WfpError::InvalidFilter(_))
        ));

        let both = FilterSpec::new(
            build_filter_key("lan-range-both"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[0],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_address(low)
        .with_ip_range(low, high);
        assert!(matches!(
            validate_spec_fields(&both),
            Err(WfpError::InvalidFilter(_))
        ));

        let v6_low = IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0));
        let v6_high = IpAddr::V6(Ipv6Addr::new(
            0xfdff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ));
        let v6_ok = FilterSpec::new(
            build_filter_key("lan-range-v6"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[1],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_range(v6_low, v6_high);
        assert!(validate_spec_fields(&v6_ok).is_ok());
    }

    #[test]
    fn inbound_block_fails_cleanly_without_admin_and_cleans_up() {
        // 非管理员环境下：打开引擎可能成功，但写入应返回 AccessDenied 而不是 panic。
        match WfpEngine::open(false) {
            Err(err) => assert!(err.is_access_denied(), "unexpected error: {err}"),
            Ok(engine) => match engine.ensure_sublayer(false) {
                Ok(_) => {
                    let address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
                    let key = inbound_ip_filter_key(
                        "InboundProbe",
                        &address.to_string(),
                        &INBOUND_LAYERS[0],
                    );
                    match engine.add_inbound_ip_block(
                        "InboundProbe",
                        address,
                        WEIGHT_BLOCK,
                        "probe",
                    ) {
                        Ok(_) => {
                            // 若具备权限则验证写入后立即清理，不残留过滤器。
                            assert!(engine.filter_exists(&key).unwrap());
                            assert!(engine.delete_filter_by_key(&key).unwrap());
                            assert!(!engine.filter_exists(&key).unwrap());
                        }
                        Err(err) => assert!(
                            err.is_access_denied(),
                            "unexpected inbound block error: {err}"
                        ),
                    }
                }
                Err(err) => assert!(
                    err.is_access_denied(),
                    "unexpected ensure sublayer error: {err}"
                ),
            },
        }
    }
}
