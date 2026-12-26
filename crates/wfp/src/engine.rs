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
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_LOCAL_PORT,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_PERSISTENT,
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
    pub local_port_range: Option<(u16, u16)>,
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
            local_port_range: None,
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

    pub fn with_local_port_range(mut self, port_range: (u16, u16)) -> Self {
        self.local_port_range = Some(port_range);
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
        if self.dynamic {
            if persistent {
                return Err(WfpError::DynamicSessionPersistentObject("sublayer"));
            }
            // 动态会话创建的非持久子层属于该会话：会话结束即消失，其他动态会话引用它写入过滤器
            // 会失败并返回 FWP_E_WRONG_SESSION。改用临时非动态会话创建静态子层，供所有会话共享。
            let helper = Self::open(false)?;
            helper.ensure_sublayer(false)?;
            return self.read_sublayer();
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

        if let Some((from, to)) = spec.local_port_range {
            if from == to {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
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
                    fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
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

}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        // SAFETY: handle 来自 FwpmEngineOpen0，仅此处关闭。
        unsafe {
            FwpmEngineClose0(self.handle);
        }
    }
}

mod filters;
mod specs;
pub use self::filters::*;
use self::specs::*;
#[cfg(test)]
mod tests;
