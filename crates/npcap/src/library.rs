//! 动态加载 wpcap.dll 并枚举抓包设备。

use std::ffi::{c_char, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, HMODULE};
use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;

use crate::ffi::{
    cstr_to_string, errbuf_to_string, PcapApi, PcapFreeAllDevsFn, PcapIf, PCAP_ERRBUF_SIZE,
};
use crate::info::{find_wpcap_path, read_version};

/// `PCAP_IF_LOOPBACK`：回环接口（libpcap/Npcap 实际值 0x1）。
pub const PCAP_IF_LOOPBACK: u32 = 0x0000_0001;
/// `PCAP_IF_UP`：接口处于启用状态（libpcap/Npcap 实际值 0x2）。
pub const PCAP_IF_UP: u32 = 0x0000_0002;
/// `PCAP_IF_RUNNING`：接口处于运行状态（libpcap/Npcap 实际值 0x4）。
pub const PCAP_IF_RUNNING: u32 = 0x0000_0004;

/// 防御异常链表时的最大遍历设备数。
const MAX_DEVICES: usize = 4096;

/// 抓包设备描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpcapDevice {
    pub name: String,
    pub description: String,
    pub flags: u32,
}

impl NpcapDevice {
    /// 是否为已启用（UP）且非回环的接口。
    pub fn is_active_non_loopback(&self) -> bool {
        (self.flags & PCAP_IF_UP) != 0 && (self.flags & PCAP_IF_LOOPBACK) == 0
    }
}

/// 通过 `LoadLibraryW` 动态加载的 wpcap.dll 及解析好的函数表。
///
/// 可在多个线程间通过 `Arc` 共享；`Drop` 时调用 `FreeLibrary`。
pub struct NpcapLibrary {
    module: isize,
    api: PcapApi,
    path: String,
}

impl NpcapLibrary {
    /// 使用 [`find_wpcap_path`] 找到的 `wpcap.dll` 加载。
    pub fn load() -> Result<Self, String> {
        let path = find_wpcap_path()
            .ok_or_else(|| "未找到 Npcap 的 wpcap.dll，请安装 Npcap 1.80 或更高版本".to_string())?;
        Self::from_path(&path)
    }

    /// 从指定路径加载 `wpcap.dll` 并解析全部所需函数。
    pub fn from_path(path: &str) -> Result<Self, String> {
        if path.trim().is_empty() {
            return Err("wpcap.dll 路径为空".to_string());
        }
        let wide: Vec<u16> = OsStr::new(path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: wide 是以 NUL 结尾的 UTF-16 字符串。
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            // SAFETY: GetLastError 无参数，可随时调用。
            let code = unsafe { GetLastError() };
            return Err(format!("加载 {path} 失败（Win32 错误 {code}）"));
        }
        match PcapApi::resolve(module) {
            Ok(api) => Ok(Self {
                module: module as isize,
                api,
                path: path.to_string(),
            }),
            Err(err) => {
                // SAFETY: module 刚由 LoadLibraryW 成功加载，此处释放避免泄漏。
                unsafe {
                    FreeLibrary(module);
                }
                Err(err)
            }
        }
    }

    /// 枚举当前可用的抓包设备（内部调用 `pcap_findalldevs` / `pcap_freealldevs`）。
    pub fn list_devices(&self) -> Result<Vec<NpcapDevice>, String> {
        let mut alldevs: *mut PcapIf = ptr::null_mut();
        let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
        // SAFETY: alldevs/errbuf 均为有效输出指针，errbuf 长度符合 PCAP_ERRBUF_SIZE。
        let rc = unsafe { (self.api.findalldevs)(&mut alldevs, errbuf.as_mut_ptr()) };
        if rc != 0 {
            let msg = errbuf_to_string(&errbuf);
            return Err(if msg.is_empty() {
                format!("pcap_findalldevs 失败（错误码 {rc}）")
            } else {
                format!("枚举抓包设备失败: {msg}")
            });
        }
        if alldevs.is_null() {
            return Ok(Vec::new());
        }

        // 保证无论正常返回还是异常路径都会释放设备链表。
        let _guard = DevListGuard {
            ptr: alldevs,
            free: self.api.freealldevs,
        };

        let mut devices = Vec::new();
        let mut cur: *const PcapIf = alldevs;
        let mut count = 0usize;
        while !cur.is_null() && count < MAX_DEVICES {
            // SAFETY: cur 来自 pcap_findalldevs 返回的链表，在 freealldevs 前保持有效。
            let iface = unsafe { &*cur };
            let name = cstr_to_string(iface.name);
            if !name.is_empty() {
                devices.push(NpcapDevice {
                    name,
                    description: cstr_to_string(iface.description),
                    flags: iface.flags,
                });
            }
            cur = iface.next;
            count += 1;
        }
        Ok(devices)
    }

    /// 当前加载的 wpcap 版本描述。
    ///
    /// 优先返回 `pcap_lib_version()` 的文本（例如 `Npcap version 1.80 ...`），
    /// 若该导出缺失或返回空串则回退到注册表 `DisplayVersion`。
    pub fn version(&self) -> Option<String> {
        if let Some(lib_version) = self.api.lib_version {
            // SAFETY: 函数无参数，返回静态字符串或空指针。
            let raw = unsafe { lib_version() };
            let text = cstr_to_string(raw);
            let text = text.trim();
            if !text.is_empty() {
                return Some(text.to_string());
            }
        }
        read_version()
    }

    /// 返回加载时使用的 wpcap.dll 路径。
    pub fn path(&self) -> &str {
        &self.path
    }

    pub(crate) fn api(&self) -> &PcapApi {
        &self.api
    }
}

impl Drop for NpcapLibrary {
    fn drop(&mut self) {
        let module = self.module as HMODULE;
        if !module.is_null() {
            // SAFETY: module 由 LoadLibraryW 加载且尚未释放，仅在 Drop 中释放一次。
            unsafe {
                FreeLibrary(module);
            }
        }
        self.module = 0;
    }
}

struct DevListGuard {
    ptr: *mut PcapIf,
    free: PcapFreeAllDevsFn,
}

impl Drop for DevListGuard {
    fn drop(&mut self) {
        // SAFETY: ptr 来自 pcap_findalldevs，且只释放一次。
        unsafe {
            (self.free)(self.ptr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn library_is_send_sync() {
        assert_send_sync::<NpcapLibrary>();
        assert!(std::mem::size_of::<NpcapLibrary>() > 0);
    }

    #[test]
    fn is_active_non_loopback_requires_up_without_loopback() {
        let dev = |flags: u32| NpcapDevice {
            name: "dev".to_string(),
            description: String::new(),
            flags,
        };
        assert!(dev(PCAP_IF_UP).is_active_non_loopback());
        assert!(dev(PCAP_IF_UP | PCAP_IF_RUNNING).is_active_non_loopback());
        assert!(dev(0x16).is_active_non_loopback());
        assert!(dev(0x1e).is_active_non_loopback());
        assert!(dev(0x26).is_active_non_loopback());
        assert!(!dev(0).is_active_non_loopback());
        assert!(!dev(PCAP_IF_LOOPBACK).is_active_non_loopback());
        assert!(!dev(0x37).is_active_non_loopback());
        assert!(!dev(PCAP_IF_UP | PCAP_IF_LOOPBACK).is_active_non_loopback());
        assert!(!dev(PCAP_IF_UP | PCAP_IF_LOOPBACK | 0x10).is_active_non_loopback());
    }

    #[test]
    fn from_path_rejects_missing_file() {
        assert!(NpcapLibrary::from_path("").is_err());
        assert!(NpcapLibrary::from_path("   ").is_err());
        let missing = r"C:\this-path-should-not-exist\npcap\wpcap.dll";
        assert!(NpcapLibrary::from_path(missing).is_err());
        assert!(NpcapLibrary::from_path(r"C:\Windows\System32").is_err());
    }

    #[test]
    fn load_and_list_devices_never_panics() {
        let library = match NpcapLibrary::load() {
            Ok(lib) => lib,
            Err(_) => return,
        };
        assert!(!library.path().is_empty());
        let _ = library.version();
        // 权限或运行环境限制下允许失败。
        if let Ok(devices) = library.list_devices() {
            for device in &devices {
                assert!(
                    !device.name.is_empty(),
                    "list_devices 返回的设备 name 必须非空"
                );
            }
        }
    }
}
