//! wpcap.dll 动态绑定所需的 C FFI 类型与函数指针。
//!
//! 所有函数均通过 `LoadLibraryW` + `GetProcAddress` 动态解析，不静态链接 wpcap。

use std::ffi::{c_char, c_int, c_void};

use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

/// `pcap_errbuf` 在 libpcap/Npcap 中的标准大小（PCAP_ERRBUF_SIZE）。
pub(crate) const PCAP_ERRBUF_SIZE: usize = 256;

/// 不透明的 `pcap_t` 句柄。
pub(crate) type PcapT = c_void;

/// Windows 上 `pcap_pkthdr` 共 16 字节：`timeval32`（两个 32 位字段）+ caplen + len。
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PcapPkthdr {
    pub(crate) ts_sec: u32,
    pub(crate) ts_usec: u32,
    pub(crate) caplen: u32,
    pub(crate) len: u32,
}

/// `pcap_if_t` 的指针布局（`addresses` 与 `flags` 之间可能有对齐填充，由 repr(C) 处理）。
#[repr(C)]
pub(crate) struct PcapIf {
    pub(crate) next: *mut PcapIf,
    pub(crate) name: *mut c_char,
    pub(crate) description: *mut c_char,
    pub(crate) addresses: *mut c_void,
    pub(crate) flags: u32,
}

/// Windows 上 `pcap_stat`：前三个字段为通用统计，Npcap/WinPcap 还附带三个 Win32 扩展字段。
///
/// 保留完整的 6 个 `u32`（24 字节）以避免 DLL 写入扩展字段时越界，调用方只读取前三个。
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PcapStat {
    pub(crate) ps_recv: u32,
    pub(crate) ps_drop: u32,
    pub(crate) ps_ifdrop: u32,
    pub(crate) ps_capt: u32,
    pub(crate) ps_sent: u32,
    pub(crate) ps_netdrop: u32,
}

/// `struct bpf_program`：`bf_len` + `bf_insns` 指针。
#[repr(C)]
pub(crate) struct BpfProgram {
    pub(crate) bf_len: u32,
    pub(crate) bf_insns: *mut c_void,
}

pub(crate) type PcapFindAllDevsFn =
    unsafe extern "system" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
pub(crate) type PcapFreeAllDevsFn = unsafe extern "system" fn(*mut PcapIf);
pub(crate) type PcapOpenLiveFn =
    unsafe extern "system" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut PcapT;
pub(crate) type PcapCloseFn = unsafe extern "system" fn(*mut PcapT);
pub(crate) type PcapNextExFn =
    unsafe extern "system" fn(*mut PcapT, *mut *mut PcapPkthdr, *mut *const u8) -> c_int;
pub(crate) type PcapGetErrFn = unsafe extern "system" fn(*mut PcapT) -> *mut c_char;
pub(crate) type PcapStatsFn = unsafe extern "system" fn(*mut PcapT, *mut PcapStat) -> c_int;
pub(crate) type PcapCompileFn =
    unsafe extern "system" fn(*mut PcapT, *mut BpfProgram, *const c_char, c_int, u32) -> c_int;
pub(crate) type PcapSetFilterFn = unsafe extern "system" fn(*mut PcapT, *mut BpfProgram) -> c_int;
pub(crate) type PcapFreeCodeFn = unsafe extern "system" fn(*mut BpfProgram);
pub(crate) type PcapDatalinkFn = unsafe extern "system" fn(*mut PcapT) -> c_int;
pub(crate) type PcapLibVersionFn = unsafe extern "system" fn() -> *const c_char;

/// 已从 wpcap.dll 解析出的函数表。
#[derive(Clone, Copy)]
pub(crate) struct PcapApi {
    pub(crate) findalldevs: PcapFindAllDevsFn,
    pub(crate) freealldevs: PcapFreeAllDevsFn,
    pub(crate) open_live: PcapOpenLiveFn,
    pub(crate) close: PcapCloseFn,
    pub(crate) next_ex: PcapNextExFn,
    pub(crate) geterr: PcapGetErrFn,
    pub(crate) stats: PcapStatsFn,
    pub(crate) compile: PcapCompileFn,
    pub(crate) setfilter: PcapSetFilterFn,
    pub(crate) freecode: PcapFreeCodeFn,
    pub(crate) datalink: PcapDatalinkFn,
    /// `pcap_lib_version` 不是必需导出，缺失时回退到注册表版本。
    pub(crate) lib_version: Option<PcapLibVersionFn>,
}

impl PcapApi {
    /// 从已加载的模块解析全部所需函数；任一必需符号缺失即返回错误。
    pub(crate) fn resolve(module: HMODULE) -> Result<Self, String> {
        Ok(Self {
            findalldevs: resolve_required(module, b"pcap_findalldevs\0", "pcap_findalldevs")?,
            freealldevs: resolve_required(module, b"pcap_freealldevs\0", "pcap_freealldevs")?,
            open_live: resolve_required(module, b"pcap_open_live\0", "pcap_open_live")?,
            close: resolve_required(module, b"pcap_close\0", "pcap_close")?,
            next_ex: resolve_required(module, b"pcap_next_ex\0", "pcap_next_ex")?,
            geterr: resolve_required(module, b"pcap_geterr\0", "pcap_geterr")?,
            stats: resolve_required(module, b"pcap_stats\0", "pcap_stats")?,
            compile: resolve_required(module, b"pcap_compile\0", "pcap_compile")?,
            setfilter: resolve_required(module, b"pcap_setfilter\0", "pcap_setfilter")?,
            freecode: resolve_required(module, b"pcap_freecode\0", "pcap_freecode")?,
            datalink: resolve_required(module, b"pcap_datalink\0", "pcap_datalink")?,
            lib_version: resolve_optional(module, b"pcap_lib_version\0"),
        })
    }
}

fn resolve_required<T: Copy>(module: HMODULE, symbol: &[u8], name: &str) -> Result<T, String> {
    match resolve_optional::<T>(module, symbol) {
        Some(func) => Ok(func),
        None => Err(format!("wpcap.dll 缺少导出函数 {name}")),
    }
}

fn resolve_optional<T: Copy>(module: HMODULE, symbol: &[u8]) -> Option<T> {
    // SAFETY: symbol 是以 NUL 结尾的字节串；module 由 LoadLibraryW 成功返回且仍然存活。
    let proc_addr = unsafe { GetProcAddress(module, symbol.as_ptr()) }?;
    // SAFETY: FARPROC 与目标函数指针在 Windows 上均为同一地址宽度的函数指针。
    Some(unsafe { std::mem::transmute_copy::<_, T>(&proc_addr) })
}

/// 将 C 字符串安全转换为 Rust 字符串（空指针返回空串，非法 UTF-8 采用 lossy 替换）。
pub(crate) fn cstr_to_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: 调用方保证 ptr 指向以 NUL 结尾的有效 C 字符串。
    let bytes = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_bytes();
    String::from_utf8_lossy(bytes).into_owned()
}

/// 将定长错误缓冲区（NUL 结尾）转换为字符串。
pub(crate) fn errbuf_to_string(buf: &[c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_windows_npcap() {
        assert_eq!(std::mem::size_of::<PcapPkthdr>(), 16);
        assert_eq!(std::mem::size_of::<BpfProgram>(), 16);
        assert_eq!(std::mem::size_of::<PcapStat>(), 24);
        assert_eq!(
            std::mem::align_of::<PcapIf>(),
            std::mem::align_of::<*mut c_void>()
        );
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<PcapIf>(), 40);
        #[cfg(target_pointer_width = "32")]
        assert_eq!(std::mem::size_of::<PcapIf>(), 20);
    }

    #[test]
    fn errbuf_conversion_stops_at_nul() {
        let mut buf = [0 as c_char; PCAP_ERRBUF_SIZE];
        for (i, b) in b"boom".iter().enumerate() {
            buf[i] = *b as c_char;
        }
        assert_eq!(errbuf_to_string(&buf), "boom");
        assert_eq!(errbuf_to_string(&[0 as c_char; 4]), "");
        assert_eq!(cstr_to_string(std::ptr::null()), "");
    }
}
