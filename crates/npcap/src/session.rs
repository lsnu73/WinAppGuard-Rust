//! 抓包会话：封装 `pcap_open_live` / `pcap_next_ex` / `pcap_stats` / `pcap_close`。

use std::ffi::{c_char, CString};
use std::ptr;
use std::sync::Arc;

use crate::ffi::{
    cstr_to_string, errbuf_to_string, BpfProgram, PcapApi, PcapPkthdr, PcapStat, PcapT,
    PCAP_ERRBUF_SIZE,
};
use crate::library::{NpcapDevice, NpcapLibrary};

/// 单次抓包允许拷贝的最大字节数。
const MAX_CAPTURE_LEN: usize = 65_535;

/// `pcap_stats` 统计结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PcapStats {
    pub received: u64,
    pub dropped: u64,
    pub if_dropped: u64,
}

/// 从 `pcap_next_ex` 获得的单个数据包元信息（负载写入调用方缓冲区）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapturedPacket {
    /// 抓包时间戳（Unix 毫秒）。
    pub timestamp_ms: i64,
    /// 线路上原始包长度（`pcap_pkthdr.len`）。
    pub wire_len: u32,
    /// 实际捕获并写入缓冲区的字节数（不超过 snaplen 与 65535）。
    pub cap_len: u32,
}

/// 一个独占的实时抓包会话。
///
/// 每个实例对应一个抓包线程（拥有独立的 `pcap_t` 句柄，未实现 `Sync`，
/// 不要跨线程并发调用）。`Drop` 时调用 `pcap_close`。
pub struct NpcapSession {
    library: Arc<NpcapLibrary>,
    handle: *mut PcapT,
    datalink: i32,
    snaplen: i32,
}

// SAFETY: NpcapSession 独占一个 pcap_t 句柄且未实现 Sync；在任意时刻只有一个线程
// 通过 &mut self / &self 访问该句柄，因此允许整体移动到其他线程（如抓包线程）。
unsafe impl Send for NpcapSession {}

impl NpcapSession {
    /// 在指定设备上打开实时抓包会话。
    ///
    /// - `snaplen`：捕获长度上限，`<= 0` 时取 65535，并统一限制在 65535 以内；
    /// - `timeout_ms`：`pcap_next_ex` 的读超时（毫秒，负数按 0 处理）；
    /// - `bpf_filter`：可选 BPF 表达式，非空时先 `pcap_compile` 再 `pcap_setfilter`。
    pub fn open(
        library: Arc<NpcapLibrary>,
        device: &NpcapDevice,
        snaplen: i32,
        timeout_ms: i32,
        bpf_filter: Option<&str>,
    ) -> Result<Self, String> {
        if device.name.trim().is_empty() {
            return Err("抓包设备名为空".to_string());
        }
        let c_name = CString::new(device.name.as_bytes())
            .map_err(|_| format!("抓包设备名包含非法 NUL 字符: {}", device.name))?;
        let snaplen = normalize_snaplen(snaplen);
        let timeout_ms = timeout_ms.max(0);

        let api = library.api();
        let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
        // SAFETY: c_name 以 NUL 结尾；errbuf 为 PCAP_ERRBUF_SIZE 大小的有效缓冲区。
        let handle = unsafe {
            (api.open_live)(
                c_name.as_ptr(),
                snaplen,
                1, // promiscuous
                timeout_ms,
                errbuf.as_mut_ptr(),
            )
        };
        if handle.is_null() {
            let msg = errbuf_to_string(&errbuf);
            return Err(if msg.is_empty() {
                format!("打开抓包设备失败: {}", device.name)
            } else {
                format!("打开抓包设备失败: {msg}")
            });
        }

        if let Some(filter) = bpf_filter {
            let filter = filter.trim();
            if !filter.is_empty() {
                if let Err(err) = apply_filter(api, handle, filter) {
                    // SAFETY: handle 由 pcap_open_live 返回且尚未关闭。
                    unsafe {
                        (api.close)(handle);
                    }
                    return Err(err);
                }
            }
        }

        // SAFETY: handle 有效。
        let datalink = unsafe { (api.datalink)(handle) };
        if datalink < 0 {
            let msg = pcap_error(api, handle);
            // SAFETY: handle 有效且此处为错误清理路径。
            unsafe {
                (api.close)(handle);
            }
            return Err(format!("获取链路层类型失败: {msg}"));
        }

        Ok(Self {
            library,
            handle,
            datalink,
            snaplen,
        })
    }

    /// 读取下一个数据包。
    ///
    /// - `Ok(Some(pkt))`：收到数据包，`out` 被清空后写入 `pkt.cap_len` 字节；
    /// - `Ok(None)`：读超时或当前无包；
    /// - `Err(msg)`：抓包错误。
    pub fn next_packet(&mut self, out: &mut Vec<u8>) -> Result<Option<CapturedPacket>, String> {
        out.clear();
        let api = self.library.api();
        let mut header: *mut PcapPkthdr = ptr::null_mut();
        let mut data: *const u8 = ptr::null();
        // SAFETY: handle 有效；header/data 为有效输出指针，由 pcap_next_ex 填充。
        let rc = unsafe { (api.next_ex)(self.handle, &mut header, &mut data) };
        match rc {
            1 => {
                if header.is_null() {
                    return Err("pcap_next_ex 返回了空的包头指针".to_string());
                }
                // SAFETY: rc == 1 时 header 指向有效 pcap_pkthdr。
                let hdr = unsafe { *header };
                let max_len = (self.snaplen.max(0) as usize).min(MAX_CAPTURE_LEN);
                let cap_len = (hdr.caplen as usize).min(max_len);
                if cap_len > 0 {
                    if data.is_null() {
                        return Err("pcap_next_ex 返回了空的数据指针".to_string());
                    }
                    // SAFETY: 按 libpcap 约定，data 至少有效 cap_len（<= caplen <= max_len）字节。
                    let bytes = unsafe { std::slice::from_raw_parts(data, cap_len) };
                    out.extend_from_slice(bytes);
                }
                let timestamp_ms = i64::from(hdr.ts_sec) * 1000 + i64::from(hdr.ts_usec) / 1000;
                Ok(Some(CapturedPacket {
                    timestamp_ms,
                    wire_len: hdr.len,
                    cap_len: cap_len as u32,
                }))
            }
            0 => Ok(None),
            // -2：savefile 读完或 pcap_breakloop；实时抓包视为无包。
            -2 => Ok(None),
            -1 => Err(format!("读取数据包失败: {}", pcap_error(api, self.handle))),
            other => Err(format!("pcap_next_ex 返回未预期的状态码: {other}")),
        }
    }

    /// 查询接口统计；失败返回 `None`。
    pub fn stats(&self) -> Option<PcapStats> {
        let api = self.library.api();
        let mut raw = PcapStat::default();
        // SAFETY: handle 有效；raw 为 PcapStat（含 Win32 扩展字段）的有效指针。
        let rc = unsafe { (api.stats)(self.handle, &mut raw) };
        if rc != 0 {
            return None;
        }
        Some(PcapStats {
            received: u64::from(raw.ps_recv),
            dropped: u64::from(raw.ps_drop),
            if_dropped: u64::from(raw.ps_ifdrop),
        })
    }

    /// 链路层类型（如 1 = DLT_EN10MB）。
    pub fn datalink(&self) -> i32 {
        self.datalink
    }
}

impl Drop for NpcapSession {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            let api = self.library.api();
            // SAFETY: handle 由 pcap_open_live 返回且在 Drop 中仅关闭一次；
            // library 字段在 Drop 之后才析构，保证 dll 仍处于已加载状态。
            unsafe {
                (api.close)(self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}

fn normalize_snaplen(snaplen: i32) -> i32 {
    if snaplen <= 0 {
        MAX_CAPTURE_LEN as i32
    } else {
        snaplen.min(MAX_CAPTURE_LEN as i32)
    }
}

fn apply_filter(api: &PcapApi, handle: *mut PcapT, filter: &str) -> Result<(), String> {
    let c_filter =
        CString::new(filter.as_bytes()).map_err(|_| "BPF 过滤器包含非法 NUL 字符".to_string())?;
    let mut program = BpfProgram {
        bf_len: 0,
        bf_insns: ptr::null_mut(),
    };
    // SAFETY: handle 有效；c_filter 以 NUL 结尾；program 为有效输出指针。
    let rc = unsafe { (api.compile)(handle, &mut program, c_filter.as_ptr(), 1, 0xffff_ffff) };
    if rc != 0 {
        return Err(format!("编译 BPF 过滤器失败: {}", pcap_error(api, handle)));
    }
    // SAFETY: pcap_compile 成功后 program 持有分配好的指令缓冲区。
    let set_rc = unsafe { (api.setfilter)(handle, &mut program) };
    // SAFETY: program 由 pcap_compile 成功填充，必须释放且只释放一次。
    unsafe {
        (api.freecode)(&mut program);
    }
    if set_rc != 0 {
        return Err(format!("设置 BPF 过滤器失败: {}", pcap_error(api, handle)));
    }
    Ok(())
}

fn pcap_error(api: &PcapApi, handle: *mut PcapT) -> String {
    // SAFETY: handle 有效且尚未关闭。
    let ptr = unsafe { (api.geterr)(handle) };
    let msg = cstr_to_string(ptr);
    if msg.trim().is_empty() {
        "未知 pcap 错误".to_string()
    } else {
        msg.trim().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::library::PCAP_IF_UP;

    #[test]
    fn normalize_snaplen_caps_and_defaults() {
        assert_eq!(normalize_snaplen(0), 65_535);
        assert_eq!(normalize_snaplen(-1), 65_535);
        assert_eq!(normalize_snaplen(128), 128);
        assert_eq!(normalize_snaplen(65_535), 65_535);
        assert_eq!(normalize_snaplen(1_000_000), 65_535);
        let _ = MAX_CAPTURE_LEN;
    }

    #[test]
    fn open_rejects_empty_device_name() {
        // 设备名为空时无需真实库即可提前失败；若本机无 Npcap 也返回 Err。
        let library = match NpcapLibrary::load() {
            Ok(lib) => Arc::new(lib),
            Err(_) => return,
        };
        let device = NpcapDevice {
            name: String::new(),
            description: String::new(),
            flags: PCAP_IF_UP,
        };
        assert!(NpcapSession::open(library, &device, 65535, 10, None).is_err());
    }

    #[test]
    fn open_rejects_missing_device() {
        let library = match NpcapLibrary::load() {
            Ok(lib) => Arc::new(lib),
            Err(_) => return,
        };
        let device = NpcapDevice {
            name: r"\Device\NPF_{00000000-0000-0000-0000-000000000000}".to_string(),
            description: String::new(),
            flags: PCAP_IF_UP,
        };
        match NpcapSession::open(library, &device, 65535, 10, None) {
            Ok(_) => {} // 极少数环境可能恰好存在同名设备
            Err(err) => assert!(!err.is_empty()),
        }
    }
}
