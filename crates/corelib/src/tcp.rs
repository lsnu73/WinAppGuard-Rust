use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, SetTcpEntry, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_LH, MIB_TCPROW_LH_0,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

const MIB_TCP_STATE_CLOSED: u32 = 1;
const MIB_TCP_STATE_LISTEN: u32 = 2;
const MIB_TCP_STATE_SYN_SENT: u32 = 3;
const MIB_TCP_STATE_SYN_RCVD: u32 = 4;
const MIB_TCP_STATE_ESTAB: u32 = 5;
const MIB_TCP_STATE_FIN_WAIT1: u32 = 6;
const MIB_TCP_STATE_FIN_WAIT2: u32 = 7;
const MIB_TCP_STATE_CLOSE_WAIT: u32 = 8;
const MIB_TCP_STATE_CLOSING: u32 = 9;
const MIB_TCP_STATE_LAST_ACK: u32 = 10;
const MIB_TCP_STATE_TIME_WAIT: u32 = 11;
const MIB_TCP_STATE_DELETE_TCB: u32 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Unknown(u32),
}

impl TcpState {
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            MIB_TCP_STATE_CLOSED => TcpState::Closed,
            MIB_TCP_STATE_LISTEN => TcpState::Listen,
            MIB_TCP_STATE_SYN_SENT => TcpState::SynSent,
            MIB_TCP_STATE_SYN_RCVD => TcpState::SynReceived,
            MIB_TCP_STATE_ESTAB => TcpState::Established,
            MIB_TCP_STATE_FIN_WAIT1 => TcpState::FinWait1,
            MIB_TCP_STATE_FIN_WAIT2 => TcpState::FinWait2,
            MIB_TCP_STATE_CLOSE_WAIT => TcpState::CloseWait,
            MIB_TCP_STATE_CLOSING => TcpState::Closing,
            MIB_TCP_STATE_LAST_ACK => TcpState::LastAck,
            MIB_TCP_STATE_TIME_WAIT => TcpState::TimeWait,
            MIB_TCP_STATE_DELETE_TCB => TcpState::DeleteTcb,
            other => TcpState::Unknown(other),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TcpState::Closed => "CLOSED",
            TcpState::Listen => "LISTEN",
            TcpState::SynSent => "SYN_SENT",
            TcpState::SynReceived => "SYN_RCVD",
            TcpState::Established => "ESTABLISHED",
            TcpState::FinWait1 => "FIN_WAIT1",
            TcpState::FinWait2 => "FIN_WAIT2",
            TcpState::CloseWait => "CLOSE_WAIT",
            TcpState::Closing => "CLOSING",
            TcpState::LastAck => "LAST_ACK",
            TcpState::TimeWait => "TIME_WAIT",
            TcpState::DeleteTcb => "DELETE_TCB",
            TcpState::Unknown(_) => "UNKNOWN",
        }
    }
}

impl std::fmt::Display for TcpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub path: String,
    pub process_name: String,
}

impl ProcessIdentity {
    fn new(pid: u32, path: String) -> Self {
        let process_name = Path::new(&path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self {
            pid,
            path,
            process_name,
        }
    }

    pub fn unknown(pid: u32) -> Self {
        Self {
            pid,
            path: String::new(),
            process_name: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TcpConnection {
    pub ipv6: bool,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: TcpState,
    pub pid: u32,
    pub process: ProcessIdentity,
}

/// 跨多次扫描复用进程路径，减少对 OpenProcess/QueryFullProcessImageNameW 的重复调用。
#[derive(Debug, Default)]
pub struct ProcessPathCache {
    entries: HashMap<u32, ProcessIdentity>,
}

impl ProcessPathCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    fn resolve(&mut self, pid: u32) -> ProcessIdentity {
        if let Some(existing) = self.entries.get(&pid) {
            return existing.clone();
        }
        let identity = query_process_path(pid)
            .map(|path| ProcessIdentity::new(pid, path))
            .unwrap_or_else(|| ProcessIdentity::unknown(pid));
        // 解析失败（无权限/已退出）不写入缓存，下次扫描时重试。
        if identity.path.is_empty() {
            return identity;
        }
        self.entries.insert(pid, identity.clone());
        identity
    }
}

pub fn query_process_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        buf.truncate(len as usize);
        Some(OsString::from_wide(&buf).to_string_lossy().into_owned())
    }
}

enum RawTable {
    V4(Vec<MIB_TCPROW_OWNER_PID>),
    V6(Vec<MIB_TCP6ROW_OWNER_PID>),
}

fn query_table(af: u32, class: i32) -> io::Result<RawTable> {
    let mut size: u32 = 0;
    // 首次调用探测所需缓冲区大小
    unsafe {
        let ret = GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, af, class, 0);
        if ret != ERROR_INSUFFICIENT_BUFFER && ret != 0 {
            return Err(io::Error::from_raw_os_error(ret as i32));
        }
        if size == 0 {
            size = 64 * 1024;
        }
    }

    for _ in 0..3 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut actual = size;
        let ret = unsafe {
            GetExtendedTcpTable(buf.as_mut_ptr() as *mut _, &mut actual, 0, af, class, 0)
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            size = actual.saturating_add(4096);
            continue;
        }
        if ret != 0 {
            return Err(io::Error::from_raw_os_error(ret as i32));
        }

        unsafe {
            return if af == AF_INET as u32 {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let rows_ptr = table.table.as_ptr();
                let rows = std::slice::from_raw_parts(rows_ptr, count).to_vec();
                Ok(RawTable::V4(rows))
            } else {
                let base = buf.as_ptr() as *const u8;
                let count = *(base as *const u32) as usize;
                let rows_ptr = base.add(size_of::<u32>()) as *const MIB_TCP6ROW_OWNER_PID;
                let rows = if count == 0 {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(rows_ptr, count).to_vec()
                };
                Ok(RawTable::V6(rows))
            };
        }
    }
    Err(io::Error::other("GetExtendedTcpTable 缓冲区大小持续变化"))
}

fn port_from_raw(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn sockaddr_v4(addr: u32, port: u32) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(addr.to_ne_bytes()),
        port_from_raw(port),
    ))
}

fn sockaddr_v6(addr: [u8; 16], port: u32) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::from(addr),
        port_from_raw(port),
        0,
        0,
    ))
}

/// 扫描系统当前全部 IPv4/IPv6 TCP 连接（含监听），并附带进程路径。
pub fn scan_tcp_connections() -> io::Result<Vec<TcpConnection>> {
    let mut cache = ProcessPathCache::new();
    scan_tcp_connections_with_cache(&mut cache)
}

pub fn scan_tcp_connections_with_cache(
    cache: &mut ProcessPathCache,
) -> io::Result<Vec<TcpConnection>> {
    let mut out = Vec::new();

    if let Ok(RawTable::V4(rows)) = query_table(AF_INET as u32, TCP_TABLE_OWNER_PID_ALL) {
        for row in rows {
            let pid = row.dwOwningPid;
            out.push(TcpConnection {
                ipv6: false,
                local: sockaddr_v4(row.dwLocalAddr, row.dwLocalPort),
                remote: sockaddr_v4(row.dwRemoteAddr, row.dwRemotePort),
                state: TcpState::from_raw(row.dwState),
                pid,
                process: cache.resolve(pid),
            });
        }
    }

    if let Ok(RawTable::V6(rows)) = query_table(AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL) {
        for row in rows {
            let pid = row.dwOwningPid;
            out.push(TcpConnection {
                ipv6: true,
                local: sockaddr_v6(row.ucLocalAddr, row.dwLocalPort),
                remote: sockaddr_v6(row.ucRemoteAddr, row.dwRemotePort),
                state: TcpState::from_raw(row.dwState),
                pid,
                process: cache.resolve(pid),
            });
        }
    }

    out.sort_by(|a, b| {
        a.process
            .process_name
            .to_lowercase()
            .cmp(&b.process.process_name.to_lowercase())
            .then(a.pid.cmp(&b.pid))
            .then(a.local.cmp(&b.local))
            .then(a.remote.cmp(&b.remote))
    });

    Ok(out)
}

/// 供 UI 展示：判断地址是否为回环/未指定（0.0.0.0 等监听占位）。
pub fn is_unspecified_or_loopback(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

fn tcp_path_key(path: &str) -> String {
    let trimmed = path.trim();
    trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

/// 强制断开指定程序路径当前的 IPv4 TCP 连接（DELETE_TCB）。
/// Windows 公共 API 仅支持 IPv4，IPv6 连接保持原状。
pub fn close_tcp_connections_for_paths(paths: &[String]) -> usize {
    if paths.is_empty() {
        return 0;
    }
    let targets: std::collections::HashSet<String> = paths
        .iter()
        .map(|path| tcp_path_key(path))
        .filter(|path| !path.is_empty())
        .collect();
    if targets.is_empty() {
        return 0;
    }
    let mut cache = ProcessPathCache::new();
    let mut closed = 0usize;
    if let Ok(RawTable::V4(rows)) = query_table(AF_INET as u32, TCP_TABLE_OWNER_PID_ALL) {
        for row in rows {
            if row.dwState == MIB_TCP_STATE_LISTEN || row.dwState == MIB_TCP_STATE_CLOSED {
                continue;
            }
            let process = cache.resolve(row.dwOwningPid);
            if process.path.is_empty() || !targets.contains(&tcp_path_key(&process.path)) {
                continue;
            }
            let entry = MIB_TCPROW_LH {
                Anonymous: MIB_TCPROW_LH_0 {
                    dwState: MIB_TCP_STATE_DELETE_TCB,
                },
                dwLocalAddr: row.dwLocalAddr,
                dwLocalPort: row.dwLocalPort,
                dwRemoteAddr: row.dwRemoteAddr,
                dwRemotePort: row.dwRemotePort,
            };
            // SAFETY: entry 结构布局与 MIB_TCPROW 一致。
            let rc = unsafe { SetTcpEntry(&entry) };
            if rc == 0 {
                closed += 1;
            }
        }
    }
    closed
}

/// 强制断开满足条件的当前 IPv4 TCP 连接（DELETE_TCB）。
/// Windows 公共 API 仅支持 IPv4，IPv6 连接保持原状。
pub fn close_tcp_connections_matching<F>(mut predicate: F) -> usize
where
    F: FnMut(&TcpConnection) -> bool,
{
    let mut cache = ProcessPathCache::new();
    let mut closed = 0usize;
    if let Ok(RawTable::V4(rows)) = query_table(AF_INET as u32, TCP_TABLE_OWNER_PID_ALL) {
        for row in rows {
            if row.dwState == MIB_TCP_STATE_LISTEN || row.dwState == MIB_TCP_STATE_CLOSED {
                continue;
            }
            let conn = TcpConnection {
                ipv6: false,
                local: sockaddr_v4(row.dwLocalAddr, row.dwLocalPort),
                remote: sockaddr_v4(row.dwRemoteAddr, row.dwRemotePort),
                state: TcpState::from_raw(row.dwState),
                pid: row.dwOwningPid,
                process: cache.resolve(row.dwOwningPid),
            };
            if !predicate(&conn) {
                continue;
            }
            let entry = MIB_TCPROW_LH {
                Anonymous: MIB_TCPROW_LH_0 {
                    dwState: MIB_TCP_STATE_DELETE_TCB,
                },
                dwLocalAddr: row.dwLocalAddr,
                dwLocalPort: row.dwLocalPort,
                dwRemoteAddr: row.dwRemoteAddr,
                dwRemotePort: row.dwRemotePort,
            };
            // SAFETY: entry 结构布局与 MIB_TCPROW 一致。
            let rc = unsafe { SetTcpEntry(&entry) };
            if rc == 0 {
                closed += 1;
            }
        }
    }
    closed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_mapping_and_display() {
        assert_eq!(TcpState::from_raw(5), TcpState::Established);
        assert_eq!(TcpState::from_raw(2).as_str(), "LISTEN");
        assert_eq!(TcpState::from_raw(11), TcpState::TimeWait);
        assert_eq!(TcpState::from_raw(99), TcpState::Unknown(99));
        assert_eq!(TcpState::from_raw(99).to_string(), "UNKNOWN");
    }

    #[test]
    fn port_and_address_decoding() {
        // dwLocalPort 低 16 位按网络字节序存放：端口 80 的内存字节为 00 50，
        // 在小端 u32 中即 0x00005000。
        assert_eq!(port_from_raw(u32::from_le_bytes([0, 80, 0, 0])), 80);
        let v4 = sockaddr_v4(
            u32::from_ne_bytes([127, 0, 0, 1]),
            u32::from_le_bytes([0x1f, 0x90, 0, 0]),
        );
        assert_eq!(v4, "127.0.0.1:8080".parse::<SocketAddr>().unwrap());
        let v6 = sockaddr_v6(
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            u32::from_le_bytes([0, 0, 0, 0]),
        );
        assert!(v6.is_ipv6());
        assert_eq!(port_from_raw(u32::from_le_bytes([0, 0, 0, 0])), 0);
    }

    #[test]
    fn scan_returns_connections_without_error() {
        let mut cache = ProcessPathCache::new();
        let connections = scan_tcp_connections_with_cache(&mut cache).expect("scan tcp table");
        for conn in &connections {
            assert_eq!(conn.process.pid, conn.pid);
            assert_eq!(conn.ipv6, conn.local.is_ipv6());
            assert_eq!(conn.ipv6, conn.remote.is_ipv6());
            if !conn.process.path.is_empty() {
                assert!(!conn.process.process_name.is_empty());
            }
        }
        let again = scan_tcp_connections_with_cache(&mut cache).expect("rescan tcp table");
        for conn in &again {
            assert_eq!(conn.process.pid, conn.pid);
        }
        let empty = ProcessPathCache::new();
        assert!(empty.is_empty());
    }

    #[test]
    fn loopback_and_unspecified_addresses_are_detected() {
        assert!(is_unspecified_or_loopback(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_unspecified_or_loopback(IpAddr::V4(
            Ipv4Addr::UNSPECIFIED
        )));
        assert!(!is_unspecified_or_loopback(IpAddr::V4(Ipv4Addr::new(
            8, 8, 8, 8
        ))));
        assert!(is_unspecified_or_loopback(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_unspecified_or_loopback(IpAddr::V6(
            Ipv6Addr::UNSPECIFIED
        )));
        assert!(!is_unspecified_or_loopback(
            "2001:4860:4860::8888".parse().unwrap()
        ));
    }

    #[test]
    fn close_connections_for_unknown_path_is_noop() {
        assert_eq!(close_tcp_connections_for_paths(&[]), 0);
        assert_eq!(
            close_tcp_connections_for_paths(&["C:\\definitely-missing\\none.exe".to_string()]),
            0
        );
    }

    #[test]
    fn cache_clear_resets_and_failed_resolution_is_not_cached() {
        let mut cache = ProcessPathCache::new();
        let failed = cache.resolve(0);
        assert_eq!(failed.pid, 0);
        assert!(failed.path.is_empty());
        assert!(cache.is_empty(), "解析失败不应写入缓存");

        let resolved = cache.resolve(std::process::id());
        assert_eq!(resolved.pid, std::process::id());
        if !resolved.path.is_empty() {
            assert_eq!(cache.len(), 1);
            assert!(!resolved.process_name.is_empty());
        }
        cache.clear();
        assert!(cache.is_empty());
    }
}
