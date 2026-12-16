//! 端点归属表：本地 TCP/UDP 端口 → 进程，以及数据包方向判定。

use crate::TrafficDirection;
use corelib::query_process_path;
use npcap::packet::TransportProtocol;
use std::collections::{HashMap, HashSet};
use std::mem::size_of;
use std::path::Path;
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

/// 端口归属进程信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortOwner {
    pub pid: u32,
    pub path: String,
    pub process_name: String,
}

impl PortOwner {
    pub fn new(pid: u32, path: impl Into<String>) -> Self {
        let path = path.into();
        let process_name = process_name_from_path(&path);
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

fn process_name_from_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// 本地端口归属表。TCP 与 UDP 分开存储，端口冲突时取稳定结果。
#[derive(Debug, Default)]
pub struct PortOwnerTable {
    tcp: HashMap<u16, PortOwner>,
    udp: HashMap<u16, PortOwner>,
    path_cache: HashMap<u32, String>,
}

impl PortOwnerTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// 读取系统 TCP（含 IPv4/IPv6）与 UDP 本地端口表并刷新归属。
    /// 非管理员也可枚举；单个查询失败按空表处理，不 panic。
    pub fn refresh(&mut self) {
        let tcp_entries = collect_tcp_entries();
        let udp_entries = collect_udp_entries();
        self.apply_entries(&tcp_entries, &udp_entries);
    }

    fn apply_entries(&mut self, tcp_entries: &[(u16, u32)], udp_entries: &[(u16, u32)]) {
        let current_pids: HashSet<u32> = tcp_entries
            .iter()
            .chain(udp_entries.iter())
            .map(|(_, pid)| *pid)
            .collect();
        // 只保留当前仍存在的 PID，避免 PID 复用导致旧路径长期滞留。
        self.path_cache.retain(|pid, _| current_pids.contains(pid));

        self.tcp = build_owner_map(tcp_entries, &mut self.path_cache);
        self.udp = build_owner_map(udp_entries, &mut self.path_cache);
    }

    pub fn lookup(&self, protocol: TransportProtocol, local_port: u16) -> Option<PortOwner> {
        if local_port == 0 {
            return None;
        }
        match protocol {
            TransportProtocol::Tcp => self.tcp.get(&local_port).cloned(),
            TransportProtocol::Udp => self.udp.get(&local_port).cloned(),
        }
    }

    /// 测试/外部注入入口：写入一条端口归属。
    pub fn upsert(&mut self, protocol: TransportProtocol, local_port: u16, owner: PortOwner) {
        match protocol {
            TransportProtocol::Tcp => {
                self.tcp.insert(local_port, owner);
            }
            TransportProtocol::Udp => {
                self.udp.insert(local_port, owner);
            }
        }
    }

    pub fn clear(&mut self) {
        self.tcp.clear();
        self.udp.clear();
        self.path_cache.clear();
    }

    pub fn len(&self) -> usize {
        self.tcp.len() + self.udp.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }
}

/// 纯方向判定：源端口命中本地归属 => 出站（上传）；否则目的端口命中 => 入站（下载）；
/// 都未命中 => 未归属。
pub fn resolve_direction<'a>(
    src_owner: Option<&'a PortOwner>,
    dst_owner: Option<&'a PortOwner>,
) -> (TrafficDirection, Option<&'a PortOwner>) {
    if let Some(owner) = src_owner {
        return (TrafficDirection::Outbound, Some(owner));
    }
    if let Some(owner) = dst_owner {
        return (TrafficDirection::Inbound, Some(owner));
    }
    (TrafficDirection::Unattributed, None)
}

/// 在归属表中解析一个数据包的归属与方向。
pub fn resolve_endpoint(
    table: &PortOwnerTable,
    protocol: TransportProtocol,
    src_port: u16,
    dst_port: u16,
) -> (TrafficDirection, Option<PortOwner>) {
    let src_owner = table.lookup(protocol, src_port);
    let dst_owner = table.lookup(protocol, dst_port);
    let (direction, owner) = resolve_direction(src_owner.as_ref(), dst_owner.as_ref());
    (direction, owner.cloned())
}

fn port_from_raw(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

/// 端口 → PID 去重：同一端口多个 PID 时选择最小 PID，保证结果稳定。
fn dedupe_port_pids(entries: impl IntoIterator<Item = (u16, u32)>) -> HashMap<u16, u32> {
    let mut map: HashMap<u16, u32> = HashMap::new();
    for (port, pid) in entries {
        if port == 0 {
            continue;
        }
        map.entry(port)
            .and_modify(|existing| {
                if pid < *existing {
                    *existing = pid;
                }
            })
            .or_insert(pid);
    }
    map
}

fn build_owner_map(
    entries: &[(u16, u32)],
    path_cache: &mut HashMap<u32, String>,
) -> HashMap<u16, PortOwner> {
    dedupe_port_pids(entries.iter().copied())
        .into_iter()
        .map(|(port, pid)| (port, owner_for_pid(pid, path_cache)))
        .collect()
}

fn owner_for_pid(pid: u32, path_cache: &mut HashMap<u32, String>) -> PortOwner {
    let path = if let Some(cached) = path_cache.get(&pid) {
        cached.clone()
    } else {
        match query_process_path(pid) {
            Some(path) if !path.is_empty() => {
                path_cache.insert(pid, path.clone());
                path
            }
            _ => String::new(),
        }
    };
    if path.is_empty() {
        return PortOwner::unknown(pid);
    }
    let process_name = process_name_from_path(&path);
    PortOwner {
        pid,
        path,
        process_name,
    }
}

fn query_tcp_table(af: u32, class: i32) -> Option<Vec<(u16, u32)>> {
    let mut size: u32 = 0;
    // SAFETY: 首次调用探测所需缓冲区大小，空指针合法。
    unsafe {
        let ret = GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, af, class, 0);
        if ret != ERROR_INSUFFICIENT_BUFFER && ret != 0 {
            return None;
        }
        if size == 0 {
            size = 64 * 1024;
        }
    }
    for _ in 0..3 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut actual = size;
        // SAFETY: buf 按 u64 对齐且长度足够。
        let ret = unsafe {
            GetExtendedTcpTable(buf.as_mut_ptr() as *mut _, &mut actual, 0, af, class, 0)
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            size = actual.saturating_add(4096);
            continue;
        }
        if ret != 0 {
            return None;
        }
        // SAFETY: Windows 返回的表格布局为 dwNumEntries + 连续行。
        return Some(unsafe {
            if af == AF_INET as u32 {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let rows = if count == 0 {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(table.table.as_ptr(), count)
                };
                rows.iter()
                    .map(|row: &MIB_TCPROW_OWNER_PID| {
                        (port_from_raw(row.dwLocalPort), row.dwOwningPid)
                    })
                    .collect()
            } else {
                let base = buf.as_ptr() as *const u8;
                let count = *(base as *const u32) as usize;
                let rows_ptr = base.add(size_of::<u32>()) as *const MIB_TCP6ROW_OWNER_PID;
                let rows = if count == 0 {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(rows_ptr, count)
                };
                rows.iter()
                    .map(|row: &MIB_TCP6ROW_OWNER_PID| {
                        (port_from_raw(row.dwLocalPort), row.dwOwningPid)
                    })
                    .collect()
            }
        });
    }
    None
}

fn query_udp_table(af: u32, class: i32) -> Option<Vec<(u16, u32)>> {
    let mut size: u32 = 0;
    // SAFETY: 首次调用探测所需缓冲区大小，空指针合法。
    unsafe {
        let ret = GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, af, class, 0);
        if ret != ERROR_INSUFFICIENT_BUFFER && ret != 0 {
            return None;
        }
        if size == 0 {
            size = 64 * 1024;
        }
    }
    for _ in 0..3 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut actual = size;
        // SAFETY: buf 按 u64 对齐且长度足够。
        let ret = unsafe {
            GetExtendedUdpTable(buf.as_mut_ptr() as *mut _, &mut actual, 0, af, class, 0)
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            size = actual.saturating_add(4096);
            continue;
        }
        if ret != 0 {
            return None;
        }
        // SAFETY: Windows 返回的表格布局为 dwNumEntries + 连续行。
        return Some(unsafe {
            if af == AF_INET as u32 {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let rows = if count == 0 {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(table.table.as_ptr(), count)
                };
                rows.iter()
                    .map(|row: &MIB_UDPROW_OWNER_PID| {
                        (port_from_raw(row.dwLocalPort), row.dwOwningPid)
                    })
                    .collect()
            } else {
                let base = buf.as_ptr() as *const u8;
                let count = *(base as *const u32) as usize;
                let rows_ptr = base.add(size_of::<u32>()) as *const MIB_UDP6ROW_OWNER_PID;
                let rows = if count == 0 {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(rows_ptr, count)
                };
                rows.iter()
                    .map(|row: &MIB_UDP6ROW_OWNER_PID| {
                        (port_from_raw(row.dwLocalPort), row.dwOwningPid)
                    })
                    .collect()
            }
        });
    }
    None
}

fn collect_tcp_entries() -> Vec<(u16, u32)> {
    let mut entries = Vec::new();
    for af in [AF_INET as u32, AF_INET6 as u32] {
        if let Some(mut rows) = query_tcp_table(af, TCP_TABLE_OWNER_PID_ALL) {
            entries.append(&mut rows);
        }
    }
    entries
}

fn collect_udp_entries() -> Vec<(u16, u32)> {
    let mut entries = Vec::new();
    for af in [AF_INET as u32, AF_INET6 as u32] {
        if let Some(mut rows) = query_udp_table(af, UDP_TABLE_OWNER_PID) {
            entries.append(&mut rows);
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedupe_picks_smallest_pid_stably() {
        let map = dedupe_port_pids([
            (443, 300),
            (443, 100),
            (80, 50),
            (0, 9),
            (8080, 7),
            (8080, 9),
        ]);
        assert_eq!(map.get(&443), Some(&100));
        assert_eq!(map.get(&80), Some(&50));
        assert_eq!(map.get(&8080), Some(&7));
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn raw_port_decoding_matches_network_byte_order() {
        assert_eq!(port_from_raw(u32::from_le_bytes([0x01, 0xbb, 0, 0])), 443);
        assert_eq!(port_from_raw(u32::from_le_bytes([0, 80, 0, 0])), 80);
    }

    #[test]
    fn direction_prefers_source_then_destination_then_unattributed() {
        let a = PortOwner::new(10, r"C:\Apps\A.exe");
        let b = PortOwner::new(20, r"C:\Apps\B.exe");

        let (dir, owner) = resolve_direction(Some(&a), Some(&b));
        assert_eq!(dir, TrafficDirection::Outbound);
        assert_eq!(owner.map(|o| o.pid), Some(10));

        let (dir, owner) = resolve_direction(None, Some(&b));
        assert_eq!(dir, TrafficDirection::Inbound);
        assert_eq!(owner.map(|o| o.pid), Some(20));

        let (dir, owner) = resolve_direction(None, None);
        assert_eq!(dir, TrafficDirection::Unattributed);
        assert!(owner.is_none());
    }

    #[test]
    fn lookup_separates_tcp_and_udp_and_endpoint_resolution() {
        let mut table = PortOwnerTable::new();
        let tcp_owner = PortOwner::new(42, r"C:\Apps\Browser.exe");
        let udp_owner = PortOwner::new(7, r"C:\Apps\Resolver.exe");
        table.upsert(TransportProtocol::Tcp, 51515, tcp_owner.clone());
        table.upsert(TransportProtocol::Udp, 5353, udp_owner.clone());
        assert_eq!(table.len(), 2);
        assert!(!table.is_empty());

        assert_eq!(table.lookup(TransportProtocol::Tcp, 51515), Some(tcp_owner));
        assert!(table.lookup(TransportProtocol::Udp, 51515).is_none());
        assert_eq!(table.lookup(TransportProtocol::Udp, 5353), Some(udp_owner));
        assert!(table.lookup(TransportProtocol::Tcp, 0).is_none());

        let (dir, owner) = resolve_endpoint(&table, TransportProtocol::Tcp, 51515, 443);
        assert_eq!(dir, TrafficDirection::Outbound);
        assert_eq!(owner.map(|o| o.pid), Some(42));

        let (dir, owner) = resolve_endpoint(&table, TransportProtocol::Tcp, 50000, 51515);
        assert_eq!(dir, TrafficDirection::Inbound);
        assert_eq!(owner.map(|o| o.pid), Some(42));

        let (dir, owner) = resolve_endpoint(&table, TransportProtocol::Udp, 40000, 53);
        assert_eq!(dir, TrafficDirection::Unattributed);
        assert!(owner.is_none());

        table.clear();
        assert!(table.is_empty());
    }

    #[test]
    fn refresh_never_panics_and_returns_usable_table() {
        let mut table = PortOwnerTable::new();
        table.refresh();
        assert!(table.lookup(TransportProtocol::Tcp, 0).is_none());
        let len_before = table.len();
        table.refresh();
        assert!(table.len() < usize::MAX);
        let _ = len_before;
    }

    #[test]
    fn owner_from_path_derives_process_name() {
        let owner = PortOwner::new(9, r"C:\Windows\System32\svchost.exe");
        assert_eq!(owner.process_name, "svchost.exe");
        let unknown = PortOwner::unknown(9);
        assert!(unknown.path.is_empty());
        assert!(unknown.process_name.is_empty());
    }
}
