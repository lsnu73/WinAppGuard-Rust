//! Windows 系统 DNS 服务器枚举（`GetAdaptersAddresses` 优先，失败/为空时退回 `GetNetworkParams`）。
//!
//! 只读取系统配置的 DNS 服务器地址，不读取其他网络配置，不落盘。

use std::collections::HashSet;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetNetworkParams, FIXED_INFO_W2KSP1, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    IP_ADAPTER_DNS_SERVER_ADDRESS_XP, IP_ADDR_STRING,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};

const MAX_ATTEMPTS: usize = 4;
const INITIAL_BUFFER_SIZE: u32 = 16 * 1024;
const MAX_CHAIN_NODES: usize = 4096;

/// 枚举系统配置的 DNS 服务器（IPv4/IPv6，解析为 `IpAddr` 规范化并去重）。
///
/// 与 C# `NetworkInterface.GetAllNetworkInterfaces().GetIPProperties().DnsAddresses` 等价：
/// 优先 `GetAdaptersAddresses` 的所有网卡 DNS 列表；若为空再尝试 `GetNetworkParams`。
/// 任何系统调用失败都返回空列表，调用方不做白名单（宁可多报也不漏报明显绕过）。
pub fn system_dns_servers() -> Vec<IpAddr> {
    let servers = collect_from_adapters();
    if !servers.is_empty() {
        return servers;
    }
    collect_from_network_params()
}

fn collect_from_adapters() -> Vec<IpAddr> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = INITIAL_BUFFER_SIZE;
    for _ in 0..MAX_ATTEMPTS {
        // 用 u64 分配以匹配 IP_ADAPTER_ADDRESSES_LH 的对齐要求。
        let words = (size as usize).div_ceil(size_of::<u64>()).max(1);
        let mut buffer: Vec<u64> = vec![0; words];
        let mut buffer_bytes = (words * size_of::<u64>()) as u32;
        // SAFETY: buffer 按 8 字节对齐且容量不小于 buffer_bytes；
        // 系统仅在成功时写入该缓冲区，链表节点均指向缓冲区内部。
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                null(),
                buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buffer_bytes,
            )
        };
        if rc == ERROR_SUCCESS {
            // SAFETY: 调用成功，缓冲区按 IP_ADAPTER_ADDRESSES_LH 链表布局填充。
            return unsafe {
                collect_from_adapter_chain(buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH)
            };
        }
        if rc != ERROR_BUFFER_OVERFLOW {
            return Vec::new();
        }
        let next_size = buffer_bytes.max(size.saturating_mul(2));
        if next_size <= size {
            return Vec::new();
        }
        size = next_size;
    }
    Vec::new()
}

/// SAFETY: `adapter` 必须指向由 `GetAdaptersAddresses` 填充且仍存活的有效链表。
unsafe fn collect_from_adapter_chain(adapter: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    let mut seen = HashSet::new();
    let mut adapter_ptr = adapter;
    let mut adapter_guard = 0usize;
    while !adapter_ptr.is_null() && adapter_guard < MAX_CHAIN_NODES {
        adapter_guard += 1;
        let mut dns_ptr: *const IP_ADAPTER_DNS_SERVER_ADDRESS_XP =
            (*adapter_ptr).FirstDnsServerAddress;
        let mut dns_guard = 0usize;
        while !dns_ptr.is_null() && dns_guard < MAX_CHAIN_NODES {
            dns_guard += 1;
            if let Some(ip) = parse_socket_address(&(*dns_ptr).Address) {
                if !ip.is_unspecified() && seen.insert(ip) {
                    servers.push(ip);
                }
            }
            dns_ptr = (*dns_ptr).Next;
        }
        adapter_ptr = (*adapter_ptr).Next;
    }
    servers
}

fn collect_from_network_params() -> Vec<IpAddr> {
    let mut size: u32 = INITIAL_BUFFER_SIZE;
    for _ in 0..MAX_ATTEMPTS {
        let words = (size as usize).div_ceil(size_of::<u64>()).max(1);
        let mut buffer: Vec<u64> = vec![0; words];
        let mut buffer_bytes = (words * size_of::<u64>()) as u32;
        let fixed = buffer.as_mut_ptr() as *mut FIXED_INFO_W2KSP1;
        // SAFETY: buffer 按 8 字节对齐且容量不小于 buffer_bytes；
        // GetNetworkParams 仅在成功时写入该缓冲区，DnsServerList 链表指向缓冲区内部。
        let rc = unsafe { GetNetworkParams(fixed, &mut buffer_bytes) };
        if rc == ERROR_SUCCESS {
            // SAFETY: 调用成功且 fixed 指向有效 FIXED_INFO_W2KSP1。
            return unsafe { collect_from_fixed_info(&*fixed) };
        }
        if rc != ERROR_BUFFER_OVERFLOW {
            return Vec::new();
        }
        let next_size = buffer_bytes.max(size.saturating_mul(2));
        if next_size <= size {
            return Vec::new();
        }
        size = next_size;
    }
    Vec::new()
}

/// SAFETY: `info` 必须指向由 `GetNetworkParams` 填充且仍存活的有效结构。
unsafe fn collect_from_fixed_info(info: &FIXED_INFO_W2KSP1) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    let mut seen = HashSet::new();
    let mut node: *const IP_ADDR_STRING = &info.DnsServerList;
    let mut guard = 0usize;
    while !node.is_null() && guard < MAX_CHAIN_NODES {
        guard += 1;
        if let Some(ip) = parse_ip_string(&(*node).IpAddress.String) {
            if !ip.is_unspecified() && seen.insert(ip) {
                servers.push(ip);
            }
        }
        node = (*node).Next;
    }
    servers
}

/// 解析 `IP_ADDRESS_STRING` 的 NUL 结尾 ASCII 地址文本。
fn parse_ip_string(raw: &[i8; 16]) -> Option<IpAddr> {
    let bytes: Vec<u8> = raw
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as u8)
        .collect();
    let text = String::from_utf8(bytes).ok()?;
    text.trim().parse::<IpAddr>().ok()
}

fn parse_socket_address(socket: &SOCKET_ADDRESS) -> Option<IpAddr> {
    if socket.lpSockaddr.is_null() || socket.iSockaddrLength <= 0 {
        return None;
    }
    let raw = socket.lpSockaddr;
    let len = socket.iSockaddrLength as usize;
    // SAFETY: lpSockaddr 指向系统填写的 sockaddr，长度由 iSockaddrLength 给出；
    // 读取前先校验族与长度满足对应结构体大小。
    unsafe {
        let family = (*raw).sa_family;
        if family == AF_INET && len >= size_of::<SOCKADDR_IN>() {
            let sin = &*(raw as *const SOCKADDR_IN);
            // S_addr 以网络字节序存放；to_ne_bytes 还原内存中的四个地址字节。
            let octets = sin.sin_addr.S_un.S_addr.to_ne_bytes();
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        } else if family == AF_INET6 && len >= size_of::<SOCKADDR_IN6>() {
            let sin6 = &*(raw as *const SOCKADDR_IN6);
            Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Networking::WinSock::SOCKADDR;

    #[test]
    fn enumerates_system_dns_without_panicking_and_deduplicates() {
        let servers = system_dns_servers();
        for ip in &servers {
            assert!(
                !ip.is_unspecified(),
                "unspecified DNS server should be skipped"
            );
        }
        let unique: HashSet<IpAddr> = servers.iter().copied().collect();
        assert_eq!(
            unique.len(),
            servers.len(),
            "servers should be deduplicated"
        );
    }

    #[test]
    fn parses_sockaddr_in_and_in6_canonically() {
        let mut v4: SOCKADDR_IN = unsafe { std::mem::zeroed() };
        v4.sin_family = AF_INET;
        v4.sin_addr.S_un.S_addr = u32::from_ne_bytes([8, 8, 8, 8]);
        let sa4 = SOCKET_ADDRESS {
            lpSockaddr: (&mut v4 as *mut SOCKADDR_IN).cast::<SOCKADDR>(),
            iSockaddrLength: size_of::<SOCKADDR_IN>() as i32,
        };
        assert_eq!(
            parse_socket_address(&sa4),
            Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
        );

        let mut v6: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
        v6.sin6_family = AF_INET6;
        let expected = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0053);
        v6.sin6_addr.u.Byte = expected.octets();
        let sa6 = SOCKET_ADDRESS {
            lpSockaddr: (&mut v6 as *mut SOCKADDR_IN6).cast::<SOCKADDR>(),
            iSockaddrLength: size_of::<SOCKADDR_IN6>() as i32,
        };
        assert_eq!(parse_socket_address(&sa6), Some(IpAddr::V6(expected)));
    }

    #[test]
    fn parses_ip_address_string() {
        let mut raw: [i8; 16] = [0; 16];
        for (i, b) in b"1.1.1.1".iter().enumerate() {
            raw[i] = *b as i8;
        }
        assert_eq!(
            parse_ip_string(&raw),
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        );

        let empty: [i8; 16] = [0; 16];
        assert_eq!(parse_ip_string(&empty), None);

        let mut bad: [i8; 16] = [0; 16];
        for (i, b) in b"not-an-ip".iter().enumerate() {
            bad[i] = *b as i8;
        }
        assert_eq!(parse_ip_string(&bad), None);
    }
}
