//! 本机 IPv4/IPv6 地址枚举（`GetAdaptersAddresses`），失败返回空列表。

use std::collections::HashSet;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null;
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};

const MAX_ATTEMPTS: usize = 4;
const INITIAL_BUFFER_SIZE: u32 = 16 * 1024;
const MAX_CHAIN_NODES: usize = 4096;

/// 枚举本机全部单播 IPv4/IPv6 地址（去重、保持系统返回顺序，跳过未指定地址）。
/// 任何系统调用失败都返回空 `Vec`，不 panic。
pub fn local_ip_addresses() -> Vec<IpAddr> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = INITIAL_BUFFER_SIZE;
    for _ in 0..MAX_ATTEMPTS {
        // 用 u64 分配以匹配 IP_ADAPTER_ADDRESSES_LH 的对齐要求。
        let words = (size as usize).div_ceil(size_of::<u64>()).max(1);
        let mut buffer: Vec<u64> = vec![0; words];
        let mut buffer_bytes = (words * size_of::<u64>()) as u32;
        // SAFETY: buffer 按 8 字节对齐且容量不小于 buffer_bytes；
        // 传给系统的字节数由 buffer_bytes 给出，系统仅在成功时写入该缓冲区。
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
            return unsafe { collect_addresses(buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH) };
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
unsafe fn collect_addresses(adapter: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<IpAddr> {
    let mut addresses = Vec::new();
    let mut seen = HashSet::new();
    let mut adapter_ptr = adapter;
    let mut adapter_guard = 0usize;
    while !adapter_ptr.is_null() && adapter_guard < MAX_CHAIN_NODES {
        adapter_guard += 1;
        let mut unicast_ptr = (*adapter_ptr).FirstUnicastAddress;
        let mut unicast_guard = 0usize;
        while !unicast_ptr.is_null() && unicast_guard < MAX_CHAIN_NODES {
            unicast_guard += 1;
            if let Some(ip) = parse_socket_address(&(*unicast_ptr).Address) {
                if !ip.is_unspecified() && seen.insert(ip) {
                    addresses.push(ip);
                }
            }
            unicast_ptr = (*unicast_ptr).Next;
        }
        adapter_ptr = (*adapter_ptr).Next;
    }
    addresses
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
    fn enumerates_local_addresses_without_panicking() {
        let addresses = local_ip_addresses();
        for ip in &addresses {
            assert!(
                !ip.is_unspecified(),
                "unspecified address should be skipped"
            );
        }
        let unique: HashSet<IpAddr> = addresses.iter().copied().collect();
        assert_eq!(
            unique.len(),
            addresses.len(),
            "addresses should be deduplicated"
        );
    }

    #[test]
    fn parses_sockaddr_in_and_in6() {
        let mut v4: SOCKADDR_IN = unsafe { std::mem::zeroed() };
        v4.sin_family = AF_INET;
        v4.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 10]);
        let sa4 = SOCKET_ADDRESS {
            lpSockaddr: (&mut v4 as *mut SOCKADDR_IN).cast::<SOCKADDR>(),
            iSockaddrLength: size_of::<SOCKADDR_IN>() as i32,
        };
        assert_eq!(
            parse_socket_address(&sa4),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
        );

        let mut v6: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
        v6.sin6_family = AF_INET6;
        let expected = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        v6.sin6_addr.u.Byte = expected.octets();
        let sa6 = SOCKET_ADDRESS {
            lpSockaddr: (&mut v6 as *mut SOCKADDR_IN6).cast::<SOCKADDR>(),
            iSockaddrLength: size_of::<SOCKADDR_IN6>() as i32,
        };
        assert_eq!(parse_socket_address(&sa6), Some(IpAddr::V6(expected)));

        let empty = SOCKET_ADDRESS {
            lpSockaddr: std::ptr::null_mut(),
            iSockaddrLength: 0,
        };
        assert_eq!(parse_socket_address(&empty), None);

        let mut short = v4;
        let sa_short = SOCKET_ADDRESS {
            lpSockaddr: (&mut short as *mut SOCKADDR_IN).cast::<SOCKADDR>(),
            iSockaddrLength: 4,
        };
        assert_eq!(parse_socket_address(&sa_short), None);
    }
}
