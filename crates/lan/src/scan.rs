//! 6.0.4 局域网主动扫描：枚举网段主机、ICMP 触发 ARP、读取系统 ARP 表并解析主机名。
//!
//! 只做用户主动触发的一次性探测：不抓包、不落库，结果由服务层决定是否持久化。

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
};

use crate::environment::ScanAdapter;
use crate::util::clean_hostname;
use crate::vendor::vendor_for_mac;

/// 每块网卡最多枚举的主机数（避免 /16 或误配掩码导致一次扫描数万台主机）。
pub const MAX_SCAN_HOSTS_PER_ADAPTER: usize = 1024;
/// ICMP 回显超时（毫秒）。
pub const SCAN_PING_TIMEOUT_MS: u32 = 250;
/// ping 阶段最大并发。
pub const SCAN_PING_CONCURRENCY: usize = 32;
/// 主机名解析阶段最大并发。
pub const SCAN_NAME_CONCURRENCY: usize = 8;

/// 扫描发现的一台局域网设备。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanDevice {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    pub vendor: String,
    pub adapter: String,
}

/// 按实际掩码枚举主机地址：跳过网络地址、广播地址与本机地址，单次最多 1024 台。
pub fn enumerate_hosts(address: Ipv4Addr, mask: Ipv4Addr) -> Vec<Ipv4Addr> {
    let ip = u32::from_be_bytes(address.octets());
    let mask_value = u32::from_be_bytes(mask.octets());
    let network = ip & mask_value;
    let broadcast = network | !mask_value;
    let host_count = if broadcast > network {
        broadcast - network - 1
    } else {
        0u32
    };
    let limit = (host_count as usize).min(MAX_SCAN_HOSTS_PER_ADAPTER);
    if limit == 0 {
        return Vec::new();
    }
    let start = network + 1;
    let mut hosts = Vec::with_capacity(limit);
    for offset in 0..limit as u32 {
        let value = start.saturating_add(offset);
        if value == ip || value >= broadcast {
            continue;
        }
        hosts.push(Ipv4Addr::from(value.to_be_bytes()));
    }
    hosts
}

/// 扫描局域网：在 `adapters` 的网段内 ping 触发 ARP，读取系统 ARP 合并设备并解析名字。
///
/// `stop` 置位后尽快返回（此时返回空列表，表示扫描被取消）。
pub fn scan_lan(adapters: &[ScanAdapter], timeout: Duration, stop: &AtomicBool) -> Vec<ScanDevice> {
    if stop.load(Ordering::SeqCst) {
        return Vec::new();
    }
    let mut targets: Vec<(Ipv4Addr, String)> = Vec::new();
    let mut seen: HashSet<Ipv4Addr> = HashSet::new();
    for adapter in adapters {
        if stop.load(Ordering::SeqCst) {
            return Vec::new();
        }
        for ip in enumerate_hosts(adapter.address, adapter.mask) {
            if seen.insert(ip) {
                targets.push((ip, adapter.name.clone()));
            }
        }
    }
    if targets.is_empty() {
        return Vec::new();
    }

    let ping_ips: Vec<Ipv4Addr> = targets.iter().map(|(ip, _)| *ip).collect();
    ping_targets(&ping_ips, stop);
    if stop.load(Ordering::SeqCst) {
        return Vec::new();
    }

    let arp_map: HashMap<String, String> = crate::neighbor::arp_cache_entries()
        .into_iter()
        .filter_map(|(ip, mac)| {
            let ip = ip.trim().to_ascii_lowercase();
            let mac = mac.trim().to_ascii_uppercase();
            if ip.is_empty() || mac.is_empty() {
                None
            } else {
                Some((ip, mac))
            }
        })
        .collect();

    let mut hosts: Vec<(String, Ipv4Addr, String)> = Vec::new();
    for (ip, adapter_name) in &targets {
        if let Some(mac) = arp_map.get(&ip.to_string()) {
            hosts.push((mac.clone(), *ip, adapter_name.clone()));
        }
    }
    if hosts.is_empty() {
        return Vec::new();
    }

    let names: Vec<std::sync::Mutex<String>> = hosts
        .iter()
        .map(|_| std::sync::Mutex::new(String::new()))
        .collect();
    let next = AtomicUsize::new(0);
    let worker_count = SCAN_NAME_CONCURRENCY.min(hosts.len());
    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let idx = next.fetch_add(1, Ordering::Relaxed);
                if idx >= hosts.len() {
                    break;
                }
                let resolved = resolve_hostname(hosts[idx].1, timeout, stop);
                if let Ok(mut slot) = names[idx].lock() {
                    *slot = resolved;
                }
            });
        }
    });
    if stop.load(Ordering::SeqCst) {
        return Vec::new();
    }

    let mut devices: Vec<ScanDevice> = hosts
        .into_iter()
        .enumerate()
        .map(|(idx, (mac, ip, adapter))| {
            let hostname = names[idx]
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_default();
            let vendor = vendor_for_mac(&mac);
            ScanDevice {
                mac,
                ip: ip.to_string(),
                hostname,
                vendor,
                adapter,
            }
        })
        .collect();
    devices.sort_by_key(|device| {
        device
            .ip
            .parse::<Ipv4Addr>()
            .map(|ip| u32::from_be_bytes(ip.octets()))
            .unwrap_or(u32::MAX)
    });
    devices
}

fn ping_targets(targets: &[Ipv4Addr], stop: &AtomicBool) {
    if targets.is_empty() {
        return;
    }
    let next = AtomicUsize::new(0);
    let worker_count = SCAN_PING_CONCURRENCY.min(targets.len());
    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                let handle = unsafe { IcmpCreateFile() };
                let ok = !handle.is_null() && handle != INVALID_HANDLE_VALUE;
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    if idx >= targets.len() {
                        break;
                    }
                    if ok {
                        let _ = icmp_ping(handle, targets[idx], SCAN_PING_TIMEOUT_MS);
                    }
                }
                if ok {
                    unsafe { IcmpCloseHandle(handle) };
                }
            });
        }
    });
}

fn icmp_ping(handle: HANDLE, ip: Ipv4Addr, timeout_ms: u32) -> bool {
    // 目的地址按 in_addr 内存布局（网络字节序）传入。
    let destination = u32::from_ne_bytes(ip.octets());
    let request = [0u8; 4];
    let mut reply = [0u64; 8];
    let reply_len = std::mem::size_of_val(&reply) as u32;
    let replies = unsafe {
        IcmpSendEcho(
            handle,
            destination,
            request.as_ptr() as *const c_void,
            request.len() as u16,
            ptr::null(),
            reply.as_mut_ptr() as *mut c_void,
            reply_len,
            timeout_ms,
        )
    };
    replies > 0
}

fn resolve_hostname(ip: Ipv4Addr, timeout: Duration, stop: &AtomicBool) -> String {
    if stop.load(Ordering::Relaxed) {
        return String::new();
    }
    if let Some(name) = query_netbios_name(ip, timeout, stop) {
        let cleaned = clean_hostname(&name);
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    String::new()
}

fn query_netbios_name(ip: Ipv4Addr, timeout: Duration, stop: &AtomicBool) -> Option<String> {
    let socket = UdpSocket::bind(("0.0.0.0", 0)).ok()?;
    let query = build_netbios_query();
    let target = SocketAddr::new(IpAddr::V4(ip), 137);
    socket.send_to(&query, target).ok()?;
    let deadline = Instant::now() + timeout;
    let mut buffer = [0u8; 512];
    loop {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        socket
            .set_read_timeout(Some(remaining.min(Duration::from_millis(100))))
            .ok()?;
        match socket.recv_from(&mut buffer) {
            Ok((len, source)) => {
                if source.ip() != IpAddr::V4(ip) {
                    continue;
                }
                return parse_netbios_name(&buffer[..len]);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => return None,
        }
    }
}

fn build_netbios_query() -> Vec<u8> {
    let mut packet = vec![
        0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, b'C', b'K',
    ];
    packet.extend(std::iter::repeat_n(b'A', 30));
    packet.extend_from_slice(&[0x00, 0x00, 0x21, 0x00, 0x01]);
    packet
}

/// 解析 NetBIOS 节点状态应答，返回第一个唯一主机名（类型 0x00 且非组名）。
pub fn parse_netbios_name(data: &[u8]) -> Option<String> {
    // 跳过 12 字节头 + 34 字节编码名 + 4 字节类型/类 + 4 字节 TTL + 2 字节长度。
    let mut index = 12 + 34 + 4 + 4 + 2;
    if index >= data.len() {
        return None;
    }
    let count = data[index] as usize;
    index += 1;
    for _ in 0..count {
        if index + 18 > data.len() {
            break;
        }
        let raw_name = &data[index..index + 15];
        let name = String::from_utf8_lossy(raw_name)
            .trim_end_matches([' ', '\0'])
            .trim()
            .to_string();
        let record_type = data[index + 15];
        let flags = u16::from_be_bytes([data[index + 16], data[index + 17]]);
        let is_group = (flags & 0x8000) != 0;
        if record_type == 0x00 && !is_group && !name.is_empty() && name != "*" {
            return Some(name);
        }
        index += 18;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip4(value: &str) -> Ipv4Addr {
        value.parse().unwrap()
    }

    #[test]
    fn enumerate_hosts_skips_network_broadcast_and_self() {
        let hosts = enumerate_hosts(ip4("192.168.1.50"), ip4("255.255.255.0"));
        assert_eq!(hosts.len(), 253); // 254 usable minus self
        assert!(!hosts.contains(&ip4("192.168.1.0")));
        assert!(!hosts.contains(&ip4("192.168.1.50")));
        assert!(!hosts.contains(&ip4("192.168.1.255")));
        assert!(hosts.contains(&ip4("192.168.1.1")));
        assert!(hosts.contains(&ip4("192.168.1.254")));

        let small = enumerate_hosts(ip4("10.0.0.1"), ip4("255.255.255.252"));
        assert_eq!(small, vec![ip4("10.0.0.2")]);

        assert!(enumerate_hosts(ip4("10.0.0.1"), ip4("255.255.255.254")).is_empty());
        assert!(enumerate_hosts(ip4("10.0.0.1"), ip4("255.255.255.255")).is_empty());
    }

    #[test]
    fn enumerate_hosts_caps_large_subnets() {
        let hosts = enumerate_hosts(ip4("10.0.0.10"), ip4("255.255.0.0"));
        assert_eq!(hosts.len(), MAX_SCAN_HOSTS_PER_ADAPTER - 1);
        assert_eq!(hosts[0], ip4("10.0.0.1"));
        assert!(!hosts.contains(&ip4("10.0.0.10")));
        assert!(hosts.iter().all(|ip| *ip <= ip4("10.0.4.0")));
        assert_eq!(hosts.last().copied(), Some(ip4("10.0.4.0")));
    }

    #[test]
    fn netbios_response_parsing() {
        let mut data = vec![0x12, 0x34, 0x85, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        data.extend(std::iter::repeat_n(0u8, 34));
        data.extend_from_slice(&[0, 0, 0, 0]); // type/class
        data.extend_from_slice(&[0, 0, 0, 0]); // ttl
        data.extend_from_slice(&[0, 6]); // length
        data.push(2); // count
                      // group record skipped
        let mut group = [b' '; 18];
        group[..4].copy_from_slice(b"GRP ");
        group[15] = 0x00;
        group[16] = 0x80;
        group[17] = 0x00;
        data.extend_from_slice(&group);
        let mut host = [b' '; 18];
        host[..9].copy_from_slice(b"FILESERV ");
        host[15] = 0x00;
        host[16] = 0x00;
        host[17] = 0x00;
        data.extend_from_slice(&host);
        assert_eq!(parse_netbios_name(&data).as_deref(), Some("FILESERV"));
        assert!(parse_netbios_name(&data[..10]).is_none());
    }

    #[test]
    fn scan_with_empty_adapters_and_stop_flag_avoids_network() {
        let stop = AtomicBool::new(false);
        let result = scan_lan(&[], Duration::from_millis(10), &stop);
        assert!(result.is_empty());

        let stop2 = AtomicBool::new(true);
        let adapter = ScanAdapter {
            name: "Ethernet".to_string(),
            address: ip4("192.168.1.1"),
            mask: ip4("255.255.255.0"),
        };
        let result = scan_lan(&[adapter], Duration::from_millis(10), &stop2);
        assert!(result.is_empty());
    }
}
