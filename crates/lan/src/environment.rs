//! 局域网检测的网卡筛选、网关/DHCP 环境快照与主动扫描适配器枚举。
//!
//! 只读：不修改路由、不写 ARP 表、不调整任何系统设置。

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_IF_OPER_STATUS_UP;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKET_ADDRESS};

use crate::util::{format_mac, is_usable_ipv4};

/// 已知的虚拟网卡关键词（排除名单，VPN 因此默认保留）。
const EXCLUDED_KEYWORDS: &[&str] = &[
    "hyper-v",
    "vethernet",
    "vmware",
    "virtualbox",
    "wsl",
    "docker",
    "loopback",
    "bluetooth",
    "npcap loopback",
];

/// 判断网卡名/描述是否命中虚拟网卡排除关键词（大小写不敏感）。
///
/// VPN 网卡（TAP/TUN/WireGuard/OpenVPN 等）不在排除名单中，默认保留。
pub fn is_virtual_adapter(name: &str, description: &str) -> bool {
    if name.is_empty() && description.is_empty() {
        return false;
    }
    let mut combined = String::with_capacity(name.len() + 1 + description.len());
    combined.push_str(name);
    combined.push(' ');
    combined.push_str(description);
    let combined = combined.to_ascii_lowercase();
    EXCLUDED_KEYWORDS
        .iter()
        .any(|keyword| combined.contains(keyword))
}

/// 由前缀长度生成 IPv4 子网掩码。
pub fn prefix_to_mask(prefix_length: u8) -> Ipv4Addr {
    if prefix_length == 0 {
        Ipv4Addr::UNSPECIFIED
    } else if prefix_length >= 32 {
        Ipv4Addr::BROADCAST
    } else {
        Ipv4Addr::from(u32::MAX << (32 - u32::from(prefix_length)))
    }
}

/// 一块网卡的 IPv4 单播地址与子网前缀。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterUnicast {
    pub address: Ipv4Addr,
    pub prefix_length: u8,
}

/// 从系统网卡枚举得到的原始信息（纯数据，便于单测注入）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdapterSnapshot {
    pub name: String,
    pub description: String,
    pub mac: String,
    pub unicast: Vec<AdapterUnicast>,
    pub gateways: Vec<Ipv4Addr>,
    pub dhcp_server: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub lease_seconds: u32,
}

/// 网关提示（IP、从 ARP 缓存解析到的 MAC 与网卡描述）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GatewayInfo {
    pub ip: String,
    pub mac: String,
    pub adapter: String,
}

/// 系统配置的 DHCP 服务器信息。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DhcpServerInfo {
    pub server_ip: String,
    pub mac: String,
    pub gateway: String,
    pub dns: String,
    pub lease_seconds: u32,
}

/// 主动扫描用的一块本机网卡（IPv4 地址 + 实际子网掩码）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanAdapter {
    pub name: String,
    pub address: Ipv4Addr,
    pub mask: Ipv4Addr,
}

fn display_adapter_name(adapter: &AdapterSnapshot) -> String {
    let description = adapter.description.trim();
    if !description.is_empty() {
        description.to_string()
    } else {
        adapter.name.trim().to_string()
    }
}

/// 纯映射：从网卡快照与 ARP 缓存生成网关与 DHCP 服务器列表。
///
/// 虚拟网卡与没有可用 IPv4 单播地址的网卡被跳过；MAC 从 ARP 缓存按 IP 匹配。
pub fn map_environment(
    adapters: &[AdapterSnapshot],
    arp_entries: &[(String, String)],
) -> (Vec<GatewayInfo>, Vec<DhcpServerInfo>) {
    let mut arp_lookup: HashMap<String, String> = HashMap::new();
    for (ip, mac) in arp_entries {
        let ip = ip.trim();
        let mac = mac.trim();
        if ip.is_empty() || mac.is_empty() {
            continue;
        }
        arp_lookup
            .entry(ip.to_ascii_lowercase())
            .or_insert_with(|| mac.to_string());
    }

    let mut gateways = Vec::new();
    let mut dhcp_servers = Vec::new();
    let mut seen_gateways: HashSet<(String, String)> = HashSet::new();
    let mut seen_dhcp: HashSet<(String, String)> = HashSet::new();

    for adapter in adapters {
        if is_virtual_adapter(&adapter.name, &adapter.description) {
            continue;
        }
        if !adapter
            .unicast
            .iter()
            .any(|item| is_usable_ipv4(item.address))
        {
            continue;
        }
        let adapter_name = display_adapter_name(adapter);
        let adapter_key = adapter_name.to_ascii_lowercase();
        let valid_gateways: Vec<Ipv4Addr> = adapter
            .gateways
            .iter()
            .copied()
            .filter(|ip| is_usable_ipv4(*ip))
            .collect();

        for gateway in &valid_gateways {
            let ip = gateway.to_string();
            if !seen_gateways.insert((adapter_key.clone(), ip.clone())) {
                continue;
            }
            let mac = arp_lookup.get(&ip).cloned().unwrap_or_default();
            gateways.push(GatewayInfo {
                ip,
                mac,
                adapter: adapter_name.clone(),
            });
        }

        if let Some(server) = adapter.dhcp_server.filter(|ip| is_usable_ipv4(*ip)) {
            let server_ip = server.to_string();
            if seen_dhcp.insert((adapter_key, server_ip.clone())) {
                let mac = arp_lookup.get(&server_ip).cloned().unwrap_or_default();
                let gateway = valid_gateways
                    .first()
                    .map(|ip| ip.to_string())
                    .unwrap_or_default();
                let dns = adapter
                    .dns_servers
                    .iter()
                    .copied()
                    .filter(|ip| !ip.is_unspecified() && !ip.is_multicast())
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                dhcp_servers.push(DhcpServerInfo {
                    server_ip,
                    mac,
                    gateway,
                    dns,
                    lease_seconds: adapter.lease_seconds,
                });
            }
        }
    }

    (gateways, dhcp_servers)
}

/// 纯映射：从网卡快照生成主动扫描适配器列表（跳过虚拟网卡与回环/未指定地址）。
pub fn scan_adapters_from(adapters: &[AdapterSnapshot]) -> Vec<ScanAdapter> {
    let mut result = Vec::new();
    for adapter in adapters {
        if is_virtual_adapter(&adapter.name, &adapter.description) {
            continue;
        }
        let name = display_adapter_name(adapter);
        for unicast in &adapter.unicast {
            let address = unicast.address;
            if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
                continue;
            }
            let mask = prefix_to_mask(unicast.prefix_length);
            if mask == Ipv4Addr::UNSPECIFIED && unicast.prefix_length == 0 {
                continue;
            }
            result.push(ScanAdapter {
                name: name.clone(),
                address,
                mask,
            });
        }
    }
    result
}

/// 读取系统当前的非虚拟 IPv4 网卡信息（GetAdaptersAddresses）。
///
/// 失败时返回空列表；不修改任何系统状态。
pub fn enumerate_adapters() -> Vec<AdapterSnapshot> {
    let mut result = Vec::new();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size: u32 = 0;
    unsafe {
        let ret = GetAdaptersAddresses(
            u32::from(AF_INET),
            flags,
            ptr::null(),
            ptr::null_mut(),
            &mut size,
        );
        if ret != ERROR_BUFFER_OVERFLOW
            && ret != ERROR_INSUFFICIENT_BUFFER
            && (ret != 0 || size == 0)
        {
            return result;
        }
        for _ in 0..4 {
            let words = (size as usize).div_ceil(8).max(1);
            let mut buf = vec![0u64; words];
            let mut cap = (buf.len() * 8) as u32;
            let ret = GetAdaptersAddresses(
                u32::from(AF_INET),
                flags,
                ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut cap,
            );
            if ret == ERROR_BUFFER_OVERFLOW || ret == ERROR_INSUFFICIENT_BUFFER {
                size = cap.max(size).saturating_add(64);
                continue;
            }
            if ret != 0 {
                return result;
            }
            let mut cursor = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            let mut guard = 0usize;
            while !cursor.is_null() && guard < 256 {
                let info = &*cursor;
                if let Some(snapshot) = snapshot_from_adapter(info) {
                    result.push(snapshot);
                }
                cursor = info.Next;
                guard += 1;
            }
            break;
        }
    }
    result
}

unsafe fn snapshot_from_adapter(info: &IP_ADAPTER_ADDRESSES_LH) -> Option<AdapterSnapshot> {
    if info.OperStatus != NET_IF_OPER_STATUS_UP {
        return None;
    }
    let friendly = wide_string(info.FriendlyName);
    let raw_name = ansi_string(info.AdapterName as *const u8);
    let name = if friendly.trim().is_empty() {
        raw_name
    } else {
        friendly
    };
    let description = wide_string(info.Description);
    let mac = if info.PhysicalAddressLength == 6 {
        let mut bytes = [0u8; 6];
        bytes.copy_from_slice(&info.PhysicalAddress[..6]);
        format_mac(&bytes)
    } else {
        String::new()
    };

    let mut unicast = Vec::new();
    let mut lease_seconds = 0u32;
    let mut u = info.FirstUnicastAddress;
    let mut u_guard = 0usize;
    while !u.is_null() && u_guard < 64 {
        let item = &*u;
        if let Some(address) = socket_address_ipv4(&item.Address) {
            if !address.is_unspecified() && !address.is_loopback() && !address.is_multicast() {
                unicast.push(AdapterUnicast {
                    address,
                    prefix_length: item.OnLinkPrefixLength,
                });
                if lease_seconds == 0 && item.LeaseLifetime != 0 && item.LeaseLifetime != u32::MAX {
                    lease_seconds = item.LeaseLifetime;
                }
            }
        }
        u = item.Next;
        u_guard += 1;
    }

    let mut gateways = Vec::new();
    let mut g = info.FirstGatewayAddress;
    let mut g_guard = 0usize;
    while !g.is_null() && g_guard < 32 {
        let item = &*g;
        if let Some(address) = socket_address_ipv4(&item.Address) {
            if is_usable_ipv4(address) && !gateways.contains(&address) {
                gateways.push(address);
            }
        }
        g = item.Next;
        g_guard += 1;
    }

    let dhcp_server = socket_address_ipv4(&info.Dhcpv4Server).filter(|ip| is_usable_ipv4(*ip));

    let mut dns_servers = Vec::new();
    let mut d = info.FirstDnsServerAddress;
    let mut d_guard = 0usize;
    while !d.is_null() && d_guard < 32 {
        let item = &*d;
        if let Some(address) = socket_address_ipv4(&item.Address) {
            if !address.is_unspecified()
                && !address.is_multicast()
                && !dns_servers.contains(&address)
            {
                dns_servers.push(address);
            }
        }
        d = item.Next;
        d_guard += 1;
    }

    if unicast.is_empty() && gateways.is_empty() && dhcp_server.is_none() {
        return None;
    }

    Some(AdapterSnapshot {
        name,
        description,
        mac,
        unicast,
        gateways,
        dhcp_server,
        dns_servers,
        lease_seconds,
    })
}

unsafe fn socket_address_ipv4(address: &SOCKET_ADDRESS) -> Option<Ipv4Addr> {
    if address.lpSockaddr.is_null() || address.iSockaddrLength < 8 {
        return None;
    }
    let bytes = std::slice::from_raw_parts(address.lpSockaddr as *const u8, 8);
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    if family != AF_INET {
        return None;
    }
    Some(Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]))
}

unsafe fn wide_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 1024 && *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

unsafe fn ansi_string(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 512 && *ptr.add(len) != 0 {
        len += 1;
    }
    let bytes = std::slice::from_raw_parts(ptr, len);
    String::from_utf8_lossy(bytes).into_owned()
}

/// 读取系统当前环境快照（网关 + DHCP 服务器信息）。
pub fn snapshot_environment() -> (Vec<GatewayInfo>, Vec<DhcpServerInfo>) {
    let adapters = enumerate_adapters();
    let arp = crate::neighbor::arp_cache_entries();
    map_environment(&adapters, &arp)
}

/// 读取用于主动扫描的非虚拟 IPv4 网卡（跳过 VPN 以外的虚拟网卡）。
pub fn scan_adapters() -> Vec<ScanAdapter> {
    scan_adapters_from(&enumerate_adapters())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip4(value: &str) -> Ipv4Addr {
        value.parse().unwrap()
    }

    fn adapter(name: &str, description: &str, address: &str, prefix: u8) -> AdapterSnapshot {
        AdapterSnapshot {
            name: name.to_string(),
            description: description.to_string(),
            mac: "02:00:00:00:00:01".to_string(),
            unicast: vec![AdapterUnicast {
                address: ip4(address),
                prefix_length: prefix,
            }],
            ..AdapterSnapshot::default()
        }
    }

    #[test]
    fn virtual_adapter_keywords_are_excluded_case_insensitively() {
        assert!(is_virtual_adapter(
            "vEthernet (WSL)",
            "Hyper-V Virtual Ethernet Adapter"
        ));
        assert!(is_virtual_adapter(
            "VMware Network Adapter VMnet8",
            "VMware Virtual Ethernet Adapter"
        ));
        assert!(is_virtual_adapter(
            "VirtualBox Host-Only Network",
            "VirtualBox Host-Only Ethernet Adapter"
        ));
        assert!(is_virtual_adapter(
            "Npcap Loopback Adapter",
            "Npcap Loopback Adapter"
        ));
        assert!(is_virtual_adapter(
            "Bluetooth Network Connection",
            "Bluetooth Device (Personal Area Network)"
        ));
        assert!(is_virtual_adapter(
            "DockerNAT",
            "Docker Virtual Ethernet Adapter"
        ));
        assert!(is_virtual_adapter("WSL", "WSL"));
        assert!(is_virtual_adapter("some", "HYPER-V NAT"));
        assert!(!is_virtual_adapter(
            "Ethernet",
            "Intel(R) Ethernet Connection I219-V"
        ));
        assert!(!is_virtual_adapter("WireGuard Tunnel", "WireGuard Tunnel"));
        assert!(!is_virtual_adapter("OpenVPN Wintun", "OpenVPN Wintun"));
        assert!(!is_virtual_adapter(
            "TAP-Windows Adapter V9",
            "TAP-Windows Adapter V9"
        ));
        assert!(!is_virtual_adapter("", ""));
    }

    #[test]
    fn prefix_to_mask_maps_prefix_lengths() {
        assert_eq!(prefix_to_mask(0), ip4("0.0.0.0"));
        assert_eq!(prefix_to_mask(8), ip4("255.0.0.0"));
        assert_eq!(prefix_to_mask(16), ip4("255.255.0.0"));
        assert_eq!(prefix_to_mask(24), ip4("255.255.255.0"));
        assert_eq!(prefix_to_mask(30), ip4("255.255.255.252"));
        assert_eq!(prefix_to_mask(32), ip4("255.255.255.255"));
        assert_eq!(prefix_to_mask(33), ip4("255.255.255.255"));
    }

    #[test]
    fn map_environment_builds_gateways_and_dhcp_excluding_virtual() {
        let mut physical = adapter("Ethernet", "Intel Ethernet", "192.168.1.20", 24);
        physical.gateways = vec![ip4("192.168.1.1"), ip4("0.0.0.0")];
        physical.dhcp_server = Some(ip4("192.168.1.254"));
        physical.dns_servers = vec![ip4("192.168.1.1"), ip4("8.8.8.8"), ip4("0.0.0.0")];
        physical.lease_seconds = 86400;

        let mut wifi = adapter("Wi-Fi", "Wireless", "10.0.0.5", 24);
        wifi.gateways = vec![ip4("10.0.0.1")];
        // duplicate gateway on same adapter name should only be emitted once
        let mut duplicate = physical.clone();
        duplicate.gateways = vec![ip4("192.168.1.1")];

        let virtual_nic = {
            let mut nic = adapter(
                "vEthernet (Default Switch)",
                "Hyper-V Virtual Ethernet Adapter",
                "172.20.0.1",
                20,
            );
            nic.gateways = vec![ip4("172.20.0.1")];
            nic.dhcp_server = Some(ip4("172.20.0.254"));
            nic
        };

        let arp = vec![
            ("192.168.1.1".to_string(), "AA:BB:CC:00:00:01".to_string()),
            ("192.168.1.254".to_string(), "AA:BB:CC:00:00:FE".to_string()),
        ];

        let (gateways, dhcp) = map_environment(&[physical, duplicate, wifi, virtual_nic], &arp);
        assert_eq!(gateways.len(), 2, "{gateways:?}");
        assert_eq!(gateways[0].ip, "192.168.1.1");
        assert_eq!(gateways[0].mac, "AA:BB:CC:00:00:01");
        assert_eq!(gateways[0].adapter, "Intel Ethernet");
        assert_eq!(gateways[1].ip, "10.0.0.1");
        assert_eq!(gateways[1].mac, "");
        assert_eq!(gateways[1].adapter, "Wireless");

        assert_eq!(dhcp.len(), 1);
        assert_eq!(dhcp[0].server_ip, "192.168.1.254");
        assert_eq!(dhcp[0].mac, "AA:BB:CC:00:00:FE");
        assert_eq!(dhcp[0].gateway, "192.168.1.1");
        assert_eq!(dhcp[0].dns, "192.168.1.1, 8.8.8.8");
        assert_eq!(dhcp[0].lease_seconds, 86400);
    }

    #[test]
    fn scan_adapters_from_skips_virtual_and_loopback_entries() {
        let mut physical = adapter("Ethernet 2", "", "192.168.1.20", 24);
        physical.unicast.push(AdapterUnicast {
            address: ip4("127.0.0.1"),
            prefix_length: 8,
        });
        physical.unicast.push(AdapterUnicast {
            address: ip4("0.0.0.0"),
            prefix_length: 0,
        });

        let mut virtual_nic = adapter(
            "VMware Network Adapter VMnet8",
            "VMware",
            "192.168.56.1",
            24,
        );
        virtual_nic.gateways = vec![ip4("192.168.56.2")];

        let adapters = scan_adapters_from(&[physical, virtual_nic]);
        assert_eq!(adapters.len(), 1, "{adapters:?}");
        assert_eq!(adapters[0].name, "Ethernet 2");
        assert_eq!(adapters[0].address, ip4("192.168.1.20"));
        assert_eq!(adapters[0].mask, ip4("255.255.255.0"));
    }

    #[test]
    fn enumerate_adapter_apis_do_not_panic() {
        let _ = enumerate_adapters();
        let _ = snapshot_environment();
    }
}
