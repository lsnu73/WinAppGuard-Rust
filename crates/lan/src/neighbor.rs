use std::net::Ipv4Addr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersInfo, GetIpNetTable, IP_ADAPTER_INFO, IP_ADDR_STRING, MIB_IPNETROW_LH,
    MIB_IPNETTABLE,
};

use crate::util::{format_mac, is_unicast_mac, is_usable_ipv4};

/// Read the system IPv4 ARP/neighbor table as `(ip, mac)` pairs.
///
/// Returns an empty vector on any failure; never panics.
pub fn arp_cache_entries() -> Vec<(String, String)> {
    let mut result = Vec::new();
    let mut size: u32 = 0;
    unsafe {
        let ret = GetIpNetTable(std::ptr::null_mut(), &mut size, 0);
        if ret != 0 && ret != ERROR_INSUFFICIENT_BUFFER && ret != ERROR_BUFFER_OVERFLOW {
            return result;
        }
        if size < std::mem::size_of::<MIB_IPNETTABLE>() as u32 {
            size = std::mem::size_of::<MIB_IPNETTABLE>() as u32;
        }
        for _ in 0..4 {
            let words = (size as usize).div_ceil(8);
            let mut buf: Vec<u64> = vec![0u64; words];
            let mut cap = (words * 8) as u32;
            let ret = GetIpNetTable(buf.as_mut_ptr() as *mut MIB_IPNETTABLE, &mut cap, 0);
            if ret == ERROR_INSUFFICIENT_BUFFER || ret == ERROR_BUFFER_OVERFLOW {
                size = cap.max(size).saturating_add(64);
                continue;
            }
            if ret != 0 {
                return result;
            }
            let table = buf.as_ptr() as *const MIB_IPNETTABLE;
            let num_entries = (*table).dwNumEntries as usize;
            let rows_ptr = std::ptr::addr_of!((*table).table) as *const MIB_IPNETROW_LH;
            let buffer_len = buf.len() * std::mem::size_of::<u64>();
            let offset = (rows_ptr as usize).saturating_sub(table as usize);
            let row_size = std::mem::size_of::<MIB_IPNETROW_LH>();
            let max_entries = buffer_len
                .saturating_sub(offset)
                .checked_div(row_size)
                .unwrap_or(0);
            let count = num_entries.min(max_entries);
            for i in 0..count {
                let row = &*rows_ptr.add(i);
                if row.dwPhysAddrLen != 6 {
                    continue;
                }
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&row.bPhysAddr[..6]);
                if !is_unicast_mac(&mac) {
                    continue;
                }
                let ip = Ipv4Addr::from(row.dwAddr.to_ne_bytes());
                if !is_usable_ipv4(ip) {
                    continue;
                }
                result.push((ip.to_string(), format_mac(&mac)));
            }
            break;
        }
    }
    result
}

/// Collect canonical local IP and MAC strings for this machine.
pub(crate) fn local_address_strings() -> Vec<String> {
    let mut out = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let ret = GetAdaptersInfo(std::ptr::null_mut(), &mut size);
        if ret != ERROR_BUFFER_OVERFLOW && ret != 0 {
            return out;
        }
        if size == 0 {
            return out;
        }
        for _ in 0..3 {
            let words = (size as usize).div_ceil(8);
            let mut buf: Vec<u64> = vec![0u64; words];
            let mut cap = (words * 8) as u32;
            let ret = GetAdaptersInfo(buf.as_mut_ptr() as *mut IP_ADAPTER_INFO, &mut cap);
            if ret == ERROR_BUFFER_OVERFLOW {
                size = cap.max(size).saturating_add(64);
                continue;
            }
            if ret != 0 {
                return out;
            }
            let mut p = buf.as_ptr() as *const IP_ADAPTER_INFO;
            let mut guard = 0usize;
            while !p.is_null() && guard < 256 {
                let info = &*p;
                if info.AddressLength == 6 {
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&info.Address[..6]);
                    if is_unicast_mac(&mac) {
                        out.push(format_mac(&mac));
                    }
                }
                let mut ip_ptr: *const IP_ADDR_STRING = &info.IpAddressList;
                let mut ip_guard = 0usize;
                while !ip_ptr.is_null() && ip_guard < 64 {
                    let ip_str = cstr_i8(&(*ip_ptr).IpAddress.String);
                    if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                        if !ip.is_unspecified() {
                            out.push(ip.to_string());
                        }
                    }
                    ip_ptr = (*ip_ptr).Next;
                    ip_guard += 1;
                }
                p = info.Next;
                guard += 1;
            }
            break;
        }
    }
    out.sort();
    out.dedup();
    out
}

fn cstr_i8(buf: &[i8]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let bytes: Vec<u8> = buf[..len].iter().map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_cache_does_not_panic() {
        let entries = arp_cache_entries();
        for (ip, mac) in entries {
            assert!(ip.parse::<Ipv4Addr>().is_ok());
            assert_eq!(mac.len(), 17);
        }
    }

    #[test]
    fn local_addresses_do_not_panic() {
        let _ = local_address_strings();
    }
}
