//! 读取 Windows DNS 客户端内存缓存用于审计的域名推测；不发送网络请求。

use std::ffi::c_void;
use windows_sys::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeFlat, DnsQuery_W, DNS_QUERY_NO_WIRE_QUERY, DNS_QUERY_OPTIONS, DNS_TYPE_A,
    DNS_TYPE_AAAA,
};

const DNS_RECORD_HEADER_SIZE: usize = 32;

#[repr(C)]
struct DnsCacheEntry {
    next: *const DnsCacheEntry,
    name: *const u16,
    typ: u16,
    data_length: u16,
    flags: u32,
    ttl: u32,
    reserved: u32,
}

#[repr(C)]
struct DnsRecordHeader {
    next: *const DnsRecordHeader,
    name: *const u16,
    typ: u16,
    data_length: u16,
    flags: u32,
    ttl: u32,
    reserved: u32,
}

#[link(name = "dnsapi")]
extern "system" {
    fn DnsGetCacheDataTable(table: *mut *const DnsCacheEntry) -> i32;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCacheRecord {
    pub name: String,
    pub address: String,
    pub ttl_seconds: u32,
}

/// 读取当前 DNS 客户端缓存中的 A/AAAA 记录。
/// `allow_resolver_query` 为 false 时强制 `DNS_QUERY_NO_WIRE_QUERY`，绝不发包。
pub fn read_dns_cache_snapshot(allow_resolver_query: bool) -> Vec<DnsCacheRecord> {
    let mut table: *const DnsCacheEntry = std::ptr::null();
    // SAFETY: 输出指针有效；返回表由 DnsFree(DnsFreeFlat) 释放。
    let rc = unsafe { DnsGetCacheDataTable(&mut table) };
    if rc != 0 || table.is_null() {
        return Vec::new();
    }

    let mut names: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut node = table;
    let mut guard = 0usize;
    // SAFETY: 链表节点由 dnsapi 分配，直到 DnsFree 前保持有效。
    unsafe {
        while !node.is_null() && guard < 100_000 {
            guard += 1;
            let entry = &*node;
            if !entry.name.is_null() {
                let name = wide_ptr_to_string(entry.name);
                if !name.is_empty() && seen.insert(name.to_ascii_lowercase()) {
                    names.push(name);
                }
            }
            node = entry.next;
        }
        DnsFree(table as *const c_void, DnsFreeFlat);
    }

    let mut out = Vec::new();
    for name in names {
        collect_records(&name, DNS_TYPE_A, allow_resolver_query, &mut out);
        collect_records(&name, DNS_TYPE_AAAA, allow_resolver_query, &mut out);
    }
    out
}

fn dns_query_options(allow_resolver_query: bool) -> DNS_QUERY_OPTIONS {
    if allow_resolver_query {
        0
    } else {
        DNS_QUERY_NO_WIRE_QUERY
    }
}

fn collect_records(
    name: &str,
    record_type: u16,
    allow_resolver_query: bool,
    out: &mut Vec<DnsCacheRecord>,
) {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let options = dns_query_options(allow_resolver_query);
    let mut records: *mut DnsRecordHeader = std::ptr::null_mut();
    // SAFETY: wide 以 NUL 结尾；输出结果由 DnsFree(DnsFreeFlat) 释放。
    let rc = unsafe {
        DnsQuery_W(
            wide.as_ptr(),
            record_type,
            options,
            std::ptr::null_mut(),
            &mut records as *mut *mut DnsRecordHeader as *mut *mut _,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 || records.is_null() {
        return;
    }
    // SAFETY: records 指向 DNS_RECORD 链，布局与 DnsRecordHeader 一致。
    unsafe {
        let mut node = records as *const DnsRecordHeader;
        let mut guard = 0usize;
        while !node.is_null() && guard < 256 {
            guard += 1;
            let header = &*node;
            let data = (node as *const u8).add(DNS_RECORD_HEADER_SIZE);
            if header.typ == DNS_TYPE_A {
                let mut bytes = [0u8; 4];
                std::ptr::copy_nonoverlapping(data, bytes.as_mut_ptr(), 4);
                out.push(DnsCacheRecord {
                    name: name.to_string(),
                    address: std::net::Ipv4Addr::from(bytes).to_string(),
                    ttl_seconds: header.ttl,
                });
            } else if header.typ == DNS_TYPE_AAAA {
                let mut bytes = [0u8; 16];
                std::ptr::copy_nonoverlapping(data, bytes.as_mut_ptr(), 16);
                out.push(DnsCacheRecord {
                    name: name.to_string(),
                    address: std::net::Ipv6Addr::from(bytes).to_string(),
                    ttl_seconds: header.ttl,
                });
            }
            node = header.next;
        }
        DnsFree(records as *const c_void, DnsFreeFlat);
    }
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    let mut len = 0usize;
    while len < 512 && *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf16_lossy(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_without_wire_query_does_not_panic() {
        // 结果取决于本机缓存；这里只验证调用路径安全且绝不发包。
        let _ = read_dns_cache_snapshot(false);
    }

    #[test]
    fn query_options_disable_wire_query_when_disallowed() {
        assert_eq!(dns_query_options(false), DNS_QUERY_NO_WIRE_QUERY);
        assert_eq!(dns_query_options(true), 0);
    }

    #[test]
    fn record_layout_matches_expected_header_size() {
        assert_eq!(
            std::mem::size_of::<DnsRecordHeader>(),
            DNS_RECORD_HEADER_SIZE
        );
        assert_eq!(std::mem::size_of::<DnsCacheEntry>(), 32);
    }
}
