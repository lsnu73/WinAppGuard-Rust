use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::neighbor::local_address_strings;
use crate::packet::{
    parse_arp, parse_dhcpv4, parse_dhcpv6, parse_dns, parse_ethernet, parse_icmpv6, parse_ipv4,
    parse_ipv6, parse_nbns, parse_udp, DnsMessage, EthernetFrame, Icmpv6Packet, UdpPacket,
    ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, IPPROTO_ICMPV6, IPPROTO_UDP,
};
use crate::util::{
    canonical_address_token, clean_hostname, format_mac, is_unicast_mac, is_usable_ipv4,
    is_usable_ipv6, is_usable_source_ip, normalize_dns_name, normalize_mac, parse_mac,
};
use crate::vendor::vendor_for_mac;

const MAX_DEVICES: usize = 512;
const COOLDOWN_MS: i64 = 60_000;
const MAX_HOSTNAME_HINTS: usize = 1024;
const RUNTIME_TTL_MS: i64 = 30 * 60 * 1000;
const MAX_RUNTIME_ENTRIES: usize = 4096;
const MAX_DNS_ANSWERS: usize = 32;
const MAX_IPS_PER_NAME: usize = 8;
const MAX_DNS_SERVERS: usize = 64;
const MAX_LEARNED_EXTRAS: usize = 128;
const MAX_TRUSTED: usize = 128;

#[derive(Debug, Clone)]
struct Timed<T> {
    value: T,
    last_seen_ms: i64,
}

impl<T> Timed<T> {
    fn new(value: T, now_ms: i64) -> Self {
        Self {
            value,
            last_seen_ms: now_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanDevice {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    pub vendor: String,
    pub first_seen_unix_ms: i64,
    pub last_seen_unix_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanEventDraft {
    pub category: String,
    pub severity: String,
    pub source_ip: String,
    pub source_mac: String,
    pub summary: String,
}

pub struct LanAnalyzer {
    trusted: Vec<String>,
    local_addresses: Vec<String>,
    devices: Vec<LanDevice>,
    hostname_hints: HashMap<String, Timed<String>>,

    arp_bindings: HashMap<String, Timed<String>>,
    dhcp_server: Option<String>,
    dhcp_gateway: Option<String>,
    dhcpv6_server: Option<String>,

    ra_router: Option<String>,
    ra_prefix: Option<String>,
    na_bindings: HashMap<String, Timed<String>>,

    dns_servers: Vec<String>,
    dns_name_answers: HashMap<String, Timed<BTreeSet<String>>>,
    learned_extras: Vec<String>,

    name_to_ips: HashMap<String, Timed<BTreeSet<String>>>,
    ip_to_name: HashMap<String, Timed<String>>,

    cooldowns: HashMap<String, i64>,
}

impl Default for LanAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl LanAnalyzer {
    pub fn new() -> Self {
        let mut local_addresses = Vec::new();
        for item in ["127.0.0.1", "::1"] {
            push_unique_vec(&mut local_addresses, item);
        }
        for item in local_address_strings() {
            if let Some(token) = canonical_address_token(&item) {
                push_unique_vec(&mut local_addresses, &token);
            }
        }
        Self {
            trusted: Vec::new(),
            local_addresses,
            devices: Vec::new(),
            hostname_hints: HashMap::new(),
            arp_bindings: HashMap::new(),
            dhcp_server: None,
            dhcp_gateway: None,
            dhcpv6_server: None,
            ra_router: None,
            ra_prefix: None,
            na_bindings: HashMap::new(),
            dns_servers: Vec::new(),
            dns_name_answers: HashMap::new(),
            learned_extras: Vec::new(),
            name_to_ips: HashMap::new(),
            ip_to_name: HashMap::new(),
            cooldowns: HashMap::new(),
        }
    }

    pub fn set_trusted(&mut self, trusted: &[String]) {
        self.trusted.clear();
        for item in trusted {
            if let Some(token) = canonical_address_token(item) {
                push_unique_bounded(&mut self.trusted, &token, MAX_TRUSTED);
            }
        }
    }

    pub fn is_trusted(&self, value: &str) -> bool {
        let Some(token) = canonical_address_token(value) else {
            return false;
        };
        self.trusted.contains(&token) || self.local_addresses.contains(&token)
    }

    pub fn observe_frame(&mut self, frame: &[u8], now_ms: i64) -> Vec<LanEventDraft> {
        let mut events = Vec::new();
        let Some(eth) = parse_ethernet(frame) else {
            return events;
        };
        if !is_unicast_mac(&eth.src_mac) {
            return events;
        }
        match eth.ethertype {
            ETHERTYPE_ARP => self.handle_arp(&eth, now_ms, &mut events),
            ETHERTYPE_IPV4 => self.handle_ipv4(&eth, now_ms, &mut events),
            ETHERTYPE_IPV6 => self.handle_ipv6(&eth, now_ms, &mut events),
            _ => {}
        }
        events
    }

    pub fn devices(&self) -> Vec<LanDevice> {
        let mut out = self.devices.clone();
        out.sort_by(|a, b| {
            b.last_seen_unix_ms
                .cmp(&a.last_seen_unix_ms)
                .then_with(|| a.mac.cmp(&b.mac))
        });
        out.truncate(MAX_DEVICES);
        out
    }

    pub fn load_devices(&mut self, devices: &[LanDevice]) {
        for dev in devices {
            let Some(mac) = normalize_mac(&dev.mac) else {
                continue;
            };
            let Some(mac_bytes) = parse_mac(&mac) else {
                continue;
            };
            if !is_unicast_mac(&mac_bytes) {
                continue;
            }
            let Ok(ip_addr) = dev.ip.parse::<IpAddr>() else {
                continue;
            };
            if !is_usable_source_ip(&ip_addr) {
                continue;
            }
            let ip = ip_addr.to_string();
            let hostname = clean_hostname(&dev.hostname);
            let vendor = if dev.vendor.trim().is_empty() {
                vendor_for_mac(&mac)
            } else {
                dev.vendor.clone()
            };
            let first = dev.first_seen_unix_ms;
            let last = dev.last_seen_unix_ms.max(first);
            let existing_idx = self
                .devices
                .iter()
                .position(|d| d.mac == mac)
                .or_else(|| self.devices.iter().position(|d| d.ip == ip));
            if let Some(idx) = existing_idx {
                let d = &mut self.devices[idx];
                d.mac = mac;
                d.ip = ip;
                if !hostname.is_empty() {
                    d.hostname = hostname;
                }
                if !vendor.is_empty() {
                    d.vendor = vendor;
                }
                d.first_seen_unix_ms = d.first_seen_unix_ms.min(first);
                d.last_seen_unix_ms = d.last_seen_unix_ms.max(last);
            } else {
                self.devices.push(LanDevice {
                    mac,
                    ip,
                    hostname,
                    vendor,
                    first_seen_unix_ms: first,
                    last_seen_unix_ms: last,
                });
                if self.devices.len() > MAX_DEVICES {
                    self.evict_oldest_device();
                }
            }
        }
    }

    pub fn add_device(&mut self, ip: &str, mac: &str, hostname: &str, now_ms: i64) {
        let host = if hostname.is_empty() {
            None
        } else {
            Some(hostname)
        };
        self.upsert_device(ip, mac, host, now_ms);
    }

    pub fn learned_servers(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut push = |value: &str| {
            if !value.is_empty() && !out.iter().any(|item: &String| item == value) {
                out.push(value.to_string());
            }
        };
        for item in &self.trusted {
            push(item);
        }
        if let Some(item) = &self.dhcp_server {
            push(item);
        }
        if let Some(item) = &self.dhcp_gateway {
            push(item);
        }
        if let Some(item) = &self.dhcpv6_server {
            push(item);
        }
        if let Some(item) = &self.ra_router {
            push(item);
        }
        for item in &self.dns_servers {
            push(item);
        }
        for item in &self.learned_extras {
            push(item);
        }
        out
    }

    pub fn reset_baseline(&mut self) {
        self.arp_bindings.clear();
        self.dhcp_server = None;
        self.dhcp_gateway = None;
        self.dhcpv6_server = None;
        self.ra_router = None;
        self.ra_prefix = None;
        self.na_bindings.clear();
        self.dns_servers.clear();
        self.dns_name_answers.clear();
        self.learned_extras.clear();
        self.name_to_ips.clear();
        self.ip_to_name.clear();
        self.cooldowns.clear();
    }

    /// 清理只在运行时使用的观察状态（冷却、DNS/名称缓存、ARP/NA 绑定、主机名提示），
    /// 避免长期运行或被伪造流量撑爆内存。不清理设备表、信任列表与关键基线。
    ///
    /// 返回删除的条目总数。
    pub fn prune_runtime_state(&mut self, now_ms: i64) -> usize {
        let mut removed = prune_cooldowns(&mut self.cooldowns, now_ms);
        removed += prune_timed_map(&mut self.dns_name_answers, now_ms);
        removed += prune_timed_map(&mut self.name_to_ips, now_ms);
        removed += prune_timed_map(&mut self.ip_to_name, now_ms);
        removed += prune_timed_map(&mut self.arp_bindings, now_ms);
        removed += prune_timed_map(&mut self.na_bindings, now_ms);
        removed += prune_timed_map(&mut self.hostname_hints, now_ms);
        removed
    }

    fn cooldown_allow(&mut self, category: &str, key: &str, now_ms: i64) -> bool {
        let full_key = format!("{category}|{key}");
        if let Some(last) = self.cooldowns.get(&full_key) {
            if now_ms.saturating_sub(*last) < COOLDOWN_MS {
                return false;
            }
        }
        self.cooldowns.insert(full_key, now_ms);
        if self.cooldowns.len() > MAX_RUNTIME_ENTRIES {
            trim_cooldowns(&mut self.cooldowns);
        }
        true
    }

    fn evict_oldest_device(&mut self) {
        while self.devices.len() > MAX_DEVICES {
            let Some((idx, _)) = self
                .devices
                .iter()
                .enumerate()
                .min_by_key(|(idx, dev)| (dev.last_seen_unix_ms, *idx))
            else {
                break;
            };
            self.devices.remove(idx);
        }
    }

    fn hostname_hint(&self, mac: &str, now_ms: i64) -> Option<String> {
        self.hostname_hints
            .get(mac)
            .filter(|entry| now_ms.saturating_sub(entry.last_seen_ms) < RUNTIME_TTL_MS)
            .map(|entry| entry.value.clone())
    }

    fn insert_hostname_hint(&mut self, mac: String, hostname: String, now_ms: i64) {
        match self.hostname_hints.get_mut(&mac) {
            Some(entry) => {
                entry.value = hostname;
                entry.last_seen_ms = entry.last_seen_ms.max(now_ms);
            }
            None => {
                self.hostname_hints
                    .insert(mac, Timed::new(hostname, now_ms));
                trim_timed_map_to(&mut self.hostname_hints, MAX_HOSTNAME_HINTS);
            }
        }
    }

    fn upsert_device(&mut self, ip: &str, mac: &str, hostname: Option<&str>, now_ms: i64) {
        let Some(mac_norm) = normalize_mac(mac) else {
            return;
        };
        let Some(mac_bytes) = parse_mac(&mac_norm) else {
            return;
        };
        if !is_unicast_mac(&mac_bytes) {
            return;
        }
        let Ok(ip_addr) = ip.parse::<IpAddr>() else {
            return;
        };
        if !is_usable_source_ip(&ip_addr) {
            return;
        }
        let ip_norm = ip_addr.to_string();
        let host_from_arg = hostname.map(clean_hostname).filter(|h| !h.is_empty());
        let host = host_from_arg.or_else(|| self.hostname_hint(&mac_norm, now_ms));
        let idx = self
            .devices
            .iter()
            .position(|d| d.mac == mac_norm)
            .or_else(|| self.devices.iter().position(|d| d.ip == ip_norm));
        if let Some(i) = idx {
            let device = &mut self.devices[i];
            if device.mac != mac_norm {
                device.mac = mac_norm.clone();
                device.vendor = vendor_for_mac(&mac_norm);
            }
            device.ip = ip_norm;
            if let Some(h) = host {
                device.hostname = h;
            }
            if now_ms < device.first_seen_unix_ms {
                device.first_seen_unix_ms = now_ms;
            }
            if now_ms > device.last_seen_unix_ms {
                device.last_seen_unix_ms = now_ms;
            }
        } else {
            self.devices.push(LanDevice {
                mac: mac_norm.clone(),
                ip: ip_norm,
                hostname: host.unwrap_or_default(),
                vendor: vendor_for_mac(&mac_norm),
                first_seen_unix_ms: now_ms,
                last_seen_unix_ms: now_ms,
            });
            if self.devices.len() > MAX_DEVICES {
                self.evict_oldest_device();
            }
        }
    }
}

mod protocols;

/// 将旧格式的 DNS 安全事件摘要转换为统一的“对象/异常/预期/实际/疑似”结构。
pub fn normalize_legacy_dns_summary(summary: &str) -> String {
    protocols::normalize_legacy_dns_summary(summary).unwrap_or_else(|| summary.to_string())
}

fn draft(
    category: &str,
    severity: &str,
    source_ip: &str,
    source_mac: &str,
    summary: String,
) -> LanEventDraft {
    LanEventDraft {
        category: category.to_string(),
        severity: severity.to_string(),
        source_ip: source_ip.to_string(),
        source_mac: source_mac.to_string(),
        summary,
    }
}

fn push_unique_vec(list: &mut Vec<String>, value: &str) {
    if !value.is_empty() && !list.iter().any(|item| item == value) {
        list.push(value.to_string());
    }
}

fn push_unique_bounded(list: &mut Vec<String>, value: &str, max: usize) {
    if value.is_empty() || list.iter().any(|item| item == value) {
        return;
    }
    list.push(value.to_string());
    if list.len() > max {
        let overflow = list.len() - max;
        list.drain(..overflow);
    }
}

fn record_binding(
    map: &mut HashMap<String, Timed<String>>,
    key: String,
    mac: String,
    now_ms: i64,
) -> Option<String> {
    match map.get_mut(&key) {
        Some(entry) => {
            entry.last_seen_ms = entry.last_seen_ms.max(now_ms);
            if entry.value == mac {
                None
            } else {
                Some(entry.value.clone())
            }
        }
        None => {
            map.insert(key, Timed::new(mac, now_ms));
            trim_timed_map(map);
            None
        }
    }
}

fn prune_timed_map<T>(map: &mut HashMap<String, Timed<T>>, now_ms: i64) -> usize {
    let before = map.len();
    map.retain(|_, entry| now_ms.saturating_sub(entry.last_seen_ms) < RUNTIME_TTL_MS);
    let mut removed = before - map.len();
    removed += trim_timed_map(map);
    removed
}

fn trim_timed_map<T>(map: &mut HashMap<String, Timed<T>>) -> usize {
    trim_timed_map_to(map, MAX_RUNTIME_ENTRIES)
}

fn trim_timed_map_to<T>(map: &mut HashMap<String, Timed<T>>, max: usize) -> usize {
    if map.len() <= max {
        return 0;
    }
    let target = max.saturating_mul(9) / 10;
    let overflow = map.len() - target;
    let mut entries: Vec<(String, i64)> = map
        .iter()
        .map(|(key, entry)| (key.clone(), entry.last_seen_ms))
        .collect();
    entries.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    let before = map.len();
    for (key, _) in entries.into_iter().take(overflow) {
        map.remove(&key);
    }
    before - map.len()
}

fn prune_cooldowns(map: &mut HashMap<String, i64>, now_ms: i64) -> usize {
    let before = map.len();
    map.retain(|_, last| now_ms.saturating_sub(*last) < RUNTIME_TTL_MS);
    let mut removed = before - map.len();
    removed += trim_cooldowns(map);
    removed
}

fn trim_cooldowns(map: &mut HashMap<String, i64>) -> usize {
    if map.len() <= MAX_RUNTIME_ENTRIES {
        return 0;
    }
    let target = MAX_RUNTIME_ENTRIES * 9 / 10;
    let overflow = map.len() - target;
    let mut entries: Vec<(String, i64)> =
        map.iter().map(|(key, last)| (key.clone(), *last)).collect();
    entries.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    let before = map.len();
    for (key, _) in entries.into_iter().take(overflow) {
        map.remove(&key);
    }
    before - map.len()
}

#[cfg(test)]
mod tests;
