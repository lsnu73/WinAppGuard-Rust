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

    fn handle_arp(
        &mut self,
        eth: &EthernetFrame<'_>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let Some(arp) = parse_arp(eth.payload) else {
            return;
        };
        if !matches!(arp.operation, 1 | 2) {
            return;
        }
        let _ = (arp.target_ip, arp.target_mac);
        if !is_unicast_mac(&arp.sender_mac) {
            return;
        }
        let sender_ip = IpAddr::V4(arp.sender_ip);
        if !is_usable_source_ip(&sender_ip) {
            return;
        }
        let sip = arp.sender_ip.to_string();
        let smac = format_mac(&arp.sender_mac);
        let eth_mac = format_mac(&eth.src_mac);
        self.upsert_device(&sip, &smac, None, now_ms);
        let trusted = self.is_trusted(&sip) || self.is_trusted(&smac) || self.is_trusted(&eth_mac);
        match record_binding(&mut self.arp_bindings, sip.clone(), smac.clone(), now_ms) {
            Some(old) if !trusted && self.cooldown_allow("arp", &sip, now_ms) => {
                events.push(draft(
                    "arp",
                    "high",
                    &sip,
                    &smac,
                    format!("ARP 映射变化/疑似欺骗: {sip} 原 {old} 现 {smac}"),
                ));
            }
            _ => {}
        }
    }

    fn handle_ipv4(
        &mut self,
        eth: &EthernetFrame<'_>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let Some(ip) = parse_ipv4(eth.payload) else {
            return;
        };
        let _dst = ip.dst;
        let src_ip = IpAddr::V4(ip.src);
        let src_usable = is_usable_source_ip(&src_ip);
        let src_str = ip.src.to_string();
        let src_mac = format_mac(&eth.src_mac);
        if src_usable {
            self.upsert_device(&src_str, &src_mac, None, now_ms);
        }
        if ip.fragmented {
            return;
        }
        if ip.protocol != IPPROTO_UDP {
            return;
        }
        let Some(udp) = parse_udp(ip.payload) else {
            return;
        };
        self.handle_udp_v4(&src_str, &src_mac, src_usable, udp, now_ms, events);
    }

    fn handle_udp_v4(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        src_usable: bool,
        udp: UdpPacket<'_>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let sport = udp.src_port;
        let dport = udp.dst_port;
        let payload = udp.payload;
        if sport == 67 || sport == 68 || dport == 67 || dport == 68 {
            self.handle_dhcpv4(src_ip, src_mac, payload, now_ms, events);
            return;
        }
        if !src_usable {
            return;
        }
        let is_dns = sport == 53 || dport == 53;
        let is_name = sport == 5355 || dport == 5355 || sport == 5353 || dport == 5353;
        let is_nbns = sport == 137 || dport == 137;
        if is_dns || is_name {
            let Some(dns) = parse_dns(payload) else {
                return;
            };
            if !dns.is_response {
                return;
            }
            if is_dns {
                self.handle_dns_response(src_ip, src_mac, &dns, now_ms, events);
            } else {
                self.handle_dns_name_resolution(src_ip, src_mac, &dns, now_ms, events);
            }
        } else if is_nbns {
            if let Some(nbns) = parse_nbns(payload) {
                let pairs = vec![(nbns.name, nbns.ip.to_string())];
                self.process_name_pairs(src_ip, src_mac, pairs, now_ms, events);
            }
        }
    }

    fn handle_dhcpv4(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        payload: &[u8],
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let Some(msg) = parse_dhcpv4(payload) else {
            return;
        };
        if msg.op == 1 {
            if !is_unicast_mac(&msg.chaddr) {
                return;
            }
            let client_mac = format_mac(&msg.chaddr);
            if let Some(h) = &msg.hostname {
                if !h.is_empty() {
                    self.insert_hostname_hint(client_mac.clone(), h.clone(), now_ms);
                }
            }
            let assigned = if is_usable_ipv4(msg.ciaddr) {
                Some(msg.ciaddr)
            } else {
                msg.requested_ip.filter(|ip| is_usable_ipv4(*ip))
            };
            if let Some(ip) = assigned {
                let ip_str = ip.to_string();
                self.upsert_device(&ip_str, &client_mac, msg.hostname.as_deref(), now_ms);
            }
        } else if msg.op == 2 {
            if is_unicast_mac(&msg.chaddr) && is_usable_ipv4(msg.yiaddr) {
                let client_mac = format_mac(&msg.chaddr);
                let ip_str = msg.yiaddr.to_string();
                let hint = msg
                    .hostname
                    .clone()
                    .or_else(|| self.hostname_hint(&client_mac, now_ms));
                self.upsert_device(&ip_str, &client_mac, hint.as_deref(), now_ms);
            }
            self.upsert_device(src_ip, src_mac, None, now_ms);
            if matches!(msg.message_type, Some(2) | Some(5)) {
                let server_ip = msg
                    .server_id
                    .filter(|ip| is_usable_ipv4(*ip))
                    .or_else(|| {
                        if is_usable_ipv4(msg.siaddr) {
                            Some(msg.siaddr)
                        } else {
                            None
                        }
                    })
                    .or_else(|| {
                        src_ip
                            .parse::<Ipv4Addr>()
                            .ok()
                            .filter(|ip| is_usable_ipv4(*ip))
                    });
                if let Some(server) = server_ip {
                    let gateway = msg.routers.iter().copied().find(|ip| is_usable_ipv4(*ip));
                    self.check_dhcp_server(src_ip, src_mac, server, gateway, now_ms, events);
                    let server_str = server.to_string();
                    let is_allowed = self.dhcp_server.as_deref() == Some(server_str.as_str())
                        || self.is_trusted(&server_str);
                    if is_allowed {
                        for dns in &msg.dns_servers {
                            if is_usable_ipv4(*dns) {
                                push_unique_bounded(
                                    &mut self.learned_extras,
                                    &dns.to_string(),
                                    MAX_LEARNED_EXTRAS,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    fn check_dhcp_server(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        server: Ipv4Addr,
        gateway: Option<Ipv4Addr>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let server_str = server.to_string();
        let gw_str = gateway.map(|g| g.to_string());
        let server_mismatch = match &self.dhcp_server {
            None => {
                self.dhcp_server = Some(server_str.clone());
                false
            }
            Some(base) => base != &server_str,
        };
        let gw_mismatch = if server_mismatch {
            match (&self.dhcp_gateway, &gw_str) {
                (Some(base), Some(gw)) => base != gw,
                _ => false,
            }
        } else {
            match (&self.dhcp_gateway, &gw_str) {
                (None, Some(gw)) => {
                    self.dhcp_gateway = Some(gw.clone());
                    false
                }
                (Some(base), Some(gw)) => base != gw,
                _ => false,
            }
        };
        if !server_mismatch && !gw_mismatch {
            return;
        }
        let trusted = self.is_trusted(src_ip)
            || self.is_trusted(src_mac)
            || self.is_trusted(&server_str)
            || gw_str
                .as_deref()
                .map(|g| self.is_trusted(g))
                .unwrap_or(false);
        if trusted {
            return;
        }
        if !self.cooldown_allow("dhcp", src_ip, now_ms) {
            return;
        }
        if server_mismatch {
            let base = self.dhcp_server.clone().unwrap_or_default();
            let mut summary = format!("发现非预期 DHCP 服务器: {server_str} (基线 {base})");
            if gw_mismatch {
                if let Some(gw) = &gw_str {
                    summary.push_str(&format!("，网关 {gw} 与基线不一致"));
                }
            }
            events.push(draft("dhcp", "high", src_ip, src_mac, summary));
        } else if let Some(gw) = gw_str {
            let base = self.dhcp_gateway.clone().unwrap_or_default();
            events.push(draft(
                "dhcp",
                "medium",
                src_ip,
                src_mac,
                format!("DHCP 提供网关与基线不一致: {gw} (基线 {base})"),
            ));
        }
    }

    fn handle_ipv6(
        &mut self,
        eth: &EthernetFrame<'_>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let Some(ip) = parse_ipv6(eth.payload) else {
            return;
        };
        let _dst = ip.dst;
        let src_ip = IpAddr::V6(ip.src);
        if !is_usable_source_ip(&src_ip) {
            return;
        }
        let src_str = ip.src.to_string();
        let eth_mac_str = format_mac(&eth.src_mac);
        self.upsert_device(&src_str, &eth_mac_str, None, now_ms);
        if ip.fragmented {
            return;
        }
        match ip.next_header {
            IPPROTO_ICMPV6 => {
                if let Some(icmp) = parse_icmpv6(ip.payload) {
                    match icmp {
                        Icmpv6Packet::RouterAdvertisement { source_mac, prefix } => {
                            self.handle_ra(
                                &src_str,
                                &eth_mac_str,
                                source_mac,
                                prefix,
                                now_ms,
                                events,
                            );
                        }
                        Icmpv6Packet::NeighborSolicitation { target, source_mac } => {
                            if is_usable_ipv6(target) {
                                if let Some(mac) = source_mac {
                                    if is_unicast_mac(&mac) {
                                        let mac_str = format_mac(&mac);
                                        self.upsert_device(&src_str, &mac_str, None, now_ms);
                                    }
                                }
                            }
                        }
                        Icmpv6Packet::NeighborAdvertisement { target, target_mac } => {
                            self.handle_na(
                                &src_str,
                                &eth_mac_str,
                                target,
                                target_mac,
                                now_ms,
                                events,
                            );
                        }
                    }
                }
            }
            IPPROTO_UDP => {
                if let Some(udp) = parse_udp(ip.payload) {
                    self.handle_udp_v6(&src_str, &eth_mac_str, &eth.dst_mac, udp, now_ms, events);
                }
            }
            _ => {}
        }
    }

    fn handle_ra(
        &mut self,
        src_ip: &str,
        eth_mac: &str,
        source_mac: Option<[u8; 6]>,
        prefix: Option<(Ipv6Addr, u8)>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let ra_mac = match source_mac {
            Some(mac) if is_unicast_mac(&mac) => format_mac(&mac),
            _ => eth_mac.to_string(),
        };
        self.upsert_device(src_ip, &ra_mac, None, now_ms);
        if let Some((addr, prefix_len)) = prefix {
            if self.ra_prefix.is_none() {
                self.ra_prefix = Some(format!("{addr}/{prefix_len}"));
            }
        }
        let trusted =
            self.is_trusted(src_ip) || self.is_trusted(eth_mac) || self.is_trusted(&ra_mac);
        let existing = self.ra_router.clone();
        match existing {
            None => {
                self.ra_router = Some(src_ip.to_string());
            }
            Some(base) => {
                if base != src_ip
                    && !trusted
                    && self.cooldown_allow("ipv6", &format!("ra|{src_ip}"), now_ms)
                {
                    let prefix_note = self
                        .ra_prefix
                        .as_deref()
                        .map(|p| format!("，基线前缀 {p}"))
                        .unwrap_or_default();
                    events.push(draft(
                        "ipv6",
                        "high",
                        src_ip,
                        eth_mac,
                        format!("发现新的 IPv6 路由器通告: 源 {src_ip} (基线 {base}{prefix_note})"),
                    ));
                }
            }
        }
    }

    fn handle_na(
        &mut self,
        src_ip: &str,
        eth_mac: &str,
        target: Ipv6Addr,
        target_mac: Option<[u8; 6]>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        if !is_usable_ipv6(target) {
            return;
        }
        let mac_bytes = match target_mac {
            Some(mac) if is_unicast_mac(&mac) => mac,
            _ => match parse_mac(eth_mac) {
                Some(mac) if is_unicast_mac(&mac) => mac,
                _ => return,
            },
        };
        let mac_str = format_mac(&mac_bytes);
        let target_str = target.to_string();
        self.upsert_device(&target_str, &mac_str, None, now_ms);
        let trusted =
            self.is_trusted(src_ip) || self.is_trusted(eth_mac) || self.is_trusted(&mac_str);
        match record_binding(
            &mut self.na_bindings,
            target_str.clone(),
            mac_str.clone(),
            now_ms,
        ) {
            Some(old)
                if !trusted && self.cooldown_allow("ipv6", &format!("na|{target_str}"), now_ms) =>
            {
                events.push(draft(
                    "ipv6",
                    "high",
                    src_ip,
                    eth_mac,
                    format!("IPv6 邻居映射变化/疑似欺骗: {target_str} 原 {old} 现 {mac_str}"),
                ));
            }
            _ => {}
        }
    }

    fn handle_udp_v6(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        dst_mac: &[u8; 6],
        udp: UdpPacket<'_>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let sport = udp.src_port;
        let dport = udp.dst_port;
        let payload = udp.payload;
        if sport == 547 || sport == 546 || dport == 547 || dport == 546 {
            self.handle_dhcpv6(src_ip, src_mac, dst_mac, payload, now_ms, events);
            return;
        }
        let is_dns = sport == 53 || dport == 53;
        let is_name = sport == 5355 || dport == 5355 || sport == 5353 || dport == 5353;
        if !is_dns && !is_name {
            return;
        }
        let Some(dns) = parse_dns(payload) else {
            return;
        };
        if !dns.is_response {
            return;
        }
        if is_dns {
            self.handle_dns_response(src_ip, src_mac, &dns, now_ms, events);
        } else {
            self.handle_dns_name_resolution(src_ip, src_mac, &dns, now_ms, events);
        }
    }

    fn handle_dhcpv6(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        dst_mac: &[u8; 6],
        payload: &[u8],
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let Some(msg) = parse_dhcpv6(payload) else {
            return;
        };
        let has_server_id = msg.server_id.is_some();
        let _ = has_server_id;
        if msg.msg_type == 7 {
            let trusted = self.is_trusted(src_ip) || self.is_trusted(src_mac);
            let existing = self.dhcpv6_server.clone();
            let mismatch = match &existing {
                None => {
                    self.dhcpv6_server = Some(src_ip.to_string());
                    false
                }
                Some(base) => base != src_ip,
            };
            if mismatch
                && !trusted
                && self.cooldown_allow("ipv6", &format!("dhcpv6|{src_ip}"), now_ms)
            {
                let base = existing.unwrap_or_default();
                events.push(draft(
                    "ipv6",
                    "high",
                    src_ip,
                    src_mac,
                    format!("发现非预期 DHCPv6 服务器: {src_ip} (基线 {base})"),
                ));
            }
            if is_unicast_mac(dst_mac) {
                let dst_mac_str = format_mac(dst_mac);
                for addr in &msg.ia_addresses {
                    if is_usable_ipv6(*addr) {
                        let addr_str = addr.to_string();
                        self.upsert_device(&addr_str, &dst_mac_str, None, now_ms);
                    }
                }
            }
            let is_allowed = self.dhcpv6_server.as_deref() == Some(src_ip) || trusted;
            if is_allowed {
                for dns in &msg.dns_servers {
                    if is_usable_ipv6(*dns) {
                        push_unique_bounded(
                            &mut self.learned_extras,
                            &dns.to_string(),
                            MAX_LEARNED_EXTRAS,
                        );
                    }
                }
            }
        }
    }

    fn handle_dns_response(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        dns: &DnsMessage,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        if !dns.is_response || dns.questions.is_empty() {
            return;
        }
        let qname = normalize_dns_name(&dns.questions[0].name);
        if qname.is_empty() {
            return;
        }
        let trusted_active = !self.trusted.is_empty();
        let src_trusted = self.is_trusted(src_ip) || self.is_trusted(src_mac);
        let in_baseline = self.dns_servers.iter().any(|s| s == src_ip);
        let allowed = if trusted_active {
            if src_trusted {
                if !in_baseline {
                    push_unique_bounded(&mut self.dns_servers, src_ip, MAX_DNS_SERVERS);
                }
                true
            } else {
                false
            }
        } else if self.dns_servers.is_empty() {
            push_unique_bounded(&mut self.dns_servers, src_ip, MAX_DNS_SERVERS);
            true
        } else {
            in_baseline
        };
        if !allowed {
            if self.cooldown_allow("dns", &format!("server|{src_ip}"), now_ms) {
                let base = if self.dns_servers.is_empty() {
                    String::from("无")
                } else {
                    self.dns_servers.join(",")
                };
                events.push(draft(
                    "dns",
                    "high",
                    src_ip,
                    src_mac,
                    format!("非信任 DNS 服务器应答/疑似 DNS 劫持: {src_ip} (基线 {base})"),
                ));
            }
            return;
        }
        let answers: BTreeSet<String> = dns
            .answers
            .iter()
            .filter(|a| is_usable_source_ip(&a.ip))
            .map(|a| a.ip.to_string())
            .take(MAX_DNS_ANSWERS)
            .collect();
        if answers.is_empty() {
            return;
        }
        let existing = self.dns_name_answers.get(&qname).map(|e| e.value.clone());
        match existing {
            None => {
                self.insert_dns_answers(qname, answers, now_ms);
            }
            Some(base) if base.is_empty() => {
                self.insert_dns_answers(qname, answers, now_ms);
            }
            Some(base) => {
                if !answers.is_subset(&base)
                    && self.cooldown_allow("dns", &format!("name|{qname}"), now_ms)
                {
                    let old = base.iter().cloned().collect::<Vec<_>>().join(",");
                    let new = answers.iter().cloned().collect::<Vec<_>>().join(",");
                    events.push(draft(
                        "dns",
                        "high",
                        src_ip,
                        src_mac,
                        format!("DNS 解析结果变化/疑似 DNS 劫持: {qname} 原 {old} 现 {new}"),
                    ));
                    self.insert_dns_answers(qname, answers, now_ms);
                } else if let Some(entry) = self.dns_name_answers.get_mut(&qname) {
                    entry.last_seen_ms = entry.last_seen_ms.max(now_ms);
                }
            }
        }
    }

    fn insert_dns_answers(&mut self, qname: String, answers: BTreeSet<String>, now_ms: i64) {
        let answers: BTreeSet<String> = answers.into_iter().take(MAX_DNS_ANSWERS).collect();
        self.dns_name_answers
            .insert(qname, Timed::new(answers, now_ms));
        if self.dns_name_answers.len() > MAX_RUNTIME_ENTRIES {
            trim_timed_map(&mut self.dns_name_answers);
        }
    }

    fn handle_dns_name_resolution(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        dns: &DnsMessage,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        if !dns.is_response {
            return;
        }
        let fallback_q = dns
            .questions
            .first()
            .map(|q| normalize_dns_name(&q.name))
            .filter(|n| !n.is_empty());
        let mut pairs = Vec::new();
        for ans in &dns.answers {
            if !is_usable_source_ip(&ans.ip) {
                continue;
            }
            let mut name = normalize_dns_name(&ans.name);
            if name.is_empty() {
                if let Some(q) = &fallback_q {
                    name = q.clone();
                }
            }
            if name.is_empty() {
                continue;
            }
            pairs.push((name, ans.ip.to_string()));
        }
        if pairs.is_empty() {
            return;
        }
        self.process_name_pairs(src_ip, src_mac, pairs, now_ms, events);
    }

    fn process_name_pairs(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        pairs: Vec<(String, String)>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let trusted = self.is_trusted(src_ip) || self.is_trusted(src_mac);
        let mut order: Vec<String> = Vec::new();
        let mut grouped: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (raw_name, raw_ip) in pairs {
            let name = normalize_dns_name(&raw_name);
            if name.is_empty() {
                continue;
            }
            let Ok(ip_addr) = raw_ip.parse::<IpAddr>() else {
                continue;
            };
            if !is_usable_source_ip(&ip_addr) {
                continue;
            }
            let ip = ip_addr.to_string();
            if !grouped.contains_key(&name) {
                order.push(name.clone());
            }
            let ips = grouped.entry(name).or_default();
            if ips.len() < MAX_IPS_PER_NAME || ips.contains(&ip) {
                ips.insert(ip);
            }
        }
        for name in order {
            let Some(ips) = grouped.get(&name) else {
                continue;
            };
            if ips.is_empty() {
                continue;
            }
            let name_conflict = self
                .name_to_ips
                .get(&name)
                .map(|existing| !existing.value.is_empty() && !existing.value.is_superset(ips))
                .unwrap_or(false);
            let ip_conflict = ips.iter().any(|ip| {
                self.ip_to_name
                    .get(ip)
                    .map(|existing| existing.value != name)
                    .unwrap_or(false)
            });
            if name_conflict || ip_conflict {
                if !trusted && self.cooldown_allow("name", &format!("name|{name}"), now_ms) {
                    let old_desc = self
                        .name_to_ips
                        .get(&name)
                        .map(|existing| {
                            existing.value.iter().cloned().collect::<Vec<_>>().join(",")
                        })
                        .unwrap_or_default();
                    let new_desc = ips.iter().cloned().collect::<Vec<_>>().join(",");
                    let summary = if name_conflict {
                        format!("名称解析冲突/疑似投毒: {name} 原 {old_desc} 现 {new_desc}")
                    } else {
                        format!("名称解析冲突/疑似投毒: {name} -> {new_desc} 与其他名称冲突")
                    };
                    events.push(draft("name", "high", src_ip, src_mac, summary));
                }
                continue;
            }
            let entry = self
                .name_to_ips
                .entry(name.clone())
                .or_insert_with(|| Timed::new(BTreeSet::new(), now_ms));
            entry.last_seen_ms = entry.last_seen_ms.max(now_ms);
            for ip in ips {
                if entry.value.len() < MAX_IPS_PER_NAME || entry.value.contains(ip) {
                    entry.value.insert(ip.clone());
                }
                match self.ip_to_name.get_mut(ip) {
                    Some(existing) => {
                        existing.last_seen_ms = existing.last_seen_ms.max(now_ms);
                    }
                    None => {
                        self.ip_to_name
                            .insert(ip.clone(), Timed::new(name.clone(), now_ms));
                    }
                }
            }
            if self.name_to_ips.len() > MAX_RUNTIME_ENTRIES {
                trim_timed_map(&mut self.name_to_ips);
            }
            if self.ip_to_name.len() > MAX_RUNTIME_ENTRIES {
                trim_timed_map(&mut self.ip_to_name);
            }
            if ips.iter().any(|ip| ip.as_str() == src_ip) {
                if let Some(mac_bytes) = parse_mac(src_mac) {
                    if is_unicast_mac(&mac_bytes) {
                        self.upsert_device(src_ip, src_mac, Some(&name), now_ms);
                    }
                }
            }
        }
    }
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
mod tests {
    use super::*;

    fn seeded_analyzer() -> LanAnalyzer {
        let mut analyzer = LanAnalyzer::new();
        analyzer.set_trusted(&["192.168.1.1".to_string(), "192.168.1.2".to_string()]);
        analyzer.add_device("192.168.1.50", "02:00:00:00:00:50", "host", 1_000);
        analyzer.dhcp_server = Some("192.168.1.1".to_string());
        analyzer.dhcp_gateway = Some("192.168.1.1".to_string());
        analyzer.dhcpv6_server = Some("2001:db8::1".to_string());
        analyzer.ra_router = Some("2001:db8::1".to_string());
        analyzer.ra_prefix = Some("2001:db8::/64".to_string());
        analyzer.dns_servers.push("192.168.1.1".to_string());
        analyzer.learned_extras.push("192.168.1.2".to_string());
        analyzer
    }

    #[test]
    fn prune_runtime_state_drops_expired_entries_but_keeps_baselines() {
        let mut analyzer = seeded_analyzer();
        let t0 = 1_000_000i64;
        for i in 0..10i64 {
            analyzer.arp_bindings.insert(
                format!("10.0.0.{i}"),
                Timed::new(format!("02:00:00:00:00:{i:02x}"), t0 + i),
            );
            analyzer.na_bindings.insert(
                format!("2001:db8::{i}"),
                Timed::new("02:00:00:00:00:aa".to_string(), t0 + i),
            );
            analyzer.hostname_hints.insert(
                format!("02:00:00:00:01:{i:02x}"),
                Timed::new(format!("host{i}"), t0 + i),
            );
            analyzer.dns_name_answers.insert(
                format!("n{i}.example"),
                Timed::new(BTreeSet::from([format!("10.1.0.{i}")]), t0 + i),
            );
            analyzer.name_to_ips.insert(
                format!("n{i}.example"),
                Timed::new(BTreeSet::from([format!("10.1.0.{i}")]), t0 + i),
            );
            analyzer.ip_to_name.insert(
                format!("10.1.0.{i}"),
                Timed::new(format!("n{i}.example"), t0 + i),
            );
            analyzer.cooldowns.insert(format!("arp|10.0.0.{i}"), t0 + i);
        }

        // 30 分钟内不应被清理。
        assert_eq!(analyzer.prune_runtime_state(t0 + RUNTIME_TTL_MS - 1), 0);
        assert_eq!(analyzer.arp_bindings.len(), 10);

        // 超过 30 分钟全部运行时观察状态被清理，关键基线/设备/信任保留。
        let removed = analyzer.prune_runtime_state(t0 + RUNTIME_TTL_MS + 10);
        assert_eq!(removed, 70);
        assert!(analyzer.arp_bindings.is_empty());
        assert!(analyzer.na_bindings.is_empty());
        assert!(analyzer.hostname_hints.is_empty());
        assert!(analyzer.dns_name_answers.is_empty());
        assert!(analyzer.name_to_ips.is_empty());
        assert!(analyzer.ip_to_name.is_empty());
        assert!(analyzer.cooldowns.is_empty());

        assert_eq!(analyzer.trusted.len(), 2);
        assert!(analyzer.is_trusted("192.168.1.1"));
        assert!(analyzer.devices().iter().any(|d| d.ip == "192.168.1.50"));
        assert_eq!(analyzer.dhcp_server.as_deref(), Some("192.168.1.1"));
        assert_eq!(analyzer.dhcp_gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(analyzer.dhcpv6_server.as_deref(), Some("2001:db8::1"));
        assert_eq!(analyzer.ra_router.as_deref(), Some("2001:db8::1"));
        assert_eq!(analyzer.ra_prefix.as_deref(), Some("2001:db8::/64"));
        assert_eq!(analyzer.dns_servers, vec!["192.168.1.1".to_string()]);
        assert_eq!(analyzer.learned_extras, vec!["192.168.1.2".to_string()]);
    }

    #[test]
    fn prune_runtime_state_enforces_caps_by_evicting_oldest() {
        let mut analyzer = LanAnalyzer::new();
        let t0 = 5_000_000i64;
        for i in 0..5000i64 {
            analyzer.cooldowns.insert(format!("key{i}"), t0 + i);
            analyzer.arp_bindings.insert(
                format!("ip{i}"),
                Timed::new("02:00:00:00:00:01".to_string(), t0 + i),
            );
            analyzer.dns_name_answers.insert(
                format!("name{i}.example"),
                Timed::new(BTreeSet::from(["10.0.0.1".to_string()]), t0 + i),
            );
        }
        let removed = analyzer.prune_runtime_state(t0 + 5000);
        assert_eq!(removed, 3 * (5000 - MAX_RUNTIME_ENTRIES * 9 / 10));
        assert!(analyzer.cooldowns.len() <= MAX_RUNTIME_ENTRIES);
        assert!(analyzer.arp_bindings.len() <= MAX_RUNTIME_ENTRIES);
        assert!(analyzer.dns_name_answers.len() <= MAX_RUNTIME_ENTRIES);
        assert!(!analyzer.cooldowns.contains_key("key0"));
        assert!(analyzer.cooldowns.contains_key("key4999"));
        assert!(!analyzer.arp_bindings.contains_key("ip0"));
        assert!(analyzer.arp_bindings.contains_key("ip4999"));
    }

    #[test]
    fn cooldown_allow_still_honors_cooldown_ms_and_prune_clears_it() {
        let mut analyzer = LanAnalyzer::new();
        let t0 = 10_000i64;
        assert!(analyzer.cooldown_allow("arp", "x", t0));
        assert!(!analyzer.cooldown_allow("arp", "x", t0 + COOLDOWN_MS - 1));
        assert!(analyzer.cooldown_allow("arp", "x", t0 + COOLDOWN_MS));
        assert_eq!(
            analyzer.prune_runtime_state(t0 + COOLDOWN_MS + RUNTIME_TTL_MS - 1),
            0
        );
        assert_eq!(
            analyzer.prune_runtime_state(t0 + COOLDOWN_MS + RUNTIME_TTL_MS),
            1
        );
        assert!(analyzer.cooldowns.is_empty());
    }

    #[test]
    fn runtime_collections_are_bounded_on_insert() {
        // trusted 去重并截断到上限。
        let mut analyzer = LanAnalyzer::new();
        let list: Vec<String> = (1..=200u8).map(|i| format!("10.0.1.{i}")).collect();
        analyzer.set_trusted(&list);
        assert_eq!(analyzer.trusted.len(), MAX_TRUSTED);
        assert!(!analyzer.is_trusted("10.0.1.1"));
        assert!(analyzer.is_trusted("10.0.1.200"));

        // hostname_hints 超限淘汰最旧而非整表清空。
        let t0 = 20_000i64;
        for i in 0..1100i64 {
            analyzer.insert_hostname_hint(
                format!("02:00:00:00:02:{:02x}", i % 256),
                format!("host{i}"),
                t0 + i,
            );
            if i >= 256 {
                // 使用唯一 MAC 前缀避免 key 冲突。
                analyzer.insert_hostname_hint(
                    format!(
                        "02:00:00:01:{:02x}:{:02x}",
                        (i >> 8) as u8,
                        (i & 0xff) as u8
                    ),
                    format!("unique{i}"),
                    t0 + i,
                );
            }
        }
        assert!(analyzer.hostname_hints.len() <= MAX_HOSTNAME_HINTS);
        assert!(analyzer
            .hostname_hints
            .values()
            .any(|h| h.value == "unique1099"));

        // dns answers 每组最多 MAX_DNS_ANSWERS；name→IP 最多 MAX_IPS_PER_NAME。
        let mut analyzer = LanAnalyzer::new();
        let many_answers: BTreeSet<String> = (1..=60u8).map(|i| format!("10.2.0.{i}")).collect();
        analyzer.insert_dns_answers("big.example".to_string(), many_answers, t0);
        assert_eq!(
            analyzer
                .dns_name_answers
                .get("big.example")
                .unwrap()
                .value
                .len(),
            MAX_DNS_ANSWERS
        );

        let pairs: Vec<(String, String)> = (1..=20u8)
            .map(|i| ("many.local".to_string(), format!("10.3.0.{i}")))
            .collect();
        let mac = "02:00:00:00:03:01";
        analyzer.process_name_pairs("10.3.0.1", mac, pairs, t0, &mut Vec::new());
        let entry = analyzer.name_to_ips.get("many.local").unwrap();
        assert_eq!(entry.value.len(), MAX_IPS_PER_NAME);
        assert_eq!(analyzer.ip_to_name.len(), MAX_IPS_PER_NAME);
        assert_eq!(
            analyzer.ip_to_name.get("10.3.0.1").unwrap().value,
            "many.local"
        );
    }

    #[test]
    fn arp_binding_conflict_still_detected_and_prune_expires_old_binding() {
        let mut analyzer = LanAnalyzer::new();
        let t0 = 30_000i64;
        assert!(record_binding(
            &mut analyzer.arp_bindings,
            "10.4.0.1".to_string(),
            "02:00:00:00:04:01".to_string(),
            t0
        )
        .is_none());
        assert!(record_binding(
            &mut analyzer.arp_bindings,
            "10.4.0.1".to_string(),
            "02:00:00:00:04:01".to_string(),
            t0 + 5_000
        )
        .is_none());
        let conflict = record_binding(
            &mut analyzer.arp_bindings,
            "10.4.0.1".to_string(),
            "02:00:00:00:04:02".to_string(),
            t0 + 10_000,
        );
        assert_eq!(conflict.as_deref(), Some("02:00:00:00:04:01"));
        // 冲突不覆盖原绑定，但刷新最近时间。
        assert_eq!(
            analyzer.arp_bindings.get("10.4.0.1").unwrap().value,
            "02:00:00:00:04:01"
        );
        assert_eq!(analyzer.prune_runtime_state(t0 + RUNTIME_TTL_MS - 1), 0);
        assert_eq!(
            analyzer.prune_runtime_state(t0 + RUNTIME_TTL_MS + 10_000),
            1
        );
        assert!(analyzer.arp_bindings.is_empty());
    }
}
