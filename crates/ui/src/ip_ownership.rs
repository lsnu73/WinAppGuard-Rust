//! IP 归属查询（Team Cymru WHOIS）：默认关闭，只向 whois.cymru.com:43 发送公网 IP。

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const OWNERSHIP_HOST: &str = "whois.cymru.com";
pub const OWNERSHIP_PORT: u16 = 43;
pub const MAX_IPS_PER_QUERY: usize = 50;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
pub const FAILURE_RETRY: Duration = Duration::from_secs(120);
pub const CACHE_CAPACITY: usize = 2000;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnershipState {
    Unknown,
    Known,
    NotCovered,
    Failed,
    LocalOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipInfo {
    pub state: OwnershipState,
    pub asn: String,
    pub as_name: String,
    pub country_code: String,
    pub prefix: String,
    pub registry: String,
    pub allocated: String,
    pub detail: String,
}

impl Default for OwnershipInfo {
    fn default() -> Self {
        Self {
            state: OwnershipState::Unknown,
            asn: String::new(),
            as_name: String::new(),
            country_code: String::new(),
            prefix: String::new(),
            registry: String::new(),
            allocated: String::new(),
            detail: String::new(),
        }
    }
}

impl OwnershipInfo {
    pub fn local_only() -> Self {
        Self {
            state: OwnershipState::LocalOnly,
            ..Self::default()
        }
    }

    pub fn not_covered() -> Self {
        Self {
            state: OwnershipState::NotCovered,
            ..Self::default()
        }
    }

    pub fn failed(detail: impl Into<String>) -> Self {
        Self {
            state: OwnershipState::Failed,
            detail: detail.into(),
            ..Self::default()
        }
    }

    #[allow(dead_code)]
    pub fn tooltip_text(&self, zh: bool) -> String {
        let header = if zh {
            "IP 归属（来源：whois.cymru.com）"
        } else {
            "IP ownership (source: whois.cymru.com)"
        };
        match self.state {
            OwnershipState::Unknown => String::new(),
            OwnershipState::LocalOnly => format!(
                "{header}\n{}",
                if zh {
                    "本机或局域网地址，未向外部查询。"
                } else {
                    "Local or private address; not queried externally."
                }
            ),
            OwnershipState::NotCovered => format!(
                "{header}\n{}",
                if zh {
                    "该地址不属于任何已分配的网络（自治系统）。"
                } else {
                    "This address is not covered by an allocated AS."
                }
            ),
            OwnershipState::Failed => format!(
                "{header}\n{}{}",
                if zh {
                    "查询失败："
                } else {
                    "Lookup failed: "
                },
                self.detail
            ),
            OwnershipState::Known => {
                let mut lines = vec![header.to_string()];
                if !self.country_code.is_empty() {
                    lines.push(format!(
                        "{}：{}",
                        if zh { "国家/地区" } else { "Country" },
                        self.country_code
                    ));
                }
                if !self.as_name.is_empty() {
                    lines.push(format!(
                        "{}：{}",
                        if zh { "AS 名称" } else { "AS name" },
                        self.as_name
                    ));
                }
                if !self.asn.is_empty() {
                    lines.push(format!(
                        "{}：{}",
                        if zh { "AS 号" } else { "ASN" },
                        self.asn
                    ));
                }
                if !self.prefix.is_empty() {
                    lines.push(format!(
                        "{}：{}",
                        if zh { "网段" } else { "Prefix" },
                        self.prefix
                    ));
                }
                if !self.registry.is_empty() {
                    let label = if zh { "注册局" } else { "Registry" };
                    if self.allocated.is_empty() {
                        lines.push(format!("{label}：{}", self.registry));
                    } else if zh {
                        lines.push(format!(
                            "{label}：{}（分配于 {}）",
                            self.registry, self.allocated
                        ));
                    } else {
                        lines.push(format!(
                            "{label}：{} (allocated {})",
                            self.registry, self.allocated
                        ));
                    }
                }
                lines.join("\n")
            }
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                ip
            }
        }
        other => other,
    }
}

/// 归一化地址字符串；IPv4-mapped IPv6 折叠为 IPv4，IPv6 使用标准压缩形式。
pub fn canonical_key(raw: &str) -> Option<String> {
    raw.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
        .ok()
        .map(|ip| canonical_ip(ip).to_string())
}

/// 只有公网可路由地址才会发送到外部服务。
pub fn is_queryable(ip: IpAddr) -> bool {
    let addr = canonical_ip(ip);
    match addr {
        IpAddr::V4(v4) => is_queryable_v4(v4),
        IpAddr::V6(v6) => is_queryable_v6(v6),
    }
}

fn is_queryable_v4(ip: Ipv4Addr) -> bool {
    let b = ip.octets();
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip == Ipv4Addr::new(255, 255, 255, 255)
    {
        return false;
    }
    if b[0] == 10
        || (b[0] == 172 && (16..=31).contains(&b[1]))
        || (b[0] == 192 && b[1] == 168)
        || (b[0] == 169 && b[1] == 254)
        || (b[0] == 100 && (64..=127).contains(&b[1]))
        || b[0] == 0
        || b[0] >= 224
    {
        return false;
    }
    true
}

fn is_queryable_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let b = ip.octets();
    // fe80::/9 覆盖链路本地及旧站点本地；fc00::/7 唯一本地；ff00::/8 组播。
    if b[0] == 0xFE && (b[1] & 0xC0) != 0 {
        return false;
    }
    if (b[0] & 0xFE) == 0xFC {
        return false;
    }
    if b[0] == 0xFF {
        return false;
    }
    true
}

pub fn build_request(addresses: &[String]) -> String {
    let mut out = String::from("begin\nverbose\n");
    for address in addresses {
        out.push_str(address.trim());
        out.push('\n');
    }
    out.push_str("end\n");
    out
}

fn is_asn_field(value: &str) -> bool {
    value.eq_ignore_ascii_case("NA")
        || (!value.is_empty() && value.chars().all(|c| c.is_ascii_digit()))
}

fn null_if_na(value: &str) -> String {
    if value.eq_ignore_ascii_case("NA") {
        String::new()
    } else {
        value.to_string()
    }
}

/// 解析 Cymru bulk 响应：`AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name`。
pub fn parse_response(response: &str) -> HashMap<String, OwnershipInfo> {
    let mut result = HashMap::new();
    for raw_line in response.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.to_ascii_lowercase().starts_with("bulk mode") {
            continue;
        }
        let fields: Vec<&str> = line.split('|').collect();
        if fields.len() < 7 {
            continue;
        }
        let asn_raw = fields[0].trim();
        if !is_asn_field(asn_raw) {
            continue;
        }
        let Some(key) = canonical_key(fields[1]) else {
            continue;
        };
        let asn = null_if_na(asn_raw);
        let country = null_if_na(fields[3].trim());
        let state = if asn.is_empty() && country.is_empty() {
            OwnershipState::NotCovered
        } else {
            OwnershipState::Known
        };
        result.insert(
            key,
            OwnershipInfo {
                state,
                asn,
                as_name: null_if_na(fields[6].trim()),
                country_code: country,
                prefix: null_if_na(fields[2].trim()),
                registry: null_if_na(fields[4].trim()),
                allocated: null_if_na(fields[5].trim()),
                detail: String::new(),
            },
        );
    }
    result
}

fn exchange(request: &str) -> Result<String, String> {
    let mut last_error = String::from("连接超时");
    let addrs: Vec<SocketAddr> = (OWNERSHIP_HOST, OWNERSHIP_PORT)
        .to_socket_addrs()
        .map_err(|err| format!("解析服务地址失败: {err}"))?
        .collect();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
                let _ = stream.set_write_timeout(Some(READ_TIMEOUT));
                if let Err(err) = stream.write_all(request.as_bytes()) {
                    last_error = format!("写入请求失败: {err}");
                    continue;
                }
                let _ = stream.flush();
                let mut response = Vec::new();
                let mut buffer = [0u8; 8192];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(n) => {
                            response.extend_from_slice(&buffer[..n]);
                            if response.len() >= MAX_RESPONSE_BYTES {
                                break;
                            }
                        }
                        Err(err) if !response.is_empty() => {
                            let _ = err;
                            break;
                        }
                        Err(err) => {
                            last_error = format!("读取响应失败或超时: {err}");
                            response.clear();
                            break;
                        }
                    }
                }
                if response.is_empty() {
                    continue;
                }
                return Ok(String::from_utf8_lossy(&response).into_owned());
            }
            Err(err) => {
                last_error = format!("连接失败: {err}");
            }
        }
    }
    Err(last_error)
}

fn query_chunk(chunk: &[String]) -> HashMap<String, OwnershipInfo> {
    let mut result = HashMap::new();
    let request = build_request(chunk);
    match exchange(&request) {
        Ok(response) => {
            for key in chunk {
                result.insert(key.clone(), OwnershipInfo::not_covered());
            }
            let parsed = parse_response(&response);
            for (key, info) in parsed {
                if result.contains_key(&key) {
                    result.insert(key, info);
                }
            }
        }
        Err(detail) => {
            for key in chunk {
                result.insert(key.clone(), OwnershipInfo::failed(detail.clone()));
            }
        }
    }
    result
}

struct CacheEntry {
    info: OwnershipInfo,
    fetched_at: Instant,
}

struct Cache {
    entries: HashMap<String, CacheEntry>,
    order: Vec<String>,
}

impl Cache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: Vec::new(),
        }
    }

    fn get(&self, key: &str) -> Option<OwnershipInfo> {
        let entry = self.entries.get(key)?;
        let ttl = if entry.info.state == OwnershipState::Failed {
            FAILURE_RETRY
        } else {
            CACHE_TTL
        };
        if entry.fetched_at.elapsed() >= ttl {
            return None;
        }
        Some(entry.info.clone())
    }

    fn insert(&mut self, key: String, info: OwnershipInfo) {
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= CACHE_CAPACITY {
                if let Some(oldest) = self.order.first().cloned() {
                    self.order.remove(0);
                    self.entries.remove(&oldest);
                }
            }
            self.order.push(key.clone());
        }
        self.entries.insert(
            key,
            CacheEntry {
                info,
                fetched_at: Instant::now(),
            },
        );
    }
}

/// 后台归属查询服务：缓存 + 受限并发；绝不阻塞 UI。
pub struct IpOwnershipService {
    cache: Arc<Mutex<Cache>>,
    pending: Arc<Mutex<HashSet<String>>>,
    tx: Sender<String>,
}

impl Default for IpOwnershipService {
    fn default() -> Self {
        Self::new()
    }
}

impl IpOwnershipService {
    pub fn new() -> Self {
        let cache = Arc::new(Mutex::new(Cache::new()));
        let pending = Arc::new(Mutex::new(HashSet::new()));
        let (tx, rx): (Sender<String>, Receiver<String>) = mpsc::channel();
        let worker_cache = cache.clone();
        let worker_pending = pending.clone();
        let _ = thread::Builder::new()
            .name("ui-ip-ownership".to_string())
            .spawn(move || worker_loop(rx, worker_cache, worker_pending));
        Self { cache, pending, tx }
    }

    /// 查询缓存；未知且可查询时入队后台，立即返回 None。
    pub fn lookup_or_enqueue(&self, raw: &str) -> Option<OwnershipInfo> {
        let key = canonical_key(raw)?;
        let ip: IpAddr = key.parse().ok()?;
        if !is_queryable(ip) {
            return Some(OwnershipInfo::local_only());
        }
        if let Some(info) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Some(info);
        }
        let should_enqueue = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone());
        if should_enqueue {
            let _ = self.tx.send(key);
        }
        None
    }

    #[cfg(test)]
    pub fn cached(&self, raw: &str) -> Option<OwnershipInfo> {
        let key = canonical_key(raw)?;
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
    }

    #[cfg(test)]
    pub fn pending_count(&self) -> usize {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    #[cfg(test)]
    pub(crate) fn insert_cached_for_test(&self, key: &str, info: OwnershipInfo) {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_string(), info);
    }
}

fn worker_loop(
    rx: Receiver<String>,
    cache: Arc<Mutex<Cache>>,
    pending: Arc<Mutex<HashSet<String>>>,
) {
    while let Ok(first) = rx.recv() {
        let mut chunk = vec![first];
        while chunk.len() < MAX_IPS_PER_QUERY {
            match rx.try_recv() {
                Ok(next) => chunk.push(next),
                Err(_) => break,
            }
        }
        let results = query_chunk(&chunk);
        {
            let mut cache_guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            for (key, info) in results {
                cache_guard.insert(key, info);
            }
        }
        {
            let mut pending_guard = pending.lock().unwrap_or_else(|e| e.into_inner());
            for key in &chunk {
                pending_guard.remove(key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_local_addresses_are_never_queryable() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "ff02::1",
            "::ffff:192.168.1.5",
        ] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(!is_queryable(parsed), "{ip} 不应发送到外部服务");
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(is_queryable(parsed), "{ip} 应可查询");
        }
    }

    #[test]
    fn request_format_and_batch_limit() {
        let request = build_request(&["8.8.8.8".to_string(), "1.1.1.1".to_string()]);
        assert_eq!(request, "begin\nverbose\n8.8.8.8\n1.1.1.1\nend\n");
        assert_eq!(MAX_IPS_PER_QUERY, 50);
        assert_eq!(OWNERSHIP_HOST, "whois.cymru.com");
        assert_eq!(OWNERSHIP_PORT, 43);
    }

    #[test]
    fn parses_cymru_rows_headers_na_and_unknown_ips() {
        let response = "Bulk mode; whois.cymru.com\nAS | IP | BGP Prefix | CC | Registry | Allocated | AS Name\n15169 | 8.8.8.8 | 8.8.8.0/24 | US | arin | 2023-12-28 | GOOGLE, US\nNA | 203.0.113.9 | NA | NA | NA | NA | NA\n15169 | 9.9.9.9 | 8.8.8.0/24 | US | arin | 2023-12-28 | OTHER\n";
        let parsed = parse_response(response);
        assert_eq!(parsed.len(), 3);
        let google = &parsed["8.8.8.8"];
        assert_eq!(google.state, OwnershipState::Known);
        assert_eq!(google.asn, "15169");
        assert_eq!(google.as_name, "GOOGLE, US");
        assert_eq!(google.country_code, "US");
        assert_eq!(google.prefix, "8.8.8.0/24");
        assert_eq!(google.registry, "arin");
        assert_eq!(google.allocated, "2023-12-28");
        let na = &parsed["203.0.113.9"];
        assert_eq!(na.state, OwnershipState::NotCovered);
        assert_eq!(na.asn, "");
        assert_eq!(na.as_name, "");
        // parse_response 解析全部响应行；query_chunk 会按请求列表过滤。
        assert!(parsed.contains_key("9.9.9.9"));
    }

    #[test]
    fn tooltips_have_required_header_and_known_fields() {
        let info = OwnershipInfo {
            state: OwnershipState::Known,
            asn: "15169".to_string(),
            as_name: "GOOGLE".to_string(),
            country_code: "US".to_string(),
            prefix: "8.8.8.0/24".to_string(),
            registry: "arin".to_string(),
            allocated: "2023-12-28".to_string(),
            detail: String::new(),
        };
        let zh = info.tooltip_text(true);
        assert!(zh.starts_with("IP 归属（来源：whois.cymru.com）"));
        assert!(zh.contains("AS 号：15169"));
        assert!(zh.contains("国家/地区：US"));
        let local = OwnershipInfo::local_only().tooltip_text(true);
        assert!(local.contains("本机或局域网地址"));
    }

    #[test]
    fn service_classifies_local_without_sending_and_caches_results() {
        let service = IpOwnershipService::new();
        let local = service
            .lookup_or_enqueue("192.168.1.10")
            .expect("local should be immediate");
        assert_eq!(local.state, OwnershipState::LocalOnly);
        assert_eq!(service.pending_count(), 0);
        assert!(service.lookup_or_enqueue("not-an-ip").is_none());

        service.insert_cached_for_test("8.8.8.8", OwnershipInfo::not_covered());
        assert_eq!(
            service.cached("8.8.8.8").map(|info| info.state),
            Some(OwnershipState::NotCovered)
        );
        let lookup = service.lookup_or_enqueue("8.8.8.8").unwrap();
        assert_eq!(lookup.state, OwnershipState::NotCovered);
        assert_eq!(service.pending_count(), 0);
    }

    #[test]
    fn cache_is_bounded_and_canonicalizes_ipv6() {
        assert_eq!(canonical_key("::ffff:8.8.8.8").as_deref(), Some("8.8.8.8"));
        assert_eq!(
            canonical_key("2001:4860:4860:0:0:0:0:8888").as_deref(),
            Some("2001:4860:4860::8888")
        );
        let service = IpOwnershipService::new();
        for index in 0..CACHE_CAPACITY + 10 {
            let key = format!("198.51.{}.{}", index / 250, index % 250 + 1);
            service.insert_cached_for_test(&key, OwnershipInfo::not_covered());
        }
        let cache = service.cache.lock().unwrap();
        assert!(cache.entries.len() <= CACHE_CAPACITY);
    }
}
