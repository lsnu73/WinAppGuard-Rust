//! IP 地理位置查询（ipwho.is）：默认关闭，仅向 ipwho.is:443 发送公网 IP。
//!
//! ASN/网段仍由 whois.cymru.com 提供；地理位置、运营商与经纬度由 ipwho.is 提供，
//! 解决 WHOIS 注册国家与 IP 实际接入地不一致的问题。

use crate::ip_ownership::{canonical_key, is_queryable, OwnershipInfo, OwnershipState};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub mod map;
mod detail;
mod map_data;

pub const GEO_HOST: &str = "ipwho.is";
pub const GEO_PORT: u16 = 443;
pub const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
pub const FAILURE_RETRY: Duration = Duration::from_secs(120);
pub const CACHE_CAPACITY: usize = 2000;
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
#[cfg(windows)]
const CONNECT_TIMEOUT_MS: i32 = 3_000;
#[cfg(windows)]
const SEND_TIMEOUT_MS: i32 = 5_000;
#[cfg(windows)]
const READ_TIMEOUT_MS: i32 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoState {
    Unknown,
    Known,
    Failed,
    LocalOnly,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GeoInfo {
    pub state: GeoState,
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub isp: String,
    pub org: String,
    pub asn: String,
    pub latitude: f64,
    pub longitude: f64,
    pub detail: String,
}

impl Default for GeoInfo {
    fn default() -> Self {
        Self {
            state: GeoState::Unknown,
            ip: String::new(),
            country: String::new(),
            country_code: String::new(),
            region: String::new(),
            city: String::new(),
            isp: String::new(),
            org: String::new(),
            asn: String::new(),
            latitude: 0.0,
            longitude: 0.0,
            detail: String::new(),
        }
    }
}

impl GeoInfo {
    pub fn local_only() -> Self {
        Self {
            state: GeoState::LocalOnly,
            ..Self::default()
        }
    }

    pub fn failed(detail: impl Into<String>) -> Self {
        Self {
            state: GeoState::Failed,
            detail: detail.into(),
            ..Self::default()
        }
    }
}

/// 构造地理位置查询地址；仅接受已归一化的 IP 字符串。
pub fn build_geo_url(ip: &str) -> String {
    format!("https://{GEO_HOST}/{}", ip.trim())
}

fn build_geo_path(ip: &str) -> String {
    let url = build_geo_url(ip);
    url.strip_prefix(&format!("https://{GEO_HOST}"))
        .unwrap_or("/")
        .to_string()
}

fn json_text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string()
}

fn json_number_text(value: &Value) -> String {
    match value {
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.trim().to_string(),
        _ => String::new(),
    }
}

/// 解析 ipwho.is 响应；验证成功标记与经纬度范围，失败时返回 `Failed(detail)`。
pub fn parse_geo_response(expected_ip: &str, body: &str) -> GeoInfo {
    let value: Value = match serde_json::from_str(body) {
        Ok(value) => value,
        Err(_) => return GeoInfo::failed("响应解析失败"),
    };
    match value.get("success").and_then(Value::as_bool) {
        Some(true) => {}
        Some(false) => {
            let message = json_text(&value, "message");
            return GeoInfo::failed(if message.is_empty() {
                "查询失败".to_string()
            } else {
                message
            });
        }
        None => return GeoInfo::failed("响应缺少状态"),
    }
    let latitude = value.get("latitude").and_then(Value::as_f64);
    let longitude = value.get("longitude").and_then(Value::as_f64);
    let (Some(latitude), Some(longitude)) = (latitude, longitude) else {
        return GeoInfo::failed("缺少经纬度");
    };
    if !latitude.is_finite()
        || !longitude.is_finite()
        || !(-90.0..=90.0).contains(&latitude)
        || !(-180.0..=180.0).contains(&longitude)
    {
        return GeoInfo::failed("经纬度超出范围");
    }
    let connection = value.get("connection");
    let asn = connection
        .and_then(|connection| connection.get("asn"))
        .map(json_number_text)
        .unwrap_or_default();
    let org = connection
        .map(|connection| json_text(connection, "org"))
        .unwrap_or_default();
    let mut isp = connection
        .map(|connection| json_text(connection, "isp"))
        .unwrap_or_default();
    if isp.is_empty() {
        isp = org.clone();
    }
    let key = canonical_key(expected_ip).unwrap_or_else(|| expected_ip.trim().to_string());
    GeoInfo {
        state: GeoState::Known,
        ip: key,
        country: json_text(&value, "country"),
        country_code: json_text(&value, "country_code").to_ascii_uppercase(),
        region: json_text(&value, "region"),
        city: json_text(&value, "city"),
        isp,
        org,
        asn,
        latitude,
        longitude,
        detail: String::new(),
    }
}

/// 把 ASN 归一化为 `AS8075` 形式；空值或 NA 返回 `N/A`。
pub fn format_asn(asn: &str) -> String {
    let trimmed = asn.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("NA") {
        return "N/A".to_string();
    }
    let digits = if trimmed
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("as"))
    {
        trimmed[2..].trim()
    } else {
        trimmed
    };
    if !digits.is_empty() && digits.chars().all(|ch| ch.is_ascii_digit()) {
        format!("AS{digits}")
    } else {
        trimmed.to_string()
    }
}

/// 经纬度展示顺序与参考界面一致：经度在前、纬度在后，保留 6 位小数。
pub fn format_coordinates(longitude: f64, latitude: f64) -> String {
    fn normalize(value: f64) -> f64 {
        if value == 0.0 {
            0.0
        } else {
            value
        }
    }
    format!(
        "{:.6}, {:.6}",
        normalize(longitude),
        normalize(latitude)
    )
}

/// 由 BGP 前缀推导 IPv4 广播地址；IPv6、非法或缺失前缀返回 None。
pub fn broadcast_address(prefix: &str) -> Option<String> {
    let trimmed = prefix.trim();
    let (address, bits) = trimmed.split_once('/')?;
    let bits: u8 = bits.trim().parse().ok()?;
    if bits > 32 {
        return None;
    }
    let ip: std::net::Ipv4Addr = address.trim().parse().ok()?;
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    let broadcast = u32::from(ip) | !mask;
    Some(std::net::Ipv4Addr::from(broadcast).to_string())
}

fn display_country(code: &str, fallback: &str, zh: bool) -> String {
    let code = code.trim();
    if let Some(name) = map::country_display_name(code, zh) {
        return name.to_string();
    }
    let fallback = fallback.trim();
    if !fallback.is_empty() {
        return fallback.to_string();
    }
    if let Some(name) = map::country_display_name(code, !zh) {
        return name.to_string();
    }
    code.to_ascii_uppercase()
}

/// 地理位置文本：国家/地区/城市（去重后以 `/` 连接），国家代码优先本地化。
pub fn format_geo_location(geo: &GeoInfo, zh: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    let raw_country = geo.country.trim();
    let raw_region = geo.region.trim();
    let raw_city = geo.city.trim();
    let country = display_country(&geo.country_code, raw_country, zh);
    if !country.is_empty() {
        parts.push(country);
    }
    if !raw_region.is_empty()
        && !raw_region.eq_ignore_ascii_case(raw_country)
        && !parts
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(raw_region))
    {
        parts.push(raw_region.to_string());
    }
    if !raw_city.is_empty()
        && !raw_city.eq_ignore_ascii_case(raw_country)
        && !raw_city.eq_ignore_ascii_case(raw_region)
        && !parts
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(raw_city))
    {
        parts.push(raw_city.to_string());
    }
    if parts.is_empty() {
        "N/A".to_string()
    } else {
        parts.join("/")
    }
}

/// 运营商：优先 ISP，缺失时退回 org。
pub fn geo_operator(geo: &GeoInfo) -> String {
    let isp = geo.isp.trim();
    if !isp.is_empty() {
        isp.to_string()
    } else {
        geo.org.trim().to_string()
    }
}

fn non_empty_or_na(value: String) -> String {
    if value.trim().is_empty() {
        "N/A".to_string()
    } else {
        value
    }
}

/// IP 详情卡片「基础信息」六项：IP 地址、地理位置、ASN、运营商、经纬度、广播 IP。
pub fn detail_rows(
    zh: bool,
    ip: &str,
    ownership: Option<&OwnershipInfo>,
    geo: Option<&GeoInfo>,
) -> Vec<(&'static str, String)> {
    let local = ownership.is_some_and(|info| info.state == OwnershipState::LocalOnly)
        || geo.is_some_and(|info| info.state == GeoState::LocalOnly);
    let geo_known = geo.filter(|info| info.state == GeoState::Known);
    let ownership_known = ownership.filter(|info| info.state == OwnershipState::Known);
    let pending = if zh { "查询中…" } else { "Looking up…" };

    let location = if local {
        if zh {
            "本机或局域网地址".to_string()
        } else {
            "Local or LAN address".to_string()
        }
    } else if let Some(info) = geo_known {
        format_geo_location(info, zh)
    } else if geo.is_some_and(|info| info.state == GeoState::Failed) {
        "N/A".to_string()
    } else {
        pending.to_string()
    };

    let asn = geo_known
        .map(|info| info.asn.as_str())
        .filter(|asn| !asn.trim().is_empty())
        .or_else(|| {
            ownership_known
                .map(|info| info.asn.as_str())
                .filter(|asn| !asn.trim().is_empty())
        })
        .map(format_asn)
        .unwrap_or_else(|| "N/A".to_string());

    let operator = geo_known
        .map(geo_operator)
        .filter(|operator| !operator.is_empty())
        .or_else(|| {
            ownership_known
                .map(|info| info.as_name.trim().to_string())
                .filter(|name| !name.is_empty())
        })
        .unwrap_or_else(|| "N/A".to_string());

    let coordinates = geo_known
        .map(|info| format_coordinates(info.longitude, info.latitude))
        .unwrap_or_else(|| "N/A".to_string());

    let broadcast = ownership_known
        .and_then(|info| broadcast_address(&info.prefix))
        .unwrap_or_else(|| "N/A".to_string());

    if zh {
        vec![
            ("IP 地址", ip.to_string()),
            ("地理位置", non_empty_or_na(location)),
            ("ASN", non_empty_or_na(asn)),
            ("运营商", non_empty_or_na(operator)),
            ("经纬度", non_empty_or_na(coordinates)),
            ("广播 IP", non_empty_or_na(broadcast)),
        ]
    } else {
        vec![
            ("IP address", ip.to_string()),
            ("Location", non_empty_or_na(location)),
            ("ASN", non_empty_or_na(asn)),
            ("ISP", non_empty_or_na(operator)),
            ("Coordinates", non_empty_or_na(coordinates)),
            ("Broadcast IP", non_empty_or_na(broadcast)),
        ]
    }
}

/// 合并 Cymru 归属与 ipwho.is 地理位置后的悬停提示文本。
pub fn combined_ip_tooltip(
    zh: bool,
    ownership: Option<&OwnershipInfo>,
    geo: Option<&GeoInfo>,
) -> String {
    let header = if zh {
        "IP 归属（来源：whois.cymru.com / ipwho.is）"
    } else {
        "IP ownership (sources: whois.cymru.com / ipwho.is)"
    };
    if ownership.is_some_and(|info| info.state == OwnershipState::LocalOnly)
        || geo.is_some_and(|info| info.state == GeoState::LocalOnly)
    {
        return format!(
            "{header}\n{}",
            if zh {
                "本机或局域网地址，未向外部查询。"
            } else {
                "Local or private address; not queried externally."
            }
        );
    }
    let mut lines = vec![header.to_string()];
    let geo_known = geo.filter(|info| info.state == GeoState::Known);
    let ownership_known = ownership.filter(|info| info.state == OwnershipState::Known);

    let location_label = if zh { "地理位置" } else { "Location" };
    match geo {
        Some(info) if info.state == GeoState::Known => {
            lines.push(format!(
                "{location_label}：{}",
                format_geo_location(info, zh)
            ));
            let operator = geo_operator(info);
            if !operator.is_empty() {
                lines.push(format!(
                    "{}：{}",
                    if zh { "运营商" } else { "ISP" },
                    operator
                ));
            }
            if !info.asn.trim().is_empty() {
                lines.push(format!("ASN：{}", format_asn(&info.asn)));
            }
            lines.push(format!(
                "{}：{}",
                if zh { "经纬度" } else { "Coordinates" },
                format_coordinates(info.longitude, info.latitude)
            ));
        }
        Some(info) if info.state == GeoState::Failed => {
            lines.push(format!(
                "{location_label}：{}{}",
                if zh { "查询失败：" } else { "Lookup failed: " },
                info.detail
            ));
        }
        _ => {
            if ownership.is_none() && geo.is_none() {
                lines.push(if zh {
                    "查询中…".to_string()
                } else {
                    "Looking up…".to_string()
                });
            } else if ownership.is_some_and(|info| info.state == OwnershipState::Failed) {
                lines.push(format!(
                    "{}{}",
                    if zh { "查询失败：" } else { "Lookup failed: " },
                    ownership.map(|info| info.detail.trim()).unwrap_or("")
                ));
            } else {
                lines.push(format!(
                    "{location_label}：{}",
                    if zh { "查询中…" } else { "Looking up…" }
                ));
            }
        }
    }

    if let Some(info) = ownership_known {
        if geo.is_none() && !info.country_code.trim().is_empty() {
            lines.push(format!(
                "{}：{}",
                if zh {
                    "注册国家/地区"
                } else {
                    "Registered country"
                },
                display_country(&info.country_code, "", zh)
            ));
        }
        if !info.as_name.trim().is_empty() {
            lines.push(format!(
                "{}：{}",
                if zh { "AS 名称" } else { "AS name" },
                info.as_name.trim()
            ));
        }
        if geo_known.is_none() && !info.asn.trim().is_empty() {
            lines.push(format!("ASN：{}", format_asn(&info.asn)));
        }
        if !info.prefix.trim().is_empty() {
            lines.push(format!(
                "{}：{}",
                if zh { "网段" } else { "Prefix" },
                info.prefix.trim()
            ));
        }
        if !info.registry.trim().is_empty() {
            let label = if zh { "注册局" } else { "Registry" };
            if info.allocated.trim().is_empty() {
                lines.push(format!("{label}：{}", info.registry.trim()));
            } else if zh {
                lines.push(format!(
                    "{label}：{}（分配于 {}）",
                    info.registry.trim(),
                    info.allocated.trim()
                ));
            } else {
                lines.push(format!(
                    "{label}：{} (allocated {})",
                    info.registry.trim(),
                    info.allocated.trim()
                ));
            }
        }
    }

    if lines.len() == 1 {
        let failure = ownership
            .filter(|info| info.state == OwnershipState::Failed)
            .map(|info| info.detail.clone())
            .or_else(|| {
                geo.filter(|info| info.state == GeoState::Failed)
                    .map(|info| info.detail.clone())
            });
        match failure {
            Some(detail) if !detail.trim().is_empty() => lines.push(format!(
                "{}{}",
                if zh { "查询失败：" } else { "Lookup failed: " },
                detail.trim()
            )),
            _ => lines.push(if zh {
                "查询中…".to_string()
            } else {
                "Looking up…".to_string()
            }),
        }
    }
    lines.join("\n")
}

#[cfg(windows)]
fn win_http_error(action: &str) -> String {
    format!("{action}: {}", std::io::Error::last_os_error())
}

#[cfg(windows)]
fn https_get(host: &str, path: &str) -> Result<String, String> {
    use windows_sys::Win32::Networking::WinHttp::*;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }
    struct Handle(*mut core::ffi::c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: 句柄由 WinHTTP 创建且仅在此处关闭一次。
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let agent = wide("WinAppGuard");
    // SAFETY: agent 为 NUL 结尾 UTF-16；返回句柄在使用前检查非空。
    let session = unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if session.is_null() {
        return Err(win_http_error("WinHTTP 初始化失败"));
    }
    let session = Handle(session);
    // SAFETY: session 有效，超时参数为毫秒。
    unsafe {
        WinHttpSetTimeouts(
            session.0,
            CONNECT_TIMEOUT_MS,
            CONNECT_TIMEOUT_MS,
            SEND_TIMEOUT_MS,
            READ_TIMEOUT_MS,
        );
    }
    let host_w = wide(host);
    // SAFETY: host_w 以 NUL 结尾，session 有效。
    let connect = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), GEO_PORT, 0) };
    if connect.is_null() {
        return Err(win_http_error("WinHTTP 连接主机失败"));
    }
    let connect = Handle(connect);
    let verb = wide("GET");
    let object = wide(path);
    // SAFETY: 参数字符串均以 NUL 结尾，connect 有效。
    let request = unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb.as_ptr(),
            object.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        )
    };
    if request.is_null() {
        return Err(win_http_error("WinHTTP 创建请求失败"));
    }
    let request = Handle(request);
    // SAFETY: request 有效，GET 请求无请求体与额外头。
    let ok = unsafe {
        WinHttpSendRequest(
            request.0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            0,
            0,
        )
    };
    if ok == 0 {
        return Err(win_http_error("发送请求失败"));
    }
    // SAFETY: request 有效。
    let ok = unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) };
    if ok == 0 {
        return Err(win_http_error("读取响应头失败或超时"));
    }
    let mut status: u32 = 0;
    let mut status_len = std::mem::size_of::<u32>() as u32;
    // SAFETY: 状态码输出缓冲为 u32 且长度正确。
    let ok = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut status as *mut u32).cast(),
            &mut status_len,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(win_http_error("读取 HTTP 状态码失败"));
    }
    if status != 200 {
        return Err(format!("服务返回 HTTP {status}"));
    }
    let mut body = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let mut read: u32 = 0;
        // SAFETY: buffer 可写，read 为有效输出指针。
        let ok = unsafe {
            WinHttpReadData(
                request.0,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut read,
            )
        };
        if ok == 0 {
            return Err(win_http_error("读取响应失败"));
        }
        if read == 0 {
            break;
        }
        body.extend_from_slice(&buffer[..read as usize]);
        if body.len() > MAX_RESPONSE_BYTES {
            return Err("响应过大".to_string());
        }
    }
    String::from_utf8(body).map_err(|_| "响应不是有效 UTF-8".to_string())
}

#[cfg(not(windows))]
fn https_get(_host: &str, _path: &str) -> Result<String, String> {
    Err("当前平台不支持 HTTPS 请求".to_string())
}

fn query_one(key: &str) -> GeoInfo {
    let path = build_geo_path(key);
    match https_get(GEO_HOST, &path) {
        Ok(body) => parse_geo_response(key, &body),
        Err(detail) => GeoInfo::failed(detail),
    }
}

struct CacheEntry {
    info: GeoInfo,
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

    fn get(&self, key: &str) -> Option<GeoInfo> {
        let entry = self.entries.get(key)?;
        let ttl = if entry.info.state == GeoState::Failed {
            FAILURE_RETRY
        } else {
            CACHE_TTL
        };
        if entry.fetched_at.elapsed() >= ttl {
            return None;
        }
        Some(entry.info.clone())
    }

    fn insert(&mut self, key: String, info: GeoInfo) {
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

/// 后台地理位置查询服务：缓存 + 单线程顺序请求；绝不阻塞 UI。
pub struct IpGeoService {
    cache: Arc<Mutex<Cache>>,
    pending: Arc<Mutex<HashSet<String>>>,
    tx: Sender<String>,
}

impl Default for IpGeoService {
    fn default() -> Self {
        Self::new()
    }
}

impl IpGeoService {
    pub fn new() -> Self {
        let cache = Arc::new(Mutex::new(Cache::new()));
        let pending = Arc::new(Mutex::new(HashSet::new()));
        let (tx, rx): (Sender<String>, Receiver<String>) = mpsc::channel();
        let worker_cache = cache.clone();
        let worker_pending = pending.clone();
        let _ = thread::Builder::new()
            .name("ui-ip-geo".to_string())
            .spawn(move || worker_loop(rx, worker_cache, worker_pending));
        Self { cache, pending, tx }
    }

    /// 查询缓存；本地地址直接返回 LocalOnly，未知公网 IP 入队后台并立即返回 None。
    pub fn lookup_or_enqueue(&self, raw: &str) -> Option<GeoInfo> {
        let key = canonical_key(raw)?;
        let ip: std::net::IpAddr = key.parse().ok()?;
        if !is_queryable(ip) {
            return Some(GeoInfo::local_only());
        }
        if let Some(info) = self
            .cache
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&key)
        {
            return Some(info);
        }
        let should_enqueue = self
            .pending
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .insert(key.clone());
        if should_enqueue {
            let _ = self.tx.send(key);
        }
        None
    }

    #[cfg(test)]
    pub fn cached(&self, raw: &str) -> Option<GeoInfo> {
        let key = canonical_key(raw)?;
        self.cache
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&key)
    }

    #[cfg(test)]
    pub fn pending_count(&self) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len()
    }

    #[cfg(test)]
    pub(crate) fn insert_cached_for_test(&self, key: &str, info: GeoInfo) {
        self.cache
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .insert(key.to_string(), info);
    }
}

fn worker_loop(
    rx: Receiver<String>,
    cache: Arc<Mutex<Cache>>,
    pending: Arc<Mutex<HashSet<String>>>,
) {
    while let Ok(key) = rx.recv() {
        let info = query_one(&key);
        {
            let mut cache_guard = cache.lock().unwrap_or_else(|err| err.into_inner());
            cache_guard.insert(key.clone(), info);
        }
        {
            let mut pending_guard = pending.lock().unwrap_or_else(|err| err.into_inner());
            pending_guard.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    const SINGAPORE_JSON: &str = r#"{
        "ip":"4.145.79.81","success":true,"type":"IPv4","continent":"Asia",
        "country":"Singapore","country_code":"SG","region":"Central Singapore",
        "region_code":"01","city":"Singapore","latitude":1.2896652,"longitude":103.8500661,
        "connection":{"asn":8075,"org":"Microsoft Corporation","isp":"Microsoft Corporation","domain":"microsoft.com"}
    }"#;

    fn known_ownership() -> OwnershipInfo {
        OwnershipInfo {
            state: OwnershipState::Known,
            asn: "8075".to_string(),
            as_name: "MICROSOFT-CORP-MSN-AS-BLOCK".to_string(),
            country_code: "US".to_string(),
            prefix: "4.145.79.0/24".to_string(),
            registry: "arin".to_string(),
            allocated: "2014-03-12".to_string(),
            detail: String::new(),
        }
    }

    fn known_geo() -> GeoInfo {
        parse_geo_response("4.145.79.81", SINGAPORE_JSON)
    }

    #[test]
    fn geo_url_is_fixed_https_host() {
        assert_eq!(build_geo_url("8.8.8.8"), "https://ipwho.is/8.8.8.8");
        assert_eq!(
            build_geo_url("2001:4860:4860::8888"),
            "https://ipwho.is/2001:4860:4860::8888"
        );
        assert_eq!(GEO_HOST, "ipwho.is");
        assert_eq!(GEO_PORT, 443);
    }

    #[test]
    fn parses_successful_geo_response_for_singapore() {
        let info = parse_geo_response("4.145.79.81", SINGAPORE_JSON);
        assert_eq!(info.state, GeoState::Known);
        assert_eq!(info.ip, "4.145.79.81");
        assert_eq!(info.country, "Singapore");
        assert_eq!(info.country_code, "SG");
        assert_eq!(info.region, "Central Singapore");
        assert_eq!(info.city, "Singapore");
        assert_eq!(info.asn, "8075");
        assert_eq!(info.isp, "Microsoft Corporation");
        assert_eq!(info.org, "Microsoft Corporation");
        assert!((info.latitude - 1.2896652).abs() < 1e-9);
        assert!((info.longitude - 103.8500661).abs() < 1e-9);
    }

    #[test]
    fn parse_geo_response_normalizes_expected_ip_and_falls_back_isp_to_org() {
        let body = r#"{"success":true,"country":"Japan","country_code":"jp","region":"","city":"Tokyo",
            "latitude":35.6,"longitude":139.7,"connection":{"asn":"64500","org":"Example Org","isp":""}}"#;
        let info = parse_geo_response("::ffff:8.8.8.8", body);
        assert_eq!(info.state, GeoState::Known);
        assert_eq!(info.ip, "8.8.8.8");
        assert_eq!(info.country_code, "JP");
        assert_eq!(info.asn, "64500");
        assert_eq!(info.isp, "Example Org");
        assert_eq!(info.org, "Example Org");
    }

    #[test]
    fn parse_geo_response_handles_failures_and_invalid_coordinates() {
        let refused = parse_geo_response(
            "8.8.8.8",
            r#"{"success":false,"message":"Reserved range"}"#,
        );
        assert_eq!(refused.state, GeoState::Failed);
        assert_eq!(refused.detail, "Reserved range");

        let missing_message = parse_geo_response("8.8.8.8", r#"{"success":false}"#);
        assert_eq!(missing_message.state, GeoState::Failed);
        assert_eq!(missing_message.detail, "查询失败");

        let invalid_json = parse_geo_response("8.8.8.8", "not json");
        assert_eq!(invalid_json.state, GeoState::Failed);

        let missing_coords = parse_geo_response(
            "8.8.8.8",
            r#"{"success":true,"country":"US","country_code":"US"}"#,
        );
        assert_eq!(missing_coords.state, GeoState::Failed);
        assert_eq!(missing_coords.detail, "缺少经纬度");

        let out_of_range = parse_geo_response(
            "8.8.8.8",
            r#"{"success":true,"country":"US","latitude":95.0,"longitude":0.0}"#,
        );
        assert_eq!(out_of_range.state, GeoState::Failed);
        assert_eq!(out_of_range.detail, "经纬度超出范围");

        let missing_status = parse_geo_response("8.8.8.8", r#"{"latitude":1.0,"longitude":2.0}"#);
        assert_eq!(missing_status.state, GeoState::Failed);
    }

    #[test]
    fn parse_geo_response_tolerates_missing_connection() {
        let info = parse_geo_response(
            "1.1.1.1",
            r#"{"success":true,"country":"Australia","country_code":"AU","latitude":-33.86,"longitude":151.2}"#,
        );
        assert_eq!(info.state, GeoState::Known);
        assert_eq!(info.asn, "");
        assert_eq!(info.isp, "");
        assert_eq!(info.org, "");
        assert_eq!(format_geo_location(&info, true), "澳大利亚");
    }

    #[test]
    fn formats_asn_consistently() {
        assert_eq!(format_asn("8075"), "AS8075");
        assert_eq!(format_asn("AS8075"), "AS8075");
        assert_eq!(format_asn("as8075"), "AS8075");
        assert_eq!(format_asn(" 15169 "), "AS15169");
        assert_eq!(format_asn(""), "N/A");
        assert_eq!(format_asn("NA"), "N/A");
        assert_eq!(format_asn("custom"), "custom");
    }

    #[test]
    fn formats_coordinates_longitude_first() {
        assert_eq!(
            format_coordinates(103.8500661, 1.2896652),
            "103.850066, 1.289665"
        );
        assert_eq!(format_coordinates(-0.0, -0.0000001), "0.000000, -0.000000");
    }

    #[test]
    fn derives_broadcast_address_from_ipv4_prefix() {
        assert_eq!(
            broadcast_address("4.145.79.0/24").as_deref(),
            Some("4.145.79.255")
        );
        assert_eq!(
            broadcast_address("8.8.8.0/24").as_deref(),
            Some("8.8.8.255")
        );
        assert_eq!(
            broadcast_address("192.168.1.10/24").as_deref(),
            Some("192.168.1.255")
        );
        assert_eq!(broadcast_address("10.0.0.1/32").as_deref(), Some("10.0.0.1"));
        assert_eq!(broadcast_address("0.0.0.0/0").as_deref(), Some("255.255.255.255"));
        assert_eq!(broadcast_address("2001:db8::/32"), None);
        assert_eq!(broadcast_address("4.145.79.0/33"), None);
        assert_eq!(broadcast_address("NA"), None);
        assert_eq!(broadcast_address(""), None);
    }

    #[test]
    fn formats_localized_location_with_deduplication() {
        let geo = known_geo();
        let zh = format_geo_location(&geo, true);
        assert_eq!(zh, "新加坡/Central Singapore");
        let en = format_geo_location(&geo, false);
        assert_eq!(en, "Singapore/Central Singapore");

        let duplicate = GeoInfo {
            country_code: "SG".to_string(),
            country: "Singapore".to_string(),
            region: "Singapore".to_string(),
            city: "Singapore".to_string(),
            ..GeoInfo::default()
        };
        assert_eq!(format_geo_location(&duplicate, true), "新加坡");

        let unknown = GeoInfo::default();
        assert_eq!(format_geo_location(&unknown, true), "N/A");
    }

    #[test]
    fn detail_rows_match_reference_card_fields() {
        let ownership = known_ownership();
        let geo = known_geo();
        let rows = detail_rows(true, "4.145.79.81", Some(&ownership), Some(&geo));
        let labels: Vec<&str> = rows.iter().map(|(label, _)| *label).collect();
        assert_eq!(
            labels,
            vec!["IP 地址", "地理位置", "ASN", "运营商", "经纬度", "广播 IP"]
        );
        assert_eq!(rows[0].1, "4.145.79.81");
        assert_eq!(rows[1].1, "新加坡/Central Singapore");
        assert_eq!(rows[2].1, "AS8075");
        assert_eq!(rows[3].1, "Microsoft Corporation");
        assert_eq!(rows[4].1, "103.850066, 1.289665");
        assert_eq!(rows[5].1, "4.145.79.255");
    }

    #[test]
    fn detail_rows_fall_back_to_ownership_and_pending_states() {
        let ownership = known_ownership();
        let rows = detail_rows(true, "4.145.79.81", Some(&ownership), None);
        assert_eq!(rows[1].1, "查询中…");
        assert_eq!(rows[2].1, "AS8075");
        assert_eq!(rows[3].1, "MICROSOFT-CORP-MSN-AS-BLOCK");
        assert_eq!(rows[4].1, "N/A");
        assert_eq!(rows[5].1, "4.145.79.255");

        let failed = GeoInfo::failed("超时");
        let rows = detail_rows(true, "4.145.79.81", Some(&ownership), Some(&failed));
        assert_eq!(rows[1].1, "N/A");

        let local = detail_rows(
            true,
            "192.168.1.1",
            Some(&OwnershipInfo::local_only()),
            Some(&GeoInfo::local_only()),
        );
        assert_eq!(local[1].1, "本机或局域网地址");
        assert_eq!(local[2].1, "N/A");
        assert_eq!(local[3].1, "N/A");
        assert_eq!(local[4].1, "N/A");
        assert_eq!(local[5].1, "N/A");

        let en = detail_rows(false, "4.145.79.81", Some(&ownership), Some(&known_geo()));
        assert_eq!(en[0].0, "IP address");
        assert_eq!(en[4].0, "Coordinates");
    }

    #[test]
    fn combined_tooltip_prefers_geo_location_over_cymru_registration_country() {
        let ownership = known_ownership();
        let geo = known_geo();
        let text = combined_ip_tooltip(true, Some(&ownership), Some(&geo));
        assert!(text.starts_with("IP 归属（来源：whois.cymru.com / ipwho.is）"));
        assert!(text.contains("地理位置：新加坡/Central Singapore"));
        assert!(text.contains("ASN：AS8075"));
        assert!(text.contains("运营商：Microsoft Corporation"));
        assert!(text.contains("经纬度：103.850066, 1.289665"));
        assert!(text.contains("网段：4.145.79.0/24"));
        // 地理位置已知时不再显示 Cymru 的注册国家 US，避免与新加坡冲突。
        assert!(!text.contains("注册国家/地区"));
        assert!(!text.contains("：US"));

        let local = combined_ip_tooltip(
            true,
            Some(&OwnershipInfo::local_only()),
            Some(&GeoInfo::local_only()),
        );
        assert!(local.contains("本机或局域网地址"));
    }

    #[test]
    fn combined_tooltip_handles_pending_failed_and_fallback() {
        let pending = combined_ip_tooltip(true, None, None);
        assert!(pending.starts_with("IP 归属（来源：whois.cymru.com / ipwho.is）"));
        assert!(pending.contains("查询中…"));
        assert!(combined_ip_tooltip(false, None, None).contains("Looking up…"));

        let ownership = known_ownership();
        let text = combined_ip_tooltip(true, Some(&ownership), None);
        assert!(text.contains("地理位置：查询中…"));
        assert!(text.contains("注册国家/地区：美国"));
        assert!(text.contains("ASN：AS8075"));

        let failed_geo = GeoInfo::failed("连接超时");
        let text = combined_ip_tooltip(true, Some(&ownership), Some(&failed_geo));
        assert!(text.contains("地理位置：查询失败：连接超时"));
        assert!(text.contains("网段：4.145.79.0/24"));
        assert!(!text.contains("注册国家/地区"));
    }

    #[test]
    fn service_marks_local_addresses_without_sending_and_caches_public_results() {
        let service = IpGeoService::new();
        let local = service
            .lookup_or_enqueue("192.168.1.10")
            .expect("local should be immediate");
        assert_eq!(local.state, GeoState::LocalOnly);
        assert_eq!(service.pending_count(), 0);
        assert!(service.lookup_or_enqueue("not-an-ip").is_none());

        service.insert_cached_for_test("8.8.8.8", known_geo());
        assert_eq!(
            service.cached("8.8.8.8").map(|info| info.state),
            Some(GeoState::Known)
        );
        let lookup = service.lookup_or_enqueue("8.8.8.8").unwrap();
        assert_eq!(lookup.state, GeoState::Known);
        assert_eq!(lookup.country_code, "SG");
        assert_eq!(service.pending_count(), 0);
    }

    #[test]
    fn geo_cache_is_bounded_and_canonicalizes_ipv6() {
        let service = IpGeoService::new();
        for index in 0..CACHE_CAPACITY + 10 {
            let key = format!("198.51.{}.{}", index / 250, index % 250 + 1);
            service.insert_cached_for_test(&key, GeoInfo::local_only());
        }
        let cache = service.cache.lock().unwrap();
        assert!(cache.entries.len() <= CACHE_CAPACITY);
        drop(cache);

        service.insert_cached_for_test(
            &canonical_key("2001:4860:4860:0:0:0:0:8888").unwrap(),
            known_geo(),
        );
        assert_eq!(
            service
                .lookup_or_enqueue("2001:4860:4860::8888")
                .map(|info| info.state),
            Some(GeoState::Known)
        );
    }

    #[test]
    fn local_detection_is_consistent_with_privacy_filter() {
        for address in ["127.0.0.1", "10.0.0.1", "::1", "fe80::1", "::ffff:192.168.1.5"] {
            let ip: IpAddr = address.parse().unwrap();
            assert!(!is_queryable(ip));
        }
    }
}
