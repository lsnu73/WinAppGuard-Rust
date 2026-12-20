use super::*;
use crate::ip_geo::{combined_ip_tooltip, IpGeoService};

pub(crate) fn ownership_tooltip(
    lang: Lang,
    enabled: bool,
    ownership: &IpOwnershipService,
    geo: &IpGeoService,
    raw_ip: &str,
) -> Option<String> {
    if !enabled {
        return None;
    }
    let ip = raw_ip
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<std::net::IpAddr>()
        .ok()?;
    let key = ip.to_string();
    let ownership_info = ownership.lookup_or_enqueue(&key);
    let geo_info = geo.lookup_or_enqueue(&key);
    Some(combined_ip_tooltip(
        lang == Lang::Zh,
        ownership_info.as_ref(),
        geo_info.as_ref(),
    ))
}

/// 远端 IP 单元格：开启归属查询时可悬浮查看合并信息、点击打开地理位置详情弹窗。
pub(crate) fn remote_ip_cell(
    ui: &mut egui::Ui,
    lang: Lang,
    display: &str,
    raw_ip: &str,
    enabled: bool,
    ownership: &IpOwnershipService,
    geo: &IpGeoService,
    open_detail: &mut Option<String>,
) -> egui::Response {
    let parsed = raw_ip
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<std::net::IpAddr>()
        .ok();
    let interactive = enabled && parsed.is_some();
    let mut text = crate::design::mono(display.to_string());
    if interactive {
        text = text.color(crate::design::pal(ui).accent);
    }
    let mut label = egui::Label::new(text).show_tooltip_when_elided(false);
    if interactive {
        label = label.sense(egui::Sense::click());
    }
    let mut response = ui.add(label);
    if enabled && parsed.is_some() {
        response = response.on_hover_ui(|ui| {
            if let Some(tip) = ownership_tooltip(lang, true, ownership, geo, raw_ip) {
                crate::design::interactive_tooltip(ui, tip);
            }
        });
    }
    if interactive {
        response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
        if response.clicked() {
            if let Some(ip) = parsed {
                *open_detail = Some(ip.to_string());
            }
        }
    }
    response
}

pub(crate) fn format_remote(address: Option<&str>, port: u32) -> String {
    let Some(address) = address.map(str::trim).filter(|address| !address.is_empty()) else {
        return "-".to_string();
    };
    if port == 0 {
        address.to_string()
    } else if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

pub(crate) fn format_seconds(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    format!("{hours:02}:{minutes:02}:{secs:02}")
}

pub(crate) fn format_uptime(ms: u64) -> String {
    let total_secs = ms / 1000;
    let hours = total_secs / 3600;
    let minutes = (total_secs % 3600) / 60;
    let seconds = total_secs % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

pub(crate) fn status_uptime_text(uptime_ms: u64, lang: Lang) -> String {
    format!("{} {}", lang.text(Text::Uptime), format_uptime(uptime_ms))
}

pub(crate) fn status_rule_counts_text(allowed: u32, lang: Lang) -> String {
    format!("{} {}", lang.pick("白名单", "Whitelist"), allowed)
}

pub(crate) fn status_modules_text(running: usize, total: usize, failed: usize, lang: Lang) -> String {
    if failed > 0 {
        format!(
            "{} {running}/{total} ({} {failed})",
            lang.text(Text::Modules),
            lang.text(Text::Failed)
        )
    } else {
        format!("{} {running}/{total}", lang.text(Text::Modules))
    }
}

pub(crate) fn format_local_time(unix_ms: i64) -> String {
    match Local.timestamp_millis_opt(unix_ms).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        None => "-".to_string(),
    }
}

pub(crate) fn display_file_name(path: &str) -> Option<&str> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let name = stripped.rsplit(['\\', '/']).next().unwrap_or(stripped);
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

pub(crate) fn audit_kind_label(kind: &str, lang: Lang) -> &'static str {
    match kind {
        "connect" => lang.pick("连接", "Connect"),
        "blocked" => lang.pick("拦截", "Blocked"),
        "" => "-",
        _ => lang.pick("其它", "Other"),
    }
}

pub(crate) fn audit_process_placeholder(kind: &str, lang: Lang) -> Option<&'static str> {
    if kind.eq_ignore_ascii_case("blocked") {
        Some(lang.pick("系统/内核流量", "System/kernel traffic"))
    } else if kind.eq_ignore_ascii_case("connect") {
        Some(lang.text(Text::ProtectedProcess))
    } else {
        None
    }
}

pub(crate) fn audit_filter_label(kind: &str, lang: Lang) -> &'static str {
    match kind {
        "connect" => lang.pick("连接", "Connect"),
        "blocked" => lang.pick("拦截", "Blocked"),
        _ => lang.pick("全部", "All"),
    }
}

pub(crate) fn audit_domain_label(domain: Option<&str>, is_guess: bool, lang: Lang) -> String {
    match domain.map(str::trim).filter(|d| !d.is_empty()) {
        Some(domain) if is_guess => {
            format!("{domain} ({})", lang.pick("推测", "guess"))
        }
        Some(domain) => domain.to_string(),
        None => "-".to_string(),
    }
}

/// 把配置完整性的原始 scope（空 / 用户 SID / 网卡 GUID）转成可读说明。
/// 纯函数：`resolved_name` 为调用方解析出的账户名或网卡名称，缺失时只显示类别。
pub(crate) fn config_scope_display(
    kind: &str,
    scope: &str,
    lang: Lang,
    resolved_name: Option<&str>,
) -> String {
    let scope = scope.trim();
    if scope.is_empty() {
        return lang.pick("本机全局", "Whole PC").to_string();
    }
    let resolved_name = resolved_name.map(str::trim).filter(|name| !name.is_empty());
    if scope
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("S-1-"))
    {
        return match resolved_name {
            Some(name) if lang == Lang::Zh => format!("用户账户（{name}）"),
            Some(name) => format!("User account ({name})"),
            None => lang.pick("用户账户", "User account").to_string(),
        };
    }
    if kind.eq_ignore_ascii_case("dns") || (scope.starts_with('{') && scope.ends_with('}')) {
        return match resolved_name {
            Some(name) if lang == Lang::Zh => format!("网络接口（{name}）"),
            Some(name) => format!("Network adapter ({name})"),
            None => lang.pick("网络接口", "Network adapter").to_string(),
        };
    }
    scope.to_string()
}

fn config_scope_cache() -> &'static std::sync::Mutex<HashMap<String, Option<String>>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Option<String>>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn resolve_config_scope_name(scope: &str) -> Option<String> {
    let scope = scope.trim();
    if scope.is_empty() {
        return None;
    }
    let is_sid = scope
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("S-1-"));
    let is_guid = scope.starts_with('{') && scope.ends_with('}');
    if !is_sid && !is_guid {
        return None;
    }
    {
        let cache = config_scope_cache()
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some(cached) = cache.get(scope) {
            return cached.clone();
        }
    }
    let resolved = if is_sid {
        protected::account_name_for_sid(scope)
    } else {
        lookup_network_adapter_name(scope)
    };
    let mut cache = config_scope_cache()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    cache.insert(scope.to_string(), resolved.clone());
    resolved
}

/// 带系统解析的配置范围显示：SID 显示账户名，网卡 GUID 显示连接名称。
pub(crate) fn config_scope_label(kind: &str, scope: &str, lang: Lang) -> String {
    let resolved = resolve_config_scope_name(scope);
    config_scope_display(kind, scope, lang, resolved.as_deref())
}

fn lookup_network_adapter_name(guid: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
    };

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let path = format!(
        "SYSTEM\\CurrentControlSet\\Control\\Network\\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\\{guid}\\Connection"
    );
    let wide_path = wide(&path);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: wide_path 以 NUL 结尾；key 输出指针有效。
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide_path.as_ptr(), 0, KEY_READ, &mut key) };
    if rc != ERROR_SUCCESS || key.is_null() {
        return None;
    }
    let name = wide("Name");
    let mut value_type = 0u32;
    let mut size = 0u32;
    // SAFETY: name 以 NUL 结尾；size 为有效输出指针，缓冲区为 NULL 时仅查询长度。
    let rc = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    let mut result: Option<String> = None;
    if rc == ERROR_SUCCESS && value_type == REG_SZ && size >= 2 {
        let mut buffer = vec![0u16; (size as usize).div_ceil(2)];
        let mut bytes = (buffer.len() * 2) as u32;
        // SAFETY: buffer 可写且长度不小于查询到的 size。
        let rc = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                std::ptr::null(),
                &mut value_type,
                buffer.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if rc == ERROR_SUCCESS {
            let len = buffer
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(buffer.len());
            let text = String::from_utf16_lossy(&buffer[..len]);
            let text = text.trim();
            if !text.is_empty() {
                result = Some(text.to_string());
            }
        }
    }
    // SAFETY: key 来自 RegOpenKeyExW，且只关闭一次。
    unsafe {
        RegCloseKey(key);
    }
    result
}

pub(crate) fn parse_dns_status_code(text: &str) -> Option<u32> {
    let trimmed = text.trim();
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"));
    let code = match raw {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) => {
            trimmed.parse::<u32>().ok()?
        }
        None => return None,
    };
    Some(if code & 0x8000_0000 != 0 {
        code & 0xFFFF
    } else {
        code
    })
}

/// 把 DNS 状态名或 Windows 错误码归一成统一 token。
pub(crate) fn canonical_dns_status(status: &str) -> Option<&'static str> {
    let trimmed = status.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(token) = match trimmed.to_ascii_uppercase().as_str() {
        "OK" | "NOERROR" => Some("OK"),
        "FORMERR" => Some("FORMERR"),
        "SERVFAIL" => Some("SERVFAIL"),
        "NXDOMAIN" => Some("NXDOMAIN"),
        "NOTIMP" => Some("NOTIMP"),
        "REFUSED" => Some("REFUSED"),
        "YXDOMAIN" => Some("YXDOMAIN"),
        "YXRRSET" => Some("YXRRSET"),
        "NXRRSET" => Some("NXRRSET"),
        "NOTAUTH" => Some("NOTAUTH"),
        "NOTZONE" => Some("NOTZONE"),
        "BADSIG" => Some("BADSIG"),
        "BADKEY" => Some("BADKEY"),
        "BADTIME" => Some("BADTIME"),
        "NO_RECORDS" => Some("NO_RECORDS"),
        "BAD_PACKET" => Some("BAD_PACKET"),
        "NO_PACKET" => Some("NO_PACKET"),
        "RCODE_ERROR" => Some("RCODE_ERROR"),
        "UNSECURE_PACKET" => Some("UNSECURE_PACKET"),
        "REQUEST_PENDING" => Some("REQUEST_PENDING"),
        "INVALID_TYPE" => Some("INVALID_TYPE"),
        "INVALID_IP_ADDRESS" => Some("INVALID_IP_ADDRESS"),
        "INVALID_PROPERTY" => Some("INVALID_PROPERTY"),
        "TRY_AGAIN_LATER" => Some("TRY_AGAIN_LATER"),
        "NOT_UNIQUE" => Some("NOT_UNIQUE"),
        "NON_RFC_NAME" => Some("NON_RFC_NAME"),
        "INVALID_NAME_CHAR" => Some("INVALID_NAME_CHAR"),
        "NUMERIC_NAME" => Some("NUMERIC_NAME"),
        "RECORD_NOT_EXIST" => Some("RECORD_NOT_EXIST"),
        "RECORD_FORMAT" => Some("RECORD_FORMAT"),
        "NODE_CREATION_FAILED" => Some("NODE_CREATION_FAILED"),
        "UNKNOWN_RECORD_TYPE" => Some("UNKNOWN_RECORD_TYPE"),
        "RECORD_TIMED_OUT" => Some("RECORD_TIMED_OUT"),
        "NAME_NOT_IN_ZONE" => Some("NAME_NOT_IN_ZONE"),
        "CNAME_LOOP" => Some("CNAME_LOOP"),
        "NO_TCPIP" => Some("NO_TCPIP"),
        "NO_DNS_SERVERS" => Some("NO_DNS_SERVERS"),
        "INVALID_DATA" => Some("INVALID_DATA"),
        "OUT_OF_MEMORY" => Some("OUT_OF_MEMORY"),
        "INVALID_PARAMETER" => Some("INVALID_PARAMETER"),
        "INSUFFICIENT_BUFFER" => Some("INSUFFICIENT_BUFFER"),
        "INVALID_NAME" => Some("INVALID_NAME"),
        "CANCELLED" => Some("CANCELLED"),
        "CONNECTION_REFUSED" => Some("CONNECTION_REFUSED"),
        "NETWORK_UNREACHABLE" => Some("NETWORK_UNREACHABLE"),
        "HOST_UNREACHABLE" => Some("HOST_UNREACHABLE"),
        "PROTOCOL_UNREACHABLE" => Some("PROTOCOL_UNREACHABLE"),
        "PORT_UNREACHABLE" => Some("PORT_UNREACHABLE"),
        "REQUEST_ABORTED" => Some("REQUEST_ABORTED"),
        "CONNECTION_ABORTED" => Some("CONNECTION_ABORTED"),
        "TIMEOUT" => Some("TIMEOUT"),
        "HOST_NOT_FOUND" => Some("HOST_NOT_FOUND"),
        "TRY_AGAIN" => Some("TRY_AGAIN"),
        "NO_RECOVERY" => Some("NO_RECOVERY"),
        "NO_DATA" => Some("NO_DATA"),
        _ => None,
    } {
        return Some(token);
    }
    let code = parse_dns_status_code(trimmed)?;
    match code {
        0 => Some("OK"),
        13 => Some("INVALID_DATA"),
        14 => Some("OUT_OF_MEMORY"),
        87 => Some("INVALID_PARAMETER"),
        122 => Some("INSUFFICIENT_BUFFER"),
        123 => Some("INVALID_NAME"),
        1223 => Some("CANCELLED"),
        1225 => Some("CONNECTION_REFUSED"),
        1231 => Some("NETWORK_UNREACHABLE"),
        1232 => Some("HOST_UNREACHABLE"),
        1233 => Some("PROTOCOL_UNREACHABLE"),
        1234 => Some("PORT_UNREACHABLE"),
        1235 => Some("REQUEST_ABORTED"),
        1236 => Some("CONNECTION_ABORTED"),
        1460 => Some("TIMEOUT"),
        9001 => Some("FORMERR"),
        9002 => Some("SERVFAIL"),
        9003 => Some("NXDOMAIN"),
        9004 => Some("NOTIMP"),
        9005 => Some("REFUSED"),
        9006 => Some("YXDOMAIN"),
        9007 => Some("YXRRSET"),
        9008 => Some("NXRRSET"),
        9009 => Some("NOTAUTH"),
        9010 => Some("NOTZONE"),
        9016 => Some("BADSIG"),
        9017 => Some("BADKEY"),
        9018 => Some("BADTIME"),
        9501 => Some("NO_RECORDS"),
        9502 => Some("BAD_PACKET"),
        9503 => Some("NO_PACKET"),
        9504 => Some("RCODE_ERROR"),
        9505 => Some("UNSECURE_PACKET"),
        9506 => Some("REQUEST_PENDING"),
        9551 => Some("INVALID_TYPE"),
        9552 => Some("INVALID_IP_ADDRESS"),
        9553 => Some("INVALID_PROPERTY"),
        9554 => Some("TRY_AGAIN_LATER"),
        9555 => Some("NOT_UNIQUE"),
        9556 => Some("NON_RFC_NAME"),
        9560 => Some("INVALID_NAME_CHAR"),
        9561 => Some("NUMERIC_NAME"),
        9701 => Some("RECORD_NOT_EXIST"),
        9702 => Some("RECORD_FORMAT"),
        9703 => Some("NODE_CREATION_FAILED"),
        9704 => Some("UNKNOWN_RECORD_TYPE"),
        9705 => Some("RECORD_TIMED_OUT"),
        9706 => Some("NAME_NOT_IN_ZONE"),
        9707 => Some("CNAME_LOOP"),
        9851 => Some("NO_TCPIP"),
        9852 => Some("NO_DNS_SERVERS"),
        11001 => Some("HOST_NOT_FOUND"),
        11002 => Some("TRY_AGAIN"),
        11003 => Some("NO_RECOVERY"),
        11004 => Some("NO_DATA"),
        _ => None,
    }
}

/// DNS 状态码的中文/英文含义；覆盖常见 Windows DNS/Win32 状态与尚未出现过的错误码。
pub(crate) fn dns_status_label(status: &str, lang: Lang) -> String {
    let trimmed = status.trim();
    if trimmed.is_empty() {
        return "-".to_string();
    }
    if let Some(token) = canonical_dns_status(trimmed) {
        return match token {
            "OK" => lang.pick("成功", "OK").to_string(),
            "FORMERR" => lang.pick("请求格式错误", "Format error").to_string(),
            "SERVFAIL" => lang.pick("服务器故障", "Server failure").to_string(),
            "NXDOMAIN" => lang.pick("域名不存在", "Domain not found").to_string(),
            "NOTIMP" => lang.pick("服务器不支持该查询", "Not implemented").to_string(),
            "REFUSED" => lang.pick("服务器拒绝", "Refused").to_string(),
            "YXDOMAIN" => lang.pick("域名已存在", "Name exists").to_string(),
            "YXRRSET" => lang.pick("记录已存在", "Record set exists").to_string(),
            "NXRRSET" => lang.pick("记录集不存在", "Record set does not exist").to_string(),
            "NOTAUTH" => lang.pick("服务器未授权", "Not authoritative").to_string(),
            "NOTZONE" => lang.pick("名称不在区域内", "Not in zone").to_string(),
            "BADSIG" => lang.pick("签名错误", "Bad signature").to_string(),
            "BADKEY" => lang.pick("密钥错误", "Bad key").to_string(),
            "BADTIME" => lang.pick("时间戳错误", "Bad time").to_string(),
            "NO_RECORDS" => lang.pick("无记录", "No records").to_string(),
            "BAD_PACKET" => lang.pick("数据包格式错误", "Bad packet").to_string(),
            "NO_PACKET" => lang.pick("未收到响应包", "No packet").to_string(),
            "RCODE_ERROR" => lang.pick("DNS 响应错误", "DNS response error").to_string(),
            "UNSECURE_PACKET" => lang.pick("非安全数据包", "Unsecure packet").to_string(),
            "REQUEST_PENDING" => lang.pick("请求处理中", "Request pending").to_string(),
            "INVALID_TYPE" => lang.pick("记录类型无效", "Invalid type").to_string(),
            "INVALID_IP_ADDRESS" => lang.pick("IP 地址无效", "Invalid IP address").to_string(),
            "INVALID_PROPERTY" => lang.pick("属性无效", "Invalid property").to_string(),
            "TRY_AGAIN_LATER" => lang.pick("请稍后重试", "Try again later").to_string(),
            "NOT_UNIQUE" => lang.pick("名称不唯一", "Not unique").to_string(),
            "NON_RFC_NAME" => lang.pick("非标准域名", "Non-RFC name").to_string(),
            "INVALID_NAME_CHAR" => lang.pick("域名含非法字符", "Invalid name character").to_string(),
            "NUMERIC_NAME" => lang.pick("纯数字域名", "Numeric name").to_string(),
            "RECORD_NOT_EXIST" => lang.pick("记录不存在", "Record does not exist").to_string(),
            "RECORD_FORMAT" => lang.pick("记录格式错误", "Record format error").to_string(),
            "NODE_CREATION_FAILED" => lang.pick("节点创建失败", "Node creation failed").to_string(),
            "UNKNOWN_RECORD_TYPE" => lang.pick("未知记录类型", "Unknown record type").to_string(),
            "RECORD_TIMED_OUT" => lang.pick("记录超时", "Record timed out").to_string(),
            "NAME_NOT_IN_ZONE" => lang.pick("名称不在区域内", "Name not in zone").to_string(),
            "CNAME_LOOP" => lang.pick("CNAME 循环", "CNAME loop").to_string(),
            "NO_TCPIP" => lang.pick("TCP/IP 未启用", "No TCP/IP").to_string(),
            "NO_DNS_SERVERS" => lang.pick("没有可用的 DNS 服务器", "No DNS servers").to_string(),
            "INVALID_DATA" => lang.pick("数据无效", "Invalid data").to_string(),
            "OUT_OF_MEMORY" => lang.pick("内存不足", "Out of memory").to_string(),
            "INVALID_PARAMETER" => lang.pick("参数错误", "Invalid parameter").to_string(),
            "INSUFFICIENT_BUFFER" => lang.pick("缓冲区不足", "Insufficient buffer").to_string(),
            "INVALID_NAME" => lang.pick("名称无效", "Invalid name").to_string(),
            "CANCELLED" => lang.pick("操作已取消", "Cancelled").to_string(),
            "CONNECTION_REFUSED" => lang.pick("连接被拒绝", "Connection refused").to_string(),
            "NETWORK_UNREACHABLE" => lang.pick("网络不可达", "Network unreachable").to_string(),
            "HOST_UNREACHABLE" => lang.pick("主机不可达", "Host unreachable").to_string(),
            "PROTOCOL_UNREACHABLE" => lang.pick("协议不可达", "Protocol unreachable").to_string(),
            "PORT_UNREACHABLE" => lang.pick("端口不可达", "Port unreachable").to_string(),
            "REQUEST_ABORTED" => lang.pick("请求已中止", "Request aborted").to_string(),
            "CONNECTION_ABORTED" => lang.pick("连接已中止", "Connection aborted").to_string(),
            "TIMEOUT" => lang.pick("超时", "Timed out").to_string(),
            "HOST_NOT_FOUND" => lang.pick("找不到主机", "Host not found").to_string(),
            "TRY_AGAIN" => lang.pick("请重试", "Try again").to_string(),
            "NO_RECOVERY" => lang.pick("不可恢复错误", "No recovery").to_string(),
            "NO_DATA" => lang.pick("无数据记录", "No data").to_string(),
            other => other.to_string(),
        };
    }
    if let Some(code) = parse_dns_status_code(trimmed) {
        return if lang == Lang::Zh {
            format!("未知错误（0x{code:04X}）")
        } else {
            format!("Unknown error (0x{code:04X})")
        };
    }
    if lang == Lang::Zh {
        format!("未知状态（{trimmed}）")
    } else {
        format!("Unknown status ({trimmed})")
    }
}

pub(crate) fn dns_status_tone(status: &str) -> crate::design::Tone {
    use crate::design;
    match canonical_dns_status(status) {
        Some("OK") => design::Tone::Ok,
        Some(
            "NXDOMAIN"
            | "NO_RECORDS"
            | "TIMEOUT"
            | "CANCELLED"
            | "TRY_AGAIN"
            | "TRY_AGAIN_LATER"
            | "REQUEST_PENDING"
            | "HOST_NOT_FOUND"
            | "NO_DATA",
        ) => design::Tone::Warn,
        Some(_) => design::Tone::Bad,
        None => design::Tone::Mute,
    }
}

pub(crate) fn retention_index(days: i64) -> usize {
    RETENTION_VALUES
        .iter()
        .position(|&value| value == days)
        .unwrap_or(3)
}

pub(crate) fn retention_value(index: usize) -> i64 {
    RETENTION_VALUES
        .get(index)
        .copied()
        .unwrap_or(RETENTION_VALUES[3])
}

pub(crate) fn retention_label(index: usize, lang: Lang) -> String {
    let value = retention_value(index);
    if value == 0 {
        lang.pick("上限 5000 条", "Cap 5000 entries").to_string()
    } else {
        let unit = if value == 1 {
            lang.pick("天", "day")
        } else {
            lang.pick("天", "days")
        };
        format!("{value} {unit}")
    }
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let value = bytes as f64;
    if value < KB {
        format!("{bytes} B")
    } else if value < MB {
        format!("{:.1} KB", value / KB)
    } else if value < GB {
        format!("{:.1} MB", value / MB)
    } else {
        format!("{:.1} GB", value / GB)
    }
}

pub(crate) fn traffic_program_matches(program: &TrafficProgramDto, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    if program.name.to_ascii_lowercase().contains(&query) {
        return true;
    }
    if let Some(path) = &program.path {
        if path.to_ascii_lowercase().contains(&query) {
            return true;
        }
    }
    program
        .pids
        .iter()
        .any(|pid| pid.to_string().contains(&query))
}

pub(crate) fn filtered_traffic_programs<'a>(
    programs: &'a [TrafficProgramDto],
    query: &str,
) -> Vec<&'a TrafficProgramDto> {
    programs
        .iter()
        .filter(|program| traffic_program_matches(program, query))
        .collect()
}

pub(crate) fn normalize_series(values: &[u64], max: u64) -> Vec<f32> {
    if values.is_empty() {
        return Vec::new();
    }
    if max == 0 {
        return vec![0.0; values.len()];
    }
    let denom = max as f64;
    values
        .iter()
        .map(|&value| ((value as f64) / denom).clamp(0.0, 1.0) as f32)
        .collect()
}

/// 纯函数：X 轴按整分钟生成刻度，返回 (0..=1 横向位置, 标签)。
pub(crate) fn traffic_time_axis_ticks(lang: Lang, duration_secs: u64) -> Vec<(f32, String)> {
    let minutes = ((duration_secs as f64) / 60.0).round() as u64;
    let total = minutes.max(1);
    (0..=total)
        .map(|index| {
            let remaining = total - index;
            let fraction = index as f32 / total as f32;
            let label = if remaining == 0 {
                lang.pick("现在", "now").to_string()
            } else {
                format!("-{remaining}m")
            };
            (fraction, label)
        })
        .collect()
}

pub(crate) fn traffic_series_duration_secs(series: &TrafficSeriesDto) -> u64 {
    let points = series.bytes_in.len().max(series.bytes_out.len()) as u64;
    points.saturating_mul(u64::from(series.interval_ms.max(1))) / 1000
}

pub(crate) fn traffic_series_peak(values: &[u64]) -> u64 {
    values.iter().copied().max().unwrap_or(0)
}

pub(crate) fn traffic_series_chart(ui: &mut egui::Ui, lang: Lang, series: &TrafficSeriesDto) {
    let max_in = traffic_series_peak(&series.bytes_in);
    let max_out = traffic_series_peak(&series.bytes_out);
    let max = max_in.max(max_out);
    let (response, painter) = ui.allocate_painter(
        egui::vec2(ui.available_width(), 190.0),
        egui::Sense::hover(),
    );
    let rect = response.rect;
    let visuals = ui.visuals();
    painter.rect_filled(rect, 2.0, visuals.extreme_bg_color);
    let plot = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 72.0, rect.top() + 10.0),
        egui::pos2(rect.right() - 12.0, rect.bottom() - 24.0),
    );
    if plot.width() <= 0.0 || plot.height() <= 0.0 {
        return;
    }
    let axis_color = visuals.weak_text_color();
    let grid_stroke = egui::Stroke::new(1.0, visuals.widgets.noninteractive.bg_stroke.color);
    for tick in 0..=4 {
        let fraction = tick as f32 / 4.0;
        let y = plot.bottom() - plot.height() * fraction;
        painter.line_segment(
            [egui::pos2(plot.left(), y), egui::pos2(plot.right(), y)],
            grid_stroke,
        );
        let value = ((max as f64) * f64::from(fraction)).round() as u64;
        painter.text(
            egui::pos2(plot.left() - 6.0, y),
            egui::Align2::RIGHT_CENTER,
            format_bytes(value),
            egui::FontId::monospace(10.0),
            axis_color,
        );
    }
    painter.line_segment(
        [
            egui::pos2(plot.left(), plot.top()),
            egui::pos2(plot.left(), plot.bottom()),
        ],
        egui::Stroke::new(1.0, axis_color),
    );
    painter.line_segment(
        [
            egui::pos2(plot.left(), plot.bottom()),
            egui::pos2(plot.right(), plot.bottom()),
        ],
        egui::Stroke::new(1.0, axis_color),
    );
    let ticks = traffic_time_axis_ticks(lang, traffic_series_duration_secs(series));
    for (fraction, label) in &ticks {
        let x = plot.left() + plot.width() * fraction;
        painter.line_segment(
            [
                egui::pos2(x, plot.bottom()),
                egui::pos2(x, plot.bottom() + 4.0),
            ],
            egui::Stroke::new(1.0, axis_color),
        );
        let (align, pos) = if *fraction <= 0.0 {
            (egui::Align2::LEFT_TOP, egui::pos2(x, plot.bottom() + 6.0))
        } else if *fraction >= 1.0 {
            (egui::Align2::RIGHT_TOP, egui::pos2(x, plot.bottom() + 6.0))
        } else {
            (egui::Align2::CENTER_TOP, egui::pos2(x, plot.bottom() + 6.0))
        };
        painter.text(
            pos,
            align,
            label,
            egui::FontId::monospace(10.0),
            axis_color,
        );
    }
    if max == 0 {
        painter.text(
            plot.center(),
            egui::Align2::CENTER_CENTER,
            lang.pick("暂无可绘制的流量数据", "No traffic data to plot yet"),
            egui::FontId::proportional(13.0),
            visuals.weak_text_color(),
        );
        return;
    }
    let draw_series = |values: &[u64], color: egui::Color32| {
        let count = values.len();
        if count == 0 {
            return;
        }
        let normalized = normalize_series(values, max);
        let points: Vec<egui::Pos2> = normalized
            .iter()
            .enumerate()
            .map(|(index, value)| {
                let x = if count == 1 {
                    plot.center().x
                } else {
                    plot.left() + plot.width() * (index as f32) / ((count - 1) as f32)
                };
                let y = plot.bottom() - plot.height() * value.clamp(0.0, 1.0);
                egui::pos2(x, y)
            })
            .collect();
        if points.len() == 1 {
            painter.circle_filled(points[0], 2.0, color);
        } else {
            for pair in points.windows(2) {
                painter.line_segment([pair[0], pair[1]], egui::Stroke::new(1.5, color));
            }
        }
    };
    draw_series(&series.bytes_in, TRAFFIC_IN_COLOR);
    draw_series(&series.bytes_out, TRAFFIC_OUT_COLOR);
}
