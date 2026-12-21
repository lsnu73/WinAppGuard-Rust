//! ThreatFox 本地 IOC 库（只读 CSV 快照，离线匹配 IP / 域名 / 哈希）。

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// 一条 IOC 命中结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IocMatch {
    pub ioc: String,
    pub threat_type: String,
    pub confidence: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IocEntry {
    threat_type: Arc<str>,
    confidence: i32,
}

impl IocEntry {
    fn to_match(&self, ioc: &str) -> IocMatch {
        IocMatch {
            ioc: ioc.to_string(),
            threat_type: self.threat_type.to_string(),
            confidence: self.confidence,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IocError {
    #[error("failed to read IOC data: {0}")]
    Io(#[from] std::io::Error),
    #[error("IOC data contains no usable entries")]
    NoEntries,
    #[error("no IOC data has been loaded")]
    NotLoaded,
}

/// 硬白名单：操作系统更新、证书吊销、代码托管等基础设施，避免正常域名命中 IOC。
const ALLOWLISTED_SUFFIXES: &[&str] = &[
    "microsoft.com",
    "windows.com",
    "windowsupdate.com",
    "microsoftonline.com",
    "msedge.net",
    "azureedge.net",
    "live.com",
    "msn.com",
    "bing.com",
    "office.com",
    "office365.com",
    "sharepoint.com",
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "google.com",
    "gstatic.com",
    "googleapis.com",
    "gvt1.com",
    "gvt2.com",
    "mozilla.org",
    "mozilla.net",
    "digicert.com",
    "letsencrypt.org",
    "globalsign.com",
    "sectigo.com",
    "verisign.com",
    "symantec.com",
    "adobe.com",
    "java.com",
    "github.com",
    "githubusercontent.com",
    "github.io",
    "gitlab.com",
    "bitbucket.org",
    "gitee.com",
    "sourceforge.net",
    "jsdelivr.net",
    "unpkg.com",
    "npmjs.com",
    "pypi.org",
    "pythonhosted.org",
    "nuget.org",
    "crates.io",
    "docker.io",
    "ghcr.io",
    "t.me",
    "telegram.me",
    "telegram.org",
    "pastebin.com",
    "discord.com",
    "discordapp.com",
    "discord.gg",
    "steamcommunity.com",
    "steampowered.com",
    "steamstatic.com",
    "dropbox.com",
    "dropboxusercontent.com",
    "mediafire.com",
    "mega.nz",
    "1drv.ms",
    "bit.ly",
    "tinyurl.com",
];

fn is_allowlisted(domain: &str) -> bool {
    ALLOWLISTED_SUFFIXES.iter().any(|suffix| {
        if domain.eq_ignore_ascii_case(suffix) {
            return true;
        }
        if domain.len() <= suffix.len() {
            return false;
        }
        let start = domain.len() - suffix.len();
        start > 0
            && domain.is_char_boundary(start)
            && domain.is_char_boundary(start - 1)
            && domain.as_bytes()[start - 1] == b'.'
            && domain[start..].eq_ignore_ascii_case(suffix)
    })
}

/// 固定列布局（无表头时）：ioc_id, ioc_value, ioc_type, threat_type, ..., malware_printable, ..., confidence_level。
const FIXED_VALUE: usize = 2;
const FIXED_TYPE: usize = 3;
const FIXED_THREAT: usize = 4;
const FIXED_CONFIDENCE: usize = 9;

#[derive(Debug, Clone)]
struct Columns {
    value: usize,
    ioc_type: usize,
    threat: Option<usize>,
    confidence: usize,
    dynamic: bool,
}

impl Columns {
    fn fixed() -> Self {
        Self {
            value: FIXED_VALUE,
            ioc_type: FIXED_TYPE,
            threat: Some(FIXED_THREAT),
            confidence: FIXED_CONFIDENCE,
            dynamic: false,
        }
    }
}

fn detect_header(fields: &[String]) -> Option<Columns> {
    let lower: Vec<String> = fields
        .iter()
        .map(|f| f.trim().to_ascii_lowercase())
        .collect();
    let find = |names: &[&str]| lower.iter().position(|f| names.contains(&f.as_str()));
    let value = find(&["ioc_value", "ioc", "value", "indicator"])?;
    let ioc_type = find(&["ioc_type", "type"])?;
    let confidence = find(&["confidence_level", "confidence"])?;
    let threat = find(&["threat_type", "threat"]);
    Some(Columns {
        value,
        ioc_type,
        threat,
        confidence,
        dynamic: true,
    })
}

#[derive(Debug, Clone)]
struct ParsedStore {
    ip: HashMap<Ipv4Addr, IocEntry>,
    domain: HashMap<String, IocEntry>,
    hash: HashMap<String, IocEntry>,
    source_unix_ms: Option<i64>,
    bad_lines: usize,
}

impl ParsedStore {
    fn total(&self) -> usize {
        self.ip.len() + self.domain.len() + self.hash.len()
    }
}

/// ThreatFox IOC 库。
#[derive(Debug, Clone)]
pub struct ThreatFoxIocStore {
    ip: HashMap<Ipv4Addr, IocEntry>,
    domain: HashMap<String, IocEntry>,
    hash: HashMap<String, IocEntry>,
    min_confidence: i32,
    source_unix_ms: Option<i64>,
    bad_lines: usize,
    /// 文件加载只记录路径，重过滤时重新流式读取，避免把几十 MB 原文常驻内存。
    source_path: Option<PathBuf>,
    /// 仅内存文本加载（测试/合成快照）保留原文以支持 reload。
    last_text: Option<String>,
}

impl Default for ThreatFoxIocStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreatFoxIocStore {
    pub fn new() -> Self {
        Self {
            ip: HashMap::new(),
            domain: HashMap::new(),
            hash: HashMap::new(),
            min_confidence: 75,
            source_unix_ms: None,
            bad_lines: 0,
            source_path: None,
            last_text: None,
        }
    }

    fn install_parsed(&mut self, parsed: ParsedStore, min_confidence: i32) -> usize {
        let count = parsed.total();
        self.ip = parsed.ip;
        self.domain = parsed.domain;
        self.hash = parsed.hash;
        self.source_unix_ms = parsed.source_unix_ms;
        self.bad_lines = parsed.bad_lines;
        self.min_confidence = min_confidence;
        count
    }

    /// 从文件加载 CSV 快照；流式读取不保留原文，失败时保留旧库与旧阈值。
    pub fn load_csv(&mut self, path: &Path, min_confidence: i32) -> Result<usize, IocError> {
        let parsed = parse_csv_file(path, min_confidence)?;
        let count = self.install_parsed(parsed, min_confidence);
        self.source_path = Some(path.to_path_buf());
        self.last_text = None;
        Ok(count)
    }

    /// 从内存 CSV 文本加载（测试/合成快照）；失败时保留旧库。
    pub fn load_csv_str(&mut self, csv: &str, min_confidence: i32) -> Result<usize, IocError> {
        let parsed = parse_csv_text(csv, min_confidence)?;
        let count = self.install_parsed(parsed, min_confidence);
        self.source_path = None;
        self.last_text = Some(csv.to_string());
        Ok(count)
    }

    /// 按上次加载的来源与新阈值重新过滤；失败时保留旧库与旧阈值。
    pub fn reload(&mut self, min_confidence: i32) -> Result<usize, IocError> {
        let parsed = if let Some(path) = self.source_path.clone() {
            parse_csv_file(&path, min_confidence)?
        } else if let Some(text) = self.last_text.clone() {
            parse_csv_text(&text, min_confidence)?
        } else {
            return Err(IocError::NotLoaded);
        };
        Ok(self.install_parsed(parsed, min_confidence))
    }

    /// 释放已加载的 IOC 库与来源缓存（功能关闭时调用）。
    pub fn clear(&mut self) {
        self.ip.clear();
        self.ip.shrink_to_fit();
        self.domain.clear();
        self.domain.shrink_to_fit();
        self.hash.clear();
        self.hash.shrink_to_fit();
        self.source_unix_ms = None;
        self.bad_lines = 0;
        self.source_path = None;
        self.last_text = None;
    }

    /// 最近一次成功加载中累计的坏行数。
    pub fn bad_lines(&self) -> usize {
        self.bad_lines
    }

    pub fn len(&self) -> usize {
        self.ip.len() + self.domain.len() + self.hash.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn min_confidence(&self) -> i32 {
        self.min_confidence
    }

    /// CSV header 中的生成时间（若有），毫秒时间戳。
    pub fn source_unix_ms(&self) -> Option<i64> {
        self.source_unix_ms
    }

    /// 精确匹配 IPv4（也接受 `ip:port` 形式的查询，但只取 IP 部分）。
    pub fn match_ip(&self, ip: &str) -> Option<IocMatch> {
        let addr = parse_query_ip(ip)?;
        let entry = self.ip.get(&addr)?;
        Some(entry.to_match(&addr.to_string()))
    }

    /// 匹配域名：精确匹配或子域匹配（`host == ioc` 或 `host.ends_with(".ioc")`）。
    pub fn match_domain(&self, domain: &str) -> Option<IocMatch> {
        let host = normalize_query_domain(domain)?;
        if let Some(entry) = self.domain.get(&host) {
            return Some(entry.to_match(&host));
        }
        let mut search = host.as_str();
        while let Some(pos) = search.find('.') {
            let suffix = &search[pos + 1..];
            if suffix.is_empty() {
                break;
            }
            if let Some(entry) = self.domain.get(suffix) {
                return Some(entry.to_match(suffix));
            }
            search = suffix;
        }
        None
    }
}

fn parse_csv_file(path: &Path, min_confidence: i32) -> Result<ParsedStore, IocError> {
    let file = std::fs::File::open(path)?;
    let mut parser = CsvParser::new(min_confidence);
    for line in BufReader::new(file).lines() {
        parser.process_line(&line?);
    }
    parser.finish()
}

fn parse_csv_text(csv: &str, min_confidence: i32) -> Result<ParsedStore, IocError> {
    let mut parser = CsvParser::new(min_confidence);
    for line in csv.lines() {
        parser.process_line(line);
    }
    parser.finish()
}

struct CsvParser {
    store: ParsedStore,
    columns: Option<Columns>,
    min_confidence: i32,
    threat_types: HashMap<String, Arc<str>>,
}

impl CsvParser {
    fn new(min_confidence: i32) -> Self {
        Self {
            store: ParsedStore {
                ip: HashMap::new(),
                domain: HashMap::new(),
                hash: HashMap::new(),
                source_unix_ms: None,
                bad_lines: 0,
            },
            columns: None,
            min_confidence,
            threat_types: HashMap::new(),
        }
    }

    fn intern_threat_type(&mut self, raw: &str) -> Arc<str> {
        if let Some(existing) = self.threat_types.get(raw) {
            return existing.clone();
        }
        let interned: Arc<str> = Arc::from(raw);
        self.threat_types.insert(raw.to_string(), interned.clone());
        interned
    }

    fn finish(mut self) -> Result<ParsedStore, IocError> {
        if self.store.total() == 0 {
            return Err(IocError::NoEntries);
        }
        self.store.ip.shrink_to_fit();
        self.store.domain.shrink_to_fit();
        self.store.hash.shrink_to_fit();
        Ok(self.store)
    }

    fn process_line(&mut self, raw_line: &str) {
        let raw_line = raw_line.strip_prefix('\u{feff}').unwrap_or(raw_line);
        if raw_line.trim().is_empty() {
            return;
        }
        if raw_line.trim_start().starts_with('#') {
            if self.store.source_unix_ms.is_none() {
                self.store.source_unix_ms = try_parse_source_time(raw_line);
            }
            return;
        }

        let fields = parse_csv_line(raw_line);

        if self.columns.is_none() {
            if let Some(detected) = detect_header(&fields) {
                self.columns = Some(detected);
                return;
            }
        }

        let cols = self
            .columns
            .clone()
            .unwrap_or_else(Columns::fixed);

        if !cols.dynamic && fields.len() < 10 {
            self.store.bad_lines += 1;
            return;
        }
        if cols.dynamic {
            let required = [cols.value, cols.ioc_type, cols.confidence]
                .into_iter()
                .max()
                .unwrap_or(0);
            if fields.len() <= required {
                self.store.bad_lines += 1;
                return;
            }
        }
        let get = |idx: Option<usize>| -> &str {
            idx.and_then(|i| fields.get(i))
                .map(String::as_str)
                .unwrap_or("")
        };

        let ioc_type = get(Some(cols.ioc_type)).trim().to_ascii_lowercase();
        if ioc_type.is_empty() || ioc_type == "ioc_type" {
            self.store.bad_lines += 1;
            return;
        }

        let value = get(Some(cols.value)).trim();
        if value.is_empty() {
            self.store.bad_lines += 1;
            return;
        }

        let confidence = match get(Some(cols.confidence)).trim().parse::<i32>() {
            Ok(value) => value,
            Err(_) => {
                self.store.bad_lines += 1;
                return;
            }
        };
        if confidence < self.min_confidence {
            return;
        }

        let raw_threat = get(cols.threat).trim().to_ascii_lowercase();
        let threat_type = self.intern_threat_type(if raw_threat.is_empty() {
            "unknown"
        } else {
            raw_threat.as_str()
        });
        let entry_for = || IocEntry {
            threat_type: threat_type.clone(),
            confidence,
        };

        match ioc_type.as_str() {
            "ip:port" | "ip" => match parse_ioc_ip_host(value) {
                Some(addr) => {
                    if is_public_ipv4(addr) {
                        upsert(&mut self.store.ip, addr, entry_for());
                    }
                }
                None => self.store.bad_lines += 1,
            },
            "domain" => match normalize_domain(value) {
                Some(domain) => {
                    if !is_allowlisted(&domain) {
                        upsert(&mut self.store.domain, domain, entry_for());
                    }
                }
                None => self.store.bad_lines += 1,
            },
            "url" => match extract_url_host(value) {
                Some(host) => {
                    if let Ok(addr) = host.parse::<Ipv4Addr>() {
                        if is_public_ipv4(addr) {
                            upsert(&mut self.store.ip, addr, entry_for());
                        }
                    } else if let Some(domain) = normalize_domain(&host) {
                        if !is_allowlisted(&domain) {
                            upsert(&mut self.store.domain, domain, entry_for());
                        }
                    } else {
                        self.store.bad_lines += 1;
                    }
                }
                None => self.store.bad_lines += 1,
            },
            "md5_hash" | "sha1_hash" | "sha256_hash" => {
                let digest = value.trim().to_ascii_lowercase();
                if is_hex_digest(&digest) {
                    upsert(&mut self.store.hash, digest, entry_for());
                } else {
                    self.store.bad_lines += 1;
                }
            }
            _ => self.store.bad_lines += 1,
        }
    }
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut quoted = false;

    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                current.push(c);
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ',' => {
                fields.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(c),
        }
    }
    fields.push(current.trim().to_string());
    fields
}

fn normalize_domain(value: &str) -> Option<String> {
    let mut text = value.trim();
    if let Some(rest) = text.strip_prefix("*.") {
        text = rest;
    }
    let text = text.trim_end_matches('.').to_ascii_lowercase();
    if text.is_empty()
        || text.len() > 253
        || text.contains('/')
        || text.contains(' ')
        || text.contains(':')
        || text.contains('\\')
        || text.contains(',')
    {
        return None;
    }
    Some(text)
}

fn normalize_query_domain(value: &str) -> Option<String> {
    let text = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if text.is_empty()
        || text.len() > 253
        || text.contains('/')
        || text.contains(' ')
        || text.contains(':')
    {
        return None;
    }
    Some(text)
}

fn extract_url_host(value: &str) -> Option<String> {
    let text = value.trim();
    let scheme_end = text.find("://")?;
    let after = &text[scheme_end + 3..];
    let authority = after.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return None;
    }
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        &host_port[1..end]
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn parse_ioc_ip_host(value: &str) -> Option<Ipv4Addr> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    let host = if let Some(rest) = text.strip_prefix('[') {
        let end = rest.find(']')?;
        &rest[..end]
    } else {
        let colon_count = text.matches(':').count();
        match colon_count {
            0 => text,
            1 => text.split_once(':').map(|(h, _)| h)?,
            _ => return None,
        }
    };
    host.trim().parse::<Ipv4Addr>().ok()
}

fn parse_query_ip(value: &str) -> Option<Ipv4Addr> {
    let text = value.trim();
    if let Ok(addr) = text.parse::<Ipv4Addr>() {
        return Some(addr);
    }
    let host = if let Some(rest) = text.strip_prefix('[') {
        let end = rest.find(']')?;
        &rest[..end]
    } else if text.matches(':').count() == 1 {
        text.split_once(':').map(|(h, _)| h)?
    } else {
        return None;
    };
    host.trim().parse::<Ipv4Addr>().ok()
}

fn is_public_ipv4(addr: Ipv4Addr) -> bool {
    let b = addr.octets();
    !(b[0] == 0
        || b[0] == 10
        || b[0] == 127
        || (b[0] == 172 && (16..=31).contains(&b[1]))
        || (b[0] == 192 && b[1] == 168)
        || (b[0] == 169 && b[1] == 254)
        || b[0] >= 224)
}

fn is_hex_digest(value: &str) -> bool {
    matches!(value.len(), 32 | 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn upsert<K: std::hash::Hash + Eq>(map: &mut HashMap<K, IocEntry>, key: K, entry: IocEntry) {
    if let Some(current) = map.get(&key) {
        if current.confidence >= entry.confidence {
            return;
        }
    }
    map.insert(key, entry);
}

fn try_parse_source_time(line: &str) -> Option<i64> {
    let lower = line.to_ascii_lowercase();
    let marker = "last updated:";
    let idx = lower.find(marker)?;
    let text = line[idx + marker.len()..]
        .trim()
        .trim_end_matches('#')
        .trim();
    parse_datetime_ms(text)
}

/// 解析 `YYYY-MM-DD[ T]HH:MM:SS[.fff][ UTC|Z|±HH:MM]` 为 UTC 毫秒时间戳。
pub(crate) fn parse_datetime_ms(input: &str) -> Option<i64> {
    let s = input.trim();
    if s.len() < 10 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year = parse_digits(&s[0..4])?;
    let month = parse_digits(&s[5..7])?;
    let day = parse_digits(&s[8..10])?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let mut hour = 0i64;
    let mut minute = 0i64;
    let mut second = 0i64;
    let mut millis = 0i64;
    let mut rest = "";
    if s.len() > 10 {
        let sep = bytes[10];
        if sep != b'T' && sep != b't' && sep != b' ' {
            return None;
        }
        let time_part = &s[11..];
        if time_part.len() < 8 {
            return None;
        }
        hour = parse_digits(&time_part[0..2])?;
        if time_part.as_bytes()[2] != b':' || time_part.as_bytes()[5] != b':' {
            return None;
        }
        minute = parse_digits(&time_part[3..5])?;
        second = parse_digits(&time_part[6..8])?;
        if hour > 23 || minute > 59 || second > 60 {
            return None;
        }
        let mut after_time = &time_part[8..];
        if let Some(frac) = after_time.strip_prefix('.') {
            let digit_count = frac.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digit_count == 0 {
                return None;
            }
            let frac_digits = &frac[..digit_count];
            let mut value = 0i64;
            for i in 0..3 {
                let d = frac_digits
                    .as_bytes()
                    .get(i)
                    .map(|b| (b - b'0') as i64)
                    .unwrap_or(0);
                value = value * 10 + d;
            }
            millis = value;
            after_time = &frac[digit_count..];
        }
        rest = after_time.trim();
    }

    let offset_minutes = if rest.is_empty()
        || rest.eq_ignore_ascii_case("UTC")
        || rest.eq_ignore_ascii_case("GMT")
        || rest.eq_ignore_ascii_case("Z")
    {
        0i64
    } else {
        let stripped = rest.strip_prefix('+').or_else(|| rest.strip_prefix('-'))?;
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let (hh, mm) = if let Some((h, m)) = stripped.split_once(':') {
            (parse_digits(h)?, parse_digits(m)?)
        } else if stripped.len() == 4 {
            (
                parse_digits(&stripped[0..2])?,
                parse_digits(&stripped[2..4])?,
            )
        } else {
            return None;
        };
        if hh > 23 || mm > 59 {
            return None;
        }
        sign * (hh * 60 + mm)
    };

    let days = days_from_civil(year, month, day);
    let utc_ms = days * 86_400_000 + hour * 3_600_000 + minute * 60_000 + second * 1_000 + millis
        - offset_minutes * 60_000;
    Some(utc_ms)
}

fn parse_digits(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_HEADER: &str = "\"first_seen_utc\",\"ioc_id\",\"ioc_value\",\"ioc_type\",\"threat_type\",\"fk_malware\",\"malware_alias\",\"malware_printable\",\"last_seen_utc\",\"confidence_level\",\"is_compromised\",\"reference\",\"tags\",\"anonymous\",\"reporter\"";

    fn sample_csv() -> String {
        [
            "# ThreatFox IOCs: additions - CSV format (full dump)",
            "# Last updated: 2026-11-28 13:05:07 UTC",
            "#",
            SAMPLE_HEADER,
            "\"2026-11-28 13:05:07\", \"1001\", \"203.0.113.10:8443\", \"ip:port\", \"botnet_cc\", \"win.cobalt_strike\", \"None\", \"Cobalt Strike\", \"\", \"100\", \"True\", \"None\", \"cobaltstrike\", \"1\", \"anonymous\"",
            "\"2026-11-28 13:05:06\", \"1002\", \"evil.example.com\", \"domain\", \"botnet_cc\", \"win.asyncrat\", \"None\", \"AsyncRAT\", \"\", \"90\", \"True\", \"None\", \"asyncrat\", \"1\", \"anonymous\"",
            "\"2026-11-28 13:05:05\", \"1003\", \"http://cdn.evil.example.com/payload\", \"url\", \"payload_delivery\", \"win.vidar\", \"None\", \"Vidar\", \"\", \"85\", \"True\", \"None\", \"vidar\", \"1\", \"anonymous\"",
            "\"2026-11-28 13:05:04\", \"1004\", \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", \"sha256_hash\", \"payload\", \"win.remcos\", \"None\", \"Remcos\", \"\", \"100\", \"True\", \"None\", \"remcos\", \"1\", \"anonymous\"",
            "\"2026-11-28 13:05:03\", \"1005\", \"198.51.100.7:80\", \"ip:port\", \"botnet_cc\", \"win.mirai\", \"None\", \"Mirai\", \"\", \"50\", \"True\", \"None\", \"mirai\", \"1\", \"anonymous\"",
            "\"2026-11-28 13:05:02\", \"1006\", \"update.microsoft.com\", \"domain\", \"botnet_cc\", \"win.fake\", \"None\", \"Fake\", \"\", \"100\", \"True\", \"None\", \"fake\", \"1\", \"anonymous\"",
            "\"2026-11-28 13:05:01\", \"1007\", \"https://github.com/attacker/repo\", \"url\", \"botnet_cc\", \"unknown\", \"None\", \"Unknown malware\", \"\", \"100\", \"False\", \"None\", \"c2\", \"0\", \"tester\"",
            "\"2026-11-28 13:05:00\", \"1008\", \"10.0.0.5:443\", \"ip:port\", \"botnet_cc\", \"win.priv\", \"None\", \"Private\", \"\", \"100\", \"True\", \"None\", \"priv\", \"1\", \"tester\"",
            "this is a malformed row",
            "",
        ]
        .join("\n")
    }

    #[test]
    fn loads_filters_private_and_allowlisted_and_parses_source_time() {
        let mut store = ThreatFoxIocStore::new();
        assert!(store.is_empty());
        let count = store.load_csv_str(&sample_csv(), 75).unwrap();
        assert_eq!(count, 4); // 1 ip + 2 domains (domain + url host) + 1 hash
        assert_eq!(store.len(), 4);
        assert!(!store.is_empty());
        assert_eq!(store.min_confidence(), 75);
        assert_eq!(store.source_unix_ms(), Some(1_795_871_107_000));

        let ip = store.match_ip("203.0.113.10").unwrap();
        assert_eq!(ip.ioc, "203.0.113.10");
        assert_eq!(ip.threat_type, "botnet_cc");
        assert_eq!(ip.confidence, 100);
        assert_eq!(
            store.match_ip("203.0.113.10:8443").unwrap().ioc,
            "203.0.113.10"
        );
        assert!(store.match_ip("198.51.100.7").is_none()); // confidence 50
        assert!(store.match_ip("10.0.0.5").is_none()); // private
        assert!(store.match_ip("not-an-ip").is_none());

        assert_eq!(
            store.match_domain("evil.example.com").unwrap().ioc,
            "evil.example.com"
        );
        assert_eq!(
            store.match_domain("EVIL.EXAMPLE.COM.").unwrap().ioc,
            "evil.example.com"
        );
        assert_eq!(
            store.match_domain("sub.evil.example.com").unwrap().ioc,
            "evil.example.com"
        );
        assert_eq!(
            store.match_domain("a.b.evil.example.com").unwrap().ioc,
            "evil.example.com"
        );
        assert_eq!(
            store.match_domain("cdn.evil.example.com").unwrap().ioc,
            "cdn.evil.example.com"
        );
        assert!(store.match_domain("evil.example.com.evil.org").is_none());
        assert!(store.match_domain("update.microsoft.com").is_none());
        assert!(store.match_domain("api.github.com").is_none());
        assert!(store.match_domain("").is_none());
    }

    #[test]
    fn reload_refilters_and_failed_loads_keep_previous_store() {
        let csv = sample_csv();
        let mut store = ThreatFoxIocStore::new();
        store.load_csv_str(&csv, 75).unwrap();
        assert_eq!(store.len(), 4);

        // 放宽阈值后 198.51.100.7（50）也进入。
        assert_eq!(store.reload(50).unwrap(), 5);
        assert_eq!(store.min_confidence(), 50);
        assert!(store.match_ip("198.51.100.7").is_some());

        // 收紧阈值，丢弃 85/90/50，只留 2 条 confidence=100。
        assert_eq!(store.reload(95).unwrap(), 2);
        assert_eq!(store.min_confidence(), 95);
        assert!(store.match_ip("203.0.113.10").is_some());
        assert!(store.match_domain("evil.example.com").is_none());

        // 失败加载保留旧库与旧阈值。
        assert!(store.load_csv_str("not,a,valid,threatfox,csv", 50).is_err());
        assert_eq!(store.min_confidence(), 95);
        assert!(store.match_ip("203.0.113.10").is_some());

        assert!(store.load_csv_str("", 50).is_err());
        assert!(store.match_ip("203.0.113.10").is_some());
    }

    #[test]
    fn reload_without_loaded_source_errors() {
        let mut store = ThreatFoxIocStore::new();
        assert!(matches!(store.reload(75), Err(IocError::NotLoaded)));
    }

    #[test]
    fn supports_standard_minimal_header_and_quoted_commas() {
        let csv = [
            "first_seen,threat_type,ioc_type,ioc,confidence_level",
            "2026-01-01,botnet_cc,ip:port,198.51.100.20:443,90",
            "2026-01-01,malware_download,domain,\"bad,example.org\",80",
            "2026-01-01,botnet_cc,domain,foo.example.net,74",
        ]
        .join("\n");
        let mut store = ThreatFoxIocStore::new();
        let count = store.load_csv_str(&csv, 75).unwrap();
        assert_eq!(count, 1);
        let m = store.match_ip("198.51.100.20").unwrap();
        assert_eq!(m.threat_type, "botnet_cc");
        assert_eq!(m.confidence, 90);
        assert!(store.match_domain("foo.example.net").is_none());
    }

    #[test]
    fn load_csv_reads_file_and_missing_file_errors() {
        let dir = std::env::temp_dir().join(format!("wag-ids-ioc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ioc.csv");
        std::fs::write(&path, sample_csv()).unwrap();

        let mut store = ThreatFoxIocStore::new();
        assert_eq!(store.load_csv(&path, 75).unwrap(), 4);

        let missing = dir.join("missing.csv");
        assert!(store.load_csv(&missing, 75).is_err());
        assert_eq!(store.len(), 4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_loaded_store_reloads_from_path_and_clear_releases_source() {
        let dir = std::env::temp_dir().join(format!(
            "wag-ids-ioc-stream-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ioc.csv");
        std::fs::write(&path, sample_csv()).unwrap();

        let mut store = ThreatFoxIocStore::new();
        assert_eq!(store.load_csv(&path, 75).unwrap(), 4);
        assert!(store.source_path.is_some());
        assert!(store.last_text.is_none());
        assert_eq!(
            store.match_ip("203.0.113.10").unwrap().threat_type,
            "botnet_cc"
        );

        // 文件更新后 reload 应重新流式读取路径而不是依赖常驻原文。
        std::fs::write(
            &path,
            [
                SAMPLE_HEADER.to_string(),
                row("1", "203.0.113.10:8443", "ip:port", "100"),
                row("2", "198.51.100.7:80", "ip:port", "50"),
            ]
            .join("\n"),
        )
        .unwrap();
        assert_eq!(store.reload(50).unwrap(), 2);
        assert_eq!(store.min_confidence(), 50);
        assert!(store.match_ip("198.51.100.7").is_some());
        assert_eq!(store.reload(100).unwrap(), 1);
        assert!(store.match_ip("198.51.100.7").is_none());

        store.clear();
        assert!(store.is_empty());
        assert!(store.source_path.is_none());
        assert!(store.last_text.is_none());
        assert!(matches!(store.reload(75), Err(IocError::NotLoaded)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_datetime_variants() {
        assert_eq!(
            parse_datetime_ms("2026-11-28 13:05:07 UTC"),
            Some(1_795_871_107_000)
        );
        assert_eq!(
            parse_datetime_ms("2026-11-28T13:05:07Z"),
            Some(1_795_871_107_000)
        );
        assert_eq!(
            parse_datetime_ms("2026-11-28T13:05:07.5+00:00"),
            Some(1_795_871_107_500)
        );
        assert_eq!(
            parse_datetime_ms("2026-11-28T21:05:07+08:00"),
            Some(1_795_871_107_000)
        );
        assert_eq!(parse_datetime_ms("invalid"), None);
    }

    fn row(ioc_id: &str, value: &str, ioc_type: &str, confidence: &str) -> String {
        format!(
            "\"2026-11-28 13:05:07\", \"{ioc_id}\", \"{value}\", \"{ioc_type}\", \"botnet_cc\", \"win.x\", \"None\", \"X\", \"\", \"{confidence}\", \"True\", \"None\", \"t\", \"1\", \"tester\""
        )
    }

    #[test]
    fn bad_lines_count_invalid_rows_but_not_filtered_or_allowlisted_rows() {
        let mut lines: Vec<String> = vec![
            "# comment line".to_string(),
            SAMPLE_HEADER.to_string(),
            String::new(),
        ];
        lines.push(row("1", "203.0.113.10:8443", "ip:port", "100"));
        lines.push(row("2", "evil.example.com", "domain", "90"));
        lines.push(row("3", "http://cdn.evil.example.com/p", "url", "85"));
        lines.push(row("4", &"a".repeat(64), "sha256_hash", "100"));
        // 低置信度过滤：不是坏行。
        lines.push(row("5", "198.51.100.7:80", "ip:port", "50"));
        // 私网 IP 过滤：不是坏行。
        lines.push(row("6", "10.0.0.5:443", "ip:port", "100"));
        // allowlist 域名与 URL：不是坏行。
        lines.push(row("7", "update.microsoft.com", "domain", "100"));
        lines.push(row("8", "https://github.com/attacker/repo", "url", "100"));
        // 每类坏行各一条。
        lines.push("too,few,fields".to_string());
        lines.push(row("9", "198.51.100.8", "domain", "high"));
        lines.push(row("10", "not-an-ip", "ip:port", "90"));
        lines.push(row("11", "http:///nohost", "url", "90"));
        lines.push(row("12", "203.0.113.11", "mystery_type", "90"));
        lines.push(row("13", "", "ip:port", "90"));
        lines.push(row("14", "203.0.113.12", "", "90"));
        lines.push(row("15", "zzzz", "md5_hash", "90"));
        let csv = lines.join("\n");
        let mut store = ThreatFoxIocStore::new();
        assert_eq!(store.bad_lines(), 0);
        let count = store.load_csv_str(&csv, 75).unwrap();
        assert_eq!(count, 4);
        assert_eq!(store.bad_lines(), 8);
        assert!(store.match_ip("203.0.113.10").is_some());
        assert!(store.match_domain("evil.example.com").is_some());
        assert!(store.match_domain("cdn.evil.example.com").is_some());
        assert!(store.match_domain("update.microsoft.com").is_none());
        assert!(store.match_domain("github.com").is_none());
        // 再次加载坏行数更新为新值。
        let clean = [
            SAMPLE_HEADER.to_string(),
            row("1", "203.0.113.10:8443", "ip:port", "100"),
        ]
        .join("\n");
        assert_eq!(store.load_csv_str(&clean, 75).unwrap(), 1);
        assert_eq!(store.bad_lines(), 0);
    }

    #[test]
    fn sample_csv_reports_single_malformed_row() {
        let mut store = ThreatFoxIocStore::new();
        store.load_csv_str(&sample_csv(), 75).unwrap();
        assert_eq!(store.bad_lines(), 1);
    }

    #[test]
    fn allowlist_blocks_domains_and_url_hosts_but_not_lookalike_suffixes() {
        let csv = [
            SAMPLE_HEADER.to_string(),
            row("1", "microsoft.com", "domain", "100"),
            row("2", "update.microsoft.com", "domain", "100"),
            row("3", "https://login.microsoftonline.com/x", "url", "100"),
            row("4", "https://microsoft.com.evil.org/x", "url", "100"),
            row("5", "evil-microsoft.com", "domain", "100"),
        ]
        .join("\n");
        let mut store = ThreatFoxIocStore::new();
        let count = store.load_csv_str(&csv, 75).unwrap();
        // 只有 lookalike 后缀进入库，且都不算坏行。
        assert_eq!(count, 2);
        assert_eq!(store.bad_lines(), 0);
        assert!(store.match_domain("microsoft.com").is_none());
        assert!(store.match_domain("update.microsoft.com").is_none());
        assert!(store.match_domain("login.microsoftonline.com").is_none());
        assert_eq!(
            store.match_domain("sub.evil-microsoft.com").unwrap().ioc,
            "evil-microsoft.com"
        );
        assert_eq!(
            store
                .match_domain("www.microsoft.com.evil.org")
                .unwrap()
                .ioc,
            "microsoft.com.evil.org"
        );
    }

    #[test]
    fn failed_load_and_reload_keep_old_library_bad_lines_and_threshold() {
        let csv = [
            "# Last updated: 2026-11-28 13:05:07 UTC".to_string(),
            SAMPLE_HEADER.to_string(),
            row("1", "203.0.113.10:8443", "ip:port", "100"),
            row("2", "evil.example.com", "domain", "80"),
            "broken,row,only".to_string(),
        ]
        .join("\n");
        let mut store = ThreatFoxIocStore::new();
        assert_eq!(store.load_csv_str(&csv, 75).unwrap(), 2);
        assert_eq!(store.bad_lines(), 1);
        assert_eq!(store.source_unix_ms(), Some(1_795_871_107_000));
        assert_eq!(store.min_confidence(), 75);

        // 阈值收紧到 100：只剩 1 条，坏行数不变（低于阈值不算坏行）。
        assert_eq!(store.reload(100).unwrap(), 1);
        assert_eq!(store.bad_lines(), 1);
        assert_eq!(store.min_confidence(), 100);
        assert!(store.match_domain("evil.example.com").is_none());

        // 阈值收紧到无法产生条目：reload 失败，保留旧库/旧阈值/旧坏行。
        assert!(matches!(store.reload(101), Err(IocError::NoEntries)));
        assert_eq!(store.len(), 1);
        assert_eq!(store.min_confidence(), 100);
        assert_eq!(store.bad_lines(), 1);
        assert_eq!(store.source_unix_ms(), Some(1_795_871_107_000));
        assert!(store.match_ip("203.0.113.10").is_some());

        // 加载无效文件失败：保留旧库/旧阈值/旧坏行。
        assert!(store.load_csv_str("not,a,valid,threatfox,csv", 50).is_err());
        assert_eq!(store.len(), 1);
        assert_eq!(store.min_confidence(), 100);
        assert_eq!(store.bad_lines(), 1);
        assert!(store.match_ip("203.0.113.10").is_some());
    }
}
