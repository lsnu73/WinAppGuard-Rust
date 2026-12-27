//! 软件更新：版本比较、Release 清单解析、更新包下载与进度/错误文案。

use crate::download::{
    download_https_to_file, fetch_https_text, HttpError, HttpErrorKind, HttpTimeouts,
};
use crate::i18n::Lang;
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Arc;

/// GitHub Release API 地址；指向本项目的 Release 页面。
pub(crate) const UPDATE_RELEASE_API_URL: &str =
    "https://api.github.com/repos/lsnu73/WinAppGuard-Rust/releases/latest";
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;

const CHECK_TIMEOUTS: HttpTimeouts = HttpTimeouts {
    connect_ms: 8_000,
    send_ms: 8_000,
    receive_ms: 15_000,
};
const DOWNLOAD_TIMEOUTS: HttpTimeouts = HttpTimeouts {
    connect_ms: 8_000,
    send_ms: 8_000,
    receive_ms: 20_000,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<String>,
}

impl AppVersion {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let text = raw.trim();
        let text = text
            .strip_prefix('v')
            .or_else(|| text.strip_prefix('V'))
            .unwrap_or(text);
        let (core, prerelease) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return None;
        }
        let mut numbers = [0u64; 3];
        for (index, part) in parts.iter().enumerate() {
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            if part.len() > 1 && part.starts_with('0') {
                return None;
            }
            numbers[index] = part.parse().ok()?;
        }
        let prerelease = match prerelease {
            Some(text) => {
                if text.is_empty() {
                    return None;
                }
                let mut identifiers = Vec::new();
                for identifier in text.split('.') {
                    if identifier.is_empty()
                        || !identifier
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    {
                        return None;
                    }
                    if identifier.bytes().all(|byte| byte.is_ascii_digit())
                        && identifier.len() > 1
                        && identifier.starts_with('0')
                    {
                        return None;
                    }
                    identifiers.push(identifier.to_string());
                }
                identifiers
            }
            None => Vec::new(),
        };
        Some(Self {
            major: numbers[0],
            minor: numbers[1],
            patch: numbers[2],
            prerelease,
        })
    }

    pub(crate) fn normalized(&self) -> String {
        let core = format!("{}.{}.{}", self.major, self.minor, self.patch);
        if self.prerelease.is_empty() {
            core
        } else {
            format!("{core}-{}", self.prerelease.join("."))
        }
    }
}

fn compare_prerelease(left: &[String], right: &[String]) -> Ordering {
    match (left.is_empty(), right.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    for (left_id, right_id) in left.iter().zip(right.iter()) {
        if left_id == right_id {
            continue;
        }
        let left_numeric = left_id.bytes().all(|byte| byte.is_ascii_digit());
        let right_numeric = right_id.bytes().all(|byte| byte.is_ascii_digit());
        match (left_numeric, right_numeric) {
            (true, true) => {
                let left_value = left_id.parse::<u128>().ok();
                let right_value = right_id.parse::<u128>().ok();
                match (left_value, right_value) {
                    (Some(a), Some(b)) => return a.cmp(&b),
                    _ => {
                        return left_id
                            .len()
                            .cmp(&right_id.len())
                            .then(left_id.cmp(right_id))
                    }
                }
            }
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => return left_id.cmp(right_id),
        }
    }
    left.len().cmp(&right.len())
}

impl Ord for AppVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| compare_prerelease(&self.prerelease, &other.prerelease))
    }
}

impl PartialOrd for AppVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub(crate) fn normalize_version(raw: &str) -> Option<String> {
    AppVersion::parse(raw).map(|version| version.normalized())
}

pub(crate) fn is_newer_version(current: &str, latest: &str) -> bool {
    match (AppVersion::parse(current), AppVersion::parse(latest)) {
        (Some(current), Some(latest)) => latest > current,
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReleaseInfo {
    pub version: String,
    pub tag: String,
    pub notes: String,
    pub release_url: String,
    pub asset_name: String,
    pub download_url: String,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MarkdownInline {
    Text(String),
    Strong(String),
    Emphasis(String),
    Strike(String),
    Code(String),
    Link { text: String, url: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MarkdownBlock {
    Heading {
        level: u8,
        inlines: Vec<MarkdownInline>,
    },
    Paragraph(Vec<MarkdownInline>),
    Bullet(Vec<MarkdownInline>),
    Numbered {
        number: u32,
        inlines: Vec<MarkdownInline>,
    },
    CodeBlock(String),
    Rule,
}

fn push_inline_text(out: &mut Vec<MarkdownInline>, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(MarkdownInline::Text(existing)) = out.last_mut() {
        existing.push_str(text);
    } else {
        out.push(MarkdownInline::Text(text.to_string()));
    }
}

fn find_closing_marker(input: &str, marker: &str) -> Option<usize> {
    input.find(marker)
}

pub(crate) fn parse_markdown_inline(input: &str) -> Vec<MarkdownInline> {
    let mut out = Vec::new();
    let mut index = 0usize;
    let mut text_start = 0usize;
    let bytes = input.as_bytes();
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 1 < bytes.len() {
            let next = input[index + 1..].chars().next().unwrap_or_default();
            if next.is_ascii_punctuation() {
                push_inline_text(&mut out, &input[text_start..index]);
                let mut buf = [0u8; 4];
                push_inline_text(&mut out, next.encode_utf8(&mut buf));
                index += 1 + next.len_utf8();
                text_start = index;
                continue;
            }
        }
        if bytes[index] == b'`' {
            let run = bytes[index..].iter().take_while(|b| **b == b'`').count();
            let marker = "`".repeat(run);
            let after = index + run;
            if let Some(rel) = find_closing_marker(&input[after..], &marker) {
                push_inline_text(&mut out, &input[text_start..index]);
                let content = input[after..after + rel].trim();
                out.push(MarkdownInline::Code(content.to_string()));
                index = after + rel + run;
                text_start = index;
                continue;
            }
        }
        if input[index..].starts_with("**") || input[index..].starts_with("__") {
            let marker = &input[index..index + 2];
            let after = index + 2;
            if let Some(rel) = find_closing_marker(&input[after..], marker) {
                let content = &input[after..after + rel];
                if !content.trim().is_empty() {
                    push_inline_text(&mut out, &input[text_start..index]);
                    out.push(MarkdownInline::Strong(content.trim().to_string()));
                    index = after + rel + 2;
                    text_start = index;
                    continue;
                }
            }
        }
        if input[index..].starts_with("~~") {
            let after = index + 2;
            if let Some(rel) = find_closing_marker(&input[after..], "~~") {
                let content = &input[after..after + rel];
                if !content.trim().is_empty() {
                    push_inline_text(&mut out, &input[text_start..index]);
                    out.push(MarkdownInline::Strike(content.trim().to_string()));
                    index = after + rel + 2;
                    text_start = index;
                    continue;
                }
            }
        }
        if bytes[index] == b'*' || bytes[index] == b'_' {
            let marker = bytes[index] as char;
            let prev_alnum = index > 0
                && bytes[index - 1].is_ascii_alphanumeric();
            let next_is_space = bytes
                .get(index + 1)
                .is_none_or(|b| b.is_ascii_whitespace());
            if marker == '*' || !prev_alnum {
                if !next_is_space {
                    let after = index + 1;
                    if let Some(rel) = input[after..].find(marker) {
                        let content = &input[after..after + rel];
                        if !content.trim().is_empty()
                            && !content.starts_with(char::is_whitespace)
                            && !content.ends_with(char::is_whitespace)
                        {
                            push_inline_text(&mut out, &input[text_start..index]);
                            out.push(MarkdownInline::Emphasis(content.to_string()));
                            index = after + rel + 1;
                            text_start = index;
                            continue;
                        }
                    }
                }
            }
        }
        if bytes[index] == b'[' {
            if let Some(label_end) = input[index + 1..].find("](") {
                let label_end = index + 1 + label_end;
                if let Some(url_end_rel) = input[label_end + 2..].find(')') {
                    let url_end = label_end + 2 + url_end_rel;
                    let label = &input[index + 1..label_end];
                    let url = input[label_end + 2..url_end].trim();
                    if !url.is_empty() {
                        push_inline_text(&mut out, &input[text_start..index]);
                        out.push(MarkdownInline::Link {
                            text: label.to_string(),
                            url: url.to_string(),
                        });
                        index = url_end + 1;
                        text_start = index;
                        continue;
                    }
                }
            }
        }
        if bytes[index] == b'<' {
            if let Some(end_rel) = input[index + 1..].find('>') {
                let end = index + 1 + end_rel;
                let inner = input[index + 1..end].trim();
                if inner.starts_with("https://") || inner.starts_with("http://") {
                    push_inline_text(&mut out, &input[text_start..index]);
                    out.push(MarkdownInline::Link {
                        text: inner.to_string(),
                        url: inner.to_string(),
                    });
                    index = end + 1;
                    text_start = index;
                    continue;
                }
            }
        }
        let ch_len = input[index..].chars().next().map(char::len_utf8).unwrap_or(1);
        index += ch_len;
    }
    push_inline_text(&mut out, &input[text_start..]);
    out
}

fn heading_parts(line: &str) -> Option<(u8, &str)> {
    let hashes = line.bytes().take_while(|b| *b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let rest = &line[hashes..];
    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim().trim_end_matches('#').trim();
    Some((hashes as u8, rest))
}

fn is_markdown_rule(line: &str) -> bool {
    let compact: Vec<char> = line.chars().filter(|ch| !ch.is_whitespace()).collect();
    compact.len() >= 3
        && matches!(compact[0], '-' | '*' | '_')
        && compact.iter().all(|ch| *ch == compact[0])
}

fn bullet_text(line: &str) -> Option<&str> {
    for marker in ["- ", "* ", "+ "] {
        if let Some(rest) = line.strip_prefix(marker) {
            return Some(rest.trim());
        }
    }
    None
}

fn numbered_text(line: &str) -> Option<(u32, &str)> {
    let digits_end = line.bytes().take_while(u8::is_ascii_digit).count();
    if digits_end == 0 {
        return None;
    }
    let rest = line[digits_end..].strip_prefix('.').or_else(|| line[digits_end..].strip_prefix(')'))?;
    let rest = rest.strip_prefix(char::is_whitespace)?;
    let number = line[..digits_end].parse::<u32>().ok()?;
    Some((number, rest.trim()))
}

pub(crate) fn parse_markdown(markdown: &str) -> Vec<MarkdownBlock> {
    let normalized = markdown.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.lines().collect();
    let mut blocks = Vec::new();
    let mut paragraph: Vec<&str> = Vec::new();
    let flush_paragraph = |paragraph: &mut Vec<&str>, blocks: &mut Vec<MarkdownBlock>| {
        if paragraph.is_empty() {
            return;
        }
        let joined = paragraph.join("\n");
        paragraph.clear();
        blocks.push(MarkdownBlock::Paragraph(parse_markdown_inline(&joined)));
    };
    let mut index = 0usize;
    while index < lines.len() {
        let raw = lines[index];
        let line = raw.trim();
        if line.starts_with("```") || line.starts_with("~~~") {
            flush_paragraph(&mut paragraph, &mut blocks);
            let fence = if line.starts_with("```") { "```" } else { "~~~" };
            index += 1;
            let mut code_lines = Vec::new();
            while index < lines.len() && !lines[index].trim().starts_with(fence) {
                code_lines.push(lines[index]);
                index += 1;
            }
            if index < lines.len() {
                index += 1;
            }
            blocks.push(MarkdownBlock::CodeBlock(code_lines.join("\n")));
            continue;
        }
        if line.is_empty() {
            flush_paragraph(&mut paragraph, &mut blocks);
            index += 1;
            continue;
        }
        if let Some((level, rest)) = heading_parts(line) {
            flush_paragraph(&mut paragraph, &mut blocks);
            blocks.push(MarkdownBlock::Heading {
                level,
                inlines: parse_markdown_inline(rest),
            });
            index += 1;
            continue;
        }
        if is_markdown_rule(line) {
            flush_paragraph(&mut paragraph, &mut blocks);
            blocks.push(MarkdownBlock::Rule);
            index += 1;
            continue;
        }
        if let Some(rest) = bullet_text(line) {
            flush_paragraph(&mut paragraph, &mut blocks);
            blocks.push(MarkdownBlock::Bullet(parse_markdown_inline(rest)));
            index += 1;
            continue;
        }
        if let Some((number, rest)) = numbered_text(line) {
            flush_paragraph(&mut paragraph, &mut blocks);
            blocks.push(MarkdownBlock::Numbered {
                number,
                inlines: parse_markdown_inline(rest),
            });
            index += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix('>') {
            flush_paragraph(&mut paragraph, &mut blocks);
            blocks.push(MarkdownBlock::Paragraph(parse_markdown_inline(rest.trim())));
            index += 1;
            continue;
        }
        paragraph.push(line);
        index += 1;
    }
    flush_paragraph(&mut paragraph, &mut blocks);
    blocks
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UpdateErrorKind {
    UnsupportedPlatform,
    Timeout,
    Network,
    HttpStatus(u32),
    TooLarge,
    Interrupted,
    InvalidResponse,
    NoAsset,
    Io,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpdateError {
    pub kind: UpdateErrorKind,
    pub detail: String,
}

impl UpdateError {
    pub(crate) fn new(kind: UpdateErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl From<HttpError> for UpdateError {
    fn from(error: HttpError) -> Self {
        let kind = match error.kind {
            HttpErrorKind::Timeout => UpdateErrorKind::Timeout,
            HttpErrorKind::Network => UpdateErrorKind::Network,
            HttpErrorKind::HttpStatus(code) => UpdateErrorKind::HttpStatus(code),
            HttpErrorKind::TooLarge => UpdateErrorKind::TooLarge,
            HttpErrorKind::Io => UpdateErrorKind::Io,
            HttpErrorKind::Interrupted => UpdateErrorKind::Interrupted,
            HttpErrorKind::UnsupportedPlatform => UpdateErrorKind::UnsupportedPlatform,
        };
        Self::new(kind, error.detail)
    }
}

pub(crate) fn parse_https_url(url: &str) -> Option<(String, String)> {
    let rest = url.trim().strip_prefix("https://")?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty()
        || authority.contains(':')
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('?')
        || authority.contains('#')
        || authority
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let path = path.split('#').next().unwrap_or(path);
    if path.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return None;
    }
    Some((authority.to_ascii_lowercase(), path.to_string()))
}

fn installer_asset_priority(name: &str) -> Option<u8> {
    let lower = name.trim().to_ascii_lowercase();
    if !lower.ends_with(".exe") && !lower.ends_with(".msi") && !lower.ends_with(".zip") {
        return None;
    }
    if lower.ends_with(".exe") && (lower.contains("setup") || lower.contains("install")) {
        Some(1)
    } else if lower.ends_with(".exe") {
        Some(2)
    } else if lower.ends_with(".msi") {
        Some(3)
    } else {
        Some(4)
    }
}

pub(crate) fn parse_release_json(body: &str) -> Result<ReleaseInfo, UpdateError> {
    let value: serde_json::Value = serde_json::from_str(body).map_err(|_| {
        UpdateError::new(UpdateErrorKind::InvalidResponse, "服务器返回的数据无法解析")
    })?;
    let object = value.as_object().ok_or_else(|| {
        UpdateError::new(UpdateErrorKind::InvalidResponse, "服务器返回的数据无法解析")
    })?;
    let tag = object
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .ok_or_else(|| {
            UpdateError::new(
                UpdateErrorKind::InvalidResponse,
                "更新响应缺少版本号 tag_name",
            )
        })?;
    let version = normalize_version(tag).ok_or_else(|| {
        UpdateError::new(
            UpdateErrorKind::InvalidResponse,
            format!("更新版本号格式无效：{tag}"),
        )
    })?;
    let notes = object
        .get("body")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let release_url = object
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|url| parse_https_url(url).is_some())
        .unwrap_or("")
        .to_string();

    let assets = object
        .get("assets")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut best: Option<(u8, &str, &str, Option<u64>)> = None;
    for asset in assets {
        let Some(name) = asset
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        let Some(url) = asset
            .get("browser_download_url")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|url| parse_https_url(url).is_some())
        else {
            continue;
        };
        let Some(priority) = installer_asset_priority(name) else {
            continue;
        };
        let size = asset
            .get("size")
            .and_then(serde_json::Value::as_u64)
            .filter(|size| *size > 0);
        if best.is_none_or(|(best_priority, _, _, _)| priority < best_priority) {
            best = Some((priority, name, url, size));
        }
    }
    let Some((_, asset_name, download_url, size)) = best else {
        return Err(UpdateError::new(
            UpdateErrorKind::NoAsset,
            "未找到适用于 Windows 的安装包",
        ));
    };
    Ok(ReleaseInfo {
        version,
        tag: tag.to_string(),
        notes,
        release_url,
        asset_name: asset_name.to_string(),
        download_url: download_url.to_string(),
        size,
    })
}

pub(crate) fn safe_download_file_name(asset_name: &str, version: &str) -> String {
    let base = asset_name.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let sanitized: String = base
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '+') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('.');
    if trimmed.is_empty() {
        format!("WinAppGuard-Setup-{version}.exe")
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn update_download_path(
    local_data_dir: &Path,
    asset_name: &str,
    version: &str,
) -> PathBuf {
    local_data_dir
        .join("downloads")
        .join(safe_download_file_name(asset_name, version))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct UpdateDownloadSnapshot {
    pub received: u64,
    pub total: Option<u64>,
}

#[derive(Debug, Clone)]
pub(crate) struct UpdateDownloadProgress {
    received: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
}

impl UpdateDownloadProgress {
    pub(crate) fn new() -> Self {
        Self {
            received: Arc::new(AtomicU64::new(0)),
            total: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn update(&self, received: u64, total: Option<u64>) {
        self.received.store(received, AtomicOrdering::Relaxed);
        self.total
            .store(total.unwrap_or(0), AtomicOrdering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> UpdateDownloadSnapshot {
        let total = self.total.load(AtomicOrdering::Relaxed);
        UpdateDownloadSnapshot {
            received: self.received.load(AtomicOrdering::Relaxed),
            total: (total > 0).then_some(total),
        }
    }
}

pub(crate) fn update_progress_percent(received: u64, total: Option<u64>) -> Option<u32> {
    let total = total.filter(|total| *total > 0)?;
    let percent = (u128::from(received.min(total)) * 100 / u128::from(total)) as u32;
    Some(percent.min(100))
}

pub(crate) fn update_progress_label(lang: Lang, snapshot: UpdateDownloadSnapshot) -> String {
    let received = crate::app::format_bytes(snapshot.received);
    match snapshot.total.and_then(|total| {
        update_progress_percent(snapshot.received, Some(total)).map(|p| (p, total))
    }) {
        Some((percent, total)) => match lang {
            Lang::Zh => format!(
                "正在下载更新… {percent}%（{received} / {}）",
                crate::app::format_bytes(total)
            ),
            Lang::En => format!(
                "Downloading update… {percent}% ({received} / {})",
                crate::app::format_bytes(total)
            ),
        },
        None => match lang {
            Lang::Zh => format!("正在下载更新… {received}"),
            Lang::En => format!("Downloading update… {received}"),
        },
    }
}

pub(crate) fn up_to_date_message(lang: Lang, version: &str) -> String {
    match lang {
        Lang::Zh => format!("当前已是最新版本 v{version}"),
        Lang::En => format!("You are on the latest version v{version}"),
    }
}

pub(crate) fn new_version_message(lang: Lang, version: &str) -> String {
    match lang {
        Lang::Zh => format!("新版本 v{version} 可用"),
        Lang::En => format!("New version v{version} is available"),
    }
}

pub(crate) fn download_version_button_label(lang: Lang, version: &str) -> String {
    match lang {
        Lang::Zh => format!("下载版本 v{version}"),
        Lang::En => format!("Download version v{version}"),
    }
}

pub(crate) fn download_complete_message(lang: Lang, version: &str) -> String {
    match lang {
        Lang::Zh => format!("更新包 v{version} 下载完成"),
        Lang::En => format!("Update package v{version} downloaded"),
    }
}

pub(crate) fn installer_starting_message(lang: Lang, version: &str) -> String {
    match lang {
        Lang::Zh => format!("更新包 v{version} 已下载，正在启动安装程序…"),
        Lang::En => format!("Update v{version} downloaded. Launching installer…"),
    }
}

pub(crate) fn installer_launch_error_message(lang: Lang, detail: &str) -> String {
    match lang {
        Lang::Zh => format!("启动安装程序失败：{detail}"),
        Lang::En => format!("Failed to launch installer: {detail}"),
    }
}

pub(crate) fn check_error_message(lang: Lang, error: &UpdateError) -> String {
    match error.kind {
        UpdateErrorKind::UnsupportedPlatform => match lang {
            Lang::Zh => "当前平台不支持在线更新".to_string(),
            Lang::En => "Online updates are not supported on this platform".to_string(),
        },
        UpdateErrorKind::Timeout => match lang {
            Lang::Zh => "检查更新超时，请检查网络连接后重试".to_string(),
            Lang::En => "Update check timed out. Check your network and try again.".to_string(),
        },
        UpdateErrorKind::Network => match lang {
            Lang::Zh => format!("检查更新失败：{}", error.detail),
            Lang::En => format!("Update check failed: {}", error.detail),
        },
        UpdateErrorKind::HttpStatus(code) => match lang {
            Lang::Zh => format!("检查更新失败：更新服务器返回 HTTP {code}"),
            Lang::En => format!("Update check failed: server returned HTTP {code}"),
        },
        UpdateErrorKind::TooLarge => match lang {
            Lang::Zh => "检查更新失败：服务器响应超过大小上限".to_string(),
            Lang::En => "Update check failed: server response exceeds the size limit".to_string(),
        },
        UpdateErrorKind::Interrupted => match lang {
            Lang::Zh => "检查更新失败：响应数据不完整，请重试".to_string(),
            Lang::En => "Update check failed: incomplete response. Try again.".to_string(),
        },
        UpdateErrorKind::InvalidResponse => match lang {
            Lang::Zh => format!("检查更新失败：{}", error.detail),
            Lang::En => format!("Update check failed: {}", error.detail),
        },
        UpdateErrorKind::NoAsset => match lang {
            Lang::Zh => "检查更新失败：未找到适用于 Windows 的安装包".to_string(),
            Lang::En => "Update check failed: no Windows installer asset found".to_string(),
        },
        UpdateErrorKind::Io => match lang {
            Lang::Zh => format!("检查更新失败：{}", error.detail),
            Lang::En => format!("Update check failed: {}", error.detail),
        },
    }
}

pub(crate) fn download_error_message(lang: Lang, error: &UpdateError) -> String {
    match error.kind {
        UpdateErrorKind::UnsupportedPlatform => match lang {
            Lang::Zh => "当前平台不支持在线更新".to_string(),
            Lang::En => "Online updates are not supported on this platform".to_string(),
        },
        UpdateErrorKind::Timeout => match lang {
            Lang::Zh => "下载更新超时，请检查网络连接后重试".to_string(),
            Lang::En => "Update download timed out. Check your network and try again.".to_string(),
        },
        UpdateErrorKind::Interrupted => match lang {
            Lang::Zh => "下载中断，更新包不完整，请检查网络后重试".to_string(),
            Lang::En => {
                "Download interrupted; the installer is incomplete. Check your network and try again."
                    .to_string()
            }
        },
        UpdateErrorKind::HttpStatus(code) => match lang {
            Lang::Zh => format!("下载更新失败：更新服务器返回 HTTP {code}"),
            Lang::En => format!("Update download failed: server returned HTTP {code}"),
        },
        UpdateErrorKind::TooLarge => match lang {
            Lang::Zh => "下载更新失败：更新包超过大小上限".to_string(),
            Lang::En => "Update download failed: installer exceeds the size limit".to_string(),
        },
        UpdateErrorKind::Network | UpdateErrorKind::InvalidResponse | UpdateErrorKind::NoAsset => {
            match lang {
                Lang::Zh => format!("下载更新失败：{}", error.detail),
                Lang::En => format!("Update download failed: {}", error.detail),
            }
        }
        UpdateErrorKind::Io => match lang {
            Lang::Zh => format!("下载更新失败：{}", error.detail),
            Lang::En => format!("Update download failed: {}", error.detail),
        },
    }
}

pub(crate) fn fetch_latest_release() -> Result<ReleaseInfo, UpdateError> {
    let (host, path) = parse_https_url(UPDATE_RELEASE_API_URL)
        .ok_or_else(|| UpdateError::new(UpdateErrorKind::InvalidResponse, "更新地址配置无效"))?;
    let headers = [
        ("User-Agent", "WinAppGuard"),
        ("Accept", "application/vnd.github+json"),
    ];
    let body = fetch_https_text(&host, &path, MAX_MANIFEST_BYTES, &headers, CHECK_TIMEOUTS)?;
    parse_release_json(&body)
}

pub(crate) fn download_release_asset(
    url: &str,
    dest: &Path,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<u64, UpdateError> {
    let (host, path) = parse_https_url(url)
        .ok_or_else(|| UpdateError::new(UpdateErrorKind::InvalidResponse, "更新包下载地址无效"))?;
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|err| {
            UpdateError::new(UpdateErrorKind::Io, format!("创建下载目录失败: {err}"))
        })?;
    }
    let _ = std::fs::remove_file(dest);
    let headers = [("User-Agent", "WinAppGuard")];
    let result = download_https_to_file(
        &host,
        &path,
        dest,
        MAX_INSTALLER_BYTES,
        &headers,
        DOWNLOAD_TIMEOUTS,
        on_progress,
    )
    .map_err(UpdateError::from);
    if result.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn release_json(tag: &str, assets: serde_json::Value) -> String {
        json!({
            "tag_name": tag,
            "body": "修复若干问题",
            "html_url": "https://github.com/lsnu73/WinAppGuard-Rust/releases/tag/v1.2.3",
            "assets": assets
        })
        .to_string()
    }

    #[test]
    fn version_parsing_normalizes_prefix_and_prerelease() {
        assert_eq!(normalize_version("1.2.3").as_deref(), Some("1.2.3"));
        assert_eq!(normalize_version(" v1.2.3 ").as_deref(), Some("1.2.3"));
        assert_eq!(
            normalize_version("V2.0.0-beta.1").as_deref(),
            Some("2.0.0-beta.1")
        );
        assert!(normalize_version("1.2").is_none());
        assert!(normalize_version("01.2.3").is_none());
        assert!(normalize_version("1.2.3-beta.01").is_none());
        assert!(normalize_version("1.2.3+build").is_none());
    }

    #[test]
    fn version_comparison_follows_semver_order() {
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("1.9.9", "1.10.0"));
        assert!(is_newer_version("1.0.0-beta.2", "1.0.0-beta.10"));
        assert!(is_newer_version("1.0.0-beta.1", "1.0.0"));
        assert!(!is_newer_version("1.0.0", "1.0.0"));
        assert!(!is_newer_version("2.0.0", "1.9.9"));
        assert!(!is_newer_version("1.0.0", "1.0.0-beta.1"));
        assert!(!is_newer_version("invalid", "1.0.0"));
    }

    #[test]
    fn https_url_parsing_requires_tls_and_host() {
        assert_eq!(
            parse_https_url("https://api.github.com/repos/a/b/releases/latest"),
            Some((
                "api.github.com".to_string(),
                "/repos/a/b/releases/latest".to_string()
            ))
        );
        assert_eq!(
            parse_https_url("https://example.com"),
            Some(("example.com".to_string(), "/".to_string()))
        );
        assert_eq!(
            parse_https_url("https://example.com/a?b=1#frag"),
            Some(("example.com".to_string(), "/a?b=1".to_string()))
        );
        assert_eq!(parse_https_url("http://example.com/a"), None);
        assert_eq!(parse_https_url("https:///path"), None);
        assert_eq!(parse_https_url("https://example.com:8443/a"), None);
        assert_eq!(parse_https_url("https://user@example.com/a"), None);
        assert_eq!(parse_https_url("https://example.com/a b"), None);
        // 更新地址必须指向本项目的 GitHub Releases API，不能残留占位 owner/repo
        assert_eq!(
            parse_https_url(UPDATE_RELEASE_API_URL),
            Some((
                "api.github.com".to_string(),
                "/repos/lsnu73/WinAppGuard-Rust/releases/latest".to_string()
            ))
        );
    }

    #[test]
    fn release_json_picks_best_windows_installer_asset() {
        let body = release_json(
            "v1.2.3",
            json!([
                { "name": "WinAppGuard-Setup-1.2.3.exe.sha256", "browser_download_url": "https://github.com/lsnu73/WinAppGuard-Rust/releases/download/v1.2.3/WinAppGuard-Setup-1.2.3.exe.sha256", "size": 64 },
                { "name": "WinAppGuard-1.2.3-portable.zip", "browser_download_url": "https://github.com/lsnu73/WinAppGuard-Rust/releases/download/v1.2.3/WinAppGuard-1.2.3-portable.zip", "size": 4096 },
                { "name": "WinAppGuard-Setup-1.2.3.exe", "browser_download_url": "https://github.com/lsnu73/WinAppGuard-Rust/releases/download/v1.2.3/WinAppGuard-Setup-1.2.3.exe", "size": 8192 },
                { "name": "WinAppGuard.exe", "browser_download_url": "https://github.com/lsnu73/WinAppGuard-Rust/releases/download/v1.2.3/WinAppGuard.exe", "size": 2048 }
            ]),
        );
        let release = parse_release_json(&body).unwrap();
        assert_eq!(release.version, "1.2.3");
        assert_eq!(release.tag, "v1.2.3");
        assert_eq!(release.asset_name, "WinAppGuard-Setup-1.2.3.exe");
        assert_eq!(
            release.download_url,
            "https://github.com/lsnu73/WinAppGuard-Rust/releases/download/v1.2.3/WinAppGuard-Setup-1.2.3.exe"
        );
        assert_eq!(release.size, Some(8192));
        assert_eq!(release.notes, "修复若干问题");
        assert_eq!(
            release.release_url,
            "https://github.com/lsnu73/WinAppGuard-Rust/releases/tag/v1.2.3"
        );

        let portable = parse_release_json(&release_json(
            "v2.0.0",
            json!([{ "name": "WinAppGuard-2.0.0.zip", "browser_download_url": "https://github.com/lsnu73/WinAppGuard-Rust/releases/download/v2.0.0/WinAppGuard-2.0.0.zip" }]),
        ))
        .unwrap();
        assert_eq!(portable.asset_name, "WinAppGuard-2.0.0.zip");
        assert_eq!(portable.size, None);
    }

    #[test]
    fn release_json_reports_invalid_or_missing_installer() {
        assert_eq!(
            parse_release_json("not json").unwrap_err().kind,
            UpdateErrorKind::InvalidResponse
        );
        let missing_tag = json!({ "assets": [] }).to_string();
        assert_eq!(
            parse_release_json(&missing_tag).unwrap_err().kind,
            UpdateErrorKind::InvalidResponse
        );
        let bad_tag = release_json("release-latest", json!([]));
        assert_eq!(
            parse_release_json(&bad_tag).unwrap_err().kind,
            UpdateErrorKind::InvalidResponse
        );
        let no_asset = release_json(
            "v1.2.3",
            json!([{ "name": "notes.txt", "browser_download_url": "https://github.com/lsnu73/WinAppGuard-Rust/releases/download/v1.2.3/notes.txt" }]),
        );
        let error = parse_release_json(&no_asset).unwrap_err();
        assert_eq!(error.kind, UpdateErrorKind::NoAsset);
        let bad_url = release_json(
            "v1.2.3",
            json!([{ "name": "WinAppGuard-Setup-1.2.3.exe", "browser_download_url": "http://example.com/setup.exe" }]),
        );
        assert_eq!(
            parse_release_json(&bad_url).unwrap_err().kind,
            UpdateErrorKind::NoAsset
        );
    }

    #[test]
    fn download_file_name_is_sanitized_and_falls_back() {
        assert_eq!(
            safe_download_file_name("WinAppGuard-Setup-1.2.3.exe", "1.2.3"),
            "WinAppGuard-Setup-1.2.3.exe"
        );
        assert_eq!(safe_download_file_name("../evil.exe", "1.2.3"), "evil.exe");
        assert_eq!(safe_download_file_name(r"..\evil.exe", "1.2.3"), "evil.exe");
        assert_eq!(
            safe_download_file_name("..", "1.2.3"),
            "WinAppGuard-Setup-1.2.3.exe"
        );
        assert_eq!(safe_download_file_name("a b:c?.exe", "1.2.3"), "a_b_c_.exe");
        let path = update_download_path(Path::new(r"C:\local"), "setup.exe", "1.2.3");
        assert_eq!(
            path,
            Path::new(r"C:\local").join("downloads").join("setup.exe")
        );
    }

    #[test]
    fn progress_percent_and_labels_show_download_state() {
        assert_eq!(update_progress_percent(0, None), None);
        assert_eq!(update_progress_percent(0, Some(0)), None);
        assert_eq!(update_progress_percent(0, Some(100)), Some(0));
        assert_eq!(update_progress_percent(50, Some(100)), Some(50));
        assert_eq!(update_progress_percent(1, Some(3)), Some(33));
        assert_eq!(update_progress_percent(150, Some(100)), Some(100));

        let half = UpdateDownloadSnapshot {
            received: 512 * 1024,
            total: Some(1024 * 1024),
        };
        assert_eq!(
            update_progress_label(Lang::Zh, half),
            "正在下载更新… 50%（512.0 KB / 1.0 MB）"
        );
        assert_eq!(
            update_progress_label(Lang::En, half),
            "Downloading update… 50% (512.0 KB / 1.0 MB)"
        );
        let unknown = UpdateDownloadSnapshot {
            received: 1024,
            total: None,
        };
        assert_eq!(
            update_progress_label(Lang::Zh, unknown),
            "正在下载更新… 1.0 KB"
        );
        assert_eq!(
            update_progress_label(Lang::En, unknown),
            "Downloading update… 1.0 KB"
        );
    }

    #[test]
    fn user_messages_cover_check_and_download_failures() {
        let timeout = UpdateError::new(UpdateErrorKind::Timeout, "timeout");
        assert_eq!(
            check_error_message(Lang::Zh, &timeout),
            "检查更新超时，请检查网络连接后重试"
        );
        assert_eq!(
            download_error_message(Lang::Zh, &timeout),
            "下载更新超时，请检查网络连接后重试"
        );
        let interrupted = UpdateError::new(UpdateErrorKind::Interrupted, "partial");
        assert_eq!(
            download_error_message(Lang::Zh, &interrupted),
            "下载中断，更新包不完整，请检查网络后重试"
        );
        assert_eq!(
            check_error_message(
                Lang::Zh,
                &UpdateError::new(UpdateErrorKind::Network, "connect failed")
            ),
            "检查更新失败：connect failed"
        );
        assert_eq!(
            check_error_message(
                Lang::En,
                &UpdateError::new(UpdateErrorKind::HttpStatus(404), "")
            ),
            "Update check failed: server returned HTTP 404"
        );
        assert_eq!(
            download_error_message(
                Lang::En,
                &UpdateError::new(UpdateErrorKind::Interrupted, "")
            ),
            "Download interrupted; the installer is incomplete. Check your network and try again."
        );
        assert_eq!(
            check_error_message(Lang::Zh, &UpdateError::new(UpdateErrorKind::NoAsset, "")),
            "检查更新失败：未找到适用于 Windows 的安装包"
        );
        assert_eq!(
            download_error_message(
                Lang::Zh,
                &UpdateError::new(UpdateErrorKind::Io, "写入下载文件失败: disk full")
            ),
            "下载更新失败：写入下载文件失败: disk full"
        );
        assert_eq!(
            check_error_message(
                Lang::Zh,
                &UpdateError::new(UpdateErrorKind::InvalidResponse, "服务器返回的数据无法解析")
            ),
            "检查更新失败：服务器返回的数据无法解析"
        );
        assert_eq!(new_version_message(Lang::Zh, "0.2.0"), "新版本 v0.2.0 可用");
        assert_eq!(
            download_version_button_label(Lang::Zh, "0.2.0"),
            "下载版本 v0.2.0"
        );
        assert_eq!(
            download_version_button_label(Lang::En, "0.2.0"),
            "Download version v0.2.0"
        );
        assert_eq!(
            up_to_date_message(Lang::En, "0.1.0"),
            "You are on the latest version v0.1.0"
        );
        assert_eq!(
            download_complete_message(Lang::Zh, "0.2.0"),
            "更新包 v0.2.0 下载完成"
        );
        assert_eq!(
            installer_starting_message(Lang::Zh, "0.2.0"),
            "更新包 v0.2.0 已下载，正在启动安装程序…"
        );
        assert_eq!(
            installer_launch_error_message(Lang::En, "已取消管理员授权"),
            "Failed to launch installer: 已取消管理员授权"
        );
    }

    #[test]
    fn markdown_inline_parses_bold_italic_code_links_and_strike() {
        let inlines = parse_markdown_inline(
            "修复 **重要** 问题，支持 `code`、*斜体*、~~删除~~ 与 [链接](https://example.com) 和 <https://a.test>",
        );
        assert!(inlines.contains(&MarkdownInline::Strong("重要".to_string())));
        assert!(inlines.contains(&MarkdownInline::Code("code".to_string())));
        assert!(inlines.contains(&MarkdownInline::Emphasis("斜体".to_string())));
        assert!(inlines.contains(&MarkdownInline::Strike("删除".to_string())));
        assert!(inlines.contains(&MarkdownInline::Link {
            text: "链接".to_string(),
            url: "https://example.com".to_string(),
        }));
        assert!(inlines.contains(&MarkdownInline::Link {
            text: "https://a.test".to_string(),
            url: "https://a.test".to_string(),
        }));
        assert_eq!(
            parse_markdown_inline("普通文本"),
            vec![MarkdownInline::Text("普通文本".to_string())]
        );
        // 转义字符保持原样，snake_case 不被误判为斜体
        let plain = parse_markdown_inline("snake_case and \\*star\\*");
        assert_eq!(
            plain,
            vec![MarkdownInline::Text(
                "snake_case and *star*".to_string()
            )]
        );
    }

    #[test]
    fn markdown_blocks_parse_headings_lists_code_and_rules() {
        let markdown = "## 更新内容\r\n- 修复 **A**\r\n- 新增 `B`\r\n\r\n1. 第一步\r\n2. 第二步\r\n\r\n```\r\nline1\r\nline2\r\n```\r\n\r\n---\r\n结尾段落";
        let blocks = parse_markdown(markdown);
        assert_eq!(
            blocks[0],
            MarkdownBlock::Heading {
                level: 2,
                inlines: vec![MarkdownInline::Text("更新内容".to_string())],
            }
        );
        assert_eq!(
            blocks[1],
            MarkdownBlock::Bullet(vec![
                MarkdownInline::Text("修复 ".to_string()),
                MarkdownInline::Strong("A".to_string()),
            ])
        );
        assert_eq!(
            blocks[2],
            MarkdownBlock::Bullet(vec![
                MarkdownInline::Text("新增 ".to_string()),
                MarkdownInline::Code("B".to_string()),
            ])
        );
        assert_eq!(
            blocks[3],
            MarkdownBlock::Numbered {
                number: 1,
                inlines: vec![MarkdownInline::Text("第一步".to_string())],
            }
        );
        assert_eq!(
            blocks[4],
            MarkdownBlock::Numbered {
                number: 2,
                inlines: vec![MarkdownInline::Text("第二步".to_string())],
            }
        );
        assert_eq!(blocks[5], MarkdownBlock::CodeBlock("line1\nline2".to_string()));
        assert_eq!(blocks[6], MarkdownBlock::Rule);
        assert_eq!(
            blocks[7],
            MarkdownBlock::Paragraph(vec![MarkdownInline::Text("结尾段落".to_string())])
        );
        assert!(parse_markdown("   \n\n").is_empty());
    }
}
