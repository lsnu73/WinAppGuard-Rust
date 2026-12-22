//! HTTPS 获取与下载：通过 WinHTTP 获取文本或流式下载到文件（含进度与中断检测）。

use std::io::Write;
use std::path::{Path, PathBuf};

pub(crate) const ET_RULES_HOST: &str = "rules.emergingthreats.net";
pub(crate) const ET_RULES_PATH: &str = "/open/suricata-7.0.3/emerging.rules.tar.gz";
pub(crate) const ET_RULES_URL: &str =
    "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz";
const MAX_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) const RULES_TIMEOUTS: HttpTimeouts = HttpTimeouts {
    connect_ms: 5_000,
    send_ms: 5_000,
    receive_ms: 30_000,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HttpTimeouts {
    pub connect_ms: i32,
    pub send_ms: i32,
    pub receive_ms: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HttpErrorKind {
    Timeout,
    Network,
    HttpStatus(u32),
    TooLarge,
    Io,
    Interrupted,
    #[allow(dead_code)]
    UnsupportedPlatform,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpError {
    pub kind: HttpErrorKind,
    pub detail: String,
}

impl HttpError {
    pub(crate) fn new(kind: HttpErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

pub(crate) fn et_rules_download_path(local_data_dir: &Path) -> PathBuf {
    local_data_dir
        .join("downloads")
        .join("emerging.rules.tar.gz")
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn http_error(action: &str) -> HttpError {
    use windows_sys::Win32::Networking::WinHttp::ERROR_WINHTTP_TIMEOUT;

    let err = std::io::Error::last_os_error();
    let kind = if err.raw_os_error() == Some(ERROR_WINHTTP_TIMEOUT as i32) {
        HttpErrorKind::Timeout
    } else {
        HttpErrorKind::Network
    };
    HttpError::new(kind, format!("{action}: {err}"))
}

#[cfg(windows)]
fn read_error(action: &str, received: u64) -> HttpError {
    let mut error = http_error(action);
    // 已经收到部分数据后连接中断，按下载中断提示用户。
    if received > 0 && error.kind == HttpErrorKind::Network {
        error.kind = HttpErrorKind::Interrupted;
    }
    error
}

#[cfg(windows)]
struct Handle(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 句柄由 WinHTTP 创建且仅在此处关闭一次。
            unsafe {
                windows_sys::Win32::Networking::WinHttp::WinHttpCloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
struct HttpResponse {
    // 字段按声明顺序析构：先关闭请求，再关闭连接与会话。
    request: Handle,
    _connect: Handle,
    _session: Handle,
    total_size: Option<u64>,
}

#[cfg(windows)]
fn send_https_get(
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    timeouts: HttpTimeouts,
) -> Result<HttpResponse, HttpError> {
    use windows_sys::Win32::Networking::WinHttp::*;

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
        return Err(http_error("WinHTTP 初始化失败"));
    }
    let session = Handle(session);
    // SAFETY: session 有效，超时参数为毫秒。
    unsafe {
        WinHttpSetTimeouts(
            session.0,
            timeouts.connect_ms,
            timeouts.connect_ms,
            timeouts.send_ms,
            timeouts.receive_ms,
        );
    }
    let host_w = wide(host);
    // SAFETY: host_w 以 NUL 结尾，session 有效。
    let connect = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), 443, 0) };
    if connect.is_null() {
        return Err(http_error("WinHTTP 连接主机失败"));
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
        return Err(http_error("WinHTTP 创建请求失败"));
    }
    let request = Handle(request);
    // GitHub Release 下载地址会重定向到对象存储；允许重定向但禁止 HTTPS 降级。
    let policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    // SAFETY: request 有效，policy 在调用期间存活。
    unsafe {
        WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            (&policy as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
    }
    if !headers.is_empty() {
        let header_text: String = headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}\r\n"))
            .collect();
        let header_w = wide(&header_text);
        let header_len = header_w.len().saturating_sub(1) as u32;
        // SAFETY: header_w 以 NUL 结尾且长度不含结尾 NUL，request 有效。
        let ok = unsafe {
            WinHttpAddRequestHeaders(
                request.0,
                header_w.as_ptr(),
                header_len,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            )
        };
        if ok == 0 {
            return Err(http_error("设置请求头失败"));
        }
    }
    // SAFETY: request 有效，GET 请求无请求体。
    let ok =
        unsafe { WinHttpSendRequest(request.0, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) };
    if ok == 0 {
        return Err(http_error("发送请求失败"));
    }
    // SAFETY: request 有效。
    let ok = unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) };
    if ok == 0 {
        return Err(http_error("读取响应头失败或超时"));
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
        return Err(http_error("读取 HTTP 状态码失败"));
    }
    if status != 200 {
        return Err(HttpError::new(
            HttpErrorKind::HttpStatus(status),
            format!("服务器返回 HTTP {status}"),
        ));
    }
    let mut content_length: u32 = 0;
    let mut content_length_size = std::mem::size_of::<u32>() as u32;
    // SAFETY: 输出缓冲为 u32 且长度正确；失败时按未知总大小处理。
    let has_length = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut content_length as *mut u32).cast(),
            &mut content_length_size,
            std::ptr::null_mut(),
        )
    };
    let total_size = (has_length != 0 && content_length > 0).then_some(u64::from(content_length));
    Ok(HttpResponse {
        request,
        _connect: connect,
        _session: session,
        total_size,
    })
}

#[cfg(windows)]
pub(crate) fn fetch_https_text(
    host: &str,
    path: &str,
    max_bytes: u64,
    headers: &[(&str, &str)],
    timeouts: HttpTimeouts,
) -> Result<String, HttpError> {
    let response = send_https_get(host, path, headers, timeouts)?;
    let mut body: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let mut read: u32 = 0;
        // SAFETY: buffer 可写，read 为有效输出指针，request 有效。
        let ok = unsafe {
            windows_sys::Win32::Networking::WinHttp::WinHttpReadData(
                response.request.0,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut read,
            )
        };
        if ok == 0 {
            return Err(read_error("读取响应内容失败", body.len() as u64));
        }
        if read == 0 {
            break;
        }
        let total = body.len() as u64 + u64::from(read);
        if total > max_bytes {
            return Err(HttpError::new(
                HttpErrorKind::TooLarge,
                format!("响应内容超过 {max_bytes} 字节上限"),
            ));
        }
        body.extend_from_slice(&buffer[..read as usize]);
    }
    if let Some(expected) = response.total_size {
        if (body.len() as u64) < expected {
            return Err(HttpError::new(
                HttpErrorKind::Interrupted,
                format!("响应数据不完整：已接收 {} / {expected} 字节", body.len()),
            ));
        }
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[cfg(windows)]
pub(crate) fn download_https_to_file(
    host: &str,
    path: &str,
    dest: &Path,
    max_bytes: u64,
    headers: &[(&str, &str)],
    timeouts: HttpTimeouts,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<u64, HttpError> {
    let response = send_https_get(host, path, headers, timeouts)?;
    let total_size = response.total_size;
    on_progress(0, total_size);
    let file = std::fs::File::create(dest)
        .map_err(|err| HttpError::new(HttpErrorKind::Io, format!("创建下载文件失败: {err}")))?;
    let mut writer = std::io::BufWriter::new(file);
    let mut total = 0u64;
    let mut buffer = [0u8; 16384];
    loop {
        let mut read: u32 = 0;
        // SAFETY: buffer 可写，read 为有效输出指针，request 有效。
        let ok = unsafe {
            windows_sys::Win32::Networking::WinHttp::WinHttpReadData(
                response.request.0,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut read,
            )
        };
        if ok == 0 {
            return Err(read_error("读取下载内容失败", total));
        }
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Err(HttpError::new(
                HttpErrorKind::TooLarge,
                format!("下载内容超过 {max_bytes} 字节上限"),
            ));
        }
        writer
            .write_all(&buffer[..read as usize])
            .map_err(|err| HttpError::new(HttpErrorKind::Io, format!("写入下载文件失败: {err}")))?;
        on_progress(total, total_size);
    }
    writer
        .flush()
        .map_err(|err| HttpError::new(HttpErrorKind::Io, format!("刷新下载文件失败: {err}")))?;
    if let Some(expected) = total_size {
        if total < expected {
            return Err(HttpError::new(
                HttpErrorKind::Interrupted,
                format!("下载中断：已下载 {total} / {expected} 字节"),
            ));
        }
    }
    Ok(total)
}

#[cfg(not(windows))]
pub(crate) fn fetch_https_text(
    _host: &str,
    _path: &str,
    _max_bytes: u64,
    _headers: &[(&str, &str)],
    _timeouts: HttpTimeouts,
) -> Result<String, HttpError> {
    Err(HttpError::new(
        HttpErrorKind::UnsupportedPlatform,
        "当前平台不支持 HTTPS 请求",
    ))
}

#[cfg(not(windows))]
pub(crate) fn download_https_to_file(
    _host: &str,
    _path: &str,
    _dest: &Path,
    _max_bytes: u64,
    _headers: &[(&str, &str)],
    _timeouts: HttpTimeouts,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<u64, HttpError> {
    on_progress(0, None);
    Err(HttpError::new(
        HttpErrorKind::UnsupportedPlatform,
        "当前平台不支持 HTTPS 下载",
    ))
}

fn et_rules_error(err: HttpError) -> String {
    match err.kind {
        HttpErrorKind::HttpStatus(code) => format!("规则服务器返回 HTTP {code}"),
        HttpErrorKind::TooLarge => "规则包超过 64MB 上限".to_string(),
        _ => err.detail,
    }
}

pub(crate) fn download_et_rules_with_progress(
    dest: &Path,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<u64, String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|err| format!("创建下载目录失败: {err}"))?;
    }
    let _ = std::fs::remove_file(dest);
    let result = download_https_to_file(
        ET_RULES_HOST,
        ET_RULES_PATH,
        dest,
        MAX_DOWNLOAD_BYTES,
        &[],
        RULES_TIMEOUTS,
        on_progress,
    )
    .map_err(et_rules_error);
    if result.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    result
}

#[allow(dead_code)]
pub(crate) fn download_et_rules(dest: &Path) -> Result<u64, String> {
    download_et_rules_with_progress(dest, &mut |_, _| {})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_path_and_url_are_fixed() {
        let path = et_rules_download_path(Path::new(r"C:\local"));
        assert!(path.ends_with(Path::new("downloads").join("emerging.rules.tar.gz")));
        assert_eq!(ET_RULES_HOST, "rules.emergingthreats.net");
        assert_eq!(
            ET_RULES_URL,
            format!("https://{ET_RULES_HOST}{ET_RULES_PATH}")
        );
    }
}
