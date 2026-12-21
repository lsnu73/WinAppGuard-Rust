//! 规则包下载：通过 WinHTTP 从固定地址下载 ET Open Suricata 规则包。

use std::io::Write;
use std::path::{Path, PathBuf};

pub(crate) const ET_RULES_HOST: &str = "rules.emergingthreats.net";
pub(crate) const ET_RULES_PATH: &str = "/open/suricata-7.0.3/emerging.rules.tar.gz";
pub(crate) const ET_RULES_URL: &str =
    "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz";
const MAX_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;
#[cfg(windows)]
const CONNECT_TIMEOUT_MS: i32 = 5_000;
#[cfg(windows)]
const SEND_TIMEOUT_MS: i32 = 5_000;
#[cfg(windows)]
const READ_TIMEOUT_MS: i32 = 30_000;

pub(crate) fn et_rules_download_path(local_data_dir: &Path) -> PathBuf {
    local_data_dir.join("downloads").join("emerging.rules.tar.gz")
}

#[cfg(windows)]
fn win_http_error(action: &str) -> String {
    format!("{action}: {}", std::io::Error::last_os_error())
}

#[cfg(windows)]
fn download_https_to_file(
    host: &str,
    path: &str,
    dest: &Path,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<u64, String> {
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
    let connect = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), 443, 0) };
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
        return Err(format!("规则服务器返回 HTTP {status}"));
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
    on_progress(0, total_size);
    let file = std::fs::File::create(dest)
        .map_err(|err| format!("创建下载文件失败: {err}"))?;
    let mut writer = std::io::BufWriter::new(file);
    let mut total = 0u64;
    let mut buffer = [0u8; 16384];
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
            return Err(win_http_error("读取下载内容失败"));
        }
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > MAX_DOWNLOAD_BYTES {
            return Err("规则包超过 64MB 上限".to_string());
        }
        writer
            .write_all(&buffer[..read as usize])
            .map_err(|err| format!("写入下载文件失败: {err}"))?;
        on_progress(total, total_size);
    }
    writer
        .flush()
        .map_err(|err| format!("刷新下载文件失败: {err}"))?;
    Ok(total)
}

#[cfg(not(windows))]
fn download_https_to_file(
    _host: &str,
    _path: &str,
    _dest: &Path,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<u64, String> {
    on_progress(0, None);
    Err("当前平台不支持 HTTPS 下载".to_string())
}

pub(crate) fn download_et_rules_with_progress(
    dest: &Path,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<u64, String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|err| format!("创建下载目录失败: {err}"))?;
    }
    let _ = std::fs::remove_file(dest);
    let result = download_https_to_file(ET_RULES_HOST, ET_RULES_PATH, dest, on_progress);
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
