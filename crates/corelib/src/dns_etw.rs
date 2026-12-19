//! DNS Client ETW 实时会话与多订阅者监控。
//!
//! 记录 `Microsoft-Windows-DNS-Client` 的完成事件（事件 3008，带 QueryName 与状态码）；
//! 进程路径在 ETW 回调线程内按事件发生时的 PID 解析，避免 PID 复用造成误归属。

use crate::clock::now_unix_ms;
use crate::tcp::query_process_path;
use std::ffi::c_void;
use std::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::ptr::null;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    TdhGetProperty, TdhGetPropertySize, CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
    EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES, EVENT_TRACE_PROPERTIES_0,
    EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    PROPERTY_DATA_DESCRIPTOR, WNODE_FLAG_TRACED_GUID,
};

const SESSION_NAME: &str = "WinAppGuard-Dns";
const LEVEL_INFORMATION: u8 = 4;

fn session_guid() -> GUID {
    GUID::from_u128(0x7c1b3a6e_2f5d_4c9a_9b7e_3d6a1f0c8e21)
}

fn provider_guid() -> GUID {
    GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d)
}

fn event_trace_guid() -> GUID {
    GUID::from_u128(0x68fdd900_4a3e_11d1_84f4_0000f80464e3)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQueryEvent {
    pub time_unix_ms: i64,
    pub pid: u32,
    pub process_path: String,
    pub process_name: String,
    pub query_name: String,
    pub status: String,
    pub event_id: u32,
}

type Subscriber = Arc<dyn Fn(&DnsQueryEvent) + Send + Sync>;

struct Inner {
    subscribers: Mutex<Vec<Subscriber>>,
    last_error: Mutex<Option<String>>,
    running: Arc<AtomicBool>,
}

struct Session {
    trace_handle: CONTROLTRACE_HANDLE,
    name_wide: Vec<u16>,
    properties: Box<[u64]>,
    /// 必须保持存活直到消费线程退出；`LoggerName` 指向 `name_wide`。
    _logfile: Box<EVENT_TRACE_LOGFILEW>,
    consumer: Option<JoinHandle<()>>,
}

pub struct DnsEtwMonitor {
    inner: Arc<Inner>,
    session: Mutex<Option<Session>>,
}

impl Default for DnsEtwMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsEtwMonitor {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                subscribers: Mutex::new(Vec::new()),
                last_error: Mutex::new(None),
                running: Arc::new(AtomicBool::new(false)),
            }),
            session: Mutex::new(None),
        }
    }

    pub fn subscribe(&self, callback: impl Fn(&DnsQueryEvent) + Send + Sync + 'static) {
        self.inner
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::new(callback));
    }

    pub fn subscriber_count(&self) -> usize {
        self.inner
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::SeqCst)
    }

    pub fn last_error(&self) -> Option<String> {
        self.inner
            .last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn start(&self) -> bool {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return self.is_running();
        }
        match start_session(&self.inner) {
            Ok(session) => {
                *guard = Some(session);
                self.inner.running.store(true, Ordering::SeqCst);
                *self
                    .inner
                    .last_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                true
            }
            Err(err) => {
                *self
                    .inner
                    .last_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(err);
                false
            }
        }
    }

    pub fn stop(&self) {
        let session = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut session) = session {
            stop_session(&mut session);
        }
        self.inner.running.store(false, Ordering::SeqCst);
    }

    pub fn publish_for_test(&self, event: &DnsQueryEvent) {
        notify(&self.inner, event);
    }
}

impl Drop for DnsEtwMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn start_session(inner: &Arc<Inner>) -> Result<Session, String> {
    let name_wide: Vec<u16> = SESSION_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let props_size = size_of::<EVENT_TRACE_PROPERTIES>();
    let total_size = (props_size + name_wide.len() * 2 + 7) & !7usize;
    let mut properties: Box<[u64]> = vec![0u64; total_size / 8].into_boxed_slice();
    let props_ptr = properties.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    // SAFETY: 缓冲区已按 8 字节对齐且足够容纳结构体与名称。
    let props = unsafe { &mut *props_ptr };
    *props = EVENT_TRACE_PROPERTIES::default();
    props.Wnode.BufferSize = total_size as u32;
    props.Wnode.Guid = session_guid();
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1;
    props.BufferSize = 64;
    props.MinimumBuffers = 4;
    props.MaximumBuffers = 16;
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.FlushTimer = 1;
    props.Anonymous = EVENT_TRACE_PROPERTIES_0 { AgeLimit: 0 };
    props.LoggerNameOffset = props_size as u32;
    // 把会话名追加到 EVENT_TRACE_PROPERTIES 末尾。
    unsafe {
        let name_dst = (properties.as_mut_ptr() as *mut u8).add(props_size) as *mut u16;
        std::ptr::copy_nonoverlapping(name_wide.as_ptr(), name_dst, name_wide.len());
    }

    let mut trace_handle = CONTROLTRACE_HANDLE { Value: 0 };
    let zero_control = CONTROLTRACE_HANDLE { Value: 0 };
    let mut rc = unsafe { StartTraceW(&mut trace_handle, name_wide.as_ptr(), props_ptr) };
    if rc == ERROR_ALREADY_EXISTS {
        unsafe {
            ControlTraceW(
                zero_control,
                name_wide.as_ptr(),
                props_ptr,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
        rc = unsafe { StartTraceW(&mut trace_handle, name_wide.as_ptr(), props_ptr) };
    }
    if rc != ERROR_SUCCESS {
        return Err(format!("StartTraceW 失败: Win32 错误 {rc}"));
    }

    let provider = provider_guid();
    let rc = unsafe {
        EnableTraceEx2(
            trace_handle,
            &provider,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            LEVEL_INFORMATION,
            0,
            0,
            0,
            null(),
        )
    };
    if rc != ERROR_SUCCESS {
        unsafe {
            ControlTraceW(
                zero_control,
                name_wide.as_ptr(),
                props_ptr,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
        return Err(format!("EnableTraceEx2 失败: Win32 错误 {rc}"));
    }

    let mut logfile = Box::new(unsafe { std::mem::zeroed::<EVENT_TRACE_LOGFILEW>() });
    logfile.LoggerName = name_wide.as_ptr() as *mut u16;
    logfile.Anonymous1 = EVENT_TRACE_LOGFILEW_0 {
        ProcessTraceMode: PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_REAL_TIME,
    };
    logfile.Anonymous2 = EVENT_TRACE_LOGFILEW_1 {
        EventRecordCallback: Some(on_event),
    };
    logfile.Context = Arc::as_ptr(inner) as *mut c_void;

    let trace_handle_consumer =
        unsafe { OpenTraceW(logfile.as_mut() as *mut EVENT_TRACE_LOGFILEW) };
    if trace_handle_consumer.Value == u64::MAX {
        unsafe {
            ControlTraceW(
                zero_control,
                name_wide.as_ptr(),
                props_ptr,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
        return Err("OpenTraceW 失败".to_string());
    }

    let consumer = match thread::Builder::new()
        .name("etw-dns".to_string())
        .spawn(move || {
            let handles = [trace_handle_consumer];
            unsafe {
                ProcessTrace(handles.as_ptr(), 1, null(), null());
                CloseTrace(trace_handle_consumer);
            }
        }) {
        Ok(handle) => handle,
        Err(e) => {
            // 消费线程未启动，回收消费者句柄并停止会话。
            unsafe {
                CloseTrace(trace_handle_consumer);
                ControlTraceW(
                    zero_control,
                    name_wide.as_ptr(),
                    props_ptr,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err(format!("创建 ETW 消费线程失败: {e}"));
        }
    };

    Ok(Session {
        trace_handle,
        name_wide,
        properties,
        _logfile: logfile,
        consumer: Some(consumer),
    })
}

fn stop_session(session: &mut Session) {
    let props_ptr = session.properties.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    // SAFETY: 属性缓冲区在会话期间有效。
    unsafe {
        ControlTraceW(
            session.trace_handle,
            session.name_wide.as_ptr(),
            props_ptr,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
    if let Some(handle) = session.consumer.take() {
        let _ = handle.join();
    }
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: ETW 回调保证 record 在回调期间有效。
        let record = &*record;
        let provider = record.EventHeader.ProviderId;
        let trace_guid = event_trace_guid();
        if provider.data1 == trace_guid.data1
            && provider.data2 == trace_guid.data2
            && provider.data3 == trace_guid.data3
            && provider.data4 == trace_guid.data4
        {
            return;
        }
        let context = record.UserContext as *const Inner;
        if context.is_null() {
            return;
        }
        let inner = &*context;
        let Some(query_name) = read_string_property(record, "QueryName") else {
            return;
        };
        let query_name = query_name.trim().to_string();
        if query_name.is_empty() || query_name.len() > 512 {
            return;
        }
        let status = read_status(record);
        // 只记录完成事件（带状态码），避免同一次查询的发起/完成各记一条。
        if status.is_empty() {
            return;
        }
        let pid = record.EventHeader.ProcessId;
        if pid == 0 {
            return;
        }
        let process_path = query_process_path(pid).unwrap_or_default();
        let process_name = if process_path.is_empty() {
            format!("PID {pid}")
        } else {
            Path::new(&process_path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| process_path.clone())
        };
        let event = DnsQueryEvent {
            time_unix_ms: now_unix_ms(),
            pid,
            process_path,
            process_name,
            query_name,
            status,
            event_id: record.EventHeader.EventDescriptor.Id as u32,
        };
        notify(inner, &event);
    }));
}

fn notify(inner: &Inner, event: &DnsQueryEvent) {
    let subscribers: Vec<Subscriber> = inner
        .subscribers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    for subscriber in subscribers {
        let result = catch_unwind(AssertUnwindSafe(|| subscriber(event)));
        let _ = result;
    }
}

fn property_descriptor(name: &[u16]) -> PROPERTY_DATA_DESCRIPTOR {
    PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name.as_ptr() as u64,
        ArrayIndex: 0,
        Reserved: 0,
    }
}

fn read_string_property(record: &EVENT_RECORD, property: &str) -> Option<String> {
    let wide: Vec<u16> = property.encode_utf16().chain(std::iter::once(0)).collect();
    let descriptor = property_descriptor(&wide);
    let mut size: u32 = 0;
    // SAFETY: descriptor 指向有效的宽字符属性名。
    let rc = unsafe { TdhGetPropertySize(record, 0, null(), 1, &descriptor, &mut size) };
    if rc != 0 || size < 2 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    // SAFETY: buffer 大小与探测一致。
    let rc =
        unsafe { TdhGetProperty(record, 0, null(), 1, &descriptor, size, buffer.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    let units = buffer.len() / 2;
    let mut utf16 = Vec::with_capacity(units);
    for i in 0..units {
        let value = u16::from_le_bytes([buffer[i * 2], buffer[i * 2 + 1]]);
        if value == 0 {
            break;
        }
        utf16.push(value);
    }
    Some(String::from_utf16_lossy(&utf16))
}

fn read_status(record: &EVENT_RECORD) -> String {
    for name in ["QueryStatus", "ResponseStatus"] {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let descriptor = property_descriptor(&wide);
        let mut size: u32 = 0;
        // SAFETY: descriptor 指向有效属性名。
        let rc = unsafe { TdhGetPropertySize(record, 0, null(), 1, &descriptor, &mut size) };
        if rc != 0 || size < 4 {
            continue;
        }
        let mut buffer = [0u8; 4];
        // SAFETY: 缓冲区至少 4 字节。
        let rc = unsafe {
            TdhGetProperty(
                record,
                0,
                null(),
                1,
                &descriptor,
                size.min(4),
                buffer.as_mut_ptr(),
            )
        };
        if rc == 0 {
            return format_dns_status(u32::from_le_bytes(buffer));
        }
    }
    String::new()
}

pub fn format_dns_status(status: u32) -> String {
    let code = if status & 0x8000_0000 != 0 {
        status & 0xFFFF
    } else {
        status
    };
    let name = match code {
        0 => "OK",
        13 => "INVALID_DATA",
        14 => "OUT_OF_MEMORY",
        87 => "INVALID_PARAMETER",
        122 => "INSUFFICIENT_BUFFER",
        123 => "INVALID_NAME",
        1223 => "CANCELLED",
        1225 => "CONNECTION_REFUSED",
        1231 => "NETWORK_UNREACHABLE",
        1232 => "HOST_UNREACHABLE",
        1233 => "PROTOCOL_UNREACHABLE",
        1234 => "PORT_UNREACHABLE",
        1235 => "REQUEST_ABORTED",
        1236 => "CONNECTION_ABORTED",
        1460 => "TIMEOUT",
        9001 => "FORMERR",
        9002 => "SERVFAIL",
        9003 => "NXDOMAIN",
        9004 => "NOTIMP",
        9005 => "REFUSED",
        9006 => "YXDOMAIN",
        9007 => "YXRRSET",
        9008 => "NXRRSET",
        9009 => "NOTAUTH",
        9010 => "NOTZONE",
        9016 => "BADSIG",
        9017 => "BADKEY",
        9018 => "BADTIME",
        9501 => "NO_RECORDS",
        9502 => "BAD_PACKET",
        9503 => "NO_PACKET",
        9504 => "RCODE_ERROR",
        9505 => "UNSECURE_PACKET",
        9506 => "REQUEST_PENDING",
        9551 => "INVALID_TYPE",
        9552 => "INVALID_IP_ADDRESS",
        9553 => "INVALID_PROPERTY",
        9554 => "TRY_AGAIN_LATER",
        9555 => "NOT_UNIQUE",
        9556 => "NON_RFC_NAME",
        9560 => "INVALID_NAME_CHAR",
        9561 => "NUMERIC_NAME",
        9701 => "RECORD_NOT_EXIST",
        9702 => "RECORD_FORMAT",
        9703 => "NODE_CREATION_FAILED",
        9704 => "UNKNOWN_RECORD_TYPE",
        9705 => "RECORD_TIMED_OUT",
        9706 => "NAME_NOT_IN_ZONE",
        9707 => "CNAME_LOOP",
        9851 => "NO_TCPIP",
        9852 => "NO_DNS_SERVERS",
        11001 => "HOST_NOT_FOUND",
        11002 => "TRY_AGAIN",
        11003 => "NO_RECOVERY",
        11004 => "NO_DATA",
        _ => return format!("0x{status:08X}"),
    };
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_format_matches_common_codes() {
        assert_eq!(format_dns_status(0), "OK");
        assert_eq!(format_dns_status(9002), "SERVFAIL");
        assert_eq!(format_dns_status(9003), "NXDOMAIN");
        assert_eq!(format_dns_status(9501), "NO_RECORDS");
        assert_eq!(format_dns_status(1460), "TIMEOUT");
        assert_eq!(format_dns_status(0x1234), "0x00001234");
        assert_eq!(format_dns_status(0x0000_0057), "INVALID_PARAMETER");
        assert_eq!(format_dns_status(0x0000_25E5), "RECORD_NOT_EXIST");
        assert_eq!(format_dns_status(0x8007_232B), "NXDOMAIN");
        assert_eq!(format_dns_status(9852), "NO_DNS_SERVERS");
        assert_eq!(format_dns_status(11001), "HOST_NOT_FOUND");
    }

    #[test]
    fn subscribers_receive_events_and_can_be_multiple() {
        let monitor = DnsEtwMonitor::new();
        let first = Arc::new(Mutex::new(Vec::new()));
        let second = Arc::new(Mutex::new(Vec::new()));
        let first_ref = first.clone();
        let second_ref = second.clone();
        monitor.subscribe(move |event| {
            first_ref.lock().unwrap().push(event.query_name.clone());
        });
        monitor.subscribe(move |event| {
            second_ref.lock().unwrap().push(event.query_name.clone());
        });
        assert_eq!(monitor.subscriber_count(), 2);
        monitor.publish_for_test(&DnsQueryEvent {
            time_unix_ms: 1,
            pid: 2,
            process_path: String::new(),
            process_name: "PID 2".to_string(),
            query_name: "example.com".to_string(),
            status: "OK".to_string(),
            event_id: 3008,
        });
        assert_eq!(*first.lock().unwrap(), vec!["example.com".to_string()]);
        assert_eq!(*second.lock().unwrap(), vec!["example.com".to_string()]);
    }

    #[test]
    fn panicking_subscriber_does_not_block_others() {
        let monitor = DnsEtwMonitor::new();
        let received = Arc::new(Mutex::new(Vec::new()));
        monitor.subscribe(|_event| panic!("subscriber panic for test"));
        let received_ref = received.clone();
        monitor.subscribe(move |event| {
            received_ref.lock().unwrap().push(event.query_name.clone());
        });
        monitor.publish_for_test(&DnsQueryEvent {
            time_unix_ms: 1,
            pid: 2,
            process_path: String::new(),
            process_name: "PID 2".to_string(),
            query_name: "panic.example".to_string(),
            status: "NXDOMAIN".to_string(),
            event_id: 3008,
        });
        assert_eq!(*received.lock().unwrap(), vec!["panic.example".to_string()]);
        assert_eq!(monitor.subscriber_count(), 2);
    }

    #[test]
    fn monitor_start_without_privilege_fails_cleanly_or_stops() {
        let monitor = DnsEtwMonitor::new();
        if monitor.start() {
            assert!(monitor.is_running());
            monitor.stop();
        } else {
            assert!(!monitor.is_running());
            assert!(monitor.last_error().is_some());
        }
    }
}
