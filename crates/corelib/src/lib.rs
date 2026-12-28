//! 公共基础层：路径、状态文件、事件日志、文件日志、TCP 连接扫描、单实例。

pub mod clock;
pub mod dns_etw;
pub mod dnscache;
pub mod event_log;
pub mod file_info;
pub mod file_log;
pub mod paths;
pub mod signature;
pub mod single_instance;
pub mod state_file;
pub mod tcp;

pub use dns_etw::{DnsEtwMonitor, DnsQueryEvent};
pub use dnscache::{read_dns_cache_snapshot, DnsCacheRecord};
pub use event_log::{EventLogError, JsonlEventLog};
pub use file_info::file_company_name;
pub use file_log::FileLog;
pub use paths::AppPaths;
pub use signature::{verify_authenticode, SignatureStatus};
pub use single_instance::SingleInstance;
pub use state_file::{JsonStateFile, LoadOutcome, StateError};
pub use tcp::{
    close_tcp_connections_for_paths, close_tcp_connections_matching, is_unspecified_or_loopback,
    query_process_path, scan_tcp_connections, scan_tcp_connections_with_cache, ProcessIdentity,
    ProcessPathCache, TcpConnection, TcpState,
};
