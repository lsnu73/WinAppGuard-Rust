//! 公共基础层：路径、状态文件、事件日志、文件日志、TCP 连接扫描、单实例。

pub mod clock;
pub mod event_log;
pub mod file_log;
pub mod paths;
pub mod single_instance;
pub mod state_file;
pub mod tcp;

pub use event_log::{EventLogError, JsonlEventLog};
pub use file_log::FileLog;
pub use paths::AppPaths;
pub use single_instance::SingleInstance;
pub use state_file::{JsonStateFile, LoadOutcome, StateError};
pub use tcp::{
    scan_tcp_connections, scan_tcp_connections_with_cache, ProcessIdentity, ProcessPathCache,
    TcpConnection, TcpState,
};
