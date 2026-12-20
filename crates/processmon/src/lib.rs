//! P7 进程基础设施：进程表、程序画像、LOLBin 匹配与进程观察。

mod lolbin;
mod monitor;
mod process_table;
mod profile;

pub use lolbin::LolbinMatcher;
pub use monitor::ProcessMonitor;
pub use process_table::{query_process_paths, snapshot_processes, ProcessTable};
pub use profile::{ProgramProfile, ProgramProfileStore};

use serde::{Deserialize, Serialize};

/// 进程表中的一条进程记录。命令行只在内存中使用，不参与序列化。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub start_unix_ms: i64,
    #[serde(skip)]
    pub command_line: Option<String>,
}

/// 进程表 diff 产生的生命周期事件。
#[derive(Debug, Clone)]
pub enum ProcessEvent {
    Start {
        observed_unix_ms: i64,
        pid: u32,
        parent_pid: u32,
        parent_start_unix_ms: Option<i64>,
        process_start_unix_ms: i64,
        name: String,
        path: Option<String>,
        command_line: Option<String>,
        lolbin_rule: Option<String>,
        is_seeded: bool,
    },
    Stop {
        observed_unix_ms: i64,
        pid: u32,
        process_start_unix_ms: i64,
        stop_unix_ms: i64,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum ProcessMonError {
    #[error("进程监控已在运行")]
    AlreadyRunning,
    #[error("进程监控线程启动失败: {0}")]
    ThreadSpawn(#[from] std::io::Error),
    #[error("进程快照失败: {0}")]
    Snapshot(String),
}
