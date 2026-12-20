use crate::{LolbinMatcher, ProcessEvent, ProcessInfo};
use std::collections::HashMap;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// 进程表：首次刷新返回 seeded 的 Start 事件，之后按 PID + 启动时间做 diff。
#[derive(Debug, Default)]
pub struct ProcessTable {
    processes: HashMap<u32, ProcessInfo>,
    seeded: bool,
}

impl ProcessTable {
    pub fn new() -> Self {
        Self {
            processes: HashMap::new(),
            seeded: false,
        }
    }

    /// 抓取当前进程快照并与表内记录比较，生成 Start / Stop 事件。
    ///
    /// 首次调用把所有现有进程作为 `is_seeded=true` 的 Start 返回；之后同一
    /// PID 若启动时间发生变化，视为 PID 复用，先产生 Stop 再产生 Start。
    pub fn refresh(&mut self, now_ms: i64) -> Vec<ProcessEvent> {
        let Some(mut snapshot) = snapshot_processes(now_ms) else {
            return Vec::new();
        };
        snapshot.sort_by_key(|item| item.pid);

        let starts: HashMap<u32, i64> = snapshot
            .iter()
            .map(|item| (item.pid, item.start_unix_ms))
            .collect();

        let mut events = Vec::new();
        let mut old_pids: Vec<u32> = self.processes.keys().copied().collect();
        old_pids.sort_unstable();

        for pid in old_pids {
            let Some(old) = self.processes.get(&pid) else {
                continue;
            };
            match starts.get(&pid).copied() {
                Some(new_start) if new_start == old.start_unix_ms => {}
                Some(_) => {
                    events.push(ProcessEvent::Stop {
                        observed_unix_ms: now_ms,
                        pid,
                        process_start_unix_ms: old.start_unix_ms,
                        stop_unix_ms: now_ms,
                    });
                    self.processes.remove(&pid);
                }
                None => {
                    events.push(ProcessEvent::Stop {
                        observed_unix_ms: now_ms,
                        pid,
                        process_start_unix_ms: old.start_unix_ms,
                        stop_unix_ms: now_ms,
                    });
                    self.processes.remove(&pid);
                }
            }
        }

        let seeded = !self.seeded;
        let matcher = LolbinMatcher::new();

        for process in snapshot {
            if let Some(existing) = self.processes.get_mut(&process.pid) {
                if existing.start_unix_ms == process.start_unix_ms {
                    existing.name = process.name;
                    if process.path.is_some() {
                        existing.path = process.path;
                    }
                    existing.parent_pid = process.parent_pid;
                    continue;
                }
            }

            let parent_start_unix_ms = if process.parent_pid > 0 {
                starts.get(&process.parent_pid).copied()
            } else {
                None
            };
            let lolbin_rule = matcher.match_process(
                &process.name,
                process.path.as_deref(),
                process.command_line.as_deref(),
            );

            events.push(ProcessEvent::Start {
                observed_unix_ms: now_ms,
                pid: process.pid,
                parent_pid: process.parent_pid,
                parent_start_unix_ms,
                process_start_unix_ms: process.start_unix_ms,
                name: process.name.clone(),
                path: process.path.clone(),
                command_line: process.command_line.clone(),
                lolbin_rule,
                is_seeded: seeded,
            });
            self.processes.insert(process.pid, process);
        }

        self.seeded = true;
        events
    }

    pub fn list(&self) -> Vec<ProcessInfo> {
        let mut list: Vec<ProcessInfo> = self.processes.values().cloned().collect();
        list.sort_by_key(|item| item.pid);
        list
    }

    pub fn get(&self, pid: u32) -> Option<&ProcessInfo> {
        self.processes.get(&pid)
    }

    /// 从外部快照填充表；之后 refresh 不再把已有项当成 seeded 新进程。
    pub fn seed_from_snapshot(&mut self, processes: Vec<ProcessInfo>) {
        self.processes.clear();
        for process in processes {
            self.processes.insert(process.pid, process);
        }
        self.seeded = true;
    }

    pub fn clear(&mut self) {
        self.processes.clear();
        self.seeded = false;
    }
}

/// 查询一批 PID 的完整映像路径；无法打开的进程忽略。
pub fn query_process_paths(pids: &[u32]) -> HashMap<u32, String> {
    let mut result = HashMap::new();
    for &pid in pids {
        if pid == 0 {
            continue;
        }
        if let Some(path) = query_process_path(pid) {
            result.insert(pid, path);
        }
    }
    result
}

pub fn snapshot_processes(now_ms: i64) -> Option<Vec<ProcessInfo>> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return None;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut list = Vec::new();

        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                if pid != 0 {
                    let name = wide_to_string(&entry.szExeFile);
                    let (path, started) = query_process_details(pid);
                    list.push(ProcessInfo {
                        pid,
                        parent_pid: entry.th32ParentProcessID,
                        name,
                        path,
                        start_unix_ms: started.unwrap_or(now_ms),
                        command_line: None,
                    });
                }
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snapshot);
        Some(list)
    }
}

fn query_process_details(pid: u32) -> (Option<String>, Option<i64>) {
    let handle = open_process(pid);
    if handle.is_null() {
        return (None, None);
    }
    let path = query_path_from_handle(handle);
    let started = query_start_from_handle(handle);
    unsafe {
        CloseHandle(handle);
    }
    (path, started)
}

fn query_process_path(pid: u32) -> Option<String> {
    let handle = open_process(pid);
    if handle.is_null() {
        return None;
    }
    let path = query_path_from_handle(handle);
    unsafe {
        CloseHandle(handle);
    }
    path
}

fn open_process(pid: u32) -> HANDLE {
    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }
}

fn query_path_from_handle(handle: HANDLE) -> Option<String> {
    let mut buffer = [0u16; 1024];
    let mut size = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) };
    if ok == 0 || size == 0 {
        return None;
    }
    let path = wide_to_string(&buffer[..size as usize]);
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

fn query_start_from_handle(handle: HANDLE) -> Option<i64> {
    let mut creation: FILETIME = unsafe { std::mem::zeroed() };
    let mut exit: FILETIME = unsafe { std::mem::zeroed() };
    let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
    let mut user: FILETIME = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    filetime_to_unix_ms(creation)
}

fn filetime_to_unix_ms(time: FILETIME) -> Option<i64> {
    let ticks = ((time.dwHighDateTime as u64) << 32) | time.dwLowDateTime as u64;
    if ticks == 0 {
        return None;
    }
    // FILETIME: 自 1601-01-01 起的 100ns 计数；Unix 纪元偏移 11644473600 秒。
    let unix_100ns = (ticks as i128) - 116_444_736_000_000_000i128;
    if unix_100ns <= 0 {
        return None;
    }
    Some((unix_100ns / 10_000) as i64)
}

fn wide_to_string(buffer: &[u16]) -> String {
    let end = buffer
        .iter()
        .position(|&ch| ch == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, parent: u32, name: &str, start: i64) -> ProcessInfo {
        ProcessInfo {
            pid,
            parent_pid: parent,
            name: name.to_string(),
            path: Some(format!("C:\\Windows\\System32\\{name}")),
            start_unix_ms: start,
            command_line: None,
        }
    }

    #[test]
    fn seed_snapshot_then_refresh_emits_only_unseeded_changes() {
        let mut table = ProcessTable::new();
        table.seed_from_snapshot(vec![
            process(4_000_000_000, 0, "parent.exe", 1000),
            process(4_000_000_001, 4_000_000_000, "child.exe", 1001),
        ]);
        assert_eq!(table.list().len(), 2);
        assert_eq!(table.get(4_000_000_001).unwrap().parent_pid, 4_000_000_000);

        // seed_from_snapshot 之后 refresh 对真实系统快照 diff：
        // 不存在的假 PID 产生 Stop，新发现的真实进程必须是非 seeded Start。
        let events = table.refresh(5000);
        assert!(events.iter().all(|event| matches!(
            event,
            ProcessEvent::Stop { .. }
                | ProcessEvent::Start {
                    is_seeded: false,
                    ..
                }
        )));
        assert!(table.get(4_000_000_000).is_none());
        assert!(table.get(4_000_000_001).is_none());
    }

    #[test]
    fn clear_resets_table() {
        let mut table = ProcessTable::new();
        table.seed_from_snapshot(vec![process(1, 0, "a.exe", 10)]);
        assert!(table.get(1).is_some());
        table.clear();
        assert!(table.get(1).is_none());
        assert!(table.list().is_empty());
    }

    #[test]
    fn process_info_serializes_camel_case_without_command_line() {
        let mut info = process(42, 1, "a.exe", 100);
        info.command_line = Some("a.exe --secret".to_string());
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"parentPid\":1"));
        assert!(json.contains("\"startUnixMs\":100"));
        assert!(!json.contains("commandLine"));
        assert!(!json.contains("secret"));
    }

    #[test]
    fn query_paths_ignores_invalid_pid() {
        let paths = query_process_paths(&[0, u32::MAX]);
        assert!(paths.is_empty());
    }

    #[test]
    fn refresh_on_windows_returns_seeded_starts_then_empty() {
        let mut table = ProcessTable::new();
        let now = 1_700_000_000_000i64;
        let first = table.refresh(now);
        if first.is_empty() {
            return;
        }
        assert!(first.iter().all(|event| matches!(
            event,
            ProcessEvent::Start {
                is_seeded: true,
                ..
            }
        )));
        assert!(!table.list().is_empty());
        let second = table.refresh(now + 10);
        assert!(second.iter().all(|event| !matches!(
            event,
            ProcessEvent::Start {
                is_seeded: true,
                ..
            }
        )));
    }
}
