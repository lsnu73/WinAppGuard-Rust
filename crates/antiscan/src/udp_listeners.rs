//! 本机 UDP 监听端口快照（每 5 秒刷新一次）。
//!
//! 用途：入站 UDP 只有打到“没人监听”的端口才可能是扫描；
//! 打到监听端口的是正常响应/业务流量，不能计入扫描，否则 DNS、媒体、游戏全会误报。
//!
//! 只看端口号、不区分绑定地址（保守）：双栈监听会让同端口的 IPv4 流量
//! 也被当成“有人监听”，代价是可能漏掉少量扫描，但不会误报。

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

/// 快照刷新间隔：5 秒。
pub const REFRESH_INTERVAL_MS: i64 = 5_000;

/// 端口快照来源；`None` 表示枚举失败（保留上次快照）。
pub type UdpPortProvider = Arc<dyn Fn() -> Option<Vec<u16>> + Send + Sync>;

#[derive(Debug)]
struct TableState {
    ports: HashSet<u16>,
    next_refresh_ms: i64,
}

/// 本机 UDP 监听端口表（线程安全）。
pub struct UdpListenerTable {
    gate: Mutex<TableState>,
    provider: UdpPortProvider,
    refresh_interval_ms: i64,
}

impl std::fmt::Debug for UdpListenerTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpListenerTable")
            .field("count", &self.count())
            .finish()
    }
}

impl Default for UdpListenerTable {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpListenerTable {
    /// 使用 Windows IpHelper（`GetExtendedUdpTable`）枚举本机 UDP 监听端口。
    pub fn new() -> Self {
        Self::with_provider(Arc::new(active_udp_listener_ports))
    }

    /// 可注入端口来源（单测用）。
    pub fn with_provider(provider: UdpPortProvider) -> Self {
        Self {
            gate: Mutex::new(TableState {
                ports: HashSet::new(),
                // 初始视为需要刷新。
                next_refresh_ms: i64::MIN,
            }),
            provider,
            refresh_interval_ms: REFRESH_INTERVAL_MS,
        }
    }

    /// 当前快照中的端口数量。
    pub fn count(&self) -> usize {
        self.gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ports
            .len()
    }

    /// 判断本地端口是否有人监听（使用系统时钟，到期自动刷新）。
    pub fn is_listening(&self, port: u16) -> bool {
        self.is_listening_at(port, now_unix_ms())
    }

    /// 判断本地端口是否有人监听（显式时间，便于测试）。`port == 0` 永远返回 `false`。
    pub fn is_listening_at(&self, port: u16, now_ms: i64) -> bool {
        if port == 0 {
            return false;
        }
        let mut state = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        if now_ms >= state.next_refresh_ms {
            refresh_locked(&mut state, &self.provider, self.refresh_interval_ms, now_ms);
        }
        state.ports.contains(&port)
    }

    /// 强制刷新（测试 / 诊断用）。
    pub fn refresh(&self) {
        self.refresh_at(now_unix_ms());
    }

    /// 强制刷新并指定当前时间。
    pub fn refresh_at(&self, now_ms: i64) {
        let mut state = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        refresh_locked(&mut state, &self.provider, self.refresh_interval_ms, now_ms);
    }

    /// 测试注入：直接写入快照并停止自动刷新，直到显式 `refresh`。
    pub fn set_ports_for_test(&self, ports: impl IntoIterator<Item = u16>) {
        let mut state = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        state.ports = ports.into_iter().filter(|port| *port != 0).collect();
        state.next_refresh_ms = i64::MAX;
    }
}

fn refresh_locked(
    state: &mut TableState,
    provider: &UdpPortProvider,
    interval_ms: i64,
    now_ms: i64,
) {
    if let Some(ports) = provider() {
        state.ports = ports.into_iter().filter(|port| *port != 0).collect();
    }
    // 枚举失败时保留上一次的快照；宁可少报也不误报。
    state.next_refresh_ms = now_ms.saturating_add(interval_ms);
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// 枚举本机所有 UDP 监听端口（IPv4 + IPv6）。
/// 两个地址族都失败时返回 `None`；部分成功返回已收集到的端口。
pub fn active_udp_listener_ports() -> Option<Vec<u16>> {
    let mut ports = HashSet::new();
    let mut any_ok = false;
    for af in [u32::from(AF_INET), u32::from(AF_INET6)] {
        if let Some(found) = query_udp_ports(af) {
            any_ok = true;
            for port in found {
                if port != 0 {
                    ports.insert(port);
                }
            }
        }
    }
    if any_ok {
        Some(ports.into_iter().collect())
    } else {
        None
    }
}

#[cfg(windows)]
fn query_udp_ports(af: u32) -> Option<Vec<u16>> {
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        UDP_TABLE_OWNER_PID,
    };

    let mut size: u32 = 0;
    // SAFETY: 首次调用探测所需缓冲区大小，空指针合法。
    unsafe {
        let ret = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            af,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER && ret != 0 {
            return None;
        }
        if size == 0 {
            size = 64 * 1024;
        }
    }
    for _ in 0..3 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut actual = size;
        // SAFETY: buf 按 u64 对齐且长度足够。
        let ret = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut actual,
                0,
                af,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            size = actual.saturating_add(4096);
            continue;
        }
        if ret != 0 {
            return None;
        }
        let entries = if af == u32::from(AF_INET) {
            // SAFETY: Windows 返回表格布局为 dwNumEntries + 连续行。
            unsafe {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let rows = if count == 0 {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(table.table.as_ptr(), count)
                };
                rows.iter()
                    .map(|row: &MIB_UDPROW_OWNER_PID| port_from_raw(row.dwLocalPort))
                    .collect()
            }
        } else if af == u32::from(AF_INET6) {
            // SAFETY: 布局为 4 字节计数 + 连续的 MIB_UDP6ROW_OWNER_PID（4 字节对齐）。
            unsafe {
                let base = buf.as_ptr() as *const u8;
                let count = *(base as *const u32) as usize;
                let rows_ptr = base.add(size_of::<u32>()) as *const MIB_UDP6ROW_OWNER_PID;
                let rows = if count == 0 {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(rows_ptr, count)
                };
                rows.iter()
                    .map(|row: &MIB_UDP6ROW_OWNER_PID| port_from_raw(row.dwLocalPort))
                    .collect()
            }
        } else {
            return None;
        };
        return Some(entries);
    }
    None
}

#[cfg(windows)]
fn port_from_raw(raw: u32) -> u16 {
    // dwLocalPort 低 16 位按网络字节序存放。
    u16::from_be((raw & 0xFFFF) as u16)
}

#[cfg(not(windows))]
fn query_udp_ports(_af: u32) -> Option<Vec<u16>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_zero_is_never_listening() {
        let table = UdpListenerTable::with_provider(Arc::new(|| Some(vec![0, 53])));
        assert!(!table.is_listening_at(0, 0));
        assert!(table.is_listening_at(53, 0));
        // 0 端口被过滤掉，不进入快照。
        assert_eq!(table.count(), 1);
    }

    #[test]
    fn provider_refreshes_every_five_seconds_and_failure_keeps_snapshot() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fail_clone = fail.clone();
        let table = UdpListenerTable::with_provider(Arc::new(move || {
            let n = calls_clone.fetch_add(1, Ordering::SeqCst);
            if fail_clone.load(Ordering::SeqCst) {
                return None;
            }
            if n == 0 {
                Some(vec![53])
            } else {
                Some(vec![53, 5353])
            }
        }));

        assert!(table.is_listening_at(53, 0));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // 5 秒内不刷新，仍只有旧快照。
        assert!(!table.is_listening_at(5353, 4_999));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // 到达 5 秒后刷新。
        assert!(table.is_listening_at(5353, 5_000));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // 端口 0 不触发刷新。
        assert!(!table.is_listening_at(0, 20_000));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // 枚举失败时保留上一次快照，但刷新时间照常推进。
        fail.store(true, Ordering::SeqCst);
        assert!(table.is_listening_at(53, 20_000));
        assert!(table.is_listening_at(5353, 20_000));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(table.is_listening_at(53, 25_000));
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn set_ports_for_test_freezes_snapshot_until_explicit_refresh() {
        let table = UdpListenerTable::with_provider(Arc::new(|| Some(vec![1234])));
        table.set_ports_for_test([53, 0, 67]);
        assert_eq!(table.count(), 2);
        assert!(table.is_listening_at(53, i64::MAX - 1));
        assert!(!table.is_listening_at(1234, i64::MAX - 1));
        table.refresh_at(10);
        assert!(table.is_listening_at(1234, i64::MAX - 1));
        assert!(!table.is_listening_at(53, i64::MAX - 1));
    }

    #[test]
    fn windows_enumeration_does_not_panic() {
        let _ = active_udp_listener_ports();
        let table = UdpListenerTable::new();
        let _ = table.is_listening(53);
    }
}
