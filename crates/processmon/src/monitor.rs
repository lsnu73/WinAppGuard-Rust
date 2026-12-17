use crate::{ProcessEvent, ProcessTable};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 后台轮询线程：按固定间隔抓取进程快照并推送 diff 事件。
///
/// 默认不自动启动，由上层按需要调用 [`ProcessMonitor::start`]；非管理员也可用。
/// 事件在轮询线程内同步回调，没有有界队列，因此不存在背压丢事件；仍保留
/// `dropped` 计数（当前恒为 0）供上层健康统计与测试断言。
pub struct ProcessMonitor {
    interval: Duration,
    handle: Option<RunningHandle>,
    delivered: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
}

struct RunningHandle {
    wake: mpsc::Sender<()>,
    join: Option<JoinHandle<()>>,
}

impl ProcessMonitor {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval: if interval.is_zero() {
                Duration::from_millis(100)
            } else {
                interval
            },
            handle: None,
            delivered: Arc::new(AtomicU64::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn start<F: Fn(ProcessEvent) + Send + 'static>(
        &mut self,
        callback: F,
    ) -> Result<String, crate::ProcessMonError> {
        if self.is_running() {
            return Err(crate::ProcessMonError::AlreadyRunning);
        }

        let interval = self.interval;
        let (wake, receiver) = mpsc::channel::<()>();
        let joined = Arc::new(AtomicBool::new(false));
        let joined_flag = Arc::clone(&joined);
        let delivered = Arc::clone(&self.delivered);
        let dropped = Arc::clone(&self.dropped);
        delivered.store(0, Ordering::Relaxed);
        dropped.store(0, Ordering::Relaxed);

        let join = thread::Builder::new()
            .name("processmon-poll".to_string())
            .spawn(move || {
                let mut table = ProcessTable::new();
                let push_all = |events: Vec<ProcessEvent>| {
                    for event in events {
                        let cb = &callback;
                        delivered.fetch_add(1, Ordering::Relaxed);
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            cb(event);
                        }));
                    }
                };

                push_all(table.refresh(now_unix_ms()));

                loop {
                    match receiver.recv_timeout(interval) {
                        Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                    push_all(table.refresh(now_unix_ms()));
                }
                joined_flag.store(true, Ordering::Release);
            })?;

        self.handle = Some(RunningHandle {
            wake,
            join: Some(join),
        });
        Ok("process-polling".to_string())
    }

    pub fn stop(&mut self) {
        let Some(mut handle) = self.handle.take() else {
            return;
        };
        let _ = handle.wake.send(());
        if let Some(join) = handle.join.take() {
            let _ = join.join();
        }
    }

    pub fn is_running(&self) -> bool {
        match &self.handle {
            Some(handle) => handle
                .join
                .as_ref()
                .map(|join| !join.is_finished())
                .unwrap_or(false),
            None => false,
        }
    }

    /// 已交给回调的事件总数（含回调 panic 的事件；供测试/诊断）。
    pub fn delivered_events(&self) -> u64 {
        self.delivered.load(Ordering::Relaxed)
    }

    /// 被丢弃的事件数；同步回调无有界队列，因此当前恒为 0。
    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Drop for ProcessMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn start_pushes_events_stop_is_idempotent() {
        let seen: Arc<Mutex<Vec<ProcessEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let mut monitor = ProcessMonitor::new(Duration::from_millis(10));
        assert!(!monitor.is_running());
        let id = monitor.start(move |event| {
            sink.lock().unwrap().push(event);
        });
        assert!(id.is_ok());
        assert!(monitor.is_running());
        assert!(monitor.start(|_| {}).is_err());

        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            if !seen.lock().unwrap().is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !seen.lock().unwrap().is_empty(),
            "首次刷新应推送 seeded 进程事件"
        );
        assert!(monitor.delivered_events() >= 1);
        assert_eq!(monitor.dropped_events(), 0, "同步回调不应丢弃事件");
        let delivered_before_stop = monitor.delivered_events();

        monitor.stop();
        assert!(!monitor.is_running());
        assert!(monitor.delivered_events() >= delivered_before_stop);
        assert_eq!(monitor.dropped_events(), 0);
        monitor.stop();
    }

    #[test]
    fn callback_panic_does_not_kill_monitor() {
        let mut monitor = ProcessMonitor::new(Duration::from_millis(5));
        monitor.start(|_| panic!("boom")).unwrap();
        thread::sleep(Duration::from_millis(30));
        assert!(monitor.is_running());
        monitor.stop();
    }

    #[test]
    fn monitor_restart_after_stop() {
        let mut monitor = ProcessMonitor::new(Duration::from_millis(20));
        monitor.start(|_| {}).unwrap();
        monitor.stop();
        assert!(!monitor.is_running());
        monitor.start(|_| {}).unwrap();
        assert!(monitor.is_running());
        monitor.stop();
    }
}
