use super::*;

struct DnsState {
    running: bool,
    last_error: Option<String>,
}

/// 创建 DNS ETW 监视器；该类型内部自行保证跨线程访问安全（见 `SharedMonitor`）。
#[allow(clippy::arc_with_non_send_sync)]
pub(crate) fn new_dns_monitor() -> Arc<corelib::DnsEtwMonitor> {
    Arc::new(corelib::DnsEtwMonitor::new())
}

/// `DnsEtwMonitor` 内部的 ETW 会话持有 Windows 原始指针，但其生命周期由监视器内部
/// 互斥锁与 ETW 消费线程管理；服务侧只通过其同步方法访问，故可跨线程共享。
struct SharedMonitor(Arc<corelib::DnsEtwMonitor>);

// SAFETY: 对 DnsEtwMonitor 的访问均在内部 Mutex 或原子标志保护下进行，
// 且它对外暴露的订阅/启动/停止接口均为 &self 同步方法。
unsafe impl Send for SharedMonitor {}
unsafe impl Sync for SharedMonitor {}

impl std::ops::Deref for SharedMonitor {
    type Target = corelib::DnsEtwMonitor;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

struct DnsInner {
    db: Arc<HistoryDb>,
    settings: Arc<SettingsStore>,
    log: FileLog,
    monitor: SharedMonitor,
    watchdog_interval: Duration,
    state: Mutex<DnsState>,
    stop: AtomicBool,
    subscribed: AtomicBool,
    error_log_gate: Mutex<Option<Instant>>,
}

impl DnsInner {
    fn lock_state(&self) -> MutexGuard<'_, DnsState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_last_error(&self, message: Option<String>) {
        self.lock_state().last_error = message;
    }

    fn note_error(&self, code: &str, message: &str) {
        self.set_last_error(Some(message.to_string()));
        let now = Instant::now();
        let mut gate = self
            .error_log_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let should_log = match *gate {
            None => true,
            Some(last) => now.duration_since(last) >= DNS_ERROR_LOG_INTERVAL,
        };
        if should_log {
            *gate = Some(now);
            self.log.error(code, message);
        }
    }

    fn record_event(&self, record: &DnsRecordDto) {
        if !self.settings.current().dns_enabled {
            return;
        }
        if let Err(err) = self.db.insert_dns(record) {
            let message = format!("写入 DNS 记录失败: {err}");
            self.note_error("WAG-DNS-007", &message);
        }
    }

    fn query(&self, request: &DnsQueryRequest) -> DnsQueryResult {
        let settings = self.settings.current();
        let retention_days = settings.dns_retention_days;
        let (records, total, query_error) = match self.db.query_dns(request) {
            Ok((records, total)) => (records, total, None),
            Err(err) => {
                let message = format!("查询 DNS 记录失败: {err}");
                self.note_error("WAG-DNS-008", &message);
                (Vec::new(), 0, Some(message))
            }
        };
        let state = self.lock_state();
        let last_error = query_error.or_else(|| state.last_error.clone());
        DnsQueryResult {
            records,
            total,
            collecting: state.running && settings.dns_enabled,
            enabled: settings.dns_enabled,
            retention_days,
            last_error,
        }
    }

    fn clear(&self) -> ClearResult {
        match self.db.clear_dns() {
            Ok(deleted) => ClearResult { deleted },
            Err(err) => {
                let message = format!("清空 DNS 记录失败: {err}");
                self.note_error("WAG-DNS-009", &message);
                ClearResult { deleted: 0 }
            }
        }
    }

    fn apply_retention(&self) -> usize {
        let retention_days = self.settings.current().dns_retention_days;
        match self.db.prune_dns(
            retention_days,
            corelib::clock::now_unix_ms(),
            history::DNS_ROW_LIMIT,
        ) {
            Ok(deleted) => deleted,
            Err(err) => {
                let message = format!("裁剪 DNS 记录失败: {err}");
                self.note_error("WAG-DNS-010", &message);
                0
            }
        }
    }
}

/// DNS 查询 ETW 采集服务：单订阅多事件、看门狗恢复与保留期裁剪。
pub struct DnsService {
    inner: Arc<DnsInner>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl DnsService {
    pub fn new(
        db: Arc<HistoryDb>,
        settings: Arc<SettingsStore>,
        log: FileLog,
        monitor: Arc<corelib::DnsEtwMonitor>,
        watchdog_interval: Duration,
    ) -> Self {
        Self {
            inner: Arc::new(DnsInner {
                db,
                settings,
                log,
                monitor: SharedMonitor(monitor),
                watchdog_interval,
                state: Mutex::new(DnsState {
                    running: false,
                    last_error: None,
                }),
                stop: AtomicBool::new(false),
                subscribed: AtomicBool::new(false),
                error_log_gate: Mutex::new(None),
            }),
            thread: Mutex::new(None),
        }
    }

    pub fn start(&self) -> Result<String, String> {
        {
            let mut state = self.inner.lock_state();
            if state.running {
                return Ok("DNS 采集已在运行".to_string());
            }
            state.running = true;
            state.last_error = None;
        }
        self.inner.stop.store(false, Ordering::SeqCst);

        if !self.inner.subscribed.swap(true, Ordering::SeqCst) {
            let weak = Arc::downgrade(&self.inner);
            self.inner.monitor.subscribe(move |event| {
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                let record = DnsRecordDto {
                    time_unix_ms: event.time_unix_ms,
                    pid: event.pid,
                    process_path: event.process_path.clone(),
                    process_name: event.process_name.clone(),
                    query_name: event.query_name.clone(),
                    status: event.status.clone(),
                    event_id: event.event_id,
                };
                inner.record_event(&record);
            });
        }

        if self.inner.monitor.start() {
            self.inner.set_last_error(None);
            self.inner.log.info("WAG-DNS-001", "DNS ETW 采集会话已启动");
        } else {
            let message = self
                .inner
                .monitor
                .last_error()
                .unwrap_or_else(|| "DNS ETW 会话启动失败".to_string());
            self.inner.set_last_error(Some(message.clone()));
            self.inner
                .log
                .warn("WAG-DNS-002", format!("{message}（看门狗将周期重试）"));
        }

        let inner = self.inner.clone();
        let handle = match thread::Builder::new()
            .name("wag-dns-watchdog".to_string())
            .spawn(move || dns_watchdog_loop(inner))
        {
            Ok(handle) => handle,
            Err(err) => {
                let message = format!("创建 DNS 看门狗线程失败: {err}");
                self.inner.monitor.stop();
                self.inner.stop.store(true, Ordering::SeqCst);
                let mut state = self.inner.lock_state();
                state.running = false;
                state.last_error = Some(message.clone());
                drop(state);
                self.inner.log.error("WAG-DNS-003", &message);
                return Err(message);
            }
        };
        *self.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok("DNS ETW 采集与看门狗已启动".to_string())
    }

    pub fn stop(&self) {
        {
            let mut state = self.inner.lock_state();
            state.running = false;
        }
        self.inner.stop.store(true, Ordering::SeqCst);
        let handle = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        self.inner.monitor.stop();
    }

    pub fn record_event(&self, record: &DnsRecordDto) {
        self.inner.record_event(record);
    }

    /// 订阅 DNS 查询事件（供 IDS 与事件链等额外消费者使用）。
    pub fn add_query_observer<F>(&self, observer: F)
    where
        F: Fn(corelib::DnsQueryEvent) + Send + Sync + 'static,
    {
        self.inner
            .monitor
            .subscribe(move |event| observer(event.clone()));
    }

    pub fn query(&self, request: &DnsQueryRequest) -> DnsQueryResult {
        self.inner.query(request)
    }

    pub fn clear(&self) -> ClearResult {
        self.inner.clear()
    }

    pub fn apply_retention(&self) -> usize {
        self.inner.apply_retention()
    }

    pub fn last_error(&self) -> Option<String> {
        self.inner.lock_state().last_error.clone()
    }

    pub fn is_running(&self) -> bool {
        self.inner.lock_state().running
    }
}

impl Drop for DnsService {
    fn drop(&mut self) {
        self.stop();
    }
}

fn dns_watchdog_loop(inner: Arc<DnsInner>) {
    while !inner.stop.load(Ordering::SeqCst) {
        if !sleep_interruptible(&inner.stop, inner.watchdog_interval) {
            break;
        }
        if !inner.monitor.is_running() {
            inner
                .log
                .warn("WAG-DNS-004", "DNS ETW 会话未运行，看门狗尝试重启");
            if inner.monitor.start() {
                inner.set_last_error(None);
                inner.log.info("WAG-DNS-005", "DNS ETW 会话已由看门狗重启");
            } else {
                let message = inner
                    .monitor
                    .last_error()
                    .unwrap_or_else(|| "DNS ETW 会话重启失败".to_string());
                inner.set_last_error(Some(message.clone()));
                inner
                    .log
                    .warn("WAG-DNS-006", format!("DNS ETW 会话重启失败: {message}"));
            }
        }
        inner.apply_retention();
    }
}
