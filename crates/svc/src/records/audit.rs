use super::*;


/// 连接表轮询使用的连接样本（测试可构造）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSample {
    pub process_path: String,
    pub pid: u32,
    pub remote_address: String,
    pub remote_port: u16,
    pub protocol: u8,
}

struct AuditState {
    running: bool,
    last_error: Option<String>,
    events_written: usize,
    seen_connections: HashSet<String>,
    domain_index: DomainIndex,
}

struct AuditInner {
    db: Arc<HistoryDb>,
    settings: Arc<SettingsStore>,
    log: FileLog,
    poll_interval: Duration,
    /// 旧版审计 JSONL 目录与迁移备份目录；为 None 时不执行迁移。
    migration_dirs: Option<(PathBuf, PathBuf)>,
    state: Mutex<AuditState>,
    stop: AtomicBool,
}

impl AuditInner {
    fn lock_state(&self) -> MutexGuard<'_, AuditState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_last_error(&self, message: Option<String>) {
        self.lock_state().last_error = message;
    }

    fn insert_events(&self, events: &[AuditEventDto]) -> usize {
        let mut written = 0usize;
        for event in events {
            match self.db.insert_audit(event) {
                Ok(()) => written += 1,
                Err(err) => {
                    let message = format!("写入审计事件失败: {err}");
                    self.log.error("WAG-AUDIT-004", &message);
                    self.set_last_error(Some(message));
                }
            }
        }
        if written > 0 {
            self.lock_state().events_written += written;
        }
        written
    }

    fn collect_with_provider<F>(
        &self,
        connections: &[ConnectionSample],
        now_ms: i64,
        dns_provider: F,
    ) -> usize
    where
        F: FnOnce() -> Vec<corelib::DnsCacheRecord>,
    {
        if !self.settings.current().enabled {
            return 0;
        }

        let mut unique_samples: Vec<ConnectionSample> = Vec::new();
        let mut current_keys: HashSet<String> = HashSet::new();
        for connection in connections {
            if !is_eligible_connection(connection) {
                continue;
            }
            let key = connection_key(connection);
            if current_keys.insert(key) {
                unique_samples.push(connection.clone());
            }
        }

        let new_samples = {
            let mut state = self.lock_state();
            let new_samples: Vec<ConnectionSample> = unique_samples
                .into_iter()
                .filter(|sample| !state.seen_connections.contains(&connection_key(sample)))
                .collect();
            state.seen_connections = current_keys;
            new_samples
        };

        if new_samples.is_empty() {
            return 0;
        }

        let dns_records = dns_provider();
        let events: Vec<AuditEventDto> = {
            let mut state = self.lock_state();
            state.domain_index.update(&dns_records, now_ms);
            new_samples
                .into_iter()
                .map(|sample| {
                    let domain = state.domain_index.resolve(&sample.remote_address, now_ms);
                    AuditEventDto {
                        time_unix_ms: now_ms,
                        kind: "connect".to_string(),
                        process_path: sample.process_path,
                        process_id: sample.pid,
                        remote_address: sample.remote_address,
                        remote_port: sample.remote_port,
                        protocol: sample.protocol,
                        filter_id: 0,
                        domain_is_guess: domain.is_some(),
                        domain,
                    }
                })
                .collect()
        };
        self.insert_events(&events)
    }

    fn collect_once_with(
        &self,
        connections: &[ConnectionSample],
        dns: &[corelib::DnsCacheRecord],
        now_ms: i64,
    ) -> usize {
        self.collect_with_provider(connections, now_ms, || dns.to_vec())
    }

    fn record_block_event(&self, event: &wfp::BlockEvent, now_ms: i64) {
        if !self.settings.current().enabled {
            return;
        }
        if is_noise_block_event(event) {
            return;
        }
        let dto = AuditEventDto {
            time_unix_ms: now_ms,
            kind: "blocked".to_string(),
            process_path: event.process_path.clone(),
            process_id: 0,
            remote_address: event.remote_address.clone(),
            remote_port: event.remote_port,
            protocol: event.protocol,
            filter_id: event.filter_id,
            domain: None,
            domain_is_guess: false,
        };
        self.insert_events(std::slice::from_ref(&dto));
    }

    fn query(&self, request: &AuditQueryRequest) -> AuditQueryResult {
        let page = request.page.unwrap_or(1).max(1);
        let size = request.size.unwrap_or(100).clamp(1, 500);
        let settings = self.settings.current();
        let (events, total, query_error) = match self.db.query_audit(request) {
            Ok((events, total)) => (events, total, None),
            Err(err) => {
                let message = format!("查询审计记录失败: {err}");
                self.log.error("WAG-AUDIT-005", &message);
                self.set_last_error(Some(message.clone()));
                (Vec::new(), 0, Some(message))
            }
        };
        let (connect_count, blocked_count) = self
            .db
            .count_audit_kinds(request)
            .unwrap_or((0, 0));
        let state = self.lock_state();
        let last_error = query_error.or_else(|| state.last_error.clone());
        AuditQueryResult {
            events,
            total,
            connect_count,
            blocked_count,
            page,
            size,
            settings,
            collecting: state.running,
            last_error,
        }
    }

    fn clear(&self) -> ClearResult {
        match self.db.clear_audit() {
            Ok(deleted) => ClearResult { deleted },
            Err(err) => {
                let message = format!("清空审计记录失败: {err}");
                self.log.error("WAG-AUDIT-006", &message);
                self.set_last_error(Some(message));
                ClearResult { deleted: 0 }
            }
        }
    }

    fn configure(&self, request: &AuditConfigureRequest) -> AuditSettingsDto {
        let settings = self.settings.update(request.clone());
        self.apply_retention();
        settings
    }

    fn apply_retention(&self) -> usize {
        let settings = self.settings.current();
        match self.db.prune_audit(
            settings.retention_days,
            corelib::clock::now_unix_ms(),
            history::AUDIT_ROW_LIMIT,
        ) {
            Ok(deleted) => deleted,
            Err(err) => {
                let message = format!("裁剪审计记录失败: {err}");
                self.log.error("WAG-AUDIT-007", &message);
                self.set_last_error(Some(message));
                0
            }
        }
    }

    fn poll_scan(&self, cache: &mut corelib::ProcessPathCache) {
        let now = corelib::clock::now_unix_ms();
        match corelib::scan_tcp_connections_with_cache(cache) {
            Ok(connections) => {
                self.set_last_error(None);
                let samples: Vec<ConnectionSample> = connections
                    .into_iter()
                    .map(|connection| ConnectionSample {
                        process_path: connection.process.path,
                        pid: connection.pid,
                        remote_address: connection.remote.ip().to_string(),
                        remote_port: connection.remote.port(),
                        protocol: 6,
                    })
                    .collect();
                let domain_lookup = self.settings.current().domain_lookup;
                self.collect_with_provider(&samples, now, || {
                    if domain_lookup {
                        corelib::read_dns_cache_snapshot()
                    } else {
                        Vec::new()
                    }
                });
            }
            Err(err) => {
                let message = format!("扫描 TCP 连接失败: {err}");
                self.log.warn("WAG-AUDIT-003", &message);
                self.set_last_error(Some(message));
            }
        }
        self.apply_retention();
    }
}

fn is_noise_block_event(event: &wfp::BlockEvent) -> bool {
    event.process_path.trim().is_empty() && event.remote_port == 0 && event.protocol == 58
}

fn is_eligible_connection(connection: &ConnectionSample) -> bool {
    if connection.remote_port == 0 {
        return false;
    }
    let address = connection.remote_address.trim();
    if address.is_empty() {
        return false;
    }
    match address.parse::<IpAddr>() {
        Ok(ip) => !corelib::is_unspecified_or_loopback(ip),
        Err(_) => true,
    }
}

fn connection_key(connection: &ConnectionSample) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        connection.pid,
        connection.process_path.to_lowercase(),
        connection.remote_address.trim(),
        connection.remote_port,
        connection.protocol
    )
}

/// 审计采集服务：连接表轮询差集、WFP 拦截事件订阅与保留期裁剪。
pub struct AuditService {
    inner: Arc<AuditInner>,
    subscription: Mutex<Option<wfp::BlockSubscription>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl AuditService {
    pub fn new(
        db: Arc<HistoryDb>,
        settings: Arc<SettingsStore>,
        log: FileLog,
        poll_interval: Duration,
    ) -> Self {
        Self::build(db, settings, log, poll_interval, None)
    }

    /// 构造审计服务并绑定旧版审计目录/备份目录；构造后立即尝试一次性导入旧 JSONL。
    /// 迁移是幂等的，且不受审计采集开关影响。
    pub fn new_with_audit_dirs(
        db: Arc<HistoryDb>,
        settings: Arc<SettingsStore>,
        log: FileLog,
        poll_interval: Duration,
        audit_dir: PathBuf,
        backup_dir: PathBuf,
    ) -> Self {
        let service = Self::build(
            db,
            settings,
            log,
            poll_interval,
            Some((audit_dir, backup_dir)),
        );
        let _ = service.migrate_legacy_audit();
        service
    }

    fn build(
        db: Arc<HistoryDb>,
        settings: Arc<SettingsStore>,
        log: FileLog,
        poll_interval: Duration,
        migration_dirs: Option<(PathBuf, PathBuf)>,
    ) -> Self {
        Self {
            inner: Arc::new(AuditInner {
                db,
                settings,
                log,
                poll_interval,
                migration_dirs,
                state: Mutex::new(AuditState {
                    running: false,
                    last_error: None,
                    events_written: 0,
                    seen_connections: HashSet::new(),
                    domain_index: DomainIndex::new(),
                }),
                stop: AtomicBool::new(false),
            }),
            subscription: Mutex::new(None),
            thread: Mutex::new(None),
        }
    }

    /// 旧版 JSONL 审计记录一次性导入 SQLite（幂等；失败只记日志，不阻止启动）。
    /// 成功导入/跳过标记后按当前保留期裁剪一次（审计关闭时也必须执行）。
    pub fn migrate_legacy_audit(&self) -> AuditMigrationResult {
        let Some((audit_dir, backup_dir)) = self.inner.migration_dirs.as_ref() else {
            return AuditMigrationResult::default();
        };
        let now = corelib::clock::now_unix_ms();
        match self
            .inner
            .db
            .migrate_audit_jsonl(audit_dir, backup_dir, now)
        {
            Ok(result) => {
                if !result.skipped_already_done && (result.imported > 0 || result.bad_rows > 0) {
                    self.inner.log.info(
                        "WAG-AUDIT-012",
                        format!(
                            "已迁移旧审计记录 {} 条到 SQLite（坏行 {}，文件 {}，备份失败 {}）",
                            result.imported, result.bad_rows, result.files, result.backup_failures
                        ),
                    );
                }
                if result.backup_failures > 0 {
                    self.inner.log.warn(
                        "WAG-AUDIT-014",
                        format!(
                            "{} 个旧审计文件移动备份失败，源文件保留原处；数据库记录已安全导入",
                            result.backup_failures
                        ),
                    );
                }
                // 审计采集关闭时仍按当前保留期裁剪一次（与旧版 C# 行为一致）。
                self.inner.apply_retention();
                result
            }
            Err(err) => {
                self.inner.log.warn(
                    "WAG-AUDIT-013",
                    format!("迁移旧版 JSONL 审计记录失败（已保留源文件，下次启动重试）: {err}"),
                );
                AuditMigrationResult::default()
            }
        }
    }

    pub fn start(&self) -> Result<String, String> {
        // 兜底：即使构造路径未触发迁移（例如旧调用方），启动前再幂等尝试一次。
        let _ = self.migrate_legacy_audit();
        {
            let mut state = self.inner.lock_state();
            if state.running {
                return Ok("审计采集已在运行".to_string());
            }
            state.running = true;
            state.last_error = None;
        }
        self.inner.stop.store(false, Ordering::SeqCst);

        let inner = self.inner.clone();
        match wfp::subscribe_block_events(move |event| {
            let now = if event.time_unix_ms > 0 {
                event.time_unix_ms
            } else {
                corelib::clock::now_unix_ms()
            };
            inner.record_block_event(&event, now);
        }) {
            Ok(subscription) => {
                *self.subscription.lock().unwrap_or_else(|e| e.into_inner()) = Some(subscription);
            }
            Err(err) => {
                self.inner.log.warn(
                    "WAG-AUDIT-001",
                    format!("订阅 WFP 拦截事件失败，仅使用连接轮询: {err}"),
                );
            }
        }

        let inner = self.inner.clone();
        let handle = match thread::Builder::new()
            .name("wag-audit-poll".to_string())
            .spawn(move || audit_poll_loop(inner))
        {
            Ok(handle) => handle,
            Err(err) => {
                self.subscription
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                self.inner.stop.store(true, Ordering::SeqCst);
                let message = format!("创建审计轮询线程失败: {err}");
                self.inner.log.error("WAG-AUDIT-002", &message);
                let mut state = self.inner.lock_state();
                state.running = false;
                state.last_error = Some(message.clone());
                return Err(message);
            }
        };
        *self.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        self.inner.log.info("WAG-AUDIT-100", "审计采集已启动");
        Ok("连接轮询与拦截事件采集已启动".to_string())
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
        self.subscription
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }

    pub fn collect_once_with(
        &self,
        connections: &[ConnectionSample],
        dns: &[corelib::DnsCacheRecord],
        now_ms: i64,
    ) -> usize {
        self.inner.collect_once_with(connections, dns, now_ms)
    }

    pub fn record_block_event(&self, event: &wfp::BlockEvent, now_ms: i64) {
        self.inner.record_block_event(event, now_ms);
    }

    pub fn query(&self, request: &AuditQueryRequest) -> AuditQueryResult {
        self.inner.query(request)
    }

    pub fn clear(&self) -> ClearResult {
        self.inner.clear()
    }

    pub fn configure(&self, request: &AuditConfigureRequest) -> AuditSettingsDto {
        self.inner.configure(request)
    }

    pub fn apply_retention(&self) -> usize {
        self.inner.apply_retention()
    }

    pub fn last_error(&self) -> Option<String> {
        self.inner.lock_state().last_error.clone()
    }

    pub fn events_written(&self) -> usize {
        self.inner.lock_state().events_written
    }

    pub fn is_running(&self) -> bool {
        self.inner.lock_state().running
    }
}

impl Drop for AuditService {
    fn drop(&mut self) {
        self.stop();
    }
}

fn audit_poll_loop(inner: Arc<AuditInner>) {
    let mut cache = corelib::ProcessPathCache::new();
    while !inner.stop.load(Ordering::SeqCst) {
        inner.poll_scan(&mut cache);
        if !sleep_interruptible(&inner.stop, inner.poll_interval) {
            break;
        }
    }
}
