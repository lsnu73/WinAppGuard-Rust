//! 审计与 DNS 记录服务：连接差集、WFP 拦截事件、DNS 缓存域名推测、ETW DNS 采集。

use contracts::{
    AuditConfigureRequest, AuditEventDto, AuditQueryRequest, AuditQueryResult, AuditSettingsDto,
    ClearResult, DnsQueryRequest, DnsQueryResult, DnsRecordDto,
};
use corelib::{AppPaths, FileLog, JsonStateFile};
use history::{AuditMigrationResult, HistoryDb};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const SETTINGS_SCHEMA: u32 = 1;
const MAX_RETENTION_DAYS: i64 = 30;
const DEFAULT_RETENTION_DAYS: i64 = 7;
const DNS_ERROR_LOG_INTERVAL: Duration = Duration::from_secs(30);
const SLEEP_CHUNK: Duration = Duration::from_millis(50);

fn normalize_retention(value: i64) -> i64 {
    if (0..=MAX_RETENTION_DAYS).contains(&value) {
        value
    } else {
        DEFAULT_RETENTION_DAYS
    }
}

fn normalize_address(address: &str) -> String {
    let trimmed = address.trim();
    match trimmed.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => trimmed.to_string(),
    }
}

fn sleep_interruptible(stop: &AtomicBool, total: Duration) -> bool {
    let deadline = Instant::now() + total;
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        thread::sleep((deadline - now).min(SLEEP_CHUNK));
    }
}

/// 审计设置持久化：`audit-settings.json`（schema 1）。
pub struct SettingsStore {
    store: JsonStateFile<AuditSettingsDto>,
    log: FileLog,
    state: Mutex<AuditSettingsDto>,
}

impl SettingsStore {
    pub fn new(paths: &AppPaths, log: FileLog) -> Self {
        let store = JsonStateFile::new(
            paths.service_state_file("audit-settings.json"),
            SETTINGS_SCHEMA,
        );
        let mut settings = match store.load() {
            Ok(Some(outcome)) => outcome.value,
            Ok(None) => AuditSettingsDto::default(),
            Err(err) => {
                log.warn(
                    "WAG-AUDIT-901",
                    format!("读取审计设置失败，使用默认值: {err}"),
                );
                AuditSettingsDto::default()
            }
        };
        settings.retention_days = normalize_retention(settings.retention_days);
        settings.dns_retention_days = normalize_retention(settings.dns_retention_days);
        Self {
            store,
            log,
            state: Mutex::new(settings),
        }
    }

    pub fn current(&self) -> AuditSettingsDto {
        self.lock().clone()
    }

    pub fn update(&self, request: AuditConfigureRequest) -> AuditSettingsDto {
        let mut state = self.lock();
        if let Some(value) = request.audit_enabled {
            state.enabled = value;
        }
        if let Some(value) = request.audit_domain_lookup {
            state.domain_lookup = value;
        }
        if let Some(value) = request.audit_retention_days {
            state.retention_days = value;
        }
        if let Some(value) = request.dns_retention_days {
            state.dns_retention_days = value;
        }
        state.retention_days = normalize_retention(state.retention_days);
        state.dns_retention_days = normalize_retention(state.dns_retention_days);
        if let Err(err) = self.store.save(&state) {
            self.log
                .warn("WAG-AUDIT-902", format!("保存审计设置失败: {err}"));
        }
        state.clone()
    }

    fn lock(&self) -> MutexGuard<'_, AuditSettingsDto> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Debug, Clone)]
struct DomainEntry {
    name: String,
    expires_at_ms: i64,
}

/// 纯内存域名推测索引：由 DNS 缓存快照构建，按地址反查域名并忽略过期 TTL。
#[derive(Debug, Default)]
pub struct DomainIndex {
    entries: HashMap<String, Vec<DomainEntry>>,
}

impl DomainIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, records: &[corelib::DnsCacheRecord], now_ms: i64) {
        self.entries.clear();
        for record in records {
            let address = normalize_address(&record.address);
            let name = record.name.trim();
            if address.is_empty() || name.is_empty() {
                continue;
            }
            let expires_at_ms =
                now_ms.saturating_add(i64::from(record.ttl_seconds).saturating_mul(1000));
            let list = self.entries.entry(address).or_default();
            if list
                .iter()
                .any(|entry| entry.name.eq_ignore_ascii_case(name))
            {
                continue;
            }
            list.push(DomainEntry {
                name: name.to_string(),
                expires_at_ms,
            });
        }
    }

    pub fn resolve(&self, address: &str, now_ms: i64) -> Option<String> {
        let key = normalize_address(address);
        let list = self.entries.get(&key)?;
        let mut names: Vec<String> = Vec::new();
        for entry in list {
            if entry.expires_at_ms <= now_ms {
                continue;
            }
            if names
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&entry.name))
            {
                continue;
            }
            names.push(entry.name.clone());
        }
        if names.is_empty() {
            None
        } else {
            Some(names.join(" / "))
        }
    }
}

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
        let state = self.lock_state();
        let last_error = query_error.or_else(|| state.last_error.clone());
        AuditQueryResult {
            events,
            total,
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
                let settings = self.settings.current();
                self.collect_with_provider(&samples, now, || {
                    corelib::read_dns_cache_snapshot(settings.domain_lookup)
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
        if let Err(err) = self.db.insert_dns(record) {
            let message = format!("写入 DNS 记录失败: {err}");
            self.note_error("WAG-DNS-007", &message);
        }
    }

    fn query(&self, request: &DnsQueryRequest) -> DnsQueryResult {
        let retention_days = self.settings.current().dns_retention_days;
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
            collecting: state.running,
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

#[cfg(test)]
mod tests {
    use super::*;
    use corelib::DnsCacheRecord;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;

    fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-svc-records-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
        (paths, base)
    }

    fn setup_audit(tag: &str) -> (AuditService, Arc<SettingsStore>, Arc<HistoryDb>, PathBuf) {
        let (paths, base) = temp_paths(tag);
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let db = Arc::new(HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap());
        let settings = Arc::new(SettingsStore::new(&paths, log.clone()));
        let audit = AuditService::new(db.clone(), settings.clone(), log, Duration::from_secs(3));
        (audit, settings, db, base)
    }

    fn cleanup_audit(
        audit: AuditService,
        settings: Arc<SettingsStore>,
        db: Arc<HistoryDb>,
        base: PathBuf,
    ) {
        drop(audit);
        drop(settings);
        drop(db);
        let _ = fs::remove_dir_all(base);
    }

    fn setup_dns(tag: &str) -> (DnsService, Arc<SettingsStore>, Arc<HistoryDb>, PathBuf) {
        let (paths, base) = temp_paths(tag);
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let db = Arc::new(HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap());
        let settings = Arc::new(SettingsStore::new(&paths, log.clone()));
        let monitor = new_dns_monitor();
        let dns = DnsService::new(
            db.clone(),
            settings.clone(),
            log,
            monitor,
            Duration::from_secs(30),
        );
        (dns, settings, db, base)
    }

    fn cleanup_dns(
        dns: DnsService,
        settings: Arc<SettingsStore>,
        db: Arc<HistoryDb>,
        base: PathBuf,
    ) {
        drop(dns);
        drop(settings);
        drop(db);
        let _ = fs::remove_dir_all(base);
    }

    fn sample(pid: u32, path: &str, ip: &str, port: u16) -> ConnectionSample {
        ConnectionSample {
            process_path: path.to_string(),
            pid,
            remote_address: ip.to_string(),
            remote_port: port,
            protocol: 6,
        }
    }

    fn cache(name: &str, address: &str, ttl_seconds: u32) -> DnsCacheRecord {
        DnsCacheRecord {
            name: name.to_string(),
            address: address.to_string(),
            ttl_seconds,
        }
    }

    fn block_event(filter_id: u64) -> wfp::BlockEvent {
        wfp::BlockEvent {
            time_unix_ms: 1,
            process_path: r"C:\Apps\Bad.exe".to_string(),
            remote_address: "203.0.113.5".to_string(),
            remote_port: 80,
            protocol: 6,
            filter_id,
            layer_id: 0,
        }
    }

    #[test]
    fn domain_index_joins_multiple_names_and_respects_ttl() {
        let mut index = DomainIndex::new();
        index.update(
            &[
                cache("a.example", "203.0.113.10", 5),
                cache("b.example", "203.0.113.10", 5),
                cache("A.EXAMPLE", "203.0.113.10", 5),
                cache("short.example", "203.0.113.11", 1),
            ],
            1_000,
        );
        assert_eq!(
            index.resolve("203.0.113.10", 1_000).as_deref(),
            Some("a.example / b.example")
        );
        assert_eq!(
            index.resolve("203.0.113.11", 1_000).as_deref(),
            Some("short.example")
        );
        // TTL 到期后忽略
        assert_eq!(index.resolve("203.0.113.11", 2_000), None);
        assert_eq!(
            index.resolve("203.0.113.10", 5_999).as_deref(),
            Some("a.example / b.example")
        );
        assert_eq!(index.resolve("203.0.113.10", 6_000), None);
        // 刷新快照覆盖旧条目
        index.update(&[cache("new.example", "203.0.113.10", 60)], 7_000);
        assert_eq!(
            index.resolve("203.0.113.10", 7_000).as_deref(),
            Some("new.example")
        );
        assert_eq!(index.resolve("203.0.113.11", 7_000), None);
        assert_eq!(index.resolve("198.51.100.1", 7_000), None);
    }

    #[test]
    fn connection_diff_records_once_skips_loopback_and_guesses_domain() {
        let (audit, settings, db, base) = setup_audit("diff");
        let app = sample(100, r"C:\Apps\App.exe", "8.8.8.8", 443);
        let dns = vec![cache("dns.google", "8.8.8.8", 120)];

        assert_eq!(
            audit.collect_once_with(std::slice::from_ref(&app), &dns, 10_000),
            1
        );
        let result = audit.query(&AuditQueryRequest::default());
        assert_eq!(result.total, 1);
        assert!(!result.collecting);
        assert_eq!(result.page, 1);
        assert_eq!(result.size, 100);
        assert_eq!(result.settings, AuditSettingsDto::default());
        let event = &result.events[0];
        assert_eq!(event.time_unix_ms, 10_000);
        assert_eq!(event.kind, "connect");
        assert_eq!(event.process_path, r"C:\Apps\App.exe");
        assert_eq!(event.process_id, 100);
        assert_eq!(event.remote_address, "8.8.8.8");
        assert_eq!(event.remote_port, 443);
        assert_eq!(event.protocol, 6);
        assert_eq!(event.filter_id, 0);
        assert_eq!(event.domain.as_deref(), Some("dns.google"));
        assert!(event.domain_is_guess);

        // 相同快照不重复记录；路径大小写视为同一连接
        assert_eq!(
            audit.collect_once_with(std::slice::from_ref(&app), &dns, 11_000),
            0
        );
        let same_lower = sample(100, r"c:\apps\app.exe", "8.8.8.8", 443);
        assert_eq!(audit.collect_once_with(&[same_lower], &dns, 12_000), 0);
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 1);

        // 新连接产生新事件
        let tool = sample(200, r"C:\Apps\Tool.exe", "1.1.1.1", 8443);
        let dns2 = vec![
            cache("dns.google", "8.8.8.8", 120),
            cache("one.one.one.one", "1.1.1.1", 120),
        ];
        assert_eq!(
            audit.collect_once_with(&[app.clone(), tool.clone()], &dns2, 20_000),
            1
        );
        let result = audit.query(&AuditQueryRequest::default());
        assert_eq!(result.total, 2);
        assert!(result.events.iter().any(|e| e.remote_address == "1.1.1.1"
            && e.domain.as_deref() == Some("one.one.one.one")
            && e.domain_is_guess));

        // 回环、未指定与 0 端口全部跳过
        let loopback = sample(300, r"C:\Apps\Local.exe", "127.0.0.1", 80);
        let unspecified = sample(301, r"C:\Apps\Local.exe", "0.0.0.0", 443);
        let zero_port = sample(302, r"C:\Apps\Local.exe", "9.9.9.9", 0);
        assert_eq!(
            audit.collect_once_with(
                &[app, tool, loopback, unspecified, zero_port],
                &dns2,
                30_000
            ),
            0
        );
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 2);
        assert_eq!(audit.events_written(), 2);

        cleanup_audit(audit, settings, db, base);
    }

    #[test]
    fn block_events_are_stored_and_disabled_settings_stop_recording() {
        let (audit, settings, db, base) = setup_audit("block");
        let now = corelib::clock::now_unix_ms();
        audit.record_block_event(&block_event(777), now);
        let result = audit.query(&AuditQueryRequest {
            kind: Some("blocked".to_string()),
            ..Default::default()
        });
        assert_eq!(result.total, 1);
        let event = &result.events[0];
        assert_eq!(event.kind, "blocked");
        assert_eq!(event.time_unix_ms, now);
        assert_eq!(event.process_path, r"C:\Apps\Bad.exe");
        assert_eq!(event.process_id, 0);
        assert_eq!(event.remote_address, "203.0.113.5");
        assert_eq!(event.remote_port, 80);
        assert_eq!(event.protocol, 6);
        assert_eq!(event.filter_id, 777);
        assert_eq!(event.domain, None);
        assert!(!event.domain_is_guess);

        let updated = audit.configure(&AuditConfigureRequest {
            audit_enabled: Some(false),
            ..Default::default()
        });
        assert!(!updated.enabled);

        audit.record_block_event(&block_event(888), now + 1_000);
        let app = sample(100, r"C:\Apps\App.exe", "8.8.8.8", 443);
        assert_eq!(audit.collect_once_with(&[app], &[], now + 2_000), 0);
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 1);
        assert_eq!(audit.events_written(), 1);

        cleanup_audit(audit, settings, db, base);
    }

    #[test]
    fn legacy_audit_jsonl_migrates_on_construction_even_when_disabled_and_is_idempotent() {
        let (paths, base) = temp_paths("legacy-migrate");
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let db = Arc::new(HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap());
        let bootstrap = SettingsStore::new(&paths, log.clone());
        let updated = bootstrap.update(AuditConfigureRequest {
            audit_enabled: Some(false),
            ..Default::default()
        });
        assert!(!updated.enabled);
        drop(bootstrap);

        let audit_dir = paths.service_data_dir().join("audit");
        let backup_dir = audit_dir.join("backup");
        fs::create_dir_all(&audit_dir).unwrap();
        let now = corelib::clock::now_unix_ms();
        let event_time = now - 60_000;
        let iso = chrono::DateTime::from_timestamp_millis(event_time)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let content = format!(
            "{{\"t\":\"{iso}\",\"k\":0,\"p\":\"C:\\\\Apps\\\\Legacy.exe\",\"pid\":11,\"a\":\"8.8.8.8\",\"pt\":443,\"pr\":6,\"fid\":0,\"d\":\"dns.google\",\"dg\":true}}\n{{\"a\":1}}\n\n"
        );
        fs::write(audit_dir.join("audit-001.jsonl"), content.as_bytes()).unwrap();

        let settings = Arc::new(SettingsStore::new(&paths, log.clone()));
        let audit = AuditService::new_with_audit_dirs(
            db.clone(),
            settings.clone(),
            log,
            Duration::from_secs(3),
            audit_dir.clone(),
            backup_dir.clone(),
        );

        assert!(!settings.current().enabled, "迁移不应改变审计开关");
        let result = audit.query(&AuditQueryRequest::default());
        assert_eq!(result.total, 1, "审计关闭时也必须迁移旧记录");
        let event = &result.events[0];
        assert_eq!(event.time_unix_ms, event_time);
        assert_eq!(event.kind, "connect");
        assert_eq!(event.process_path, r"C:\Apps\Legacy.exe");
        assert_eq!(event.process_id, 11);
        assert_eq!(event.remote_address, "8.8.8.8");
        assert_eq!(event.remote_port, 443);
        assert_eq!(event.protocol, 6);
        assert_eq!(event.domain.as_deref(), Some("dns.google"));
        assert!(event.domain_is_guess);

        let state = db.audit_migration_state().unwrap();
        assert!(state.migrated);
        assert_eq!(state.bad_rows, 1);
        assert!(!state.backup_pending);
        assert!(state.migrated_unix_ms.is_some());
        assert!(!audit_dir.join("audit-001.jsonl").exists());
        assert!(backup_dir.join("audit-001.jsonl").is_file());

        // 重复调用幂等：不重复导入
        let again = audit.migrate_legacy_audit();
        assert!(again.skipped_already_done);
        assert_eq!(again.imported, 0);
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 1);
        cleanup_audit(audit, settings, db, base);
    }

    #[test]
    fn settings_normalize_persist_and_configure_prunes_and_clear_works() {
        let (paths, base) = temp_paths("settings");
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let db = Arc::new(HistoryDb::open(paths.service_state_file("winappguard.db")).unwrap());
        let settings = Arc::new(SettingsStore::new(&paths, log.clone()));
        let audit = AuditService::new(
            db.clone(),
            settings.clone(),
            log.clone(),
            Duration::from_secs(3),
        );

        let updated = settings.update(AuditConfigureRequest {
            audit_domain_lookup: Some(false),
            audit_retention_days: Some(99),
            dns_retention_days: Some(-1),
            ..Default::default()
        });
        assert!(!updated.domain_lookup);
        assert_eq!(updated.retention_days, 7);
        assert_eq!(updated.dns_retention_days, 7);
        assert_eq!(
            settings
                .update(AuditConfigureRequest {
                    audit_retention_days: Some(0),
                    ..Default::default()
                })
                .retention_days,
            0
        );
        assert_eq!(
            settings
                .update(AuditConfigureRequest {
                    audit_retention_days: Some(30),
                    ..Default::default()
                })
                .retention_days,
            30
        );
        assert_eq!(
            settings
                .update(AuditConfigureRequest {
                    audit_retention_days: Some(31),
                    ..Default::default()
                })
                .retention_days,
            7
        );

        let reloaded = SettingsStore::new(&paths, log.clone());
        assert_eq!(reloaded.current(), settings.current());

        let now = corelib::clock::now_unix_ms();
        audit.record_block_event(&block_event(1), now - 10 * 86_400_000);
        audit.record_block_event(&block_event(2), now - 1_000);
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 2);

        let configured = audit.configure(&AuditConfigureRequest {
            audit_retention_days: Some(7),
            ..Default::default()
        });
        assert_eq!(configured.retention_days, 7);
        let result = audit.query(&AuditQueryRequest::default());
        assert_eq!(result.total, 1);
        assert_eq!(result.events[0].filter_id, 2);
        assert_eq!(result.settings.retention_days, 7);

        let cleared = audit.clear();
        assert_eq!(cleared.deleted, 1);
        assert_eq!(audit.query(&AuditQueryRequest::default()).total, 0);

        drop(audit);
        drop(reloaded);
        drop(settings);
        drop(db);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn dns_record_query_search_retention_and_clear() {
        let (dns, settings, db, base) = setup_dns("dns");
        let now = corelib::clock::now_unix_ms();
        let old = DnsRecordDto {
            time_unix_ms: now - 10 * 86_400_000,
            pid: 1,
            process_path: r"C:\Apps\Old.exe".to_string(),
            process_name: "Old.exe".to_string(),
            query_name: "old.example".to_string(),
            status: "OK".to_string(),
            event_id: 3008,
        };
        let browser = DnsRecordDto {
            time_unix_ms: now - 2_000,
            pid: 2,
            process_path: r"C:\Apps\Browser.exe".to_string(),
            process_name: "Browser.exe".to_string(),
            query_name: "example.com".to_string(),
            status: "OK".to_string(),
            event_id: 3008,
        };
        let other = DnsRecordDto {
            time_unix_ms: now - 1_000,
            pid: 3,
            process_path: r"C:\Apps\Tool.exe".to_string(),
            process_name: "Tool.exe".to_string(),
            query_name: "example.net".to_string(),
            status: "NXDOMAIN".to_string(),
            event_id: 3008,
        };
        dns.record_event(&old);
        dns.record_event(&browser);
        dns.record_event(&other);

        let all = dns.query(&DnsQueryRequest::default());
        assert_eq!(all.total, 3);
        assert_eq!(all.records.len(), 3);
        assert!(!all.collecting);
        assert_eq!(all.retention_days, 7);
        assert_eq!(all.last_error, None);
        assert_eq!(all.records[0].query_name, "example.net");

        let search = dns.query(&DnsQueryRequest {
            search: Some("browser".to_string()),
            limit: Some(1),
            offset: Some(0),
        });
        assert_eq!(search.total, 1);
        assert_eq!(search.records.len(), 1);
        assert_eq!(search.records[0].query_name, "example.com");

        let page = dns.query(&DnsQueryRequest {
            search: None,
            limit: Some(1),
            offset: Some(1),
        });
        assert_eq!(page.total, 3);
        assert_eq!(page.records.len(), 1);
        assert_eq!(page.records[0].query_name, "example.com");

        settings.update(AuditConfigureRequest {
            dns_retention_days: Some(7),
            ..Default::default()
        });
        let deleted = dns.apply_retention();
        assert_eq!(deleted, 1);
        let after_prune = dns.query(&DnsQueryRequest::default());
        assert_eq!(after_prune.total, 2);
        assert_eq!(after_prune.retention_days, 7);

        let cleared = dns.clear();
        assert_eq!(cleared.deleted, 2);
        let empty = dns.query(&DnsQueryRequest::default());
        assert_eq!(empty.total, 0);
        assert!(empty.records.is_empty());

        cleanup_dns(dns, settings, db, base);
    }
}
