//! 网络手动封禁服务：内存封禁列表 + 动态 WFP 会话非持久过滤器。

use crate::module::{ServiceModule, ServiceShared};
use contracts::NetworkBlockDto;
use corelib::{clock, FileLog};
use incidents::{ProcessIdentity, TelemetryEvent};
use netdetect::validate_network_block;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use wfp::{
    build_filter_key, display_name, filter_description, format_guid, FilterAction, FilterSpec,
    WfpEngine, OUTBOUND_LAYERS, WEIGHT_BLOCK,
};

const FEATURE: &str = "NetworkBlock";
const MAX_BLOCKS: usize = 200;
const DEFAULT_MINUTES: u32 = 10;
const MAX_MINUTES: u32 = 60;
const SLEEP_CHUNK: Duration = Duration::from_millis(100);

struct BlockInner {
    blocks: Vec<NetworkBlockDto>,
    seq: u64,
    last_error: Option<String>,
}

/// 网络封禁服务：封禁记录只存内存（重启清空），WFP 过滤器位于动态会话。
pub struct NetworkBlockService {
    log: FileLog,
    inner: Mutex<BlockInner>,
    engine: Mutex<Option<WfpEngine>>,
    shared: OnceLock<Weak<ServiceShared>>,
    self_ref: OnceLock<Weak<NetworkBlockService>>,
    stop: Arc<AtomicBool>,
    maintenance: Mutex<Option<JoinHandle<()>>>,
    started: AtomicBool,
}

impl NetworkBlockService {
    pub fn new(log: FileLog) -> Self {
        Self {
            log,
            inner: Mutex::new(BlockInner {
                blocks: Vec::new(),
                seq: 0,
                last_error: None,
            }),
            engine: Mutex::new(None),
            shared: OnceLock::new(),
            self_ref: OnceLock::new(),
            stop: Arc::new(AtomicBool::new(false)),
            maintenance: Mutex::new(None),
            started: AtomicBool::new(false),
        }
    }

    pub fn bind_shared(&self, shared: &Arc<ServiceShared>) {
        let _ = self.shared.set(Arc::downgrade(shared));
    }

    pub fn bind_self(&self, this: &Arc<Self>) {
        let _ = self.self_ref.set(Arc::downgrade(this));
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, BlockInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_engine(&self) -> std::sync::MutexGuard<'_, Option<WfpEngine>> {
        self.engine.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publish_block(&self, target: &str, port: u32, reason: String, removed: bool) {
        let Some(shared) = self.shared.get().and_then(Weak::upgrade) else {
            return;
        };
        let now = clock::now_unix_ms();
        shared.incidents.publish(TelemetryEvent::Block {
            observed_unix_ms: now,
            source_time_unix_ms: None,
            source: "network-block".to_string(),
            identity: None::<ProcessIdentity>,
            target_path: None,
            target_remote: Some(target.to_string()),
            remote_port: Some(port),
            reason,
            removed,
        });
    }

    /// 依据当前封禁列表重建动态 WFP 会话中的全部过滤器；失败只记录 last_error 不丢记录。
    fn reconcile(&self) {
        let blocks: Vec<NetworkBlockDto> = self.lock_inner().blocks.clone();
        let mut specs = Vec::new();
        let mut build_error: Option<String> = None;
        for block in &blocks {
            match block_specs(block) {
                Ok(mut list) => specs.append(&mut list),
                Err(err) => {
                    build_error = Some(format!("构造封禁过滤器失败（{}）: {err}", block.id));
                    break;
                }
            }
        }
        let mut guard = self.lock_engine();
        // 关闭旧动态会话（其内非持久过滤器由 WFP 自动清除），按最新列表重建。
        *guard = None;
        if let Some(err) = build_error {
            self.lock_inner().last_error = Some(err.clone());
            self.log.warn("WAG-NETBLOCK-002", err);
            return;
        }
        if specs.is_empty() {
            self.lock_inner().last_error = None;
            return;
        }
        let result = (|| -> Result<(), String> {
            let engine = WfpEngine::open(true).map_err(|e| e.to_string())?;
            engine.ensure_sublayer(false).map_err(|e| e.to_string())?;
            for spec in &specs {
                engine.add_filter(spec).map_err(|e| e.to_string())?;
            }
            *guard = Some(engine);
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.lock_inner().last_error = None;
            }
            Err(err) => {
                let message = format!("写入网络封禁过滤器失败（记录保留）: {err}");
                self.lock_inner().last_error = Some(message.clone());
                self.log.warn("WAG-NETBLOCK-001", message);
            }
        }
    }

    /// 添加封禁。`kind` 为 `ip` / `ip-port` / `connection`；`target` 可为 IP 或 IP:端口等格式。
    pub fn add(
        &self,
        kind: &str,
        target: &str,
        alert_id: Option<String>,
        minutes: u32,
        now_ms: i64,
    ) -> Result<NetworkBlockDto, String> {
        let kind_norm = kind.trim().to_ascii_lowercase();
        if !matches!(kind_norm.as_str(), "ip" | "ip-port" | "connection") {
            return Err("封禁类型必须是 ip、ip-port 或 connection。".to_string());
        }
        let trimmed_target = target.trim();
        if trimmed_target.is_empty() {
            return Err("封禁目标不能为空。".to_string());
        }
        // 目标允许传 ip:port 而 kind 为 ip 时自动提升为 ip-port。
        let effective_kind =
            if kind_norm == "ip" && trimmed_target.contains(':') && !trimmed_target.contains('|') {
                "ip-port".to_string()
            } else {
                kind_norm
            };
        let (ip, port, protocol) = validate_network_block(&effective_kind, trimmed_target)
            .map_err(|e| format!("封禁目标不合法: {e}"))?;
        let normalized_target = match effective_kind.as_str() {
            "ip" => ip.clone(),
            "connection" => trimmed_target.to_string(),
            _ => {
                if port == 0 {
                    ip.clone()
                } else {
                    match protocol {
                        Some(6) => format!("tcp/{ip}:{port}"),
                        Some(17) => format!("udp/{ip}:{port}"),
                        _ => format!("{ip}:{port}"),
                    }
                }
            }
        };
        let minutes = if minutes == 0 {
            DEFAULT_MINUTES
        } else {
            minutes.clamp(1, MAX_MINUTES)
        };
        let mut inner = self.lock_inner();
        if inner.blocks.len() >= MAX_BLOCKS {
            return Err(format!("网络封禁数量已达上限（{MAX_BLOCKS} 条）。"));
        }
        if let Some(existing) = inner.blocks.iter().find(|block| {
            block.kind.eq_ignore_ascii_case(&effective_kind) && block.target == normalized_target
        }) {
            return Err(format!("相同目标的封禁已存在：{}", existing.id));
        }
        inner.seq = inner.seq.wrapping_add(1);
        let seq = inner.seq;
        let dto = NetworkBlockDto {
            id: format!("nb-{seq}"),
            kind: effective_kind.clone(),
            target: normalized_target.clone(),
            rule_name: Some(if port == 0 {
                format!("AppGuard_Block_{ip}")
            } else {
                format!("AppGuard_Block_{ip}_{port}")
            }),
            alert_id,
            created_unix_ms: now_ms,
            expires_unix_ms: now_ms.saturating_add(i64::from(minutes) * 60_000),
        };
        inner.blocks.push(dto.clone());
        drop(inner);
        self.reconcile();
        let reason = format!("手动封禁 {minutes} 分钟");
        self.publish_block(&ip, u32::from(port), reason.clone(), false);
        let _ = reason;
        Ok(dto)
    }

    pub fn release(&self, id: &str) -> bool {
        let removed = {
            let mut inner = self.lock_inner();
            let Some(index) = inner.blocks.iter().position(|block| block.id == id) else {
                return false;
            };
            inner.blocks.remove(index)
        };
        self.reconcile();
        if let Ok((ip, port, _)) = validate_network_block(&removed.kind, &removed.target) {
            self.publish_block(
                &ip,
                u32::from(port),
                format!("解除封禁 {}", removed.id),
                true,
            );
        }
        true
    }

    pub fn release_all(&self) -> usize {
        let blocks = {
            let mut inner = self.lock_inner();
            std::mem::take(&mut inner.blocks)
        };
        let count = blocks.len();
        if count > 0 {
            self.reconcile();
            for block in &blocks {
                if let Ok((ip, port, _)) = validate_network_block(&block.kind, &block.target) {
                    self.publish_block(
                        &ip,
                        u32::from(port),
                        format!("解除封禁 {}", block.id),
                        true,
                    );
                }
            }
        }
        count
    }

    pub fn list(&self) -> Vec<NetworkBlockDto> {
        self.lock_inner().blocks.clone()
    }

    /// 清理已到期封禁，返回移除条数。
    pub fn release_expired(&self, now_ms: i64) -> usize {
        let expired = self.take_expired(now_ms);
        let count = expired.len();
        if count > 0 {
            self.reconcile();
            for block in &expired {
                if let Ok((ip, port, _)) = validate_network_block(&block.kind, &block.target) {
                    self.publish_block(
                        &ip,
                        u32::from(port),
                        format!("封禁到期 {}", block.id),
                        true,
                    );
                }
            }
            self.log.info(
                "WAG-NETBLOCK-003",
                format!("已自动清理到期网络封禁 {count} 条"),
            );
        }
        count
    }

    pub fn active_count(&self) -> usize {
        self.lock_inner().blocks.len()
    }

    pub fn last_error(&self) -> Option<String> {
        self.lock_inner().last_error.clone()
    }

    pub fn last_error_for_status(&self) -> Option<String> {
        self.last_error()
    }

    /// 启动到期维护线程（1s）。
    pub fn start(&self) -> Result<String, String> {
        if self.started.swap(true, Ordering::SeqCst) {
            return Ok("网络封禁服务已在运行".to_string());
        }
        self.stop.store(false, Ordering::SeqCst);
        let stop = self.stop.clone();
        let log = self.log.clone();
        let service_weak: Weak<NetworkBlockService> = self.self_weak();
        let handle = thread::Builder::new()
            .name("wag-netblock-maint".to_string())
            .spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    if !sleep_interruptible(&stop, Duration::from_secs(1)) {
                        break;
                    }
                    let Some(service) = service_weak.upgrade() else {
                        break;
                    };
                    let now = clock::now_unix_ms();
                    let expired = service.take_expired(now);
                    if !expired.is_empty() {
                        service.reconcile();
                        for block in expired {
                            if let Ok((ip, port, _)) =
                                validate_network_block(&block.kind, &block.target)
                            {
                                service.publish_block(
                                    &ip,
                                    u32::from(port),
                                    format!("封禁到期 {}", block.id),
                                    true,
                                );
                            }
                        }
                        log.info("WAG-NETBLOCK-003", "已自动清理到期网络封禁");
                    }
                }
            })
            .map_err(|e| format!("创建网络封禁维护线程失败: {e}"))?;
        *self.maintenance.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok("网络封禁维护已就绪".to_string())
    }

    fn take_expired(&self, now_ms: i64) -> Vec<NetworkBlockDto> {
        let mut inner = self.lock_inner();
        let mut expired = Vec::new();
        let mut kept = Vec::new();
        for block in inner.blocks.drain(..) {
            if block.expires_unix_ms <= now_ms {
                expired.push(block);
            } else {
                kept.push(block);
            }
        }
        inner.blocks = kept;
        expired
    }

    pub fn stop(&self) {
        if !self.started.swap(false, Ordering::SeqCst) {
            // 即使未启动也确保动态会话关闭。
            let _ = self.lock_engine().take();
            return;
        }
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self
            .maintenance
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
        // 关闭动态会话：全部非持久过滤器随之清除。
        let _ = self.lock_engine().take();
    }

    fn self_weak(&self) -> Weak<NetworkBlockService> {
        // 由模块在持有 Arc 时调用 start；此处保存的弱引用通过 bind_self 注入。
        self.self_ref.get().cloned().unwrap_or_else(Weak::new)
    }
}

fn block_specs(block: &NetworkBlockDto) -> Result<Vec<FilterSpec>, String> {
    let (ip_text, port, proto) =
        validate_network_block(&block.kind, &block.target).map_err(|e| e.to_string())?;
    let ip: IpAddr = ip_text
        .parse()
        .map_err(|_| format!("IP 不合法: {ip_text}"))?;
    let layer = if ip.is_ipv4() {
        OUTBOUND_LAYERS[0]
    } else {
        OUTBOUND_LAYERS[1]
    };
    let mut specs = Vec::new();
    if port == 0 {
        let key = build_filter_key(&format!(
            "network-block|{ip_text}|0|any|{}",
            format_guid(&layer)
        ));
        specs.push(
            FilterSpec::new(
                key,
                display_name(FEATURE),
                layer,
                FilterAction::Block,
                WEIGHT_BLOCK,
            )
            .with_description(filter_description(
                FEATURE,
                &format!("{}|{}|0", block.id, ip_text),
            ))
            .with_ip_address(ip)
            .with_scope(proto, None),
        );
    } else {
        let port_u16 = port;
        let protocols: Vec<u8> = match proto {
            Some(p) => vec![p],
            None => vec![6, 17],
        };
        for protocol in protocols {
            let key = build_filter_key(&format!(
                "network-block|{ip_text}|{port_u16}|{protocol}|{}",
                format_guid(&layer)
            ));
            specs.push(
                FilterSpec::new(
                    key,
                    display_name(FEATURE),
                    layer,
                    FilterAction::Block,
                    WEIGHT_BLOCK,
                )
                .with_description(filter_description(
                    FEATURE,
                    &format!("{}|{}|{}|{}", block.id, ip_text, port_u16, protocol),
                ))
                .with_ip_address(ip)
                .with_scope(Some(protocol), Some((port_u16, port_u16))),
            );
        }
    }
    Ok(specs)
}

fn sleep_interruptible(stop: &AtomicBool, total: Duration) -> bool {
    let deadline = std::time::Instant::now() + total;
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return true;
        }
        thread::sleep((deadline - now).min(SLEEP_CHUNK));
    }
}

/// 网络封禁模块（order 95，无 IPC 命令，不可重启）。
pub struct NetworkBlockModule {
    service: Mutex<Option<Arc<NetworkBlockService>>>,
}

impl NetworkBlockModule {
    pub fn new() -> Self {
        Self {
            service: Mutex::new(None),
        }
    }
}

impl Default for NetworkBlockModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceModule for NetworkBlockModule {
    fn name(&self) -> &'static str {
        "network-block"
    }

    fn order(&self) -> u32 {
        95
    }

    fn start(&self, shared: &Arc<ServiceShared>) -> Result<String, String> {
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(shared.network_block.clone());
        shared.network_block.bind_self(&shared.network_block);
        shared.network_block.start()
    }

    fn stop(&self) {
        let service = self
            .service
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(service) = service {
            service.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::commands::PING;
    use serde_json::Value;

    fn service(tag: &str) -> (NetworkBlockService, std::path::PathBuf) {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-netblock-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let paths = corelib::AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let svc = NetworkBlockService::new(log);
        (svc, base)
    }

    #[test]
    fn add_validates_kind_target_and_rejects_duplicates() {
        let (svc, base) = service("validate");
        let now = 1_000_000;
        assert!(svc.add("bogus", "1.2.3.4", None, 10, now).is_err());
        assert!(svc.add("ip", "", None, 10, now).is_err());
        assert!(svc.add("ip", "127.0.0.1", None, 10, now).is_err());
        assert!(svc.add("ip", "not-an-ip", None, 10, now).is_err());

        let a = svc.add("ip", "203.0.113.10", None, 10, now).unwrap();
        assert_eq!(a.id, "nb-1");
        assert_eq!(a.kind, "ip");
        assert_eq!(a.target, "203.0.113.10");
        assert_eq!(a.expires_unix_ms, now + 600_000);
        assert!(svc.add("ip", "203.0.113.10", None, 10, now).is_err());
        assert_eq!(svc.active_count(), 1);

        let b = svc
            .add("ip-port", "203.0.113.11:443", Some("a1".into()), 0, now)
            .unwrap();
        assert_eq!(b.id, "nb-2");
        assert_eq!(b.expires_unix_ms, now + 600_000, "0 分钟应默认 10 分钟");
        assert_eq!(b.alert_id.as_deref(), Some("a1"));
        // ip:port 自动提升
        let c = svc.add("ip", "203.0.113.12:8080", None, 999, now).unwrap();
        assert_eq!(c.kind, "ip-port");
        assert_eq!(c.expires_unix_ms, now + 60 * 60_000, "分钟上限 60");
        svc.stop();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn cap_expiry_release_and_release_all() {
        let (svc, base) = service("lifecycle");
        let now = 5_000_000;
        for i in 0..MAX_BLOCKS {
            let octet = (i % 250) + 1;
            let third = (i / 250) + 1;
            let target = format!("198.51.{third}.{octet}");
            svc.add("ip", &target, None, 10, now).unwrap();
        }
        assert_eq!(svc.active_count(), MAX_BLOCKS);
        assert!(svc.add("ip", "192.0.2.200", None, 10, now).is_err());
        assert_eq!(svc.release_expired(now + 600_000), MAX_BLOCKS);
        assert_eq!(svc.active_count(), 0);

        let a = svc.add("ip", "192.0.2.1", None, 10, now).unwrap();
        let b = svc.add("ip", "192.0.2.2", None, 10, now).unwrap();
        assert!(svc.release(&a.id));
        assert!(!svc.release(&a.id));
        assert_eq!(svc.list().len(), 1);
        assert_eq!(svc.release_all(), 1);
        assert_eq!(svc.active_count(), 0);
        let _ = b;
        svc.stop();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn wfp_failure_degrades_without_losing_record() {
        let (svc, base) = service("wfp");
        let now = 1_000;
        let dto = svc.add("ip", "192.0.2.77", None, 10, now).unwrap();
        assert_eq!(dto.id, "nb-1");
        assert_eq!(svc.active_count(), 1, "WFP 失败/成功都必须保留封禁记录");
        // 非管理员下错误被记录而不是 panic；管理员下 last_error 为 None。
        let _ = svc.last_error();
        svc.stop();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn module_start_stop_idempotent() {
        let (svc, base) = service("module-helper");
        drop(svc);
        let paths = corelib::AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let shared = ServiceShared::new(paths, log);
        let module = NetworkBlockModule::new();
        assert_eq!(module.name(), "network-block");
        assert_eq!(module.order(), 95);
        assert!(module.start(&shared).is_ok());
        shared
            .network_block
            .add("ip", "192.0.2.9", None, 5, 1000)
            .unwrap();
        module.stop();
        module.stop();
        let _ = std::fs::remove_dir_all(base);
        let _ = PING;
        let _ = Value::Null;
    }
}
