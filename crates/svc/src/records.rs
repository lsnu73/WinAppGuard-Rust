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

mod audit;
mod dns;
mod settings;

pub use self::audit::{AuditService, ConnectionSample};
pub use self::dns::DnsService;
pub(crate) use self::dns::new_dns_monitor;
pub use self::settings::{DomainIndex, SettingsStore};
#[cfg(test)]
mod tests;
