//! P9 受保护模式运行时状态与一次性认证 nonce 存储。

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use protected::{ProtectedError, ProtectedModeConfig, ProtectedStore};
use rand::RngCore;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 受保护模式运行时：持有配置、存储句柄与认证拒绝计数。
pub struct ProtectedRuntime {
    pub store: ProtectedStore,
    pub config: ProtectedModeConfig,
    pub rejections: AtomicU64,
}

impl ProtectedRuntime {
    pub fn new(store: ProtectedStore, config: ProtectedModeConfig) -> Self {
        Self {
            store,
            config,
            rejections: AtomicU64::new(0),
        }
    }

    pub fn verify_bytes(&self, data: &[u8], signature: &[u8]) -> Result<bool, ProtectedError> {
        self.store.verify_bytes(data, signature)
    }

    pub fn record_rejection(&self) -> u64 {
        self.rejections
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    pub fn rejection_count(&self) -> u64 {
        self.rejections.load(Ordering::SeqCst)
    }
}

/// 一次性认证 nonce 存储：签发后只能成功消费一次，过期自动清理。
pub struct AuthNonceStore {
    inner: Mutex<HashMap<String, Instant>>,
}

impl Default for AuthNonceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthNonceStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// 签发一个 32 字节随机 nonce（Base64 标准编码）并返回 `(nonce, ttl_secs)`。
    pub fn issue(&self, ttl: Duration) -> (String, u32) {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let nonce = BASE64.encode(bytes);
        let now = Instant::now();
        let expires = now + ttl;
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, exp| *exp > now);
        map.insert(nonce.clone(), expires);
        let ttl_secs = ttl.as_secs().min(u32::MAX as u64) as u32;
        (nonce, ttl_secs)
    }

    /// 消费一个 nonce：仅当存在且未过期时返回 true；无论是否过期都会被移除（防重放）。
    pub fn consume(&self, nonce_b64: &str) -> bool {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match map.remove(nonce_b64) {
            Some(expires) => expires > now,
            None => false,
        }
    }

    /// 手动清理已过期 nonce（测试/维护用）。
    pub fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = map.len();
        map.retain(|_, exp| *exp > now);
        before - map.len()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_issue_is_unique_base64_and_single_use() {
        let store = AuthNonceStore::new();
        let (n1, ttl) = store.issue(Duration::from_secs(30));
        let (n2, _) = store.issue(Duration::from_secs(30));
        assert_eq!(ttl, 30);
        assert_ne!(n1, n2);
        assert_eq!(BASE64.decode(n1.as_bytes()).unwrap().len(), 32);
        assert!(store.consume(&n1));
        assert!(!store.consume(&n1), "重放必须失败");
        assert!(store.consume(&n2));
    }

    #[test]
    fn unknown_and_expired_nonces_are_rejected() {
        let store = AuthNonceStore::new();
        assert!(!store.consume("bm90LWEtbm9uY2U="));
        let (nonce, _) = store.issue(Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(10));
        assert!(!store.consume(&nonce));
        assert!(store.is_empty());
    }

    #[test]
    fn purge_expired_removes_only_expired() {
        let store = AuthNonceStore::new();
        let _ = store.issue(Duration::from_millis(1));
        let _ = store.issue(Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(10));
        assert_eq!(store.purge_expired(), 1);
        assert_eq!(store.len(), 1);
    }
}
