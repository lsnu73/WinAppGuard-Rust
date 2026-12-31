//! DNS TTL / 应答地址的轻量内存聚合（与 C# `DnsTtlTracker` 对齐）。
//!
//! - 每个域名只保留聚合状态：最近出现时间、最近/最小/最大 TTL、最近应答地址集合、
//!   窗口内是否发生过 IP 变化；不保存应答历史、不落盘；
//! - 默认最多保留 `MAX_DOMAINS`（512）个域名，可通过 `set_max_domains` 调整；超出时淘汰最久未出现的域名；
//! - 单域名窗口 30 分钟：距上次出现超过窗口的新响应会重置该域名状态；
//! - 短 TTL：`min_ttl <= 60` 秒；
//! - 可疑：短 TTL 且（窗口内 IP 变化 或 `max_ttl - min_ttl >= 60`）。

use std::collections::{HashMap, HashSet};

use crate::dns::DnsResponseObservation;

/// 默认最多保留的域名数量。
pub const MAX_DOMAINS: usize = 512;
/// 允许配置的最少域名记录数。
pub const MIN_DOMAINS: usize = 16;
/// 允许配置的最多域名记录数。
pub const MAX_DOMAINS_LIMIT: usize = 10_000;
/// 短 TTL 阈值（秒）。
pub const SHORT_TTL_SECONDS: u32 = 60;
/// 单域名聚合窗口（毫秒）。
pub const TTL_WINDOW_MS: i64 = 30 * 60 * 1000;

/// TTL 聚合快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TtlSnapshot {
    pub domains: usize,
    pub short_ttl_domains: usize,
    pub suspicious_domains: usize,
}

#[derive(Debug, Clone)]
struct DomainState {
    last_seen_ms: i64,
    last_ttl: u32,
    min_ttl: u32,
    max_ttl: u32,
    ip_changed: bool,
    addresses: HashSet<String>,
}

impl DomainState {
    fn new(ttl: u32, addresses: HashSet<String>, now_ms: i64) -> Self {
        Self {
            last_seen_ms: now_ms,
            last_ttl: ttl,
            min_ttl: ttl,
            max_ttl: ttl,
            ip_changed: false,
            addresses,
        }
    }

    fn is_short(&self) -> bool {
        self.min_ttl <= SHORT_TTL_SECONDS
    }

    fn is_suspicious(&self) -> bool {
        self.is_short()
            && (self.ip_changed || self.max_ttl.saturating_sub(self.min_ttl) >= SHORT_TTL_SECONDS)
    }
}

/// 域名 TTL 聚合器（纯内存、无 IO）。
#[derive(Debug)]
pub struct TtlTracker {
    domains: HashMap<String, DomainState>,
    max_domains: usize,
}

impl Default for TtlTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TtlTracker {
    pub fn new() -> Self {
        Self::with_max_domains(MAX_DOMAINS)
    }

    pub fn with_max_domains(max_domains: usize) -> Self {
        Self {
            domains: HashMap::new(),
            max_domains: max_domains.max(1),
        }
    }

    pub fn max_domains(&self) -> usize {
        self.max_domains
    }

    /// 调整最大记录数；若当前记录超过新上限，立即淘汰最久未出现的域名。
    pub fn set_max_domains(&mut self, max_domains: usize) {
        self.max_domains = max_domains.max(1);
        while self.domains.len() > self.max_domains {
            if !self.evict_oldest_domain() {
                break;
            }
        }
    }

    fn evict_oldest_domain(&mut self) -> bool {
        let Some(oldest) = self
            .domains
            .iter()
            .min_by(|(name_a, state_a), (name_b, state_b)| {
                state_a
                    .last_seen_ms
                    .cmp(&state_b.last_seen_ms)
                    .then_with(|| name_a.cmp(name_b))
            })
            .map(|(oldest_key, _)| oldest_key.clone())
        else {
            return false;
        };
        self.domains.remove(&oldest);
        true
    }

    /// 观察一条解析出的 DNS 响应并更新聚合状态。
    pub fn observe(&mut self, observation: &DnsResponseObservation) {
        self.observe_parts(
            &observation.query_name,
            observation.ttl,
            &observation.addresses,
            observation.time_unix_ms,
        );
    }

    /// 观察一条原始字段（不依赖报文结构，便于服务/单测直接调用）。
    pub fn observe_parts(&mut self, query_name: &str, ttl: u32, addresses: &[String], now_ms: i64) {
        let name = query_name.trim_end_matches('.');
        if name.trim().is_empty() {
            return;
        }
        // C# 使用 OrdinalIgnoreCase 字典，这里用 ASCII 小写键实现等价的大小写不敏感。
        let key = name.to_ascii_lowercase();
        let new_addresses: HashSet<String> = addresses
            .iter()
            .map(|addr| addr.trim().to_ascii_lowercase())
            .filter(|addr| !addr.is_empty())
            .collect();

        while self.domains.len() >= self.max_domains && !self.domains.contains_key(&key) {
            if !self.evict_oldest_domain() {
                break;
            }
        }

        let expired = match self.domains.get(&key) {
            None => true,
            Some(state) => now_ms.saturating_sub(state.last_seen_ms) > TTL_WINDOW_MS,
        };
        if expired {
            self.domains
                .insert(key, DomainState::new(ttl, new_addresses, now_ms));
            return;
        }

        let Some(state) = self.domains.get_mut(&key) else {
            return;
        };
        if ttl < state.min_ttl {
            state.min_ttl = ttl;
        }
        if ttl > state.max_ttl {
            state.max_ttl = ttl;
        }
        if !state.addresses.is_empty() && state.addresses != new_addresses {
            state.ip_changed = true;
        }
        state.addresses = new_addresses;
        state.last_ttl = ttl;
        state.last_seen_ms = now_ms;
    }

    /// 聚合快照（不修改状态；过期清理由 [`Self::prune`] 负责）。
    pub fn snapshot(&self) -> TtlSnapshot {
        let mut short_ttl_domains = 0usize;
        let mut suspicious_domains = 0usize;
        for state in self.domains.values() {
            if state.is_short() {
                short_ttl_domains += 1;
            }
            if state.is_suspicious() {
                suspicious_domains += 1;
            }
        }
        TtlSnapshot {
            domains: self.domains.len(),
            short_ttl_domains,
            suspicious_domains,
        }
    }

    /// 清除超过 30 分钟窗口的域名状态，返回移除数量。
    pub fn prune(&mut self, now_ms: i64) -> usize {
        let before = self.domains.len();
        self.domains
            .retain(|_, state| now_ms.saturating_sub(state.last_seen_ms) <= TTL_WINDOW_MS);
        before - self.domains.len()
    }

    pub fn clear(&mut self) {
        self.domains.clear();
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// 域名是否在追踪集合中（大小写不敏感）。
    pub fn is_known(&self, domain: &str) -> bool {
        self.domains.contains_key(&domain.to_ascii_lowercase())
    }

    /// 域名当前是否满足可疑条件（大小写不敏感）。
    pub fn is_suspicious(&self, domain: &str) -> bool {
        self.domains
            .get(&domain.to_ascii_lowercase())
            .is_some_and(DomainState::is_suspicious)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::observation;

    const T0: i64 = 1_700_000_000_000;
    const MIN_MS: i64 = 60_000;

    fn addrs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn empty_tracker_snapshot_is_zero() {
        let tracker = TtlTracker::new();
        assert!(tracker.is_empty());
        assert_eq!(tracker.snapshot(), TtlSnapshot::default());
        assert!(!tracker.is_known("example.com"));
        assert!(!tracker.is_suspicious("example.com"));
    }

    #[test]
    fn long_ttl_domain_is_neither_short_nor_suspicious() {
        let mut tracker = TtlTracker::new();
        tracker.observe(&observation("static.example", 300, &["192.0.2.1"], T0));
        let snap = tracker.snapshot();
        assert_eq!(snap.domains, 1);
        assert_eq!(snap.short_ttl_domains, 0);
        assert_eq!(snap.suspicious_domains, 0);
        assert!(tracker.is_known("STATIC.EXAMPLE"));
        assert!(!tracker.is_suspicious("static.example"));
    }

    #[test]
    fn short_ttl_threshold_is_inclusive_at_60_seconds() {
        let mut tracker = TtlTracker::new();
        tracker.observe(&observation("edge.example", 60, &["192.0.2.1"], T0));
        assert_eq!(tracker.snapshot().short_ttl_domains, 1);
        tracker.observe(&observation("long.example", 61, &["192.0.2.2"], T0));
        assert_eq!(tracker.snapshot().short_ttl_domains, 1);
    }

    #[test]
    fn stable_short_ttl_is_not_suspicious() {
        let mut tracker = TtlTracker::new();
        tracker.observe(&observation("cdn.example", 30, &["192.0.2.1"], T0));
        tracker.observe(&observation("cdn.example", 30, &["192.0.2.1"], T0 + MIN_MS));
        tracker.observe(&observation(
            "cdn.example",
            30,
            &["192.0.2.1"],
            T0 + 2 * MIN_MS,
        ));
        let snap = tracker.snapshot();
        assert_eq!(snap.domains, 1);
        assert_eq!(snap.short_ttl_domains, 1);
        assert_eq!(snap.suspicious_domains, 0);
        assert!(!tracker.is_suspicious("cdn.example"));
    }

    #[test]
    fn ip_change_with_short_ttl_is_suspicious() {
        let mut tracker = TtlTracker::new();
        tracker.observe(&observation("fast.example", 30, &["192.0.2.1"], T0));
        assert_eq!(tracker.snapshot().suspicious_domains, 0);
        tracker.observe(&observation(
            "fast.example",
            30,
            &["192.0.2.2"],
            T0 + MIN_MS,
        ));
        let snap = tracker.snapshot();
        assert_eq!(snap.short_ttl_domains, 1);
        assert_eq!(snap.suspicious_domains, 1);
        assert!(tracker.is_suspicious("FAST.EXAMPLE"));
    }

    #[test]
    fn answer_set_order_or_case_does_not_count_as_ip_change() {
        let mut tracker = TtlTracker::new();
        tracker.observe(&observation(
            "set.example",
            30,
            &["192.0.2.1", "192.0.2.2"],
            T0,
        ));
        tracker.observe(&observation(
            "set.example",
            30,
            &["192.0.2.2", "192.0.2.1"],
            T0 + MIN_MS,
        ));
        // IPv6 大小写差异视为同一地址
        tracker.observe(&observation("v6.example", 30, &["2001:db8::1"], T0));
        tracker.observe(&observation(
            "v6.example",
            30,
            &["2001:DB8::1"],
            T0 + MIN_MS,
        ));
        assert_eq!(tracker.snapshot().suspicious_domains, 0);
    }

    #[test]
    fn ttl_swing_of_60_seconds_with_short_min_ttl_is_suspicious() {
        let mut tracker = TtlTracker::new();
        tracker.observe(&observation("swing.example", 30, &["192.0.2.1"], T0));
        tracker.observe(&observation(
            "swing.example",
            89,
            &["192.0.2.1"],
            T0 + 1_000,
        ));
        // 89 - 30 = 59 < 60：不可疑
        assert_eq!(tracker.snapshot().suspicious_domains, 0);

        tracker.observe(&observation(
            "swing.example",
            90,
            &["192.0.2.1"],
            T0 + 2_000,
        ));
        // 90 - 30 = 60 >= 60：可疑
        assert_eq!(tracker.snapshot().suspicious_domains, 1);
        assert_eq!(tracker.snapshot().short_ttl_domains, 1);

        // 不是短 TTL 时，即使 TTL 波动大也不可疑
        let mut long = TtlTracker::new();
        long.observe(&observation("long-swing.example", 120, &["192.0.2.1"], T0));
        long.observe(&observation(
            "long-swing.example",
            600,
            &["192.0.2.2"],
            T0 + 1_000,
        ));
        let snap = long.snapshot();
        assert_eq!(snap.domains, 1);
        assert_eq!(snap.short_ttl_domains, 0);
        assert_eq!(snap.suspicious_domains, 0);
    }

    #[test]
    fn window_expiry_resets_domain_state() {
        let mut tracker = TtlTracker::new();
        tracker.observe(&observation("reset.example", 30, &["192.0.2.1"], T0));
        // 超过 30 分钟窗口：全新状态，TTL 300 不再继承旧的 30 -> 不短、不可疑
        tracker.observe(&observation(
            "reset.example",
            300,
            &["192.0.2.2"],
            T0 + TTL_WINDOW_MS + 1,
        ));
        let snap = tracker.snapshot();
        assert_eq!(snap.domains, 1);
        assert_eq!(snap.short_ttl_domains, 0);
        assert_eq!(snap.suspicious_domains, 0);
        assert!(!tracker.is_suspicious("reset.example"));
    }

    #[test]
    fn exactly_at_window_boundary_still_merges() {
        let mut tracker = TtlTracker::new();
        tracker.observe(&observation("boundary.example", 30, &["192.0.2.1"], T0));
        // C# 为 `now - lastSeen > Window`（严格大于），恰好 30 分钟仍合并
        tracker.observe(&observation(
            "boundary.example",
            300,
            &["192.0.2.1"],
            T0 + TTL_WINDOW_MS,
        ));
        let snap = tracker.snapshot();
        assert_eq!(snap.short_ttl_domains, 1);
        assert_eq!(snap.suspicious_domains, 1);
    }

    #[test]
    fn prune_removes_only_expired_domains() {
        let mut tracker = TtlTracker::new();
        tracker.observe(&observation("old.example", 30, &["192.0.2.1"], T0));
        tracker.observe(&observation(
            "new.example",
            30,
            &["192.0.2.2"],
            T0 + 20 * MIN_MS,
        ));
        let now = T0 + TTL_WINDOW_MS + 1;
        assert_eq!(tracker.prune(now), 1);
        assert_eq!(tracker.len(), 1);
        assert!(!tracker.is_known("old.example"));
        assert!(tracker.is_known("new.example"));
        assert_eq!(tracker.prune(now), 0);
        // 再推进 21 分钟（距 new 最后出现超过 30 分钟），new 也过期
        assert_eq!(tracker.prune(now + 21 * MIN_MS), 1);
        assert!(tracker.is_empty());
    }

    #[test]
    fn max_domains_evicts_oldest_last_seen() {
        let mut tracker = TtlTracker::new();
        for i in 0..MAX_DOMAINS {
            let name = format!("d{i:03}.example");
            tracker.observe_parts(&name, 60, &addrs(&["192.0.2.1"]), T0 + i as i64 * 1_000);
        }
        assert_eq!(tracker.len(), MAX_DOMAINS);
        // 更新最早的 d000，使其不再是“最久未出现”
        tracker.observe_parts(
            "d000.example",
            60,
            &addrs(&["192.0.2.1"]),
            T0 + MAX_DOMAINS as i64 * 2_000,
        );
        // 插入新域名：应淘汰 d001（最后出现时间最早）
        tracker.observe_parts(
            "new.example",
            60,
            &addrs(&["192.0.2.1"]),
            T0 + MAX_DOMAINS as i64 * 3_000,
        );
        assert_eq!(tracker.len(), MAX_DOMAINS);
        assert!(tracker.is_known("d000.example"));
        assert!(!tracker.is_known("d001.example"));
        assert!(tracker.is_known("new.example"));

        // 已存在域名更新不会触发淘汰
        tracker.observe_parts(
            "d000.example",
            60,
            &addrs(&["192.0.2.1"]),
            T0 + MAX_DOMAINS as i64 * 4_000,
        );
        assert_eq!(tracker.len(), MAX_DOMAINS);
        assert!(tracker.is_known("d002.example"));
    }

    #[test]
    fn blank_names_are_ignored_and_case_is_folded() {
        let mut tracker = TtlTracker::new();
        tracker.observe_parts("   ", 30, &addrs(&["192.0.2.1"]), T0);
        tracker.observe_parts("", 30, &addrs(&["192.0.2.1"]), T0);
        assert!(tracker.is_empty());

        tracker.observe_parts("Mixed.Case.Example", 30, &addrs(&["192.0.2.1"]), T0);
        tracker.observe_parts("mixed.case.example", 30, &addrs(&["192.0.2.2"]), T0 + 1_000);
        let snap = tracker.snapshot();
        assert_eq!(snap.domains, 1);
        assert_eq!(snap.suspicious_domains, 1);
        assert!(tracker.is_suspicious("MIXED.CASE.EXAMPLE"));
    }

    #[test]
    fn configurable_max_domains_trims_oldest_and_caps_new_entries() {
        let mut tracker = TtlTracker::with_max_domains(3);
        assert_eq!(tracker.max_domains(), 3);
        for i in 0..3 {
            let name = format!("d{i}.example");
            tracker.observe_parts(&name, 60, &addrs(&["192.0.2.1"]), T0 + i as i64 * 1_000);
        }
        assert_eq!(tracker.len(), 3);

        tracker.set_max_domains(2);
        assert_eq!(tracker.max_domains(), 2);
        assert_eq!(tracker.len(), 2);
        assert!(!tracker.is_known("d0.example"));
        assert!(tracker.is_known("d1.example"));
        assert!(tracker.is_known("d2.example"));

        tracker.observe_parts(
            "new.example",
            60,
            &addrs(&["192.0.2.1"]),
            T0 + 4_000,
        );
        assert_eq!(tracker.len(), 2);
        assert!(!tracker.is_known("d1.example"));
        assert!(tracker.is_known("d2.example"));
        assert!(tracker.is_known("new.example"));

        tracker.set_max_domains(0);
        assert_eq!(tracker.max_domains(), 1);
        assert!(tracker.len() <= 1);
    }

    #[test]
    fn clear_empties_tracker() {
        let mut tracker = TtlTracker::new();
        tracker.observe(&observation("a.example", 30, &["192.0.2.1"], T0));
        tracker.observe(&observation("b.example", 30, &["192.0.2.1"], T0));
        assert_eq!(tracker.snapshot().domains, 2);
        tracker.clear();
        assert!(tracker.is_empty());
        assert_eq!(tracker.snapshot(), TtlSnapshot::default());
    }
}
