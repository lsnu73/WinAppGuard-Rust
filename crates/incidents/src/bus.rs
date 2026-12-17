use crate::TelemetryEvent;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;

const MIN_CAPACITY: usize = 64;
const MAX_CAPACITY: usize = 65_536;

/// 总线统计：累计发布/丢弃数与当前两队列深度。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryBusStats {
    pub published: u64,
    pub dropped: u64,
    pub capacity: usize,
    pub queue_depth: usize,
    pub priority_depth: usize,
    pub bulk_depth: usize,
}

struct BusInner {
    priority: VecDeque<TelemetryEvent>,
    bulk: VecDeque<TelemetryEvent>,
    published: u64,
    dropped: u64,
}

/// Host → IncidentEngine 的有界事件总线。
///
/// 进程启动/停止/告警/阻断/裁决进入高优先级队列，Flow/DNS 进入批量队列；
/// 队列满时 DropWrite 并累计 dropped，批量流量不会挤掉高优先级事件。
pub struct TelemetryBus {
    inner: Mutex<BusInner>,
    priority_capacity: usize,
    bulk_capacity: usize,
}

impl TelemetryBus {
    pub fn new(priority_capacity: usize, bulk_capacity: usize) -> Self {
        let priority_capacity = priority_capacity.clamp(MIN_CAPACITY, MAX_CAPACITY);
        let bulk_capacity = bulk_capacity.clamp(MIN_CAPACITY, MAX_CAPACITY);
        Self {
            inner: Mutex::new(BusInner {
                priority: VecDeque::with_capacity(priority_capacity.min(256)),
                bulk: VecDeque::with_capacity(bulk_capacity.min(256)),
                published: 0,
                dropped: 0,
            }),
            priority_capacity,
            bulk_capacity,
        }
    }

    pub fn publish(&self, event: TelemetryEvent) -> bool {
        let mut inner = self.lock();
        let is_priority = is_priority(&event);
        if is_priority {
            if inner.priority.len() >= self.priority_capacity {
                inner.dropped = inner.dropped.saturating_add(1);
                return false;
            }
            inner.priority.push_back(event);
        } else {
            if inner.bulk.len() >= self.bulk_capacity {
                inner.dropped = inner.dropped.saturating_add(1);
                return false;
            }
            inner.bulk.push_back(event);
        }
        inner.published = inner.published.saturating_add(1);
        true
    }

    pub fn drain_priority(&self, max: usize) -> Vec<TelemetryEvent> {
        let mut inner = self.lock();
        let count = max.min(inner.priority.len());
        inner.priority.drain(..count).collect()
    }

    pub fn drain_bulk(&self, max: usize) -> Vec<TelemetryEvent> {
        let mut inner = self.lock();
        let count = max.min(inner.bulk.len());
        inner.bulk.drain(..count).collect()
    }

    pub fn stats(&self) -> TelemetryBusStats {
        let inner = self.lock();
        let priority_depth = inner.priority.len();
        let bulk_depth = inner.bulk.len();
        TelemetryBusStats {
            published: inner.published,
            dropped: inner.dropped,
            capacity: self.priority_capacity + self.bulk_capacity,
            queue_depth: priority_depth + bulk_depth,
            priority_depth,
            bulk_depth,
        }
    }

    /// 清空两个队列（保留累计 published/dropped 统计）。
    pub fn clear(&self) {
        let mut inner = self.lock();
        inner.priority.clear();
        inner.bulk.clear();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BusInner> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }
}

fn is_priority(event: &TelemetryEvent) -> bool {
    matches!(
        event,
        TelemetryEvent::ProcessStart { .. }
            | TelemetryEvent::ProcessStop { .. }
            | TelemetryEvent::Alert { .. }
            | TelemetryEvent::Block { .. }
            | TelemetryEvent::Verdict { .. }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProcessIdentity;

    fn identity(pid: u32) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            start_unix_ms: 1000,
        }
    }

    fn flow(pid: u32, remote: &str) -> TelemetryEvent {
        TelemetryEvent::Flow {
            observed_unix_ms: 1000,
            source_time_unix_ms: None,
            source: "test".to_string(),
            identity: identity(pid),
            process_name: "test.exe".to_string(),
            process_path: None,
            remote: remote.to_string(),
            remote_port: 443,
            protocol: "TCP".to_string(),
            outbound: true,
        }
    }

    fn start(pid: u32) -> TelemetryEvent {
        TelemetryEvent::ProcessStart {
            observed_unix_ms: 1000,
            source_time_unix_ms: None,
            source: "test".to_string(),
            identity: identity(pid),
            parent: None,
            parent_pid: 0,
            image_path: "C:\\test.exe".to_string(),
            command_line: None,
            lolbin_rule: None,
            is_seeded: false,
        }
    }

    fn dns(pid: u32, domain: &str) -> TelemetryEvent {
        TelemetryEvent::Dns {
            observed_unix_ms: 1000,
            source_time_unix_ms: None,
            source: "test".to_string(),
            identity: identity(pid),
            process_name: "test.exe".to_string(),
            process_path: None,
            domain: domain.to_string(),
            resolved_ip: None,
        }
    }

    #[test]
    fn capacities_are_clamped() {
        let small = TelemetryBus::new(1, 2);
        assert_eq!(small.stats().capacity, 128);
        let large = TelemetryBus::new(usize::MAX, usize::MAX);
        assert_eq!(large.stats().capacity, 131_072);
        let normal = TelemetryBus::new(100, 200);
        assert_eq!(normal.stats().capacity, 300);
    }

    #[test]
    fn priority_and_bulk_are_separate_and_drop_when_full() {
        let bus = TelemetryBus::new(64, 64);
        assert!(bus.publish(start(1)));
        assert!(bus.publish(flow(1, "1.1.1.1")));
        assert!(bus.publish(dns(1, "example.com")));

        let stats = bus.stats();
        assert_eq!(stats.published, 3);
        assert_eq!(stats.dropped, 0);
        assert_eq!(stats.priority_depth, 1);
        assert_eq!(stats.bulk_depth, 2);
        assert_eq!(stats.queue_depth, 3);

        // 批量队列先满，不影响高优先级队列继续写入。
        for i in 0..62 {
            assert!(bus.publish(flow(i, "1.1.1.1")));
        }
        assert_eq!(bus.stats().bulk_depth, 64);
        assert!(!bus.publish(flow(99, "2.2.2.2")), "批量队列已满应丢弃");
        assert!(bus.publish(start(2)), "高优先级队列仍可写入");
        assert_eq!(bus.stats().dropped, 1);
        assert_eq!(bus.stats().published, 66);
    }

    #[test]
    fn priority_capacity_drops_independently() {
        let bus = TelemetryBus::new(64, 64);
        for i in 0..64 {
            assert!(bus.publish(start(i)));
        }
        assert_eq!(bus.stats().priority_depth, 64);
        assert!(!bus.publish(start(99)));
        assert_eq!(bus.stats().dropped, 1);
        // bulk 仍为空。
        assert!(bus.publish(flow(1, "1.1.1.1")));
        assert_eq!(bus.stats().bulk_depth, 1);
    }

    #[test]
    fn drains_in_fifo_order_with_max_limit_and_clear() {
        let bus = TelemetryBus::new(64, 64);
        for i in 1..=5 {
            assert!(bus.publish(start(i)));
        }
        for i in 1..=5 {
            assert!(bus.publish(flow(i, &format!("10.0.0.{i}"))));
        }

        let first = bus.drain_priority(2);
        assert_eq!(first.len(), 2);
        match &first[0] {
            TelemetryEvent::ProcessStart {
                identity,
                observed_unix_ms,
                ..
            } => {
                assert_eq!(identity.pid, 1);
                assert_eq!(*observed_unix_ms, 1000);
            }
            _ => panic!("expected ProcessStart"),
        }
        assert!(matches!(
            &first[1],
            TelemetryEvent::ProcessStart { identity, .. } if identity.pid == 2
        ));

        let rest = bus.drain_priority(100);
        assert_eq!(rest.len(), 3);
        assert!(bus.drain_priority(10).is_empty());

        let bulk = bus.drain_bulk(3);
        assert_eq!(bulk.len(), 3);
        assert!(matches!(
            &bulk[0],
            TelemetryEvent::Flow { remote, .. } if remote == "10.0.0.1"
        ));

        let stats = bus.stats();
        assert_eq!(stats.priority_depth, 0);
        assert_eq!(stats.bulk_depth, 2);
        assert_eq!(stats.queue_depth, 2);

        bus.clear();
        let stats = bus.stats();
        assert_eq!(stats.queue_depth, 0);
        assert_eq!(stats.published, 10);
    }

    #[test]
    fn drain_limit_zero_returns_empty() {
        let bus = TelemetryBus::new(64, 64);
        assert!(bus.publish(start(1)));
        assert!(bus.drain_priority(0).is_empty());
        assert_eq!(bus.stats().priority_depth, 1);
    }

    #[test]
    fn bus_is_thread_safe() {
        let bus = std::sync::Arc::new(TelemetryBus::new(64, 64));
        let mut handles = Vec::new();
        for thread in 0..4 {
            let bus = std::sync::Arc::clone(&bus);
            handles.push(std::thread::spawn(move || {
                for i in 0..100 {
                    let _ = bus.publish(start(thread * 1000 + i));
                    let _ = bus.publish(flow(thread, "1.1.1.1"));
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let stats = bus.stats();
        assert_eq!(stats.published, 128);
        assert_eq!(stats.dropped, 800 - 128);
        assert_eq!(stats.priority_depth, 64);
        assert_eq!(stats.bulk_depth, 64);
    }
}
