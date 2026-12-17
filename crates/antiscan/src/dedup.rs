//! 探测报文去重：多张网卡可能各抓一次同一份包。
//!
//! 去重键与 C# `NpcapCapture` 一致：
//! - TCP：`source|sourcePort|destination|localPort|sequence`，2 秒；
//! - UDP：`source|sourcePort|destination|localPort`，300 毫秒；
//! - ICMP：`protocol|source|destination|id|sequence`，2 秒。
//!
//! 表大小上限 4096，超出时先清理 5 秒前的旧条目，仍超出则按时间淘汰最旧项。

use std::collections::HashMap;
use std::net::IpAddr;

use crate::packet::{ParsedProbe, ProbeProtocol};

const TCP_DEDUP_TTL_MS: i64 = 2_000;
const UDP_DEDUP_TTL_MS: i64 = 300;
const ICMP_DEDUP_TTL_MS: i64 = 2_000;
const STALE_EVICT_MS: i64 = 5_000;
const MAX_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DedupKey {
    Tcp {
        source: IpAddr,
        source_port: u16,
        destination: IpAddr,
        local_port: u16,
        sequence: u32,
    },
    Udp {
        source: IpAddr,
        source_port: u16,
        destination: IpAddr,
        local_port: u16,
    },
    Icmp {
        protocol: u8,
        source: IpAddr,
        destination: IpAddr,
        id: u16,
        sequence: u16,
    },
}

impl DedupKey {
    fn from_parsed(parsed: &ParsedProbe) -> Option<(Self, i64)> {
        let probe = &parsed.probe;
        match probe.protocol {
            ProbeProtocol::Tcp => Some((
                Self::Tcp {
                    source: probe.source_ip,
                    source_port: probe.source_port,
                    destination: probe.local_ip,
                    local_port: probe.local_port,
                    sequence: parsed.tcp_seq.unwrap_or(0),
                },
                TCP_DEDUP_TTL_MS,
            )),
            ProbeProtocol::Udp => Some((
                Self::Udp {
                    source: probe.source_ip,
                    source_port: probe.source_port,
                    destination: probe.local_ip,
                    local_port: probe.local_port,
                },
                UDP_DEDUP_TTL_MS,
            )),
            ProbeProtocol::Icmp => {
                let protocol = if probe.source_ip.is_ipv6() || probe.local_ip.is_ipv6() {
                    58
                } else {
                    1
                };
                Some((
                    Self::Icmp {
                        protocol,
                        source: probe.source_ip,
                        destination: probe.local_ip,
                        id: parsed.icmp_id.unwrap_or(0),
                        sequence: parsed.icmp_seq.unwrap_or(0),
                    },
                    ICMP_DEDUP_TTL_MS,
                ))
            }
        }
    }

    fn is_stale(&self, seen_at: i64, now_ms: i64) -> bool {
        now_ms.saturating_sub(seen_at) > STALE_EVICT_MS
    }
}

/// 有界探测去重表。
#[derive(Debug, Clone, Default)]
pub struct ProbeDeduplicator {
    seen: HashMap<DedupKey, i64>,
}

impl ProbeDeduplicator {
    pub const MAX_ENTRIES: usize = MAX_ENTRIES;

    pub fn new() -> Self {
        Self::default()
    }

    /// 判断该探测是否应被接受：TTL 内重复返回 `false`；首次或过期返回 `true` 并记录。
    pub fn accept(&mut self, parsed: &ParsedProbe, now_ms: i64) -> bool {
        let Some((key, ttl_ms)) = DedupKey::from_parsed(parsed) else {
            return true;
        };
        if let Some(&seen_at) = self.seen.get(&key) {
            if now_ms.saturating_sub(seen_at) < ttl_ms {
                return false;
            }
        }
        self.seen.insert(key, now_ms);
        self.evict_if_needed(now_ms);
        true
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    pub fn clear(&mut self) {
        self.seen.clear();
    }

    fn evict_if_needed(&mut self, now_ms: i64) {
        if self.seen.len() <= MAX_ENTRIES {
            return;
        }
        self.seen
            .retain(|key, &mut seen_at| !key.is_stale(seen_at, now_ms));
        if self.seen.len() <= MAX_ENTRIES {
            return;
        }
        // 仍然超限（短时间内大量新包）：按最旧时间逐个淘汰到上限以内（通常仅淘汰 1 条）。
        while self.seen.len() > MAX_ENTRIES {
            let Some(oldest_key) = self
                .seen
                .iter()
                .min_by_key(|(_, &ts)| ts)
                .map(|(key, _)| *key)
            else {
                break;
            };
            self.seen.remove(&oldest_key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::InboundProbe;
    use std::net::Ipv4Addr;

    fn src() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
    }

    fn dst() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))
    }

    fn tcp(seq: u32) -> ParsedProbe {
        ParsedProbe {
            probe: InboundProbe {
                protocol: ProbeProtocol::Tcp,
                source_ip: src(),
                source_port: 40000,
                local_ip: dst(),
                local_port: 80,
            },
            tcp_seq: Some(seq),
            icmp_id: None,
            icmp_seq: None,
        }
    }

    fn udp(src_port: u16, local_port: u16) -> ParsedProbe {
        ParsedProbe {
            probe: InboundProbe {
                protocol: ProbeProtocol::Udp,
                source_ip: src(),
                source_port: src_port,
                local_ip: dst(),
                local_port,
            },
            tcp_seq: None,
            icmp_id: None,
            icmp_seq: None,
        }
    }

    fn icmp(local_ip: IpAddr, id: u16, seq: u16) -> ParsedProbe {
        ParsedProbe {
            probe: InboundProbe {
                protocol: ProbeProtocol::Icmp,
                source_ip: src(),
                source_port: 0,
                local_ip,
                local_port: 0,
            },
            tcp_seq: None,
            icmp_id: Some(id),
            icmp_seq: Some(seq),
        }
    }

    #[test]
    fn tcp_dedup_uses_sequence_and_two_second_ttl() {
        let mut dedup = ProbeDeduplicator::new();
        assert!(dedup.accept(&tcp(100), 1_000));
        // 同键在 2 秒内重复被拒绝。
        assert!(!dedup.accept(&tcp(100), 1_500));
        assert!(!dedup.accept(&tcp(100), 2_999));
        // 恰好 2 秒后接受并刷新时间。
        assert!(dedup.accept(&tcp(100), 3_000));
        assert!(!dedup.accept(&tcp(100), 3_001));
        // 序号不同是不同探测。
        assert!(dedup.accept(&tcp(101), 3_001));
    }

    #[test]
    fn udp_dedup_uses_source_and_ports_with_300ms_ttl() {
        let mut dedup = ProbeDeduplicator::new();
        assert!(dedup.accept(&udp(5000, 53), 0));
        assert!(!dedup.accept(&udp(5000, 53), 299));
        assert!(dedup.accept(&udp(5000, 53), 300));
        // 源端口或目标端口不同都不算重复。
        assert!(dedup.accept(&udp(5001, 53), 300));
        assert!(dedup.accept(&udp(5000, 54), 300));
    }

    #[test]
    fn icmp_dedup_uses_id_sequence_and_ip_version() {
        let mut dedup = ProbeDeduplicator::new();
        assert!(dedup.accept(&icmp(dst(), 7, 1), 0));
        assert!(!dedup.accept(&icmp(dst(), 7, 1), 1_999));
        assert!(dedup.accept(&icmp(dst(), 7, 1), 2_000));
        // 不同 seq / id 不重复。
        assert!(dedup.accept(&icmp(dst(), 7, 2), 2_000));
        assert!(dedup.accept(&icmp(dst(), 8, 1), 2_000));

        // ICMPv6 与 ICMPv4 即使 id/seq 相同也按协议区分。
        let v6: IpAddr = "2001:db8::2".parse().unwrap();
        let src6: IpAddr = "2001:db8::1".parse().unwrap();
        let v6_probe = ParsedProbe {
            probe: InboundProbe {
                protocol: ProbeProtocol::Icmp,
                source_ip: src6,
                source_port: 0,
                local_ip: v6,
                local_port: 0,
            },
            tcp_seq: None,
            icmp_id: Some(7),
            icmp_seq: Some(1),
        };
        assert!(dedup.accept(&v6_probe, 0));
        assert!(!dedup.accept(&v6_probe, 500));
        assert!(dedup.accept(&v6_probe, 2_000));
    }

    #[test]
    fn table_is_bounded_to_max_entries() {
        let mut dedup = ProbeDeduplicator::new();
        // 写入远多于 4096 个不同键（同一时刻，均未过期）。
        for i in 0..6000u32 {
            assert!(dedup.accept(&tcp(i), 0));
            assert!(dedup.len() <= ProbeDeduplicator::MAX_ENTRIES);
        }
        assert_eq!(dedup.len(), ProbeDeduplicator::MAX_ENTRIES);

        // 超过 5 秒后，新探测触发淘汰旧条目（清理到只保留未过期的新键）。
        assert!(dedup.accept(&tcp(999_999), 10_000));
        assert_eq!(dedup.len(), 1);
        assert!(!dedup.accept(&tcp(999_999), 10_500));

        // 未超限时同 5 秒窗口内的旧条目不会被提前清理。
        let mut small = ProbeDeduplicator::new();
        for i in 0..100u32 {
            assert!(small.accept(&tcp(i), 0));
        }
        assert_eq!(small.len(), 100);
        assert!(small.accept(&tcp(200), 10_000));
        assert_eq!(small.len(), 101);
    }
}
