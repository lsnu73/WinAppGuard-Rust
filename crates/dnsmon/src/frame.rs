//! 抓包帧解析与分发：只提取流元数据与 DNS 响应摘要，不保留原始报文/负载。
//!
//! 支持 Ethernet II（含 0x8100/0x88A8/0x9100 VLAN 标签，最多 2 层）与 raw IP（DLT_RAW），
//! IPv4/IPv6 上的 UDP/TCP。分片报文一律不解析；回环地址帧忽略（与 C# 抓包解析一致）。
//! UDP/53 响应交给 DNS 解析器；TCP DNS 不解析正文（与 C# 一致）。
//! DNS 绕过使用解析出的出站流元数据（远端 IP/端口/协议），不读取负载内容。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::bypass::{BypassDetector, FlowObservation, TransportProtocol};
use crate::dns::{parse_dns_response, DnsResponseObservation};
use crate::ttl::TtlTracker;

const ETH_HEADER_LEN: usize = 14;
const VLAN_TAG_LEN: usize = 4;
const MAX_VLAN_TAGS: usize = 2;
const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const UDP_HEADER_LEN: usize = 8;
const TCP_MIN_METADATA_LEN: usize = 4;
const MAX_IPV6_EXT_HEADERS: usize = 8;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;
const ETHERTYPE_VLAN_9100: u16 = 0x9100;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const IPV6_NEXT_HOP_BY_HOP: u8 = 0;
const IPV6_NEXT_ROUTING: u8 = 43;
const IPV6_NEXT_FRAGMENT: u8 = 44;
const IPV6_NEXT_AH: u8 = 51;
const IPV6_NEXT_DEST_OPTIONS: u8 = 60;

const DNS_UDP_PORT: u16 = 53;
const DOT_PORT: u16 = 853;

/// 单帧解析出的传输层元数据（不含负载；DNS 响应只保留域名/TTL/应答地址）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FramePacket {
    pub protocol: TransportProtocol,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    /// 仅当 UDP 源/目的端口为 53 且负载是合法 DNS 响应时存在。
    pub dns_response: Option<DnsResponseObservation>,
}

impl FramePacket {
    /// 判定帧方向：优先使用本机地址集合；地址归属无法判定（例如地址不在本机）
    /// 时退回端口角色推断：目的端口为 53/853 且源端口不是 53/853 视为出站请求。
    pub fn infer_outbound(&self, local_ips: &[IpAddr]) -> bool {
        let src_local = local_ips.contains(&self.src_ip);
        let dst_local = local_ips.contains(&self.dst_ip);
        if src_local != dst_local {
            return src_local;
        }
        let dst_service = is_dns_service_port(self.dst_port);
        let src_service = is_dns_service_port(self.src_port);
        dst_service && !src_service
    }

    /// 转换为流观察（只保留远端 IP/端口/协议与方向，无进程身份）。
    pub fn to_flow(&self, outbound: bool, timestamp_unix_ms: i64) -> FlowObservation {
        if outbound {
            FlowObservation::outbound(self.dst_ip, self.dst_port, self.protocol, timestamp_unix_ms)
        } else {
            FlowObservation::inbound(self.src_ip, self.src_port, self.protocol, timestamp_unix_ms)
        }
    }
}

fn is_dns_service_port(port: u16) -> bool {
    port == DNS_UDP_PORT || port == DOT_PORT
}

/// 单帧处理结果摘要（不包含原始帧/负载）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameOutcome {
    pub transport: TransportProtocol,
    /// 该帧是否命中 DNS 绕过计数。
    pub bypass: bool,
    /// 解析出的 DNS 响应摘要（如果有）。
    pub dns_response: Option<DnsResponseObservation>,
    /// 是否已把 DNS 响应送入 TTL 聚合器。
    pub ttl_updated: bool,
}

/// 解析 Ethernet/raw 帧；不支持、截断、分片、回环或非法报文返回 `None`。
pub fn parse_frame(frame: &[u8], time_unix_ms: i64) -> Option<FramePacket> {
    if frame.len() >= ETH_HEADER_LEN {
        let ethertype = be_u16(frame, 12)?;
        if is_ethernet_ip_ethertype(ethertype) {
            let mut proto = ethertype;
            let mut offset = ETH_HEADER_LEN;
            let mut tags = 0usize;
            while is_vlan_ethertype(proto) && tags < MAX_VLAN_TAGS {
                if frame.len() < offset + VLAN_TAG_LEN {
                    return None;
                }
                // VLAN 标签：2 字节 TCI + 2 字节内层 ethertype。
                proto = be_u16(frame, offset + 2)?;
                offset += VLAN_TAG_LEN;
                tags += 1;
            }
            if is_vlan_ethertype(proto) {
                return None;
            }
            let l3 = frame.get(offset..)?;
            return match proto {
                ETHERTYPE_IPV4 => parse_ipv4(l3, time_unix_ms),
                ETHERTYPE_IPV6 => parse_ipv6(l3, time_unix_ms),
                _ => None,
            };
        }
    }
    // DLT_RAW：按首字节版本号识别裸 IPv4/IPv6。
    let version = *frame.first()? >> 4;
    match version {
        4 => parse_ipv4(frame, time_unix_ms),
        6 => parse_ipv6(frame, time_unix_ms),
        _ => None,
    }
}

fn is_vlan_ethertype(ethertype: u16) -> bool {
    matches!(
        ethertype,
        ETHERTYPE_VLAN | ETHERTYPE_QINQ | ETHERTYPE_VLAN_9100
    )
}

fn is_ethernet_ip_ethertype(ethertype: u16) -> bool {
    ethertype == ETHERTYPE_IPV4 || ethertype == ETHERTYPE_IPV6 || is_vlan_ethertype(ethertype)
}

fn parse_ipv4(data: &[u8], time_unix_ms: i64) -> Option<FramePacket> {
    if data.len() < IPV4_MIN_HEADER_LEN {
        return None;
    }
    if data[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(data[0] & 0x0F) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || ihl > data.len() {
        return None;
    }
    let total_len = usize::from(be_u16(data, 2)?);
    if total_len < ihl {
        return None;
    }
    // MF（0x2000）或分片偏移非 0（0x1FFF）都视为分片：不解析。
    let frag_field = be_u16(data, 6)?;
    if frag_field & 0x3FFF != 0 {
        return None;
    }
    let protocol = data[9];
    let src = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
    if src.is_loopback() || dst.is_loopback() {
        return None;
    }
    // 超出 IP 总长的以太网填充裁掉；抓包截断时只使用已捕获字节，由下层安全拒绝。
    let end = total_len.min(data.len());
    if end < ihl {
        return None;
    }
    parse_transport(protocol, &data[ihl..end], src, dst, time_unix_ms)
}

fn parse_ipv6(data: &[u8], time_unix_ms: i64) -> Option<FramePacket> {
    if data.len() < IPV6_HEADER_LEN {
        return None;
    }
    if data[0] >> 4 != 6 {
        return None;
    }
    let payload_len = usize::from(be_u16(data, 4)?);
    // 不支持 jumbogram（payload_len == 0）与畸形空负载。
    if payload_len == 0 {
        return None;
    }
    let end = IPV6_HEADER_LEN.checked_add(payload_len)?.min(data.len());
    let src = IpAddr::V6(read_ipv6(&data[8..24])?);
    let dst = IpAddr::V6(read_ipv6(&data[24..40])?);
    if src.is_loopback() || dst.is_loopback() {
        return None;
    }

    let mut next_header = data[6];
    let mut offset = IPV6_HEADER_LEN;
    let mut guard = 0usize;
    while next_header != IPPROTO_TCP && next_header != IPPROTO_UDP {
        guard += 1;
        if guard > MAX_IPV6_EXT_HEADERS {
            return None;
        }
        match next_header {
            IPV6_NEXT_HOP_BY_HOP | IPV6_NEXT_ROUTING | IPV6_NEXT_DEST_OPTIONS => {
                if offset + 2 > end {
                    return None;
                }
                let header_len = (usize::from(data[offset + 1]) + 1) * 8;
                let next = offset.checked_add(header_len)?;
                if next > end {
                    return None;
                }
                next_header = data[offset];
                offset = next;
            }
            IPV6_NEXT_FRAGMENT => {
                if offset + 8 > end {
                    return None;
                }
                let frag_field = be_u16(data, offset + 2)?;
                // 任何 IPv6 分片（偏移非 0 或 M=1）都不解析。
                if frag_field & 0xFFF8 != 0 || frag_field & 0x0001 != 0 {
                    return None;
                }
                next_header = data[offset];
                offset += 8;
            }
            IPV6_NEXT_AH => {
                if offset + 2 > end {
                    return None;
                }
                let header_len = (usize::from(data[offset + 1]) + 2) * 4;
                let next = offset.checked_add(header_len)?;
                if next > end {
                    return None;
                }
                next_header = data[offset];
                offset = next;
            }
            _ => return None,
        }
    }
    if offset > end {
        return None;
    }
    parse_transport(next_header, &data[offset..end], src, dst, time_unix_ms)
}

fn parse_transport(
    protocol: u8,
    l4: &[u8],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    time_unix_ms: i64,
) -> Option<FramePacket> {
    match protocol {
        IPPROTO_UDP => {
            if l4.len() < UDP_HEADER_LEN {
                return None;
            }
            let src_port = be_u16(l4, 0)?;
            let dst_port = be_u16(l4, 2)?;
            let udp_len = usize::from(be_u16(l4, 4)?);
            if udp_len != 0 && udp_len < UDP_HEADER_LEN {
                return None;
            }
            let end = if udp_len >= UDP_HEADER_LEN {
                udp_len.min(l4.len())
            } else {
                l4.len()
            };
            let payload = &l4[UDP_HEADER_LEN..end];
            let dns_response = if src_port == DNS_UDP_PORT || dst_port == DNS_UDP_PORT {
                parse_dns_response(payload, time_unix_ms)
            } else {
                None
            };
            Some(FramePacket {
                protocol: TransportProtocol::Udp,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                dns_response,
            })
        }
        IPPROTO_TCP => {
            // 只取端口元数据用于绕过判断；不解析 TCP DNS 正文（与 C# 一致）。
            if l4.len() < TCP_MIN_METADATA_LEN {
                return None;
            }
            let src_port = be_u16(l4, 0)?;
            let dst_port = be_u16(l4, 2)?;
            Some(FramePacket {
                protocol: TransportProtocol::Tcp,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                dns_response: None,
            })
        }
        _ => None,
    }
}

/// 解析单帧并送入 DNS 绕过检测与 TTL 聚合器。
///
/// - `local_ips` 用于判定方向（空切片时退回端口角色推断）；
/// - 不保留 `frame` 或任何负载字节；只更新计数/摘要与域名 TTL 聚合。
pub fn observe_frame(
    frame: &[u8],
    now_ms: i64,
    local_ips: &[IpAddr],
    bypass: &BypassDetector,
    tracker: &mut TtlTracker,
) -> Option<FrameOutcome> {
    let packet = parse_frame(frame, now_ms)?;

    let mut ttl_updated = false;
    if let Some(observation) = packet.dns_response.as_ref() {
        tracker.observe(observation);
        ttl_updated = true;
    }

    let outbound = packet.infer_outbound(local_ips);
    let flow = packet.to_flow(outbound, now_ms);
    // observe() 内部只对 outbound 且远端端口 53/853 的流计数，入站/其他端口直接忽略。
    let bypassed = bypass.observe(&flow);

    Some(FrameOutcome {
        transport: packet.protocol,
        bypass: bypassed,
        dns_response: packet.dns_response,
        ttl_updated,
    })
}

fn read_ipv6(bytes: &[u8]) -> Option<Ipv6Addr> {
    let mut octets = [0u8; 16];
    let slice = bytes.get(..16)?;
    octets.copy_from_slice(slice);
    Some(Ipv6Addr::from(octets))
}

fn be_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        dns_payload, ethernet_ipv4_tcp, ethernet_ipv4_udp, ethernet_ipv4_udp_with_frag,
        ethernet_ipv6_tcp, ethernet_ipv6_udp, ethernet_ipv6_udp_fragment, ethernet_vlan_ipv4_udp,
        raw_ipv4_udp, Answer,
    };
    use std::net::Ipv4Addr;

    const T: i64 = 1_700_000_000_000;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> [u8; 4] {
        [a, b, c, d]
    }

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn parses_ipv4_udp_dns_response_and_ignores_inbound_bypass() {
        let payload = dns_payload("cdn.example", 1, &[Answer::a(30, [203, 0, 113, 5])]);
        let frame = ethernet_ipv4_udp(v4(10, 0, 0, 53), v4(192, 0, 2, 10), 53, 53000, &payload);
        let packet = parse_frame(&frame, T).expect("frame should parse");
        assert_eq!(packet.protocol, TransportProtocol::Udp);
        assert_eq!(packet.src_ip, ip(10, 0, 0, 53));
        assert_eq!(packet.dst_ip, ip(192, 0, 2, 10));
        assert_eq!(packet.src_port, 53);
        assert_eq!(packet.dst_port, 53000);
        let dns = packet.dns_response.as_ref().expect("dns response");
        assert_eq!(dns.query_name, "cdn.example");
        assert_eq!(dns.ttl, 30);
        assert_eq!(dns.addresses, vec!["203.0.113.5"]);

        let bypass = BypassDetector::new();
        bypass.clear_system_servers();
        let mut tracker = TtlTracker::new();
        let outcome = observe_frame(&frame, T, &[], &bypass, &mut tracker).unwrap();
        assert!(!outcome.bypass);
        assert!(outcome.ttl_updated);
        assert_eq!(bypass.snapshot().count, 0);
        assert_eq!(tracker.snapshot().domains, 1);
        assert_eq!(tracker.snapshot().short_ttl_domains, 1);
    }

    #[test]
    fn outbound_udp_dns_query_counts_bypass_without_parsing_payload() {
        let bypass = BypassDetector::new();
        bypass.set_system_servers(["10.0.0.53"]);
        let mut tracker = TtlTracker::new();

        // 非系统 DNS：即使负载为空/非 DNS 也按流元数据计数（不解析内容）
        let frame = ethernet_ipv4_udp(v4(192, 0, 2, 10), v4(203, 0, 113, 99), 53000, 53, &[]);
        let outcome = observe_frame(&frame, T, &[], &bypass, &mut tracker).unwrap();
        assert!(outcome.bypass);
        assert!(!outcome.ttl_updated);
        assert!(outcome.dns_response.is_none());
        let snap = bypass.snapshot();
        assert_eq!(snap.count, 1);
        assert_eq!(snap.last_remote.as_deref(), Some("203.0.113.99:53/UDP"));
        assert_eq!(snap.last_unix_ms, Some(T));
        assert!(tracker.is_empty());

        // 系统 DNS：不计数
        let frame = ethernet_ipv4_udp(v4(192, 0, 2, 10), v4(10, 0, 0, 53), 53000, 53, &[]);
        let outcome = observe_frame(&frame, T + 1, &[], &bypass, &mut tracker).unwrap();
        assert!(!outcome.bypass);
        assert_eq!(bypass.snapshot().count, 1);
    }

    #[test]
    fn outbound_tcp_853_counts_bypass_but_tcp_dns_is_not_parsed() {
        let bypass = BypassDetector::new();
        bypass.clear_system_servers();
        let mut tracker = TtlTracker::new();

        let dot = ethernet_ipv4_tcp(v4(192, 0, 2, 10), v4(203, 0, 113, 99), 53001, 853);
        let outcome = observe_frame(&dot, T, &[], &bypass, &mut tracker).unwrap();
        assert_eq!(outcome.transport, TransportProtocol::Tcp);
        assert!(outcome.bypass);
        assert!(outcome.dns_response.is_none());
        assert_eq!(bypass.snapshot().count, 1);
        assert_eq!(
            bypass.snapshot().last_remote.as_deref(),
            Some("203.0.113.99:853/TCP")
        );

        // TCP/53 即使负载是合法 DNS 响应也不解析（按 C# 语义只处理 UDP/53）
        let payload = dns_payload("tcp.example", 1, &[Answer::a(30, [192, 0, 2, 1])]);
        let frame = crate::test_support::ethernet_ipv4_tcp_payload(
            v4(10, 0, 0, 53),
            v4(192, 0, 2, 10),
            53,
            53002,
            &payload,
        );
        let packet = parse_frame(&frame, T).unwrap();
        assert_eq!(packet.protocol, TransportProtocol::Tcp);
        assert!(packet.dns_response.is_none());
        assert!(tracker.is_empty());
    }

    #[test]
    fn parses_vlan_tagged_dns_response() {
        let payload = dns_payload("vlan.example", 1, &[Answer::a(300, [192, 0, 2, 7])]);
        let frame =
            ethernet_vlan_ipv4_udp(v4(10, 0, 0, 53), v4(192, 0, 2, 10), 53, 53000, &payload);
        let packet = parse_frame(&frame, T).expect("vlan frame should parse");
        assert_eq!(
            packet.dns_response.as_ref().unwrap().query_name,
            "vlan.example"
        );
        assert_eq!(packet.dns_response.as_ref().unwrap().ttl, 300);
    }

    #[test]
    fn parses_ipv6_udp_dns_response_and_bypass() {
        let src: Ipv6Addr = "2001:db8::53".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::10".parse().unwrap();

        let payload = dns_payload(
            "v6.example",
            28,
            &[Answer::aaaa(45, "2001:db8::99".parse().unwrap())],
        );
        let frame = ethernet_ipv6_udp(src, dst, 53, 53000, &payload);
        let packet = parse_frame(&frame, T).expect("ipv6 frame should parse");
        assert_eq!(packet.protocol, TransportProtocol::Udp);
        assert_eq!(
            packet.dns_response.as_ref().unwrap().query_name,
            "v6.example"
        );
        assert_eq!(packet.dns_response.as_ref().unwrap().ttl, 45);

        // IPv6 出站到非系统 DNS 端口 53/853
        let bypass = BypassDetector::new();
        bypass.set_system_servers(["2001:0db8::53"]);
        let mut tracker = TtlTracker::new();
        let out = ethernet_ipv6_tcp(src, "2001:db8::54".parse().unwrap(), 53000, 853);
        let outcome = observe_frame(&out, T, &[], &bypass, &mut tracker).unwrap();
        assert!(outcome.bypass);
        assert_eq!(
            bypass.snapshot().last_remote.as_deref(),
            Some("2001:db8::54:853/TCP")
        );

        // 系统 DNS（规范化后）不计数
        let sys = ethernet_ipv6_udp(dst, src, 53000, 53, &[]);
        let outcome = observe_frame(&sys, T + 1, &[], &bypass, &mut tracker).unwrap();
        assert!(!outcome.bypass);
        assert_eq!(bypass.snapshot().count, 1);
    }

    #[test]
    fn rejects_fragmented_packets() {
        let payload = dns_payload("frag.example", 1, &[Answer::a(30, [192, 0, 2, 1])]);
        // IPv4：MF 置位或分片偏移非 0
        let mf = ethernet_ipv4_udp_with_frag(
            v4(10, 0, 0, 53),
            v4(192, 0, 2, 10),
            53,
            53000,
            &payload,
            0x2000,
        );
        assert!(parse_frame(&mf, T).is_none());
        let offset = ethernet_ipv4_udp_with_frag(
            v4(10, 0, 0, 53),
            v4(192, 0, 2, 10),
            53,
            53000,
            &payload,
            0x0010,
        );
        assert!(parse_frame(&offset, T).is_none());

        // IPv6：分片头 M=1 或偏移非 0
        let src: Ipv6Addr = "2001:db8::53".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let frag_mf = ethernet_ipv6_udp_fragment(src, dst, 53, 53000, &payload, 0x0001);
        assert!(parse_frame(&frag_mf, T).is_none());
        let frag_off = ethernet_ipv6_udp_fragment(src, dst, 53, 53000, &payload, 0x0010);
        assert!(parse_frame(&frag_off, T).is_none());
        // 原子分片（offset=0, M=0）可解析
        let atomic = ethernet_ipv6_udp_fragment(src, dst, 53, 53000, &payload, 0x0000);
        let packet = parse_frame(&atomic, T).expect("atomic fragment should parse");
        assert_eq!(
            packet.dns_response.as_ref().unwrap().query_name,
            "frag.example"
        );
    }

    #[test]
    fn ignores_loopback_and_malformed_frames() {
        let payload = dns_payload("loop.example", 1, &[Answer::a(30, [192, 0, 2, 1])]);
        // 回环帧（与 C# 抓包解析一致：源或目的为回环地址时忽略）
        let lo4 = ethernet_ipv4_udp(v4(127, 0, 0, 1), v4(127, 0, 0, 1), 53, 53000, &payload);
        assert!(parse_frame(&lo4, T).is_none());
        let lo6 = ethernet_ipv6_udp(
            "::1".parse().unwrap(),
            "::1".parse().unwrap(),
            53,
            53000,
            &payload,
        );
        assert!(parse_frame(&lo6, T).is_none());

        assert!(parse_frame(&[], T).is_none());
        assert!(parse_frame(&[0xFF; 64], T).is_none());
        assert!(parse_frame(&[0x00; 64], T).is_none());
        let valid = ethernet_ipv4_udp(v4(10, 0, 0, 53), v4(192, 0, 2, 10), 53, 53000, &payload);
        // 不足以容纳 Ethernet + IPv4 + UDP 首部的前缀一律拒绝；
        // 截断抓包（首部完整、DNS 负载不全）允许解析出流元数据，但不能解析出不完整响应。
        for cut in 0..42 {
            assert!(parse_frame(&valid[..cut], T).is_none(), "cut={cut}");
        }
        for cut in 42..valid.len() {
            if let Some(packet) = parse_frame(&valid[..cut], T) {
                assert!(packet.dns_response.is_none(), "cut={cut}");
            }
        }
        assert!(parse_frame(&valid, T).is_some_and(|packet| packet.dns_response.is_some()));
        // IPv4 首部长度非法
        let mut bad_ihl = valid.clone();
        bad_ihl[14] = 0x44;
        assert!(parse_frame(&bad_ihl, T).is_none());
        // IPv4 总长小于首部
        let mut bad_total = valid.clone();
        bad_total[16..18].copy_from_slice(&10u16.to_be_bytes());
        assert!(parse_frame(&bad_total, T).is_none());
    }

    #[test]
    fn parses_raw_ip_frames() {
        let payload = dns_payload("raw.example", 1, &[Answer::a(120, [192, 0, 2, 8])]);
        let frame = raw_ipv4_udp(v4(10, 0, 0, 53), v4(192, 0, 2, 10), 53, 53000, &payload);
        let packet = parse_frame(&frame, T).expect("raw ipv4 should parse");
        assert_eq!(
            packet.dns_response.as_ref().unwrap().query_name,
            "raw.example"
        );
        assert_eq!(packet.dns_response.as_ref().unwrap().ttl, 120);
    }

    #[test]
    fn direction_uses_local_ips_when_available_then_port_heuristic() {
        let frame = ethernet_ipv4_udp(v4(192, 0, 2, 10), v4(203, 0, 113, 99), 53000, 53, &[]);
        let packet = parse_frame(&frame, T).unwrap();
        let local = vec![ip(192, 0, 2, 10)];
        assert!(packet.infer_outbound(&local));
        assert!(!packet.infer_outbound(&[ip(203, 0, 113, 99)]));
        // 无本机地址：按目的端口为服务端口推断出站
        assert!(packet.infer_outbound(&[]));

        let response = ethernet_ipv4_udp(v4(10, 0, 0, 53), v4(192, 0, 2, 10), 53, 53000, &[]);
        let packet = parse_frame(&response, T).unwrap();
        assert!(!packet.infer_outbound(&[]));
        assert!(!packet.infer_outbound(&[ip(192, 0, 2, 10)]));

        // 非 DNS 端口：无本机地址时默认为入站（不产生绕过）
        let other = ethernet_ipv4_udp(v4(192, 0, 2, 10), v4(203, 0, 113, 99), 53000, 443, &[]);
        let packet = parse_frame(&other, T).unwrap();
        assert!(!packet.infer_outbound(&[]));
    }

    #[test]
    fn observe_frame_updates_tracker_across_multiple_responses() {
        let bypass = BypassDetector::new();
        bypass.clear_system_servers();
        let mut tracker = TtlTracker::new();
        let first = ethernet_ipv4_udp(
            v4(10, 0, 0, 53),
            v4(192, 0, 2, 10),
            53,
            53000,
            &dns_payload("fast.example", 1, &[Answer::a(30, [192, 0, 2, 1])]),
        );
        let second = ethernet_ipv4_udp(
            v4(10, 0, 0, 53),
            v4(192, 0, 2, 10),
            53,
            53000,
            &dns_payload("fast.example", 1, &[Answer::a(30, [192, 0, 2, 2])]),
        );
        observe_frame(&first, T, &[], &bypass, &mut tracker).unwrap();
        assert_eq!(tracker.snapshot().suspicious_domains, 0);
        observe_frame(&second, T + 1_000, &[], &bypass, &mut tracker).unwrap();
        let snap = tracker.snapshot();
        assert_eq!(snap.domains, 1);
        assert_eq!(snap.short_ttl_domains, 1);
        assert_eq!(snap.suspicious_domains, 1);
    }
}
