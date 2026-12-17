//! 入站探测报文头解析：Ethernet II（含单/双层 VLAN）、Raw IP、Loopback → IPv4/IPv6 → TCP SYN / UDP / ICMP Echo。
//!
//! 不读取载荷、不做 DPI。

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// DLT_NULL（BSD loopback，4 字节地址族头）。
pub const LINKTYPE_NULL: i32 = 0;
/// DLT_EN10MB（Ethernet II）。
pub const LINKTYPE_ETHERNET: i32 = 1;
/// DLT_RAW（裸 IP）。
pub const LINKTYPE_RAW: i32 = 12;
/// LINKTYPE_RAW（pcap 文件格式常用别名）。
pub const LINKTYPE_RAW_ALT: i32 = 101;
/// DLT_LOOP（大端地址族头）。
pub const LINKTYPE_LOOP: i32 = 108;

const ETH_HEADER_LEN: usize = 14;
const VLAN_TPID_8021Q: u16 = 0x8100;
const VLAN_TPID_8021AD: u16 = 0x88A8;
const VLAN_TPID_9100: u16 = 0x9100;
const MAX_VLAN_TAGS: usize = 2;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;

const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;

const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const IPV6_NEXT_FRAGMENT: u8 = 44;
const IPV6_NEXT_ICMPV6: u8 = 58;

const TCP_MIN_HEADER_LEN: usize = 20;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;

const UDP_HEADER_LEN: usize = 8;
const ICMP_HEADER_LEN: usize = 8;
const ICMPV4_ECHO_REQUEST: u8 = 8;
const ICMPV6_ECHO_REQUEST: u8 = 128;

/// 入站探测协议（对应 C# `ProbeProtocol`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum ProbeProtocol {
    Tcp,
    Udp,
    /// ICMP（IPv4 协议 1）与 ICMPv6（IPv6 下一首部 58）统一归为 icmp。
    Icmp,
}

impl ProbeProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        }
    }

    /// 由 IP 协议号 / IPv6 下一首部得到探测协议。
    pub fn from_ip_protocol(protocol: u8) -> Option<Self> {
        match protocol {
            IP_PROTO_TCP => Some(Self::Tcp),
            IP_PROTO_UDP => Some(Self::Udp),
            IP_PROTO_ICMP | IPV6_NEXT_ICMPV6 => Some(Self::Icmp),
            _ => None,
        }
    }
}

impl fmt::Display for ProbeProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 一次入站探测（只含头部元数据）。来源为远端扫描方，`local_*` 为目的端（本机）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundProbe {
    pub protocol: ProbeProtocol,
    pub source_ip: IpAddr,
    pub source_port: u16,
    pub local_ip: IpAddr,
    pub local_port: u16,
}

/// 解析出的入站探测及其去重所需的头字段（TCP 序号 / ICMP id、seq）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedProbe {
    pub probe: InboundProbe,
    pub tcp_seq: Option<u32>,
    pub icmp_id: Option<u16>,
    pub icmp_seq: Option<u16>,
}

/// 兼容旧接口：解析以太网帧中的纯 SYN（SYN=1 且 ACK=0）报文头。
/// 截断、非 TCP、IP 分片或任何非法长度均返回 `None`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SynPacket {
    pub source_ip: IpAddr,
    pub local_ip: IpAddr,
    pub source_port: u16,
    pub local_port: u16,
}

/// 解析以太网帧中的纯 SYN（SYN=1 且 ACK=0）报文头。
/// 截断、非 TCP、IP 分片或任何非法长度均返回 `None`。
pub fn parse_syn_packet(data: &[u8]) -> Option<SynPacket> {
    let parsed = parse_probe_packet(data, LINKTYPE_ETHERNET)?;
    if parsed.probe.protocol != ProbeProtocol::Tcp {
        return None;
    }
    Some(SynPacket {
        source_ip: parsed.probe.source_ip,
        local_ip: parsed.probe.local_ip,
        source_port: parsed.probe.source_port,
        local_port: parsed.probe.local_port,
    })
}

/// 按链路层类型解析入站探测报文头：
/// - `link_type`：`LINKTYPE_NULL` / `LINKTYPE_ETHERNET` / `LINKTYPE_RAW` / `LINKTYPE_LOOP`；
/// - TCP 只接受 SYN=1 且 ACK=0；
/// - UDP 取源/目的端口；
/// - ICMP 只接受 Echo Request（IPv4 type 8 / ICMPv6 type 128）；
/// - 截断、分片、未知协议或非法长度返回 `None`。
pub fn parse_probe_packet(data: &[u8], link_type: i32) -> Option<ParsedProbe> {
    let (ethertype, l3_offset) = parse_link_layer(data, link_type)?;
    let l3 = match ethertype {
        ETHERTYPE_IPV4 => parse_ipv4(data, l3_offset)?,
        ETHERTYPE_IPV6 => parse_ipv6(data, l3_offset)?,
        _ => return None,
    };
    parse_l4(data, l3)
}

struct L3Info {
    ipv6: bool,
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    l4_offset: usize,
    l4_end: usize,
}

fn parse_link_layer(data: &[u8], link_type: i32) -> Option<(u16, usize)> {
    match link_type {
        LINKTYPE_ETHERNET => parse_ethernet(data),
        LINKTYPE_RAW | LINKTYPE_RAW_ALT => {
            let first = *data.first()?;
            match first >> 4 {
                4 => Some((ETHERTYPE_IPV4, 0)),
                6 => Some((ETHERTYPE_IPV6, 0)),
                _ => None,
            }
        }
        LINKTYPE_NULL | LINKTYPE_LOOP => parse_loopback(data),
        _ => None,
    }
}

fn parse_loopback(data: &[u8]) -> Option<(u16, usize)> {
    if data.len() < 4 {
        return None;
    }
    let raw = [data[0], data[1], data[2], data[3]];
    let candidates = [u32::from_be_bytes(raw), u32::from_le_bytes(raw)];
    for family in candidates {
        if family == 2 {
            return Some((ETHERTYPE_IPV4, 4));
        }
        if matches!(family, 10 | 23 | 24 | 28 | 30) {
            return Some((ETHERTYPE_IPV6, 4));
        }
    }
    None
}

/// 返回 (最终 EtherType, L3 起始偏移)；支持 0~2 层 802.1Q/802.1ad VLAN 标签。
fn parse_ethernet(data: &[u8]) -> Option<(u16, usize)> {
    if data.len() < ETH_HEADER_LEN {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    let mut offset = ETH_HEADER_LEN;
    let mut vlan_tags = 0usize;
    while ethertype == VLAN_TPID_8021Q
        || ethertype == VLAN_TPID_8021AD
        || ethertype == VLAN_TPID_9100
    {
        if vlan_tags >= MAX_VLAN_TAGS {
            return None;
        }
        // 每个 VLAN 标签占 4 字节：TPID(2) + TCI(2)，随后是内层 EtherType。
        if data.len() < offset + 4 {
            return None;
        }
        ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        offset += 4;
        vlan_tags += 1;
    }
    Some((ethertype, offset))
}

fn parse_ipv4(data: &[u8], l3_offset: usize) -> Option<L3Info> {
    let packet = data.get(l3_offset..)?;
    if packet.len() < IPV4_MIN_HEADER_LEN {
        return None;
    }
    if packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0F) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || packet.len() < ihl {
        return None;
    }
    let total_length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_length < ihl || total_length > packet.len() {
        return None;
    }
    let flags_fragment = u16::from_be_bytes([packet[6], packet[7]]);
    let more_fragments = flags_fragment & 0x2000 != 0;
    let fragment_offset = flags_fragment & 0x1FFF != 0;
    if more_fragments || fragment_offset {
        return None;
    }
    let protocol = packet[9];
    if protocol != IP_PROTO_TCP && protocol != IP_PROTO_UDP && protocol != IP_PROTO_ICMP {
        return None;
    }
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    Some(L3Info {
        ipv6: false,
        source: IpAddr::V4(source),
        destination: IpAddr::V4(destination),
        protocol,
        l4_offset: l3_offset + ihl,
        l4_end: l3_offset + total_length,
    })
}

fn parse_ipv6(data: &[u8], l3_offset: usize) -> Option<L3Info> {
    let packet = data.get(l3_offset..)?;
    if packet.len() < IPV6_HEADER_LEN {
        return None;
    }
    if packet[0] >> 4 != 6 {
        return None;
    }
    let payload_length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_length = IPV6_HEADER_LEN + payload_length;
    if total_length > packet.len() {
        return None;
    }
    let mut source_bytes = [0u8; 16];
    source_bytes.copy_from_slice(&packet[8..24]);
    let mut dest_bytes = [0u8; 16];
    dest_bytes.copy_from_slice(&packet[24..40]);
    let source = IpAddr::V6(Ipv6Addr::from(source_bytes));
    let destination = IpAddr::V6(Ipv6Addr::from(dest_bytes));

    // 跳过常见扩展头（Hop-by-Hop=0、Routing=43、Destination Options=60），
    // 分片头(44)直接拒绝，其余非 TCP/UDP/ICMPv6 协议返回 None。
    let mut next_header = packet[6];
    let mut cursor = IPV6_HEADER_LEN;
    let mut resolved = false;
    for _ in 0..8 {
        match next_header {
            IP_PROTO_TCP | IP_PROTO_UDP | IPV6_NEXT_ICMPV6 => {
                resolved = true;
                break;
            }
            IPV6_NEXT_FRAGMENT => return None,
            0 | 43 | 60 => {
                if cursor + 2 > total_length {
                    return None;
                }
                let ext_len = (usize::from(packet[cursor + 1]) + 1) * 8;
                if ext_len < 8 || cursor + ext_len > total_length {
                    return None;
                }
                next_header = packet[cursor];
                cursor += ext_len;
            }
            _ => return None,
        }
    }
    if !resolved {
        return None;
    }
    Some(L3Info {
        ipv6: true,
        source,
        destination,
        protocol: next_header,
        l4_offset: l3_offset + cursor,
        l4_end: l3_offset + total_length,
    })
}

fn parse_l4(data: &[u8], l3: L3Info) -> Option<ParsedProbe> {
    let l4 = data.get(l3.l4_offset..l3.l4_end)?;
    let protocol = ProbeProtocol::from_ip_protocol(l3.protocol)?;

    let mut tcp_seq = None;
    let mut icmp_id = None;
    let mut icmp_seq = None;
    let mut source_port = 0u16;
    let mut local_port = 0u16;

    match protocol {
        ProbeProtocol::Tcp => {
            if l4.len() < TCP_MIN_HEADER_LEN {
                return None;
            }
            let data_offset = usize::from(l4[12] >> 4) * 4;
            if data_offset < TCP_MIN_HEADER_LEN || data_offset > l4.len() {
                return None;
            }
            let flags = l4[13];
            if flags & TCP_FLAG_SYN == 0 || flags & TCP_FLAG_ACK != 0 {
                return None;
            }
            source_port = u16::from_be_bytes([l4[0], l4[1]]);
            local_port = u16::from_be_bytes([l4[2], l4[3]]);
            tcp_seq = Some(u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]));
        }
        ProbeProtocol::Udp => {
            if l4.len() < UDP_HEADER_LEN {
                return None;
            }
            source_port = u16::from_be_bytes([l4[0], l4[1]]);
            local_port = u16::from_be_bytes([l4[2], l4[3]]);
        }
        ProbeProtocol::Icmp => {
            if l4.len() < ICMP_HEADER_LEN {
                return None;
            }
            let expected_type = if l3.ipv6 {
                ICMPV6_ECHO_REQUEST
            } else {
                ICMPV4_ECHO_REQUEST
            };
            if l4[0] != expected_type {
                return None;
            }
            icmp_id = Some(u16::from_be_bytes([l4[4], l4[5]]));
            icmp_seq = Some(u16::from_be_bytes([l4[6], l4[7]]));
        }
    }

    Some(ParsedProbe {
        probe: InboundProbe {
            protocol,
            source_ip: l3.source,
            source_port,
            local_ip: l3.destination,
            local_port,
        },
        tcp_seq,
        icmp_id,
        icmp_seq,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

    fn tcp_header(source_port: u16, local_port: u16, flags: u8) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&source_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&local_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes());
        tcp[12] = 0x50; // 数据偏移 = 20 字节
        tcp[13] = flags;
        tcp
    }

    fn udp_header(source_port: u16, local_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&source_port.to_be_bytes());
        udp[2..4].copy_from_slice(&local_port.to_be_bytes());
        let len = (8 + payload.len()) as u16;
        udp[4..6].copy_from_slice(&len.to_be_bytes());
        udp.extend_from_slice(payload);
        udp
    }

    fn icmp_header(icmp_type: u8, id: u16, seq: u16) -> Vec<u8> {
        let mut icmp = vec![0u8; 8];
        icmp[0] = icmp_type;
        icmp[1] = 0;
        icmp[4..6].copy_from_slice(&id.to_be_bytes());
        icmp[6..8].copy_from_slice(&seq.to_be_bytes());
        icmp
    }

    fn ipv4_packet(
        source: [u8; 4],
        dest: [u8; 4],
        protocol: u8,
        flags_fragment: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut header = vec![0u8; 20];
        header[0] = 0x45;
        let total = (20 + payload.len()) as u16;
        header[2..4].copy_from_slice(&total.to_be_bytes());
        header[6..8].copy_from_slice(&flags_fragment.to_be_bytes());
        header[9] = protocol;
        header[12..16].copy_from_slice(&source);
        header[16..20].copy_from_slice(&dest);
        header.extend_from_slice(payload);
        header
    }

    fn ipv6_packet(source: [u8; 16], dest: [u8; 16], next_header: u8, payload: &[u8]) -> Vec<u8> {
        let mut header = vec![0u8; 40];
        header[0] = 0x60;
        let payload_len = payload.len() as u16;
        header[4..6].copy_from_slice(&payload_len.to_be_bytes());
        header[6] = next_header;
        header[8..24].copy_from_slice(&source);
        header[24..40].copy_from_slice(&dest);
        header.extend_from_slice(payload);
        header
    }

    fn ethernet_frame(ethertype: u16, l3: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + l3.len());
        frame.extend_from_slice(&DST_MAC);
        frame.extend_from_slice(&SRC_MAC);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(l3);
        frame
    }

    fn vlan_frame(tpids: &[u16], ethertype: u16, l3: &[u8]) -> Vec<u8> {
        assert!(!tpids.is_empty());
        let mut frame = Vec::with_capacity(14 + tpids.len() * 4 + l3.len());
        frame.extend_from_slice(&DST_MAC);
        frame.extend_from_slice(&SRC_MAC);
        for (index, tpid) in tpids.iter().enumerate() {
            frame.extend_from_slice(&tpid.to_be_bytes());
            let tci: u16 = 100 + index as u16;
            frame.extend_from_slice(&tci.to_be_bytes());
        }
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(l3);
        frame
    }

    fn ipv4_syn_frame(flags: u8) -> Vec<u8> {
        let tcp = tcp_header(54_321, 445, flags);
        let ip = ipv4_packet([192, 0, 2, 10], [198, 51, 100, 20], IP_PROTO_TCP, 0, &tcp);
        ethernet_frame(ETHERTYPE_IPV4, &ip)
    }

    fn ipv4_syn() -> SynPacket {
        SynPacket {
            source_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            local_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            source_port: 54_321,
            local_port: 445,
        }
    }

    fn sample_v6() -> ([u8; 16], [u8; 16]) {
        let source = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dest = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        (source, dest)
    }

    #[test]
    fn parses_ipv4_syn() {
        assert_eq!(parse_syn_packet(&ipv4_syn_frame(0x02)), Some(ipv4_syn()));
    }

    #[test]
    fn parses_ipv6_syn() {
        let (source, dest) = sample_v6();
        let tcp = tcp_header(12_345, 80, 0x02);
        let ip = ipv6_packet(source, dest, IP_PROTO_TCP, &tcp);
        let frame = ethernet_frame(ETHERTYPE_IPV6, &ip);
        assert_eq!(
            parse_syn_packet(&frame),
            Some(SynPacket {
                source_ip: IpAddr::V6(Ipv6Addr::from(source)),
                local_ip: IpAddr::V6(Ipv6Addr::from(dest)),
                source_port: 12_345,
                local_port: 80,
            })
        );
    }

    #[test]
    fn rejects_syn_ack_and_non_syn_flags() {
        // SYN+ACK(0x12) 是应答而非探测；ACK/RST/PSH 单独出现也不是 SYN。
        for flags in [0x12u8, 0x10, 0x04, 0x08, 0x18, 0x00] {
            assert!(
                parse_syn_packet(&ipv4_syn_frame(flags)).is_none(),
                "flags 0x{flags:02x} should be rejected"
            );
        }
    }

    #[test]
    fn parses_single_and_double_vlan_frames() {
        let tcp = tcp_header(40_000, 22, 0x02);
        let ip = ipv4_packet([192, 0, 2, 10], [198, 51, 100, 20], IP_PROTO_TCP, 0, &tcp);
        for tpids in [
            vec![VLAN_TPID_8021Q],
            vec![VLAN_TPID_8021AD],
            vec![VLAN_TPID_9100],
            vec![VLAN_TPID_8021AD, VLAN_TPID_8021Q],
        ] {
            let frame = vlan_frame(&tpids, ETHERTYPE_IPV4, &ip);
            assert_eq!(
                parse_syn_packet(&frame),
                Some(SynPacket {
                    source_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    local_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
                    source_port: 40_000,
                    local_port: 22,
                }),
                "tpids {tpids:?} should parse"
            );
        }
        // 三层 VLAN 标签超出支持范围。
        let triple = vlan_frame(
            &[VLAN_TPID_8021AD, VLAN_TPID_8021Q, VLAN_TPID_8021Q],
            ETHERTYPE_IPV4,
            &ip,
        );
        assert!(parse_syn_packet(&triple).is_none());
    }

    #[test]
    fn rejects_non_tcp_and_unknown_ethertype() {
        let udp = tcp_header(53, 53, 0x02);
        let ip = ipv4_packet(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            17, // UDP
            0,
            &udp,
        );
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &ip)).is_none());
        let arp = [0u8; 28];
        assert!(parse_syn_packet(&ethernet_frame(0x0806, &arp)).is_none());
    }

    #[test]
    fn parses_udp_ipv4_and_ipv6() {
        let udp = udp_header(53_000, 5353, b"dns");
        let ip = ipv4_packet([192, 0, 2, 10], [198, 51, 100, 20], IP_PROTO_UDP, 0, &udp);
        let parsed =
            parse_probe_packet(&ethernet_frame(ETHERTYPE_IPV4, &ip), LINKTYPE_ETHERNET).unwrap();
        assert_eq!(parsed.probe.protocol, ProbeProtocol::Udp);
        assert_eq!(parsed.probe.source_port, 53_000);
        assert_eq!(parsed.probe.local_port, 5353);
        assert_eq!(
            parsed.probe.source_ip,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))
        );
        assert_eq!(
            parsed.probe.local_ip,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))
        );
        assert_eq!(parsed.tcp_seq, None);
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &ip)).is_none());

        let (source, dest) = sample_v6();
        let ip6 = ipv6_packet(source, dest, IP_PROTO_UDP, &udp);
        let parsed6 =
            parse_probe_packet(&ethernet_frame(ETHERTYPE_IPV6, &ip6), LINKTYPE_ETHERNET).unwrap();
        assert_eq!(parsed6.probe.protocol, ProbeProtocol::Udp);
        assert_eq!(parsed6.probe.local_port, 5353);
        assert_eq!(parsed6.probe.local_ip, IpAddr::V6(Ipv6Addr::from(dest)));
    }

    #[test]
    fn parses_icmp_and_icmpv6_echo_request_only() {
        let echo = icmp_header(ICMPV4_ECHO_REQUEST, 0x1234, 7);
        let ip = ipv4_packet([192, 0, 2, 10], [198, 51, 100, 20], IP_PROTO_ICMP, 0, &echo);
        let parsed =
            parse_probe_packet(&ethernet_frame(ETHERTYPE_IPV4, &ip), LINKTYPE_ETHERNET).unwrap();
        assert_eq!(parsed.probe.protocol, ProbeProtocol::Icmp);
        assert_eq!(parsed.probe.source_port, 0);
        assert_eq!(parsed.probe.local_port, 0);
        assert_eq!(parsed.icmp_id, Some(0x1234));
        assert_eq!(parsed.icmp_seq, Some(7));

        let (source, dest) = sample_v6();
        let echo6 = icmp_header(ICMPV6_ECHO_REQUEST, 0xabcd, 9);
        let ip6 = ipv6_packet(source, dest, IPV6_NEXT_ICMPV6, &echo6);
        let parsed6 =
            parse_probe_packet(&ethernet_frame(ETHERTYPE_IPV6, &ip6), LINKTYPE_ETHERNET).unwrap();
        assert_eq!(parsed6.probe.protocol, ProbeProtocol::Icmp);
        assert_eq!(parsed6.probe.local_ip, IpAddr::V6(Ipv6Addr::from(dest)));
        assert_eq!(parsed6.icmp_id, Some(0xabcd));
        assert_eq!(parsed6.icmp_seq, Some(9));

        // 非 Echo Request 被拒绝（ICMPv4 type 0 应答、ICMPv6 type 129 应答、type 3 目标不可达）。
        for (ty, proto, v6) in [
            (0u8, IP_PROTO_ICMP, false),
            (3u8, IP_PROTO_ICMP, false),
            (128u8, IP_PROTO_ICMP, false),
            (128u8, IPV6_NEXT_ICMPV6, false),
            (0u8, IPV6_NEXT_ICMPV6, true),
            (129u8, IPV6_NEXT_ICMPV6, true),
        ] {
            let body = icmp_header(ty, 1, 1);
            let frame = if v6 {
                let (s, d) = sample_v6();
                ethernet_frame(ETHERTYPE_IPV6, &ipv6_packet(s, d, proto, &body))
            } else {
                ethernet_frame(
                    ETHERTYPE_IPV4,
                    &ipv4_packet([192, 0, 2, 1], [198, 51, 100, 20], proto, 0, &body),
                )
            };
            assert!(
                parse_probe_packet(&frame, LINKTYPE_ETHERNET).is_none(),
                "type {ty} proto {proto} should be rejected"
            );
        }
        // ICMPv4 type 8 出现在 IPv6 / ICMPv6 type 128 出现在 IPv4 时同样被拒绝。
        let wrong = icmp_header(ICMPV4_ECHO_REQUEST, 1, 1);
        let (s, d) = sample_v6();
        assert!(parse_probe_packet(
            &ethernet_frame(ETHERTYPE_IPV6, &ipv6_packet(s, d, IPV6_NEXT_ICMPV6, &wrong)),
            LINKTYPE_ETHERNET
        )
        .is_none());
        let wrong6 = icmp_header(ICMPV6_ECHO_REQUEST, 1, 1);
        assert!(parse_probe_packet(
            &ethernet_frame(
                ETHERTYPE_IPV4,
                &ipv4_packet(
                    [192, 0, 2, 1],
                    [198, 51, 100, 20],
                    IP_PROTO_ICMP,
                    0,
                    &wrong6
                )
            ),
            LINKTYPE_ETHERNET
        )
        .is_none());
    }

    #[test]
    fn rejects_fragmented_ipv4_and_ipv6() {
        let tcp = tcp_header(1234, 80, 0x02);
        let mf = ipv4_packet(
            [192, 0, 2, 1],
            [198, 51, 100, 20],
            IP_PROTO_TCP,
            0x2000,
            &tcp,
        );
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &mf)).is_none());
        let offset = ipv4_packet(
            [192, 0, 2, 1],
            [198, 51, 100, 20],
            IP_PROTO_TCP,
            0x0001,
            &tcp,
        );
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &offset)).is_none());
        // DF 位不算分片。
        let df = ipv4_packet(
            [192, 0, 2, 1],
            [198, 51, 100, 20],
            IP_PROTO_TCP,
            0x4000,
            &tcp,
        );
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &df)).is_some());

        let source = [0u8; 16];
        let dest = [0u8; 16];
        let frag_payload = [0u8; 8];
        let ip6 = ipv6_packet(source, dest, IPV6_NEXT_FRAGMENT, &frag_payload);
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV6, &ip6)).is_none());

        // UDP / ICMP 分片同样拒绝。
        let udp = udp_header(1, 2, b"");
        let udp_mf = ipv4_packet(
            [192, 0, 2, 1],
            [198, 51, 100, 20],
            IP_PROTO_UDP,
            0x2000,
            &udp,
        );
        assert!(
            parse_probe_packet(&ethernet_frame(ETHERTYPE_IPV4, &udp_mf), LINKTYPE_ETHERNET)
                .is_none()
        );
    }

    #[test]
    fn handles_ipv4_options_and_ipv6_extension_header() {
        // IPv4 IHL = 6（24 字节首部，含 4 字节选项）。
        let tcp = tcp_header(5000, 443, 0x02);
        let mut ip = vec![0u8; 24];
        ip[0] = 0x46;
        let total = (24 + tcp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip[9] = IP_PROTO_TCP;
        ip[12..16].copy_from_slice(&[192, 0, 2, 1]);
        ip[16..20].copy_from_slice(&[198, 51, 100, 20]);
        ip.extend_from_slice(&tcp);
        let parsed = parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &ip)).expect("options");
        assert_eq!(parsed.local_port, 443);

        // IPv6 Hop-by-Hop(0) 扩展头 8 字节后接 TCP。
        let (source, dest) = sample_v6();
        let mut payload = vec![0u8; 8];
        payload[0] = IP_PROTO_TCP; // 下一首部为 TCP
        payload[1] = 0; // 扩展头长度 = (0 + 1) * 8
        payload.extend_from_slice(&tcp);
        let ip6 = ipv6_packet(source, dest, 0, &payload);
        let parsed = parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV6, &ip6)).expect("ext header");
        assert_eq!(parsed.source_port, 5000);
        assert_eq!(parsed.local_port, 443);

        // 多层扩展头（Routing 43）+ UDP。
        let udp = udp_header(4444, 53, b"q");
        let mut payload = vec![0u8; 8];
        payload[0] = IP_PROTO_UDP;
        payload[1] = 0;
        // 第二个扩展头（Destination Options 60）8 字节后接 UDP。
        let mut second = vec![0u8; 8];
        second[0] = IP_PROTO_UDP;
        second[1] = 0;
        let mut payload2 = Vec::new();
        payload2.extend_from_slice(&payload);
        payload2[0] = 60;
        payload2.extend_from_slice(&second);
        payload2.extend_from_slice(&udp);
        let ip6_udp = ipv6_packet(source, dest, 43, &payload2);
        let parsed_udp =
            parse_probe_packet(&ethernet_frame(ETHERTYPE_IPV6, &ip6_udp), LINKTYPE_ETHERNET)
                .expect("multi ext header");
        assert_eq!(parsed_udp.probe.protocol, ProbeProtocol::Udp);
        assert_eq!(parsed_udp.probe.local_port, 53);
    }

    #[test]
    fn parses_raw_and_loopback_link_types() {
        let tcp = tcp_header(12_345, 22, 0x02);
        let ip = ipv4_packet([192, 0, 2, 10], [198, 51, 100, 20], IP_PROTO_TCP, 0, &tcp);
        let parsed = parse_probe_packet(&ip, LINKTYPE_RAW).expect("raw ipv4");
        assert_eq!(parsed.probe.local_port, 22);
        let parsed_alt = parse_probe_packet(&ip, LINKTYPE_RAW_ALT).expect("raw alt");
        assert_eq!(parsed_alt.probe.source_port, 12_345);

        let (source, dest) = sample_v6();
        let udp = udp_header(1111, 2222, b"");
        let ip6 = ipv6_packet(source, dest, IP_PROTO_UDP, &udp);
        let parsed_v6 = parse_probe_packet(&ip6, LINKTYPE_RAW).expect("raw ipv6");
        assert_eq!(parsed_v6.probe.local_port, 2222);

        // DLT_NULL：4 字节地址族头（小端 AF_INET=2）。
        let mut null_v4 = 2u32.to_le_bytes().to_vec();
        null_v4.extend_from_slice(&ip);
        let parsed_null = parse_probe_packet(&null_v4, LINKTYPE_NULL).expect("null v4");
        assert_eq!(parsed_null.probe.local_port, 22);

        // DLT_NULL：大端 AF_INET6=23。
        let mut null_v6 = 23u32.to_be_bytes().to_vec();
        null_v6.extend_from_slice(&ip6);
        let parsed_null6 = parse_probe_packet(&null_v6, LINKTYPE_NULL).expect("null v6");
        assert_eq!(parsed_null6.probe.local_port, 2222);

        // DLT_LOOP：大端 AF_INET=2。
        let mut loop_v4 = 2u32.to_be_bytes().to_vec();
        loop_v4.extend_from_slice(&ip);
        assert!(parse_probe_packet(&loop_v4, LINKTYPE_LOOP).is_some());

        // 未知族 / 未知链路类型 / 空帧。
        assert!(parse_probe_packet(&[9, 0, 0, 0], LINKTYPE_NULL).is_none());
        assert!(parse_probe_packet(&ip, 999).is_none());
        assert!(parse_probe_packet(&[], LINKTYPE_RAW).is_none());
        assert!(parse_probe_packet(&[0u8; 3], LINKTYPE_NULL).is_none());
        assert!(parse_probe_packet(&[0u8; 4], LINKTYPE_RAW).is_none());
    }

    #[test]
    fn ignores_tcp_payload_and_accepts_ethernet_padding() {
        let mut tcp = tcp_header(60_000, 8080, 0x02);
        tcp.extend_from_slice(&[0xAA; 16]);
        let ip = ipv4_packet([192, 0, 2, 1], [198, 51, 100, 20], IP_PROTO_TCP, 0, &tcp);
        let mut frame = ethernet_frame(ETHERTYPE_IPV4, &ip);
        frame.extend_from_slice(&[0u8; 10]); // 以太网填充
        let parsed = parse_syn_packet(&frame).expect("payload+padding");
        assert_eq!(parsed.source_port, 60_000);
        assert_eq!(parsed.local_port, 8080);

        let parsed_probe =
            parse_probe_packet(&frame, LINKTYPE_ETHERNET).expect("probe payload+padding");
        assert!(parsed_probe.tcp_seq.is_some());
    }

    #[test]
    fn rejects_truncated_or_malformed_frames() {
        // 空帧与不足以太网首部。
        assert!(parse_syn_packet(&[]).is_none());
        assert!(parse_syn_packet(&[0u8; 13]).is_none());

        let full = ipv4_syn_frame(0x02);
        // 仅以太网首部。
        assert!(parse_syn_packet(&full[..14]).is_none());
        // IPv4 首部被截断。
        assert!(parse_syn_packet(&full[..14 + 19]).is_none());
        // TCP 首部被截断。
        let tcp = tcp_header(1234, 80, 0x02);
        let ip = ipv4_packet([192, 0, 2, 1], [198, 51, 100, 20], IP_PROTO_TCP, 0, &tcp);
        let frame = ethernet_frame(ETHERTYPE_IPV4, &ip);
        assert!(parse_syn_packet(&frame[..14 + 20 + 19]).is_none());

        // UDP 首部被截断。
        let udp = udp_header(1, 2, b"");
        let ip_udp = ipv4_packet(
            [192, 0, 2, 1],
            [198, 51, 100, 20],
            IP_PROTO_UDP,
            0,
            &udp[..4],
        );
        assert!(
            parse_probe_packet(&ethernet_frame(ETHERTYPE_IPV4, &ip_udp), LINKTYPE_ETHERNET)
                .is_none()
        );

        // ICMP 首部被截断。
        let icmp = icmp_header(8, 1, 1);
        let ip_icmp = ipv4_packet(
            [192, 0, 2, 1],
            [198, 51, 100, 20],
            IP_PROTO_ICMP,
            0,
            &icmp[..4],
        );
        assert!(
            parse_probe_packet(&ethernet_frame(ETHERTYPE_IPV4, &ip_icmp), LINKTYPE_ETHERNET)
                .is_none()
        );

        // IPv4 total_length 声明大于实际帧长。
        let mut bad_total = ip.clone();
        let declared = bad_total.len() as u16 + 10;
        bad_total[2..4].copy_from_slice(&declared.to_be_bytes());
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &bad_total)).is_none());

        // IHL 小于 5 或大于实际长度均为非法。
        let mut bad_ihl = ip.clone();
        bad_ihl[0] = 0x44;
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &bad_ihl)).is_none());
        let mut big_ihl = ip.clone();
        big_ihl[0] = 0x45;
        big_ihl[0] |= 0x0F; // IHL=15 => 60 字节，超过当前 40 字节
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &big_ihl)).is_none());

        // 版本字段错误。
        let mut bad_version = ip.clone();
        bad_version[0] = 0x65;
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &bad_version)).is_none());

        // TCP 数据偏移越界或小于 20 字节。
        let mut bad_offset_tcp = tcp.clone();
        bad_offset_tcp[12] = 0x60; // 24 字节 > 20 字节可用
        let ip_bad_offset = ipv4_packet(
            [192, 0, 2, 1],
            [198, 51, 100, 20],
            IP_PROTO_TCP,
            0,
            &bad_offset_tcp,
        );
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &ip_bad_offset)).is_none());
        let mut small_offset_tcp = tcp.clone();
        small_offset_tcp[12] = 0x40; // 16 字节 < 20 字节最小首部
        let ip_small = ipv4_packet(
            [192, 0, 2, 1],
            [198, 51, 100, 20],
            IP_PROTO_TCP,
            0,
            &small_offset_tcp,
        );
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV4, &ip_small)).is_none());

        // VLAN 标签被截断。
        let mut vlan = vlan_frame(&[VLAN_TPID_8021Q], ETHERTYPE_IPV4, &ip);
        vlan.truncate(15);
        assert!(parse_syn_packet(&vlan).is_none());

        // IPv6 载荷被截断。
        let source = [0u8; 16];
        let dest = [0u8; 16];
        let ip6 = ipv6_packet(source, dest, IP_PROTO_TCP, &tcp);
        let frame6 = ethernet_frame(ETHERTYPE_IPV6, &ip6);
        assert!(parse_syn_packet(&frame6[..14 + 40 + 19]).is_none());

        // IPv6 扩展头声明长度越界。
        let mut bad_ext_payload = vec![0u8; 8];
        bad_ext_payload[0] = IP_PROTO_TCP;
        bad_ext_payload[1] = 200; // 远超载荷
        let bad_ext = ipv6_packet(source, dest, 0, &bad_ext_payload);
        assert!(parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV6, &bad_ext)).is_none());

        // 未知 IPv4 协议号。
        let other = ipv4_packet([192, 0, 2, 1], [198, 51, 100, 20], 47, 0, &tcp);
        assert!(
            parse_probe_packet(&ethernet_frame(ETHERTYPE_IPV4, &other), LINKTYPE_ETHERNET)
                .is_none()
        );
    }
}
