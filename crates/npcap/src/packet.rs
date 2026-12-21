//! 抓包报文头解析：Ethernet II（含 VLAN）/ IPv4 / IPv6 / TCP / UDP。
//!
//! 仅解析寻址与端口所需的头部字段，不读取也不校验负载内容与校验和。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 传输层协议（仅关注 TCP/UDP）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

/// 解析得到的传输层五元组（不含负载）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPacket {
    pub protocol: TransportProtocol,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
}

/// `DLT_EN10MB`：以太网链路层类型。
pub const DLT_EN10MB: u32 = 1;

const ETH_HEADER_LEN: usize = 14;
const VLAN_TAG_LEN: usize = 4;
const MAX_VLAN_TAGS: usize = 2;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;

const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const TCP_MIN_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const IPV6_NEXT_HOP_BY_HOP: u8 = 0;
const IPV6_NEXT_ROUTING: u8 = 43;
const IPV6_NEXT_FRAGMENT: u8 = 44;
const IPV6_NEXT_AH: u8 = 51;
const IPV6_NEXT_DEST_OPTIONS: u8 = 60;

/// 解析单个抓包帧，返回 TCP/UDP 五元组；不支持或截断/非法报文返回 `None`。
///
/// 支持 `datalink == DLT_EN10MB (1)` 的 Ethernet II 帧，处理 0x8100/0x88A8
/// 单层或双层 VLAN 标签，以及 IPv4 与 IPv6（含常见扩展头）上的 TCP/UDP。
pub fn parse_packet(data: &[u8], datalink: u32) -> Option<ParsedPacket> {
    if datalink != DLT_EN10MB {
        return None;
    }
    if data.len() < ETH_HEADER_LEN {
        return None;
    }
    let mut ethertype = be_u16(data, 12)?;
    let mut offset = ETH_HEADER_LEN;
    let mut tags = 0usize;
    while matches!(ethertype, ETHERTYPE_VLAN | ETHERTYPE_QINQ) && tags < MAX_VLAN_TAGS {
        // VLAN 标签：2 字节 TCI + 2 字节内层 ethertype。
        if data.len() < offset + VLAN_TAG_LEN {
            return None;
        }
        ethertype = be_u16(data, offset + 2)?;
        offset += VLAN_TAG_LEN;
        tags += 1;
    }
    let l3 = data.get(offset..)?;
    match ethertype {
        ETHERTYPE_IPV4 => parse_ipv4(l3),
        ETHERTYPE_IPV6 => parse_ipv6(l3),
        _ => None,
    }
}

fn parse_ipv4(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < IPV4_MIN_HEADER_LEN {
        return None;
    }
    let version = data[0] >> 4;
    if version != 4 {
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
    // 非首分片（fragment offset != 0）不包含传输层头部。
    let frag_field = be_u16(data, 6)?;
    if frag_field & 0x1FFF != 0 {
        return None;
    }
    let protocol = data[9];
    let src = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
    // 抓包 snaplen 可能截断负载，只要求头部完整，不要求整包都在缓冲区中。
    let l4_end = total_len.min(data.len());
    parse_transport(protocol, &data[ihl..l4_end], src, dst)
}

fn parse_ipv6(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < IPV6_HEADER_LEN {
        return None;
    }
    let version = data[0] >> 4;
    if version != 6 {
        return None;
    }
    let payload_len = usize::from(be_u16(data, 4)?);
    if payload_len == 0 {
        // 无负载（或不支持 jumbogram）。
        return None;
    }
    let end = IPV6_HEADER_LEN.checked_add(payload_len)?.min(data.len());
    let src = parse_ipv6_addr(&data[8..24])?;
    let dst = parse_ipv6_addr(&data[24..40])?;

    let mut next_header = data[6];
    let mut offset = IPV6_HEADER_LEN;
    loop {
        match next_header {
            IPPROTO_TCP | IPPROTO_UDP => break,
            // Hop-by-Hop / Routing / Destination Options：(Hdr Ext Len + 1) * 8 字节。
            IPV6_NEXT_HOP_BY_HOP | IPV6_NEXT_ROUTING | IPV6_NEXT_DEST_OPTIONS => {
                if offset + 2 > end {
                    return None;
                }
                let header_len = (usize::from(data[offset + 1]) + 1) * 8;
                let next_offset = offset.checked_add(header_len)?;
                if next_offset > end {
                    return None;
                }
                next_header = data[offset];
                offset = next_offset;
            }
            // 分片头：固定 8 字节；非首分片（offset != 0）返回 None。
            IPV6_NEXT_FRAGMENT => {
                if offset + 8 > end {
                    return None;
                }
                let frag_field = be_u16(data, offset + 2)?;
                if frag_field & 0xFFF8 != 0 {
                    return None;
                }
                next_header = data[offset];
                offset += 8;
            }
            // 认证头 AH：(Payload Len + 2) * 4 字节。
            IPV6_NEXT_AH => {
                if offset + 2 > end {
                    return None;
                }
                let header_len = (usize::from(data[offset + 1]) + 2) * 4;
                let next_offset = offset.checked_add(header_len)?;
                if next_offset > end {
                    return None;
                }
                next_header = data[offset];
                offset = next_offset;
            }
            _ => return None,
        }
    }
    parse_transport(
        next_header,
        &data[offset..end],
        IpAddr::V6(src),
        IpAddr::V6(dst),
    )
}

fn parse_transport(
    protocol: u8,
    l4: &[u8],
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> Option<ParsedPacket> {
    match protocol {
        IPPROTO_TCP => {
            if l4.len() < TCP_MIN_HEADER_LEN {
                return None;
            }
            let header_len = usize::from(l4[12] >> 4) * 4;
            if header_len < TCP_MIN_HEADER_LEN || header_len > l4.len() {
                return None;
            }
            Some(ParsedPacket {
                protocol: TransportProtocol::Tcp,
                src_ip,
                dst_ip,
                src_port: be_u16(l4, 0)?,
                dst_port: be_u16(l4, 2)?,
            })
        }
        IPPROTO_UDP => {
            if l4.len() < UDP_HEADER_LEN {
                return None;
            }
            let udp_len = usize::from(be_u16(l4, 4)?);
            // snaplen 截断时声明的 UDP 长度可能大于捕获到的字节数，头部完整即可解析。
            if udp_len < UDP_HEADER_LEN {
                return None;
            }
            Some(ParsedPacket {
                protocol: TransportProtocol::Udp,
                src_ip,
                dst_ip,
                src_port: be_u16(l4, 0)?,
                dst_port: be_u16(l4, 2)?,
            })
        }
        _ => None,
    }
}

fn parse_ipv6_addr(bytes: &[u8]) -> Option<Ipv6Addr> {
    let array: [u8; 16] = bytes.try_into().ok()?;
    Some(Ipv6Addr::from(array))
}

fn be_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *data.get(offset)?,
        *data.get(offset + 1)?,
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![
            0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // dst mac
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // src mac
        ];
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn eth_vlans(tags: &[u16], inner_ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![
            0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        ];
        for tag in tags {
            frame.extend_from_slice(&tag.to_be_bytes());
            frame.extend_from_slice(&0x0064u16.to_be_bytes()); // TCI: VLAN 100
        }
        frame.extend_from_slice(&inner_ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn ipv4(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + payload.len()) as u16;
        let mut header = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0x00, 64, protocol, 0, 0];
        header.extend_from_slice(&src);
        header.extend_from_slice(&dst);
        header[2..4].copy_from_slice(&total_len.to_be_bytes());
        header.extend_from_slice(payload);
        header
    }

    fn ipv4_frag(protocol: u8, frag_field: u16, payload: &[u8]) -> Vec<u8> {
        let mut pkt = ipv4(protocol, [10, 0, 0, 1], [10, 0, 0, 2], payload);
        pkt[6..8].copy_from_slice(&frag_field.to_be_bytes());
        pkt
    }

    fn ipv6(next_header: u8, src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0x60, 0, 0, 0];
        pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt.push(next_header);
        pkt.push(64);
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        pkt.extend_from_slice(payload);
        pkt
    }

    fn tcp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut seg = vec![0u8; 20];
        seg[0..2].copy_from_slice(&src_port.to_be_bytes());
        seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
        seg[12] = 0x50; // data offset = 5 (20 字节)
        seg[13] = 0x02; // SYN
        seg.extend_from_slice(payload);
        seg
    }

    fn udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut seg = Vec::new();
        seg.extend_from_slice(&src_port.to_be_bytes());
        seg.extend_from_slice(&dst_port.to_be_bytes());
        seg.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        seg.extend_from_slice(&[0, 0]);
        seg.extend_from_slice(payload);
        seg
    }

    const SRC_V4: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const DST_V4: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const SRC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    const DST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

    #[test]
    fn parses_ethernet_ipv4_tcp() {
        let frame = eth(
            ETHERTYPE_IPV4,
            &ipv4(6, SRC_V4.octets(), DST_V4.octets(), &tcp(51234, 443, b"hi")),
        );
        let parsed = parse_packet(&frame, DLT_EN10MB).expect("应解析出 TCP 五元组");
        assert_eq!(parsed.protocol, TransportProtocol::Tcp);
        assert_eq!(parsed.src_ip, IpAddr::V4(SRC_V4));
        assert_eq!(parsed.dst_ip, IpAddr::V4(DST_V4));
        assert_eq!(parsed.src_port, 51234);
        assert_eq!(parsed.dst_port, 443);
    }

    #[test]
    fn parses_ethernet_ipv4_udp_with_padding() {
        let udp_seg = udp(5353, 53, b"query");
        let mut payload = ipv4(17, SRC_V4.octets(), DST_V4.octets(), &udp_seg);
        // 以太网最小帧 60 字节填充：不应影响解析。
        payload.extend_from_slice(&[0u8; 8]);
        let frame = eth(ETHERTYPE_IPV4, &payload);
        let parsed = parse_packet(&frame, DLT_EN10MB).expect("应解析出 UDP 五元组");
        assert_eq!(parsed.protocol, TransportProtocol::Udp);
        assert_eq!(parsed.src_ip, IpAddr::V4(SRC_V4));
        assert_eq!(parsed.dst_ip, IpAddr::V4(DST_V4));
        assert_eq!(parsed.src_port, 5353);
        assert_eq!(parsed.dst_port, 53);
    }

    #[test]
    fn parses_single_and_double_vlan_tags() {
        let inner = ipv4(17, SRC_V4.octets(), DST_V4.octets(), &udp(1234, 53, b"x"));

        let single = eth_vlans(&[0x8100], ETHERTYPE_IPV4, &inner);
        let parsed = parse_packet(&single, DLT_EN10MB).expect("单层 VLAN 应可解析");
        assert_eq!(parsed.protocol, TransportProtocol::Udp);
        assert_eq!(parsed.src_port, 1234);
        assert_eq!(parsed.dst_port, 53);
        assert_eq!(parsed.src_ip, IpAddr::V4(SRC_V4));

        let double_qinq = eth_vlans(&[0x88A8, 0x8100], ETHERTYPE_IPV4, &inner);
        let parsed = parse_packet(&double_qinq, DLT_EN10MB).expect("双层 VLAN 应可解析");
        assert_eq!(parsed.protocol, TransportProtocol::Udp);
        assert_eq!(parsed.dst_port, 53);

        let double_8100 = eth_vlans(&[0x8100, 0x8100], ETHERTYPE_IPV4, &inner);
        assert!(parse_packet(&double_8100, DLT_EN10MB).is_some());
    }

    #[test]
    fn parses_ipv6_udp_and_tcp() {
        let frame = eth(
            ETHERTYPE_IPV6,
            &ipv6(IPPROTO_UDP, SRC_V6, DST_V6, &udp(5353, 5355, b"mdns")),
        );
        let parsed = parse_packet(&frame, DLT_EN10MB).expect("IPv6+UDP 应可解析");
        assert_eq!(parsed.protocol, TransportProtocol::Udp);
        assert_eq!(parsed.src_ip, IpAddr::V6(SRC_V6));
        assert_eq!(parsed.dst_ip, IpAddr::V6(DST_V6));
        assert_eq!(parsed.src_port, 5353);
        assert_eq!(parsed.dst_port, 5355);

        let tcp_frame = eth(
            ETHERTYPE_IPV6,
            &ipv6(IPPROTO_TCP, SRC_V6, DST_V6, &tcp(8443, 51000, b"")),
        );
        let parsed = parse_packet(&tcp_frame, DLT_EN10MB).expect("IPv6+TCP 应可解析");
        assert_eq!(parsed.protocol, TransportProtocol::Tcp);
        assert_eq!(parsed.src_port, 8443);
        assert_eq!(parsed.dst_port, 51000);
        assert_eq!(parsed.src_ip, IpAddr::V6(SRC_V6));
    }

    #[test]
    fn parses_ipv6_extension_headers() {
        // Hop-by-Hop (8 字节，next=UDP) + UDP
        let mut hbh_payload = vec![IPPROTO_UDP, 0, 0, 0, 0, 0, 0, 0];
        hbh_payload.extend_from_slice(&udp(4000, 53, b"dns"));
        let frame = eth(
            ETHERTYPE_IPV6,
            &ipv6(IPV6_NEXT_HOP_BY_HOP, SRC_V6, DST_V6, &hbh_payload),
        );
        let parsed = parse_packet(&frame, DLT_EN10MB).expect("应跳过 Hop-by-Hop 扩展头");
        assert_eq!(parsed.protocol, TransportProtocol::Udp);
        assert_eq!(parsed.src_port, 4000);
        assert_eq!(parsed.dst_port, 53);

        // Destination Options 扩展头 + TCP
        let mut dst_opts = vec![IPPROTO_TCP, 0, 0, 0, 0, 0, 0, 0];
        dst_opts.extend_from_slice(&tcp(1234, 80, b""));
        let frame = eth(
            ETHERTYPE_IPV6,
            &ipv6(IPV6_NEXT_DEST_OPTIONS, SRC_V6, DST_V6, &dst_opts),
        );
        let parsed = parse_packet(&frame, DLT_EN10MB).expect("应跳过 Destination Options");
        assert_eq!(parsed.protocol, TransportProtocol::Tcp);
        assert_eq!(parsed.src_port, 1234);
        assert_eq!(parsed.dst_port, 80);

        // 截断的扩展头（声明长度超出数据）→ None
        let truncated_ext = vec![IPPROTO_UDP, 5, 0, 0]; // (5+1)*8 = 48 > 4
        let frame = eth(
            ETHERTYPE_IPV6,
            &ipv6(IPV6_NEXT_HOP_BY_HOP, SRC_V6, DST_V6, &truncated_ext),
        );
        assert!(parse_packet(&frame, DLT_EN10MB).is_none());
    }

    #[test]
    fn ipv6_fragment_handling() {
        // 首分片（fragment offset = 0，M=1）可解析
        let mut first = vec![IPPROTO_UDP, 0, 0x00, 0x01, 0, 0, 0, 1];
        first.extend_from_slice(&udp(1000, 2000, b"frag"));
        let frame = eth(
            ETHERTYPE_IPV6,
            &ipv6(IPV6_NEXT_FRAGMENT, SRC_V6, DST_V6, &first),
        );
        let parsed = parse_packet(&frame, DLT_EN10MB).expect("IPv6 首分片应可解析");
        assert_eq!(parsed.src_port, 1000);
        assert_eq!(parsed.dst_port, 2000);

        // 非首分片（offset = 1，即 8*1 字节）→ None
        let mut later = vec![IPPROTO_UDP, 0, 0x00, 0x08, 0, 0, 0, 1];
        later.extend_from_slice(&udp(1000, 2000, b"frag"));
        let frame = eth(
            ETHERTYPE_IPV6,
            &ipv6(IPV6_NEXT_FRAGMENT, SRC_V6, DST_V6, &later),
        );
        assert!(parse_packet(&frame, DLT_EN10MB).is_none());

        // 截断的分片头 → None
        let frame = eth(
            ETHERTYPE_IPV6,
            &ipv6(IPV6_NEXT_FRAGMENT, SRC_V6, DST_V6, &[IPPROTO_UDP, 0, 0]),
        );
        assert!(parse_packet(&frame, DLT_EN10MB).is_none());
    }

    #[test]
    fn ipv4_non_first_fragment_returns_none() {
        // fragment offset = 1 → 非首分片
        let frame = eth(ETHERTYPE_IPV4, &ipv4_frag(6, 0x0001, &tcp(1, 2, b"")));
        assert!(parse_packet(&frame, DLT_EN10MB).is_none());

        // fragment offset = 100
        let frame = eth(ETHERTYPE_IPV4, &ipv4_frag(17, 100 << 3, &udp(1, 2, b"")));
        assert!(parse_packet(&frame, DLT_EN10MB).is_none());

        // 首分片（offset = 0，MF=1）仍可解析
        let frame = eth(
            ETHERTYPE_IPV4,
            &ipv4_frag(6, 0x2000, &tcp(1234, 5678, b"part")),
        );
        let parsed = parse_packet(&frame, DLT_EN10MB).expect("IPv4 首分片应可解析");
        assert_eq!(parsed.protocol, TransportProtocol::Tcp);
        assert_eq!(parsed.src_port, 1234);
        assert_eq!(parsed.dst_port, 5678);
    }

    #[test]
    fn tcp_options_are_skipped() {
        let mut seg = tcp(50000, 80, b"");
        seg[12] = 0x60; // data offset = 6 (24 字节)
        seg.splice(20..20, [1u8, 1, 0, 0]); // 4 字节 NOP 选项
        let frame = eth(
            ETHERTYPE_IPV4,
            &ipv4(6, SRC_V4.octets(), DST_V4.octets(), &seg),
        );
        let parsed = parse_packet(&frame, DLT_EN10MB).expect("带选项的 TCP 应可解析");
        assert_eq!(parsed.src_port, 50000);
        assert_eq!(parsed.dst_port, 80);
    }

    #[test]
    fn unknown_ethertype_and_unsupported_datalink_return_none() {
        let arp = eth(0x0806, &[0u8; 28]);
        assert!(parse_packet(&arp, DLT_EN10MB).is_none());

        let frame = eth(
            ETHERTYPE_IPV4,
            &ipv4(6, SRC_V4.octets(), DST_V4.octets(), &tcp(1, 2, b"")),
        );
        assert!(parse_packet(&frame, 0).is_none());
        assert!(parse_packet(&frame, 113).is_none());
        assert!(parse_packet(&frame, 101).is_none());
    }

    #[test]
    fn truncated_or_invalid_frames_return_none() {
        let full = eth(
            ETHERTYPE_IPV4,
            &ipv4(
                6,
                SRC_V4.octets(),
                DST_V4.octets(),
                &tcp(1234, 80, b"payload"),
            ),
        );
        // 以太网头截断
        assert!(parse_packet(&full[..13], DLT_EN10MB).is_none());
        // IPv4 头截断
        assert!(parse_packet(&eth(ETHERTYPE_IPV4, &full[14..30]), DLT_EN10MB).is_none());
        // 整个帧在 TCP 头中间截断
        assert!(parse_packet(&full[..14 + 20 + 10], DLT_EN10MB).is_none());

        // IPv4 版本号错误
        let mut bad = ipv4(6, SRC_V4.octets(), DST_V4.octets(), &tcp(1, 2, b""));
        bad[0] = 0x55;
        assert!(parse_packet(&eth(ETHERTYPE_IPV4, &bad), DLT_EN10MB).is_none());

        // IHL < 5
        let mut bad = ipv4(6, SRC_V4.octets(), DST_V4.octets(), &tcp(1, 2, b""));
        bad[0] = 0x44;
        assert!(parse_packet(&eth(ETHERTYPE_IPV4, &bad), DLT_EN10MB).is_none());

        // IHL 超过数据长度
        let mut bad = ipv4(6, SRC_V4.octets(), DST_V4.octets(), &tcp(1, 2, b""));
        bad[0] = 0x4F;
        assert!(parse_packet(&eth(ETHERTYPE_IPV4, &bad), DLT_EN10MB).is_none());

        // total_len 小于 IHL
        let mut bad = ipv4(6, SRC_V4.octets(), DST_V4.octets(), &tcp(1, 2, b""));
        bad[2..4].copy_from_slice(&16u16.to_be_bytes());
        assert!(parse_packet(&eth(ETHERTYPE_IPV4, &bad), DLT_EN10MB).is_none());

        // total_len 大于实际数据（snaplen 截断负载）仍应解析出头部
        let snapped_payload = tcp(1234, 80, &[0u8; 1400]);
        let full_frame = eth(
            ETHERTYPE_IPV4,
            &ipv4(6, SRC_V4.octets(), DST_V4.octets(), &snapped_payload),
        );
        let snapped = parse_packet(&full_frame[..192], DLT_EN10MB)
            .expect("截断负载的 IPv4/TCP 应仍可解析");
        assert_eq!(snapped.protocol, TransportProtocol::Tcp);
        assert_eq!(snapped.src_port, 1234);
        assert_eq!(snapped.dst_port, 80);

        // TCP data offset < 5
        let mut bad_tcp = tcp(1, 2, b"");
        bad_tcp[12] = 0x40;
        let frame = eth(
            ETHERTYPE_IPV4,
            &ipv4(6, SRC_V4.octets(), DST_V4.octets(), &bad_tcp),
        );
        assert!(parse_packet(&frame, DLT_EN10MB).is_none());

        // TCP data offset 超过可用数据
        let mut bad_tcp = tcp(1, 2, b"");
        bad_tcp[12] = 0xF0; // 60 字节 > 20
        let frame = eth(
            ETHERTYPE_IPV4,
            &ipv4(6, SRC_V4.octets(), DST_V4.octets(), &bad_tcp),
        );
        assert!(parse_packet(&frame, DLT_EN10MB).is_none());

        // UDP 声明的长度大于捕获到的数据（snaplen 截断），头部完整即可解析
        let mut snapped_udp = udp(1, 2, b"abc");
        snapped_udp[4..6].copy_from_slice(&500u16.to_be_bytes());
        let frame = eth(
            ETHERTYPE_IPV4,
            &ipv4(17, SRC_V4.octets(), DST_V4.octets(), &snapped_udp),
        );
        assert!(parse_packet(&frame, DLT_EN10MB).is_some());

        // UDP 长度字段小于 8
        let mut bad_udp = udp(1, 2, b"");
        bad_udp[4..6].copy_from_slice(&4u16.to_be_bytes());
        let frame = eth(
            ETHERTYPE_IPV4,
            &ipv4(17, SRC_V4.octets(), DST_V4.octets(), &bad_udp),
        );
        assert!(parse_packet(&frame, DLT_EN10MB).is_none());

        // UDP 段截断（不足 8 字节）
        let frame = eth(
            ETHERTYPE_IPV4,
            &ipv4(17, SRC_V4.octets(), DST_V4.octets(), &[0u8; 7]),
        );
        assert!(parse_packet(&frame, DLT_EN10MB).is_none());
    }

    #[test]
    fn invalid_ipv6_and_vlan_frames_return_none() {
        let udp_seg = udp(1, 2, b"x");

        // IPv6 版本号错误
        let mut bad = ipv6(IPPROTO_UDP, SRC_V6, DST_V6, &udp_seg);
        bad[0] = 0x40;
        assert!(parse_packet(&eth(ETHERTYPE_IPV6, &bad), DLT_EN10MB).is_none());

        // IPv6 头截断
        assert!(parse_packet(&eth(ETHERTYPE_IPV6, &[0x60; 39]), DLT_EN10MB).is_none());

        // IPv6 payload_len 超出实际数据（snaplen 截断）头部完整时仍解析
        let mut snapped = ipv6(IPPROTO_UDP, SRC_V6, DST_V6, &udp_seg);
        snapped[4..6].copy_from_slice(&500u16.to_be_bytes());
        let frame = eth(ETHERTYPE_IPV6, &snapped);
        let parsed = parse_packet(&frame, DLT_EN10MB).expect("截断的 IPv6 负载应仍可解析");
        assert_eq!(parsed.protocol, TransportProtocol::Udp);
        assert_eq!(parsed.src_port, 1);
        assert_eq!(parsed.dst_port, 2);

        // IPv6 payload_len = 0
        let mut bad = ipv6(IPPROTO_UDP, SRC_V6, DST_V6, &udp_seg);
        bad[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert!(parse_packet(&eth(ETHERTYPE_IPV6, &bad), DLT_EN10MB).is_none());

        // IPv6 未知 next header（如 ICMPv6 = 58）
        let frame = eth(ETHERTYPE_IPV6, &ipv6(58, SRC_V6, DST_V6, &udp_seg));
        assert!(parse_packet(&frame, DLT_EN10MB).is_none());

        // IPv6 UDP 段截断
        let frame = eth(
            ETHERTYPE_IPV6,
            &ipv6(IPPROTO_UDP, SRC_V6, DST_V6, &[0u8; 4]),
        );
        assert!(parse_packet(&frame, DLT_EN10MB).is_none());

        // VLAN 标签截断
        let mut truncated_vlan = eth_vlans(&[0x8100], ETHERTYPE_IPV4, &[]);
        truncated_vlan.truncate(14 + 2);
        assert!(parse_packet(&truncated_vlan, DLT_EN10MB).is_none());

        // 第一层 VLAN 后缺少第二个标签内容
        let mut truncated_double = eth_vlans(&[0x88A8], 0x8100, &[]);
        truncated_double.extend_from_slice(&[0x00, 0x64]);
        assert!(parse_packet(&truncated_double, DLT_EN10MB).is_none());

        // 超长 VLAN 标签（第三层 0x8100 不处理）→ None
        let inner = ipv4(17, SRC_V4.octets(), DST_V4.octets(), &udp_seg);
        let triple = eth_vlans(&[0x8100, 0x8100, 0x8100], ETHERTYPE_IPV4, &inner);
        assert!(parse_packet(&triple, DLT_EN10MB).is_none());
    }

    #[test]
    fn snaplen_truncated_large_packets_keep_parsing_headers() {
        let tcp_frame = eth(
            ETHERTYPE_IPV4,
            &ipv4(
                6,
                SRC_V4.octets(),
                DST_V4.octets(),
                &tcp(443, 51234, &[0u8; 1460]),
            ),
        );
        let snapped = parse_packet(&tcp_frame[..192], DLT_EN10MB)
            .expect("1500 字节 TCP 在 snaplen 192 下仍应解析");
        assert_eq!(snapped.protocol, TransportProtocol::Tcp);
        assert_eq!(snapped.src_port, 443);
        assert_eq!(snapped.dst_port, 51234);

        let udp_frame = eth(
            ETHERTYPE_IPV4,
            &ipv4(17, SRC_V4.octets(), DST_V4.octets(), &udp(53, 5353, &[0u8; 1400])),
        );
        let snapped = parse_packet(&udp_frame[..192], DLT_EN10MB)
            .expect("大 UDP 报文在 snaplen 192 下仍应解析");
        assert_eq!(snapped.protocol, TransportProtocol::Udp);
        assert_eq!(snapped.src_port, 53);

        let v6_frame = eth(
            ETHERTYPE_IPV6,
            &ipv6(
                IPPROTO_TCP,
                SRC_V6,
                DST_V6,
                &tcp(8443, 51000, &[0u8; 1400]),
            ),
        );
        let snapped = parse_packet(&v6_frame[..192], DLT_EN10MB)
            .expect("截断的 IPv6 TCP 应仍可解析");
        assert_eq!(snapped.protocol, TransportProtocol::Tcp);
        assert_eq!(snapped.dst_port, 51000);
    }

    #[test]
    fn empty_and_tiny_buffers_return_none() {
        assert!(parse_packet(&[], DLT_EN10MB).is_none());
        assert!(parse_packet(&[0u8; 14], DLT_EN10MB).is_none());
    }
}
