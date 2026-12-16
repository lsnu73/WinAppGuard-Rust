//! 入站 SYN 报文头解析：Ethernet II（含单/双层 VLAN）→ IPv4/IPv6 → TCP，不读取载荷。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const ETH_HEADER_LEN: usize = 14;
const VLAN_TPID_8021Q: u16 = 0x8100;
const VLAN_TPID_8021AD: u16 = 0x88A8;
const MAX_VLAN_TAGS: usize = 2;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;

const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const IP_PROTO_TCP: u8 = 6;
const IPV6_NEXT_FRAGMENT: u8 = 44;

const TCP_MIN_HEADER_LEN: usize = 20;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;

/// 解析出的入站 SYN 探测：来源为远端扫描方，`local_*` 为目的端（本机）。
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
    let (ethertype, l3_offset) = parse_ethernet(data)?;
    let (source_ip, local_ip, l4_offset, l4_end) = match ethertype {
        ETHERTYPE_IPV4 => parse_ipv4(data, l3_offset)?,
        ETHERTYPE_IPV6 => parse_ipv6(data, l3_offset)?,
        _ => return None,
    };
    let tcp = data.get(l4_offset..l4_end)?;
    if tcp.len() < TCP_MIN_HEADER_LEN {
        return None;
    }
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset < TCP_MIN_HEADER_LEN || data_offset > tcp.len() {
        return None;
    }
    let flags = tcp[13];
    if flags & TCP_FLAG_SYN == 0 || flags & TCP_FLAG_ACK != 0 {
        return None;
    }
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let local_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    Some(SynPacket {
        source_ip,
        local_ip,
        source_port,
        local_port,
    })
}

/// 返回 (最终 EtherType, L3 起始偏移)；支持 0~2 层 802.1Q/802.1ad VLAN 标签。
fn parse_ethernet(data: &[u8]) -> Option<(u16, usize)> {
    if data.len() < ETH_HEADER_LEN {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    let mut offset = ETH_HEADER_LEN;
    let mut vlan_tags = 0usize;
    while ethertype == VLAN_TPID_8021Q || ethertype == VLAN_TPID_8021AD {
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

fn parse_ipv4(data: &[u8], l3_offset: usize) -> Option<(IpAddr, IpAddr, usize, usize)> {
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
    if packet[9] != IP_PROTO_TCP {
        return None;
    }
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dest = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    Some((
        IpAddr::V4(source),
        IpAddr::V4(dest),
        l3_offset + ihl,
        l3_offset + total_length,
    ))
}

fn parse_ipv6(data: &[u8], l3_offset: usize) -> Option<(IpAddr, IpAddr, usize, usize)> {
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
    let dest = IpAddr::V6(Ipv6Addr::from(dest_bytes));

    // 跳过常见扩展头（Hop-by-Hop=0、Routing=43、Destination Options=60），
    // 分片头(44)直接拒绝，其余非 TCP 协议返回 None。
    let mut next_header = packet[6];
    let mut cursor = IPV6_HEADER_LEN;
    for _ in 0..8 {
        match next_header {
            IP_PROTO_TCP => {
                return Some((source, dest, l3_offset + cursor, l3_offset + total_length));
            }
            IPV6_NEXT_FRAGMENT => return None,
            0 | 43 | 60 => {
                if cursor + 2 > total_length {
                    return None;
                }
                let ext_len = (usize::from(packet[cursor + 1]) + 1) * 8;
                if cursor + ext_len > total_length {
                    return None;
                }
                next_header = packet[cursor];
                cursor += ext_len;
            }
            _ => return None,
        }
    }
    None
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
        tcp[12] = 0x50; // 数据偏移 = 20 字节
        tcp[13] = flags;
        tcp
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

    #[test]
    fn parses_ipv4_syn() {
        assert_eq!(parse_syn_packet(&ipv4_syn_frame(0x02)), Some(ipv4_syn()));
    }

    #[test]
    fn parses_ipv6_syn() {
        let source = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dest = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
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
        let source = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dest = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let mut payload = vec![0u8; 8];
        payload[0] = IP_PROTO_TCP; // 下一首部为 TCP
        payload[1] = 0; // 扩展头长度 = (0 + 1) * 8
        payload.extend_from_slice(&tcp);
        let ip6 = ipv6_packet(source, dest, 0, &payload);
        let parsed = parse_syn_packet(&ethernet_frame(ETHERTYPE_IPV6, &ip6)).expect("ext header");
        assert_eq!(parsed.source_port, 5000);
        assert_eq!(parsed.local_port, 443);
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
    }
}
