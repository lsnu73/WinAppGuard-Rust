//! 单测辅助：合成 DNS 负载与 Ethernet/VLAN/IPv4/IPv6/UDP/TCP 帧（仅在 `cfg(test)` 下编译）。

#![allow(dead_code)]

use std::net::Ipv6Addr;

use crate::DnsResponseObservation;

pub struct Answer {
    pub name: Vec<u8>,
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl Answer {
    /// 答案名使用指向问题名的压缩指针（0xC00C）。
    pub fn a(ttl: u32, ip: [u8; 4]) -> Self {
        Self {
            name: vec![0xC0, 0x0C],
            rtype: 1,
            ttl,
            rdata: ip.to_vec(),
        }
    }

    pub fn a_named(name: &str, ttl: u32, ip: [u8; 4]) -> Self {
        Self {
            name: encode_name(name),
            rtype: 1,
            ttl,
            rdata: ip.to_vec(),
        }
    }

    pub fn aaaa(ttl: u32, ip: Ipv6Addr) -> Self {
        Self {
            name: vec![0xC0, 0x0C],
            rtype: 28,
            ttl,
            rdata: ip.octets().to_vec(),
        }
    }

    pub fn cname(ttl: u32, target: &str) -> Self {
        Self {
            name: vec![0xC0, 0x0C],
            rtype: 5,
            ttl,
            rdata: encode_name(target),
        }
    }

    pub fn raw(rtype: u16, ttl: u32, rdata: Vec<u8>) -> Self {
        Self {
            name: vec![0xC0, 0x0C],
            rtype,
            ttl,
            rdata,
        }
    }
}

pub fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

pub fn wire_question(qname: &str, qtype: u16) -> Vec<u8> {
    let mut out = encode_name(qname);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

pub fn dns_payload(qname: &str, qtype: u16, answers: &[Answer]) -> Vec<u8> {
    dns_payload_with_flags(qname, qtype, answers, 0x8180)
}

pub fn dns_payload_with_flags(qname: &str, qtype: u16, answers: &[Answer], flags: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&encode_name(qname));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    for answer in answers {
        out.extend_from_slice(&answer.name);
        out.extend_from_slice(&answer.rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&answer.ttl.to_be_bytes());
        out.extend_from_slice(&(answer.rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&answer.rdata);
    }
    out
}

pub fn observation(
    name: &str,
    ttl: u32,
    addresses: &[&str],
    time_ms: i64,
) -> DnsResponseObservation {
    DnsResponseObservation {
        time_unix_ms: time_ms,
        query_name: name.to_string(),
        query_type: 1,
        ttl,
        addresses: addresses.iter().map(|s| s.to_string()).collect(),
    }
}

fn ethernet_header(ethertype: u16) -> Vec<u8> {
    let mut frame = vec![0u8; 14];
    frame[0..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame[6..12].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    frame[12..14].copy_from_slice(&ethertype.to_be_bytes());
    frame
}

fn udp_segment(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::new();
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(payload);
    udp
}

fn tcp_segment(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[12] = 0x50; // data offset = 5 (20 bytes)
    tcp[13] = 0x02; // SYN
    tcp.extend_from_slice(payload);
    tcp
}

fn ipv4_packet(src: [u8; 4], dst: [u8; 4], protocol: u8, l4: &[u8], frag_field: u16) -> Vec<u8> {
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    ip[6..8].copy_from_slice(&frag_field.to_be_bytes());
    ip[8] = 64;
    ip[9] = protocol;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    ip.extend_from_slice(l4);
    ip
}

fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut ip = vec![0u8; 40];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    ip[6] = next_header;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&src.octets());
    ip[24..40].copy_from_slice(&dst.octets());
    ip.extend_from_slice(payload);
    ip
}

fn ethernet_wrap_ipv4(ip: &[u8]) -> Vec<u8> {
    let mut frame = ethernet_header(0x0800);
    frame.extend_from_slice(ip);
    frame
}

fn ethernet_wrap_ipv6(ip: &[u8]) -> Vec<u8> {
    let mut frame = ethernet_header(0x86DD);
    frame.extend_from_slice(ip);
    frame
}

pub fn ethernet_ipv4_udp(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    ethernet_ipv4_udp_with_frag(src, dst, src_port, dst_port, payload, 0x4000)
}

pub fn ethernet_ipv4_udp_with_frag(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    frag_field: u16,
) -> Vec<u8> {
    let udp = udp_segment(src_port, dst_port, payload);
    let ip = ipv4_packet(src, dst, 17, &udp, frag_field);
    ethernet_wrap_ipv4(&ip)
}

pub fn raw_ipv4_udp(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp = udp_segment(src_port, dst_port, payload);
    ipv4_packet(src, dst, 17, &udp, 0x4000)
}

pub fn ethernet_vlan_ipv4_udp(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp = udp_segment(src_port, dst_port, payload);
    let ip = ipv4_packet(src, dst, 17, &udp, 0x4000);
    let mut frame = ethernet_header(0x8100);
    frame.extend_from_slice(&100u16.to_be_bytes()); // TCI (VLAN 100)
    frame.extend_from_slice(&0x0800u16.to_be_bytes()); // inner ethertype
    frame.extend_from_slice(&ip);
    frame
}

pub fn ethernet_ipv4_tcp(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
    ethernet_ipv4_tcp_payload(src, dst, src_port, dst_port, &[])
}

pub fn ethernet_ipv4_tcp_payload(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tcp = tcp_segment(src_port, dst_port, payload);
    let ip = ipv4_packet(src, dst, 6, &tcp, 0x4000);
    ethernet_wrap_ipv4(&ip)
}

pub fn ethernet_ipv6_udp(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp = udp_segment(src_port, dst_port, payload);
    let ip = ipv6_packet(src, dst, 17, &udp);
    ethernet_wrap_ipv6(&ip)
}

pub fn ethernet_ipv6_tcp(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let tcp = tcp_segment(src_port, dst_port, &[]);
    let ip = ipv6_packet(src, dst, 6, &tcp);
    ethernet_wrap_ipv6(&ip)
}

/// 构造带 IPv6 分片头的 UDP 帧：`frag_field` 为分片头中的 16 位字段（偏移 << 3 | M）。
pub fn ethernet_ipv6_udp_fragment(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    frag_field: u16,
) -> Vec<u8> {
    let udp = udp_segment(src_port, dst_port, payload);
    let mut fragment = Vec::new();
    fragment.push(17); // next header = UDP
    fragment.push(0); // reserved
    fragment.extend_from_slice(&frag_field.to_be_bytes());
    fragment.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // identification
    fragment.extend_from_slice(&udp);
    let ip = ipv6_packet(src, dst, 44, &fragment);
    ethernet_wrap_ipv6(&ip)
}
