use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::util::{ipv4_from_slice, ipv6_from_slice, is_usable_ipv4, read_u16_be, read_u32_be};

pub(crate) const ETHERTYPE_IPV4: u16 = 0x0800;
pub(crate) const ETHERTYPE_ARP: u16 = 0x0806;
pub(crate) const ETHERTYPE_IPV6: u16 = 0x86DD;

pub(crate) const IPPROTO_UDP: u8 = 17;
pub(crate) const IPPROTO_ICMPV6: u8 = 58;

pub(crate) struct EthernetFrame<'a> {
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub ethertype: u16,
    pub payload: &'a [u8],
}

pub(crate) fn parse_ethernet(frame: &[u8]) -> Option<EthernetFrame<'_>> {
    if frame.len() < 14 {
        return None;
    }
    let mut dst_mac = [0u8; 6];
    dst_mac.copy_from_slice(&frame[0..6]);
    let mut src_mac = [0u8; 6];
    src_mac.copy_from_slice(&frame[6..12]);

    let mut ethertype = read_u16_be(frame, 12)?;
    let mut offset = 14usize;
    let mut vlan_tags = 0usize;
    while matches!(ethertype, 0x8100 | 0x88A8) {
        if vlan_tags >= 2 {
            return None;
        }
        if frame.len() < offset + 4 {
            return None;
        }
        ethertype = read_u16_be(frame, offset + 2)?;
        offset += 4;
        vlan_tags += 1;
    }
    Some(EthernetFrame {
        dst_mac,
        src_mac,
        ethertype,
        payload: &frame[offset..],
    })
}

pub(crate) struct ArpPacket {
    pub operation: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub target_ip: Ipv4Addr,
}

pub(crate) fn parse_arp(data: &[u8]) -> Option<ArpPacket> {
    if data.len() < 28 {
        return None;
    }
    let htype = read_u16_be(data, 0)?;
    let ptype = read_u16_be(data, 2)?;
    let hlen = data[4];
    let plen = data[5];
    let operation = read_u16_be(data, 6)?;
    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
        return None;
    }
    if operation != 1 && operation != 2 {
        return None;
    }
    let mut sender_mac = [0u8; 6];
    sender_mac.copy_from_slice(&data[8..14]);
    let sender_ip = ipv4_from_slice(&data[14..18])?;
    let mut target_mac = [0u8; 6];
    target_mac.copy_from_slice(&data[18..24]);
    let target_ip = ipv4_from_slice(&data[24..28])?;
    Some(ArpPacket {
        operation,
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    })
}

pub(crate) struct Ipv4Packet<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: u8,
    pub fragmented: bool,
    pub payload: &'a [u8],
}

pub(crate) fn parse_ipv4(data: &[u8]) -> Option<Ipv4Packet<'_>> {
    if data.len() < 20 {
        return None;
    }
    if data[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > data.len() {
        return None;
    }
    let total_len = read_u16_be(data, 2)? as usize;
    if total_len < ihl || total_len > data.len() {
        return None;
    }
    let flags_frag = read_u16_be(data, 6)?;
    let fragmented = (flags_frag & 0x3fff) != 0;
    let protocol = data[9];
    let src = ipv4_from_slice(&data[12..16])?;
    let dst = ipv4_from_slice(&data[16..20])?;
    Some(Ipv4Packet {
        src,
        dst,
        protocol,
        fragmented,
        payload: &data[ihl..total_len],
    })
}

pub(crate) struct Ipv6Packet<'a> {
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub next_header: u8,
    pub fragmented: bool,
    pub payload: &'a [u8],
}

pub(crate) fn parse_ipv6(data: &[u8]) -> Option<Ipv6Packet<'_>> {
    if data.len() < 40 {
        return None;
    }
    if data[0] >> 4 != 6 {
        return None;
    }
    let payload_len = read_u16_be(data, 4)? as usize;
    let mut next = data[6];
    let src = ipv6_from_slice(&data[8..24])?;
    let dst = ipv6_from_slice(&data[24..40])?;
    if payload_len > data.len() - 40 {
        return None;
    }
    let mut payload = &data[40..40 + payload_len];
    let mut fragmented = false;
    let mut headers = 0usize;
    loop {
        match next {
            0 | 43 | 60 => {
                if headers >= 8 {
                    return None;
                }
                headers += 1;
                if payload.len() < 8 {
                    return None;
                }
                let ext_len = (payload[1] as usize + 1) * 8;
                if ext_len > payload.len() {
                    return None;
                }
                next = payload[0];
                payload = &payload[ext_len..];
            }
            51 => {
                if headers >= 8 {
                    return None;
                }
                headers += 1;
                if payload.len() < 8 {
                    return None;
                }
                let ext_len = (payload[1] as usize + 2) * 4;
                if ext_len > payload.len() {
                    return None;
                }
                next = payload[0];
                payload = &payload[ext_len..];
            }
            44 => {
                if headers >= 8 {
                    return None;
                }
                headers += 1;
                if payload.len() < 8 {
                    return None;
                }
                let frag = read_u16_be(payload, 2)?;
                next = payload[0];
                payload = &payload[8..];
                if (frag & 0xfff9) != 0 {
                    fragmented = true;
                }
                if fragmented {
                    break;
                }
            }
            _ => break,
        }
    }
    Some(Ipv6Packet {
        src,
        dst,
        next_header: next,
        fragmented,
        payload,
    })
}

pub(crate) enum Icmpv6Packet {
    RouterAdvertisement {
        source_mac: Option<[u8; 6]>,
        prefix: Option<(Ipv6Addr, u8)>,
    },
    NeighborSolicitation {
        target: Ipv6Addr,
        source_mac: Option<[u8; 6]>,
    },
    NeighborAdvertisement {
        target: Ipv6Addr,
        target_mac: Option<[u8; 6]>,
    },
}

pub(crate) fn parse_icmpv6(data: &[u8]) -> Option<Icmpv6Packet> {
    if data.len() < 4 {
        return None;
    }
    match data[0] {
        134 => {
            if data.len() < 16 {
                return None;
            }
            let opts = parse_nd_options(&data[16..])?;
            Some(Icmpv6Packet::RouterAdvertisement {
                source_mac: opts.link1.or(opts.link2),
                prefix: opts.prefix,
            })
        }
        135 => {
            if data.len() < 24 {
                return None;
            }
            let target = ipv6_from_slice(&data[8..24])?;
            let opts = parse_nd_options(&data[24..])?;
            Some(Icmpv6Packet::NeighborSolicitation {
                target,
                source_mac: opts.link1.or(opts.link2),
            })
        }
        136 => {
            if data.len() < 24 {
                return None;
            }
            let target = ipv6_from_slice(&data[8..24])?;
            let opts = parse_nd_options(&data[24..])?;
            Some(Icmpv6Packet::NeighborAdvertisement {
                target,
                target_mac: opts.link2.or(opts.link1),
            })
        }
        _ => None,
    }
}

struct NdOptions {
    link1: Option<[u8; 6]>,
    link2: Option<[u8; 6]>,
    prefix: Option<(Ipv6Addr, u8)>,
}

fn parse_nd_options(data: &[u8]) -> Option<NdOptions> {
    let mut link1 = None;
    let mut link2 = None;
    let mut prefix = None;
    let mut offset = 0usize;
    while offset < data.len() {
        if offset + 2 > data.len() {
            return None;
        }
        let opt_type = data[offset];
        let len_units = data[offset + 1] as usize;
        if len_units == 0 {
            return None;
        }
        let opt_len = len_units.checked_mul(8)?;
        if offset + opt_len > data.len() {
            return None;
        }
        let opt = &data[offset..offset + opt_len];
        match opt_type {
            1 if opt_len >= 8 => {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&opt[2..8]);
                link1 = Some(mac);
            }
            2 if opt_len >= 8 => {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&opt[2..8]);
                link2 = Some(mac);
            }
            3 if opt_len >= 32 => {
                let prefix_len = opt[2];
                let addr = ipv6_from_slice(&opt[16..32])?;
                prefix = Some((addr, prefix_len));
            }
            _ => {}
        }
        offset += opt_len;
    }
    Some(NdOptions {
        link1,
        link2,
        prefix,
    })
}

pub(crate) struct UdpPacket<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

pub(crate) fn parse_udp(data: &[u8]) -> Option<UdpPacket<'_>> {
    if data.len() < 8 {
        return None;
    }
    let src_port = read_u16_be(data, 0)?;
    let dst_port = read_u16_be(data, 2)?;
    let length = read_u16_be(data, 4)? as usize;
    if length < 8 || length > data.len() {
        return None;
    }
    Some(UdpPacket {
        src_port,
        dst_port,
        payload: &data[8..length],
    })
}

pub(crate) struct Dhcpv4Message {
    pub op: u8,
    pub message_type: Option<u8>,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub hostname: Option<String>,
    pub server_id: Option<Ipv4Addr>,
    pub routers: Vec<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub requested_ip: Option<Ipv4Addr>,
}

pub(crate) fn parse_dhcpv4(data: &[u8]) -> Option<Dhcpv4Message> {
    if data.len() < 240 {
        return None;
    }
    let op = data[0];
    if op != 1 && op != 2 {
        return None;
    }
    let htype = data[1];
    let hlen = data[2];
    if htype != 1 || hlen != 6 {
        return None;
    }
    if data[236..240] != [0x63, 0x82, 0x53, 0x63] {
        return None;
    }
    let ciaddr = ipv4_from_slice(&data[12..16])?;
    let yiaddr = ipv4_from_slice(&data[16..20])?;
    let siaddr = ipv4_from_slice(&data[20..24])?;
    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&data[28..34]);

    let mut msg = Dhcpv4Message {
        op,
        message_type: None,
        ciaddr,
        yiaddr,
        siaddr,
        chaddr,
        hostname: None,
        server_id: None,
        routers: Vec::new(),
        dns_servers: Vec::new(),
        requested_ip: None,
    };

    let options = &data[240..];
    let mut pos = 0usize;
    while pos < options.len() {
        let code = options[pos];
        if code == 0 {
            pos += 1;
            continue;
        }
        if code == 255 {
            break;
        }
        if pos + 2 > options.len() {
            return None;
        }
        let len = options[pos + 1] as usize;
        let start = pos + 2;
        let end = start.checked_add(len)?;
        if end > options.len() {
            return None;
        }
        let value = &options[start..end];
        match code {
            1 if len == 4 => {}
            3 if len >= 4 && len.is_multiple_of(4) => {
                for chunk in value.as_chunks::<4>().0 {
                    msg.routers.push(Ipv4Addr::from(*chunk));
                }
            }
            6 if len >= 4 && len.is_multiple_of(4) => {
                for chunk in value.as_chunks::<4>().0 {
                    msg.dns_servers.push(Ipv4Addr::from(*chunk));
                }
            }
            12 if len >= 1 => {
                let raw = value.split(|b| *b == 0).next().unwrap_or(&[]);
                let text = String::from_utf8_lossy(raw);
                let cleaned = crate::util::clean_hostname(&text);
                if !cleaned.is_empty() {
                    msg.hostname = Some(cleaned);
                }
            }
            50 if len == 4 => {
                msg.requested_ip = ipv4_from_slice(value);
            }
            53 if len == 1 => {
                msg.message_type = Some(value[0]);
            }
            54 if len == 4 => {
                msg.server_id = ipv4_from_slice(value);
            }
            _ => {}
        }
        pos = end;
    }
    Some(msg)
}

pub(crate) struct Dhcpv6Message {
    pub msg_type: u8,
    pub server_id: Option<Vec<u8>>,
    pub ia_addresses: Vec<Ipv6Addr>,
    pub dns_servers: Vec<Ipv6Addr>,
}

pub(crate) fn parse_dhcpv6(data: &[u8]) -> Option<Dhcpv6Message> {
    if data.len() < 4 {
        return None;
    }
    let msg_type = data[0];
    let mut msg = Dhcpv6Message {
        msg_type,
        server_id: None,
        ia_addresses: Vec::new(),
        dns_servers: Vec::new(),
    };
    let mut alt_server_id: Option<Vec<u8>> = None;
    let mut pos = 4usize;
    while pos < data.len() {
        if pos + 4 > data.len() {
            return None;
        }
        let code = read_u16_be(data, pos)?;
        let len = read_u16_be(data, pos + 2)? as usize;
        let start = pos + 4;
        let end = start.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        let value = &data[start..end];
        match code {
            1 => {}
            2 => {
                if len > 0 {
                    msg.server_id = Some(value.to_vec());
                }
            }
            3 => {
                if len >= 12 {
                    collect_ia_addresses(&value[12..], &mut msg.ia_addresses);
                }
            }
            4 => {
                if len >= 4 {
                    collect_ia_addresses(&value[4..], &mut msg.ia_addresses);
                }
            }
            15 => {
                if len > 0 && alt_server_id.is_none() {
                    alt_server_id = Some(value.to_vec());
                }
            }
            23 if len.is_multiple_of(16) => {
                for chunk in value.as_chunks::<16>().0 {
                    msg.dns_servers.push(Ipv6Addr::from(*chunk));
                }
            }
            _ => {}
        }
        pos = end;
    }
    if msg.server_id.is_none() {
        msg.server_id = alt_server_id;
    }
    Some(msg)
}

fn collect_ia_addresses(data: &[u8], out: &mut Vec<Ipv6Addr>) {
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + 4 > data.len() {
            break;
        }
        let code = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        let start = pos + 4;
        let Some(end) = start.checked_add(len) else {
            break;
        };
        if end > data.len() {
            break;
        }
        if code == 5 && len >= 16 {
            if let Some(addr) = ipv6_from_slice(&data[start..start + 16]) {
                out.push(addr);
            }
        }
        pos = end;
    }
}

pub(crate) struct DnsQuestion {
    pub name: String,
}

pub(crate) struct DnsAnswer {
    pub name: String,
    pub ip: IpAddr,
}

pub(crate) struct DnsMessage {
    pub is_response: bool,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsAnswer>,
}

pub(crate) fn parse_dns(data: &[u8]) -> Option<DnsMessage> {
    if data.len() < 12 {
        return None;
    }
    let flags = read_u16_be(data, 2)?;
    let is_response = (flags & 0x8000) != 0;
    let qdcount = read_u16_be(data, 4)? as usize;
    let ancount = read_u16_be(data, 6)? as usize;
    if qdcount > 32 || ancount > 128 {
        return None;
    }
    let mut pos = 12usize;
    let mut questions = Vec::with_capacity(qdcount);
    for _ in 0..qdcount {
        let (name, next) = read_dns_name(data, pos)?;
        if next + 4 > data.len() {
            return None;
        }
        questions.push(DnsQuestion { name });
        pos = next + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (name, next) = read_dns_name(data, pos)?;
        if next + 10 > data.len() {
            return None;
        }
        let rtype = read_u16_be(data, next)?;
        let rclass = read_u16_be(data, next + 2)?;
        let rdlen = read_u16_be(data, next + 8)? as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > data.len() {
            return None;
        }
        if (rclass & 0x7fff) == 1 {
            let rdata = &data[rdata_start..rdata_end];
            if rtype == 1 && rdlen == 4 {
                if let Some(ip) = ipv4_from_slice(rdata) {
                    answers.push(DnsAnswer {
                        name,
                        ip: IpAddr::V4(ip),
                    });
                }
            } else if rtype == 28 && rdlen == 16 {
                if let Some(ip) = ipv6_from_slice(rdata) {
                    answers.push(DnsAnswer {
                        name,
                        ip: IpAddr::V6(ip),
                    });
                }
            }
        }
        pos = rdata_end;
    }
    Some(DnsMessage {
        is_response,
        questions,
        answers,
    })
}

fn read_dns_name(data: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut next_pos: Option<usize> = None;
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0usize;
    let mut total_len = 0usize;
    loop {
        if pos >= data.len() {
            return None;
        }
        let len = data[pos];
        if len == 0 {
            if next_pos.is_none() {
                next_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= data.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | data[pos + 1] as usize;
            if next_pos.is_none() {
                next_pos = Some(pos + 2);
            }
            if ptr >= data.len() {
                return None;
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let label_len = len as usize;
        if label_len > 63 || pos + 1 + label_len > data.len() {
            return None;
        }
        total_len += label_len + 1;
        if total_len > 255 {
            return None;
        }
        let label = &data[pos + 1..pos + 1 + label_len];
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + label_len;
    }
    let name = labels.join(".");
    Some((name, next_pos.unwrap_or(pos)))
}

pub(crate) struct NbnsMessage {
    pub name: String,
    pub ip: Ipv4Addr,
}

pub(crate) fn parse_nbns(data: &[u8]) -> Option<NbnsMessage> {
    if data.len() < 12 {
        return None;
    }
    let flags = read_u16_be(data, 2)?;
    if flags & 0x8000 == 0 {
        return None;
    }
    let qdcount = read_u16_be(data, 4)? as usize;
    let ancount = read_u16_be(data, 6)? as usize;
    if qdcount > 16 || ancount > 64 {
        return None;
    }
    if let Some(msg) = parse_nbns_structured(data, qdcount, ancount) {
        return Some(msg);
    }
    if ancount == 0 {
        return None;
    }
    // Fallback for simplified frames: a name plus a trailing IPv4 answer.
    let mut name = None;
    if qdcount > 0 {
        if let Some((qname, _)) = read_netbios_name(data, 12) {
            if !qname.is_empty() {
                name = Some(qname);
            }
        }
    } else if let Some((aname, _)) = read_netbios_name(data, 12) {
        if !aname.is_empty() {
            name = Some(aname);
        }
    }
    let name = name?;
    if data.len() < 4 {
        return None;
    }
    let ip = ipv4_from_slice(&data[data.len() - 4..])?;
    if is_usable_ipv4(ip) {
        Some(NbnsMessage { name, ip })
    } else {
        None
    }
}

fn parse_nbns_structured(data: &[u8], qdcount: usize, ancount: usize) -> Option<NbnsMessage> {
    let mut pos = 12usize;
    let mut qname: Option<String> = None;
    for i in 0..qdcount {
        let (name, next) = read_netbios_name(data, pos)?;
        if next + 4 > data.len() {
            return None;
        }
        if i == 0 && !name.is_empty() {
            qname = Some(name);
        }
        pos = next + 4;
    }
    let mut first_aname: Option<String> = None;
    let mut found: Option<(String, Ipv4Addr)> = None;
    for _ in 0..ancount {
        let (name, next) = read_netbios_name(data, pos)?;
        if first_aname.is_none() && !name.is_empty() {
            first_aname = Some(name.clone());
        }
        if next + 10 > data.len() {
            return None;
        }
        let rtype = read_u16_be(data, next)?;
        let _rclass = read_u16_be(data, next + 2)?;
        let _ttl = read_u32_be(data, next + 4)?;
        let rdlen = read_u16_be(data, next + 8)? as usize;
        let rstart = next + 10;
        let rend = rstart.checked_add(rdlen)?;
        if rend > data.len() {
            return None;
        }
        if found.is_none() {
            let ip = if rtype == 0x0020 {
                if rdlen >= 6 {
                    ipv4_from_slice(&data[rstart + 2..rstart + 6])
                } else {
                    None
                }
            } else if rtype == 0x0001 {
                if rdlen == 4 {
                    ipv4_from_slice(&data[rstart..rstart + 4])
                } else if rdlen >= 6 {
                    ipv4_from_slice(&data[rstart + 2..rstart + 6])
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(ip) = ip {
                if is_usable_ipv4(ip) {
                    let candidate = qname.clone().or_else(|| {
                        if name.is_empty() {
                            None
                        } else {
                            Some(name.clone())
                        }
                    });
                    if let Some(candidate_name) = candidate {
                        found = Some((candidate_name, ip));
                    }
                }
            }
        }
        pos = rend;
    }
    if let Some((name, ip)) = found {
        return Some(NbnsMessage { name, ip });
    }
    if ancount > 0 {
        let name = qname.or(first_aname)?;
        if data.len() >= 4 {
            let ip = ipv4_from_slice(&data[data.len() - 4..])?;
            if is_usable_ipv4(ip) {
                return Some(NbnsMessage { name, ip });
            }
        }
    }
    None
}

fn read_netbios_name(data: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut next_pos: Option<usize> = None;
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut jumps = 0usize;
    let mut total_len = 0usize;
    loop {
        if pos >= data.len() {
            return None;
        }
        let len = data[pos];
        if len == 0 {
            if next_pos.is_none() {
                next_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= data.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | data[pos + 1] as usize;
            if next_pos.is_none() {
                next_pos = Some(pos + 2);
            }
            if ptr >= data.len() {
                return None;
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let label_len = len as usize;
        if label_len > 63 || pos + 1 + label_len > data.len() {
            return None;
        }
        total_len += label_len + 1;
        if total_len > 255 {
            return None;
        }
        labels.push(data[pos + 1..pos + 1 + label_len].to_vec());
        pos += 1 + label_len;
    }
    let decoded = decode_netbios_labels(&labels);
    Some((decoded, next_pos.unwrap_or(pos)))
}

fn decode_netbios_labels(labels: &[Vec<u8>]) -> String {
    if labels.len() == 1
        && labels[0].len() == 32
        && labels[0].iter().all(|b| (b'A'..=b'P').contains(b))
    {
        let enc = &labels[0];
        let mut decoded = [0u8; 16];
        for i in 0..16 {
            decoded[i] = ((enc[i * 2] - b'A') << 4) | (enc[i * 2 + 1] - b'A');
        }
        let mut name_bytes = Vec::new();
        for &b in &decoded[..15] {
            if b == 0 {
                break;
            }
            name_bytes.push(b);
        }
        return String::from_utf8_lossy(&name_bytes)
            .trim()
            .to_ascii_lowercase();
    }
    let parts: Vec<String> = labels
        .iter()
        .map(|label| String::from_utf8_lossy(label).trim().to_ascii_lowercase())
        .collect();
    parts.join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_inputs_do_not_panic() {
        for len in 0..80usize {
            let data = vec![0u8; len];
            let _ = parse_ethernet(&data);
            let _ = parse_arp(&data);
            let _ = parse_ipv4(&data);
            let _ = parse_ipv6(&data);
            let _ = parse_icmpv6(&data);
            let _ = parse_udp(&data);
            let _ = parse_dhcpv4(&data);
            let _ = parse_dhcpv6(&data);
            let _ = parse_dns(&data);
            let _ = parse_nbns(&data);
        }
    }

    #[test]
    fn malformed_lengths_do_not_panic() {
        let garbage: Vec<u8> = (0..255u8).collect();
        for start in 0..garbage.len() {
            let data = &garbage[start..];
            let _ = parse_ethernet(data);
            let _ = parse_ipv4(data);
            let _ = parse_ipv6(data);
            let _ = parse_icmpv6(data);
            let _ = parse_udp(data);
            let _ = parse_dhcpv4(data);
            let _ = parse_dhcpv6(data);
            let _ = parse_dns(data);
            let _ = parse_nbns(data);
        }
    }
}
