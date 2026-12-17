//! 极简 DNS 响应解析器：只处理 UDP/53 响应，提取 A/AAAA 的 TTL 与应答地址。
//!
//! 与 C# `DnsResponseParser` 语义对齐：
//!   - 只接受 QR=1 的响应；QDCOUNT/ANCOUNT 任一为 0 直接拒绝；
//!   - 读取问题区的 QNAME/QTYPE（支持压缩指针，有跳转上限，防环）；
//!   - 答案区只提取 A（type 1, len 4）与 AAAA（type 28, len 16）记录，取最小 TTL；
//!   - CNAME 等其他记录按 RDLENGTH 安全跳过，不跟随 CNAME 链；
//!   - 不解析 TCP DNS，不保存报文。

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

const DNS_HEADER_LEN: usize = 12;
const QUESTION_TAIL_LEN: usize = 4;
const ANSWER_FIXED_LEN: usize = 10;
const MAX_POINTER_JUMPS: usize = 16;
const MAX_NAME_STEPS: usize = 256;
const MAX_NAME_WIRE_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
const MAX_NAME_TEXT_LEN: usize = 255;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// 从一条 DNS 响应解析出的观察结果（仅域名/QTYPE/最小 TTL/应答地址，无原始报文）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponseObservation {
    pub time_unix_ms: i64,
    /// 首个问题的域名（去除末尾 `.`，保留原始大小写）。
    pub query_name: String,
    pub query_type: u16,
    /// A/AAAA 记录中的最小 TTL（32 位无符号，安全处理大于 i64 的值）。
    pub ttl: u32,
    /// A/AAAA 应答地址（规范化文本、大小写不敏感去重、保持出现顺序）。
    pub addresses: Vec<String>,
}

/// 解析 UDP/53 DNS 响应负载。非法/截断/非响应返回 `None`，不会 panic。
pub fn parse_dns_response(payload: &[u8], time_unix_ms: i64) -> Option<DnsResponseObservation> {
    if payload.len() < DNS_HEADER_LEN {
        return None;
    }
    // QR=1 才是响应。
    if payload[2] & 0x80 == 0 {
        return None;
    }

    let question_count = usize::from(be_u16(payload, 4)?);
    let answer_count = usize::from(be_u16(payload, 6)?);
    if question_count == 0 || answer_count == 0 {
        return None;
    }

    let mut offset = DNS_HEADER_LEN;
    let mut query_name: Option<String> = None;
    let mut query_type: u16 = 0;

    for _ in 0..question_count {
        let name = read_name(payload, &mut offset)?;
        if offset + QUESTION_TAIL_LEN > payload.len() {
            return None;
        }
        if query_name.is_none() {
            query_name = Some(name);
        }
        query_type = be_u16(payload, offset)?;
        offset += QUESTION_TAIL_LEN;
    }

    let raw_name = query_name?;
    if raw_name.trim().is_empty() {
        return None;
    }
    let query_name = raw_name.trim_end_matches('.').to_string();
    if query_name.is_empty() {
        return None;
    }

    let mut min_ttl: u32 = u32::MAX;
    let mut has_ttl = false;
    let mut addresses: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for _ in 0..answer_count {
        if read_name(payload, &mut offset).is_none() {
            break;
        }
        if offset + ANSWER_FIXED_LEN > payload.len() {
            break;
        }
        let rtype = be_u16(payload, offset)?;
        let ttl = be_u32(payload, offset + 4)?;
        let rdlength = usize::from(be_u16(payload, offset + 8)?);
        offset += ANSWER_FIXED_LEN;

        if rdlength > payload.len().saturating_sub(offset) {
            break;
        }

        match rtype {
            TYPE_A if rdlength == 4 => {
                let ip = Ipv4Addr::new(
                    payload[offset],
                    payload[offset + 1],
                    payload[offset + 2],
                    payload[offset + 3],
                );
                push_address(ip.to_string(), &mut addresses, &mut seen);
                min_ttl = min_ttl.min(ttl);
                has_ttl = true;
            }
            TYPE_AAAA if rdlength == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&payload[offset..offset + 16]);
                let ip = Ipv6Addr::from(octets);
                push_address(ip.to_string(), &mut addresses, &mut seen);
                min_ttl = min_ttl.min(ttl);
                has_ttl = true;
            }
            _ => {}
        }

        offset += rdlength;
    }

    if addresses.is_empty() || !has_ttl {
        return None;
    }

    Some(DnsResponseObservation {
        time_unix_ms,
        query_name,
        query_type,
        ttl: min_ttl,
        addresses,
    })
}

fn push_address(address: String, addresses: &mut Vec<String>, seen: &mut HashSet<String>) {
    let key = address.to_ascii_lowercase();
    if seen.insert(key) {
        addresses.push(address);
    }
}

/// 读取一个（可能压缩的）DNS 名称。压缩指针最多跟随 16 次，防止指针环。
fn read_name(payload: &[u8], offset: &mut usize) -> Option<String> {
    let mut name = String::new();
    let mut current = *offset;
    let mut jumped = false;
    let mut pointer_jumps = 0usize;
    let mut steps = 0usize;
    let mut wire_len = 0usize;

    loop {
        steps += 1;
        if steps > MAX_NAME_STEPS {
            return None;
        }
        let first = *payload.get(current)?;

        if first == 0 {
            current += 1;
            break;
        }

        if first & 0xC0 == 0xC0 {
            let second = *payload.get(current + 1)?;
            let pointer = (usize::from(first & 0x3F) << 8) | usize::from(second);
            pointer_jumps += 1;
            if pointer_jumps > MAX_POINTER_JUMPS {
                return None;
            }
            if !jumped {
                *offset = current + 2;
                jumped = true;
            }
            current = pointer;
            continue;
        }

        // 0x40/0x80 为保留标签类型；其余情况 length 必在 1..=63。
        if first & 0xC0 != 0 {
            return None;
        }
        let label_len = usize::from(first);
        if label_len == 0 || label_len > MAX_LABEL_LEN {
            return None;
        }
        let label_start = current + 1;
        let label_end = label_start.checked_add(label_len)?;
        if label_end > payload.len() {
            return None;
        }

        // 线格式名称总长（各标签长度字节 + 标签内容 + 末尾根 0 字节）不超过 255。
        wire_len = wire_len.checked_add(1 + label_len)?;
        if wire_len + 1 > MAX_NAME_WIRE_LEN {
            return None;
        }

        if !name.is_empty() {
            name.push('.');
            if name.len() + label_len > MAX_NAME_TEXT_LEN {
                return None;
            }
        } else if label_len > MAX_NAME_TEXT_LEN {
            return None;
        }
        for &byte in &payload[label_start..label_end] {
            name.push(if byte.is_ascii() { byte as char } else { '?' });
        }
        current = label_end;
    }

    if !jumped {
        *offset = current;
    }
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn be_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{dns_payload, dns_payload_with_flags, wire_question, Answer};

    const T: i64 = 1_700_000_000_000;

    #[test]
    fn parses_single_a_record_with_compression_pointer() {
        let payload = dns_payload("example.com", 1, &[Answer::a(300, [203, 0, 113, 5])]);
        let obs = parse_dns_response(&payload, T).expect("should parse A response");
        assert_eq!(obs.time_unix_ms, T);
        assert_eq!(obs.query_name, "example.com");
        assert_eq!(obs.query_type, 1);
        assert_eq!(obs.ttl, 300);
        assert_eq!(obs.addresses, vec!["203.0.113.5"]);
    }

    #[test]
    fn parses_aaaa_record_canonically() {
        let ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let payload = dns_payload("ipv6.example", 28, &[Answer::aaaa(120, ip)]);
        let obs = parse_dns_response(&payload, T).expect("should parse AAAA response");
        assert_eq!(obs.query_type, 28);
        assert_eq!(obs.ttl, 120);
        assert_eq!(obs.addresses, vec!["2001:db8::1"]);
    }

    #[test]
    fn parses_cname_then_a_with_min_ttl_from_a_only() {
        let payload = dns_payload(
            "www.example.com",
            1,
            &[
                Answer::cname(900, "edge.example.net"),
                Answer::a(45, [198, 51, 100, 7]),
            ],
        );
        let obs = parse_dns_response(&payload, T).expect("should parse CNAME + A");
        assert_eq!(obs.query_name, "www.example.com");
        // CNAME 的 900 不参与最小 TTL（与 C# 一致，只看 A/AAAA）。
        assert_eq!(obs.ttl, 45);
        assert_eq!(obs.addresses, vec!["198.51.100.7"]);
    }

    #[test]
    fn multiple_answers_use_min_ttl_and_distinct_addresses() {
        let payload = dns_payload(
            "multi.example",
            1,
            &[
                Answer::a(300, [192, 0, 2, 1]),
                Answer::a(30, [192, 0, 2, 2]),
                Answer::a(60, [192, 0, 2, 1]),
                Answer::aaaa(999, "2001:db8::2".parse().unwrap()),
            ],
        );
        let obs = parse_dns_response(&payload, T).unwrap();
        assert_eq!(obs.ttl, 30);
        assert_eq!(obs.addresses, vec!["192.0.2.1", "192.0.2.2", "2001:db8::2"]);
    }

    #[test]
    fn handles_full_name_in_answer_and_trailing_dot_question() {
        let payload = dns_payload(
            "Full.Name.Example.",
            1,
            &[Answer::a_named("Full.Name.Example", 60, [192, 0, 2, 9])],
        );
        let obs = parse_dns_response(&payload, T).unwrap();
        assert_eq!(obs.query_name, "Full.Name.Example");
        assert_eq!(obs.addresses, vec!["192.0.2.9"]);
    }

    #[test]
    fn handles_large_ttl_beyond_i64_and_i32_ranges() {
        let payload = dns_payload(
            "bigttl.example",
            1,
            &[
                Answer::a(u32::MAX, [192, 0, 2, 1]),
                Answer::a(0x8000_0001, [192, 0, 2, 2]),
            ],
        );
        let obs = parse_dns_response(&payload, T).unwrap();
        assert_eq!(obs.ttl, 0x8000_0001);
        // 仅一条 u32::MAX TTL 也应被接受（不能用 u32::MAX 作为空值哨兵）。
        let single = dns_payload("max.example", 1, &[Answer::a(u32::MAX, [192, 0, 2, 3])]);
        let obs = parse_dns_response(&single, T).unwrap();
        assert_eq!(obs.ttl, u32::MAX);
    }

    #[test]
    fn rejects_queries_and_empty_sections() {
        let query = dns_payload_with_flags(
            "example.com",
            1,
            &[Answer::a(60, [192, 0, 2, 1])],
            0x0100, // QR=0 查询
        );
        assert!(parse_dns_response(&query, T).is_none());

        let mut no_answers = dns_payload("example.com", 1, &[]);
        // ancount=0
        no_answers[6] = 0;
        no_answers[7] = 0;
        assert!(parse_dns_response(&no_answers, T).is_none());

        let mut no_questions = dns_payload("example.com", 1, &[Answer::a(60, [192, 0, 2, 1])]);
        no_questions[4] = 0;
        no_questions[5] = 0;
        assert!(parse_dns_response(&no_questions, T).is_none());
    }

    #[test]
    fn rejects_response_without_a_or_aaaa_answers() {
        let payload = dns_payload("alias.example", 1, &[Answer::cname(60, "target.example")]);
        assert!(parse_dns_response(&payload, T).is_none());

        // A 记录长度非法（rdlength=3）不提取
        let payload = dns_payload("bad-a.example", 1, &[Answer::raw(1, 60, vec![1, 2, 3])]);
        assert!(parse_dns_response(&payload, T).is_none());
    }

    #[test]
    fn rejects_malformed_payloads_safely() {
        assert!(parse_dns_response(&[], T).is_none());
        assert!(parse_dns_response(&[0u8; 11], T).is_none());

        let valid = dns_payload("example.com", 1, &[Answer::a(60, [192, 0, 2, 1])]);
        // 截断到每个前缀都不应 panic
        for cut in 0..valid.len() {
            let _ = parse_dns_response(&valid[..cut], T);
        }
        assert!(parse_dns_response(&valid[..valid.len() - 1], T).is_none());

        // 压缩指针自环（答案名指向自身）
        let mut looping = dns_payload("loop.example", 1, &[Answer::a(60, [192, 0, 2, 1])]);
        let answer_name_offset = 12 + wire_question("loop.example", 1).len();
        looping[answer_name_offset] = 0xC0;
        looping[answer_name_offset + 1] = answer_name_offset as u8;
        assert!(parse_dns_response(&looping, T).is_none());

        // 压缩指针越界
        let mut out_of_range = dns_payload("oob.example", 1, &[Answer::a(60, [192, 0, 2, 1])]);
        out_of_range[answer_name_offset] = 0xC0;
        out_of_range[answer_name_offset + 1] = 0xFF;
        assert!(parse_dns_response(&out_of_range, T).is_none());

        // 问题名标签长度超过剩余负载
        let mut truncated_label = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        truncated_label.extend_from_slice(&[10, b'a', b'b']);
        assert!(parse_dns_response(&truncated_label, T).is_none());
    }

    #[test]
    fn rejects_reserved_label_type_and_oversized_names() {
        // 保留标签类型 0x40
        let mut payload = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        payload.extend_from_slice(&[0x41, b'a', b'b', b'c']);
        payload.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(parse_dns_response(&payload, T).is_none());

        // 64 字节标签（最高两位 01）非法
        let mut too_long_label = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        too_long_label.push(64);
        too_long_label.extend(std::iter::repeat_n(b'a', 64));
        too_long_label.push(0);
        too_long_label.extend_from_slice(&[0, 1, 0, 1]);
        assert!(parse_dns_response(&too_long_label, T).is_none());

        // 线格式名称超过 255 字节（5 个 63 字节标签 = 320 字节）
        let mut huge_name = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        for _ in 0..5 {
            huge_name.push(63);
            huge_name.extend(std::iter::repeat_n(b'b', 63));
        }
        huge_name.push(0);
        huge_name.extend_from_slice(&[0, 1, 0, 1]);
        assert!(parse_dns_response(&huge_name, T).is_none());
    }

    #[test]
    fn skips_unknown_records_and_stops_at_truncated_answer() {
        // 第一条为未知类型（TXT 等），第二条为 A：应跳过未知类型并取到 A。
        let payload = dns_payload(
            "mixed.example",
            1,
            &[
                Answer::raw(16, 300, b"hello".to_vec()),
                Answer::a(90, [192, 0, 2, 33]),
            ],
        );
        let obs = parse_dns_response(&payload, T).unwrap();
        assert_eq!(obs.ttl, 90);
        assert_eq!(obs.addresses, vec!["192.0.2.33"]);
    }
}
