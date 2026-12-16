use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Parse a MAC string in common formats (colon, dash, dotted, or bare hex) into 6 bytes.
pub(crate) fn parse_mac(input: &str) -> Option<[u8; 6]> {
    let mut nibbles = Vec::with_capacity(12);
    for ch in input.chars() {
        if ch.is_ascii_hexdigit() {
            nibbles.push(ch.to_digit(16)? as u8);
        } else if matches!(ch, ':' | '-' | '.' | ' ' | '\t') {
            continue;
        } else {
            return None;
        }
    }
    if nibbles.len() != 12 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = (nibbles[i * 2] << 4) | nibbles[i * 2 + 1];
    }
    Some(bytes)
}

/// Format 6 MAC bytes as uppercase `XX:XX:XX:XX:XX:XX`.
pub(crate) fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Normalize a MAC string to uppercase colon notation.
pub(crate) fn normalize_mac(input: &str) -> Option<String> {
    parse_mac(input).map(|bytes| format_mac(&bytes))
}

/// A usable unicast source MAC: not all-zero, not multicast/broadcast.
pub(crate) fn is_unicast_mac(mac: &[u8; 6]) -> bool {
    if mac[0] & 0x01 != 0 {
        return false;
    }
    *mac != [0u8; 6]
}

/// A usable source IP: not unspecified, loopback, multicast, or limited broadcast.
pub(crate) fn is_usable_source_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_usable_ipv4(*v4),
        IpAddr::V6(v6) => is_usable_ipv6(*v6),
    }
}

pub(crate) fn is_usable_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && ip != Ipv4Addr::new(255, 255, 255, 255)
}

pub(crate) fn is_usable_ipv6(ip: Ipv6Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()
}

pub(crate) fn ipv4_from_slice(bytes: &[u8]) -> Option<Ipv4Addr> {
    let arr: [u8; 4] = bytes.get(0..4)?.try_into().ok()?;
    Some(Ipv4Addr::from(arr))
}

pub(crate) fn ipv6_from_slice(bytes: &[u8]) -> Option<Ipv6Addr> {
    let arr: [u8; 16] = bytes.get(0..16)?.try_into().ok()?;
    Some(Ipv6Addr::from(arr))
}

pub(crate) fn read_u16_be(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

pub(crate) fn read_u32_be(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Canonicalize an IP or MAC string for case-insensitive trusted matching.
pub(crate) fn canonical_address_token(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Some(mac) = normalize_mac(trimmed) {
        return Some(mac);
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Clean a hostname string: strip NUL/control characters and surrounding whitespace.
pub(crate) fn clean_hostname(input: &str) -> String {
    let filtered: String = input
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .collect();
    let trimmed = filtered.trim();
    if trimmed.chars().count() > 128 {
        trimmed.chars().take(128).collect()
    } else {
        trimmed.to_string()
    }
}

/// Normalize a DNS-style hostname for case-insensitive map keys.
pub(crate) fn normalize_dns_name(input: &str) -> String {
    input.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_parsing_variants() {
        assert_eq!(
            normalize_mac("aa:bb:cc:dd:ee:ff").as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert_eq!(
            normalize_mac("00-50-56-12-34-56").as_deref(),
            Some("00:50:56:12:34:56")
        );
        assert_eq!(
            normalize_mac("0050.5612.3456").as_deref(),
            Some("00:50:56:12:34:56")
        );
        assert_eq!(
            normalize_mac("005056123456").as_deref(),
            Some("00:50:56:12:34:56")
        );
        assert!(normalize_mac("zz:bb:cc:dd:ee:ff").is_none());
        assert!(normalize_mac("aa:bb").is_none());
        assert!(normalize_mac("").is_none());
    }

    #[test]
    fn mac_unicast_detection() {
        assert!(is_unicast_mac(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
        assert!(!is_unicast_mac(&[0xff; 6]));
        assert!(!is_unicast_mac(&[0; 6]));
        assert!(!is_unicast_mac(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]));
    }

    #[test]
    fn source_ip_usability() {
        assert!(is_usable_source_ip(&"192.168.1.10".parse().unwrap()));
        assert!(!is_usable_source_ip(&"0.0.0.0".parse().unwrap()));
        assert!(!is_usable_source_ip(&"127.0.0.1".parse().unwrap()));
        assert!(!is_usable_source_ip(&"224.0.0.1".parse().unwrap()));
        assert!(!is_usable_source_ip(&"255.255.255.255".parse().unwrap()));
        assert!(!is_usable_source_ip(&"::".parse().unwrap()));
        assert!(!is_usable_source_ip(&"::1".parse().unwrap()));
        assert!(!is_usable_source_ip(&"ff02::1".parse().unwrap()));
        assert!(is_usable_source_ip(&"fe80::1".parse().unwrap()));
    }
}
