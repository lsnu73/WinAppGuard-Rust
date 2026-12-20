use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpRangeEntry {
    pub low: IpAddr,
    pub high: IpAddr,
    pub normalized: String,
}

fn ipv4_number(addr: Ipv4Addr) -> u32 {
    u32::from(addr)
}

fn ipv6_number(addr: Ipv6Addr) -> u128 {
    u128::from(addr)
}

fn ip_number(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(v4) => u128::from(ipv4_number(v4)),
        IpAddr::V6(v6) => ipv6_number(v6),
    }
}

fn forbidden_range(low: IpAddr, high: IpAddr) -> Option<&'static str> {
    match (low, high) {
        (IpAddr::V4(low), IpAddr::V4(high)) => {
            let low = ipv4_number(low);
            let high = ipv4_number(high);
            let overlaps = |from: u32, to: u32| low <= to && high >= from;
            if overlaps(0, 0) {
                return Some("未指定地址");
            }
            if overlaps(
                ipv4_number(Ipv4Addr::new(127, 0, 0, 0)),
                ipv4_number(Ipv4Addr::new(127, 255, 255, 255)),
            ) {
                return Some("回环地址");
            }
            if overlaps(
                ipv4_number(Ipv4Addr::new(224, 0, 0, 0)),
                ipv4_number(Ipv4Addr::new(239, 255, 255, 255)),
            ) {
                return Some("组播地址");
            }
            None
        }
        (IpAddr::V6(low), IpAddr::V6(high)) => {
            let low = ipv6_number(low);
            let high = ipv6_number(high);
            let overlaps = |from: u128, to: u128| low <= to && high >= from;
            if overlaps(0, 0) {
                return Some("未指定地址");
            }
            if overlaps(1, 1) {
                return Some("回环地址");
            }
            let multicast_low = u128::from(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0));
            let multicast_high = u128::from(Ipv6Addr::new(
                0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ));
            if overlaps(multicast_low, multicast_high) {
                return Some("组播地址");
            }
            None
        }
        _ => Some("地址族不一致"),
    }
}

pub fn parse_ip_range_entry(raw: &str) -> Result<IpRangeEntry, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("IP 地址不能为空。".to_string());
    }
    if let Some((address_text, prefix_text)) = trimmed.split_once('/') {
        if prefix_text.trim().contains('/') {
            return Err(format!("网段格式不正确：{trimmed}"));
        }
        let address: IpAddr = address_text
            .trim()
            .parse()
            .map_err(|_| format!("IP 地址不合法：{trimmed}"))?;
        let prefix: u8 = prefix_text
            .trim()
            .parse()
            .map_err(|_| format!("网段前缀不合法：{trimmed}"))?;
        let (low, high) = match address {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(format!("IPv4 前缀必须在 0-32 之间：{trimmed}"));
                }
                let value = ipv4_number(v4);
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                let low = Ipv4Addr::from(value & mask);
                let high = Ipv4Addr::from((value & mask) | !mask);
                (IpAddr::V4(low), IpAddr::V4(high))
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("IPv6 前缀必须在 0-128 之间：{trimmed}"));
                }
                let value = ipv6_number(v6);
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                let low = Ipv6Addr::from(value & mask);
                let high = Ipv6Addr::from((value & mask) | !mask);
                (IpAddr::V6(low), IpAddr::V6(high))
            }
        };
        if let Some(reason) = forbidden_range(low, high) {
            return Err(format!("目标 IP 范围不能包含{reason}: {trimmed}"));
        }
        return Ok(IpRangeEntry {
            low,
            high,
            normalized: format!("{low}/{prefix}"),
        });
    }
    if let Some((left, right)) = trimmed.split_once('-') {
        if right.trim().contains('-') {
            return Err(format!("IP 范围格式不正确：{trimmed}"));
        }
        let low: IpAddr = left
            .trim()
            .parse()
            .map_err(|_| format!("IP 地址不合法：{trimmed}"))?;
        let high: IpAddr = right
            .trim()
            .parse()
            .map_err(|_| format!("IP 地址不合法：{trimmed}"))?;
        if low.is_ipv4() != high.is_ipv4() {
            return Err(format!("IP 范围两端地址族必须一致：{trimmed}"));
        }
        if ip_number(low) > ip_number(high) {
            return Err(format!("IP 范围起点不能大于终点：{trimmed}"));
        }
        if let Some(reason) = forbidden_range(low, high) {
            return Err(format!("目标 IP 范围不能包含{reason}: {trimmed}"));
        }
        return Ok(IpRangeEntry {
            low,
            high,
            normalized: format!("{low}-{high}"),
        });
    }
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| format!("IP 地址不合法：{trimmed}"))?;
    if let Some(reason) = forbidden_range(ip, ip) {
        return Err(format!("目标 IP 不能是{reason}: {ip}"));
    }
    Ok(IpRangeEntry {
        low: ip,
        high: ip,
        normalized: ip.to_string(),
    })
}

pub fn ip_ranges_overlap(
    left_low: IpAddr,
    left_high: IpAddr,
    right_low: IpAddr,
    right_high: IpAddr,
) -> bool {
    if left_low.is_ipv4() != right_low.is_ipv4() {
        return false;
    }
    ip_number(left_low) <= ip_number(right_high) && ip_number(right_low) <= ip_number(left_high)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_cidr_and_dash_ranges() {
        let single = parse_ip_range_entry(" 203.0.113.9 ").unwrap();
        assert_eq!(single.normalized, "203.0.113.9");
        assert_eq!(single.low, single.high);

        let cidr = parse_ip_range_entry("192.168.1.1/24").unwrap();
        assert_eq!(cidr.normalized, "192.168.1.0/24");
        assert_eq!(cidr.low, "192.168.1.0".parse::<IpAddr>().unwrap());
        assert_eq!(cidr.high, "192.168.1.255".parse::<IpAddr>().unwrap());

        let v6 = parse_ip_range_entry("2001:db8::1/64").unwrap();
        assert_eq!(v6.normalized, "2001:db8::/64");

        let dash = parse_ip_range_entry("192.168.1.10 - 192.168.1.20").unwrap();
        assert_eq!(dash.normalized, "192.168.1.10-192.168.1.20");
        assert_eq!(dash.low, "192.168.1.10".parse::<IpAddr>().unwrap());
        assert_eq!(dash.high, "192.168.1.20".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn rejects_invalid_and_forbidden_ranges() {
        for bad in [
            "",
            "not-an-ip",
            "192.168.1.0/33",
            "2001:db8::/129",
            "192.168.1.0/24/8",
            "192.168.1.20-192.168.1.10",
            "192.168.1.1-2001:db8::1",
            "127.0.0.1/24",
            "0.0.0.0/0",
            "224.0.0.0/4",
            "::/0",
            "ff02::/16",
        ] {
            assert!(
                parse_ip_range_entry(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(ip_ranges_overlap(
            "192.168.1.0".parse().unwrap(),
            "192.168.1.255".parse().unwrap(),
            "192.168.1.128".parse().unwrap(),
            "192.168.2.10".parse().unwrap()
        ));
        assert!(!ip_ranges_overlap(
            "192.168.1.0".parse().unwrap(),
            "192.168.1.255".parse().unwrap(),
            "192.168.2.0".parse().unwrap(),
            "192.168.2.10".parse().unwrap()
        ));
    }
}
