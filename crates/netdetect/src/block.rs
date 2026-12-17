//! 手动拦截目标校验：只允许合法的 IP / IP:端口 / 五元组，拒绝 loopback、组播与未指定地址。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::NetDetectError;

fn invalid(msg: impl Into<String>) -> NetDetectError {
    NetDetectError::InvalidInput(msg.into())
}

/// 校验并规范化拦截目标。
///
/// `kind`：`ip` / `ip-port` / `connection`。
/// 目标格式：`1.2.3.4`、`1.2.3.4:443`、`tcp/1.2.3.4:443`、
/// 以及原 C# 的 `IP|端口|TCP/UDP`、`协议|本机IP|本机端口|远端IP|远端端口`。
/// 返回 `(ip, port, protocol)`：`ip` 范围端口为 0，协议为可选的 6(TCP)/17(UDP)。
pub fn validate_network_block(
    kind: &str,
    target: &str,
) -> Result<(String, u16, Option<u8>), NetDetectError> {
    let kind_norm = kind.trim().to_ascii_lowercase();
    let target = target.trim();
    if target.is_empty() {
        return Err(invalid("block target is empty"));
    }

    match kind_norm.as_str() {
        "ip" => {
            if target.contains('/') || target.contains('|') {
                return Err(invalid("ip target must be a bare IP address"));
            }
            let addr = parse_ip(target)?;
            ensure_allowed(addr)?;
            Ok((addr.to_string(), 0, None))
        }
        "ip-port" => {
            let (addr, port, protocol) = parse_endpoint_target(target)?;
            ensure_allowed(addr)?;
            Ok((addr.to_string(), port, protocol))
        }
        "connection" => {
            if target.contains('|') {
                let parts: Vec<&str> = target.split('|').map(str::trim).collect();
                if parts.len() < 5 {
                    return Err(invalid(
                        "connection target must be proto|local_ip|local_port|remote_ip|remote_port",
                    ));
                }
                let protocol = parse_protocol_required(parts[0])?;
                let local_ip = parse_ip(parts[1])?;
                let local_port = parse_port(parts[2], false)?;
                let remote_ip = parse_ip(parts[3])?;
                let remote_port = parse_port(parts[4], true)?;
                let _ = (local_ip, local_port);
                ensure_allowed(remote_ip)?;
                Ok((remote_ip.to_string(), remote_port, Some(protocol)))
            } else {
                let (addr, port, protocol) = parse_endpoint_target(target)?;
                ensure_allowed(addr)?;
                Ok((addr.to_string(), port, protocol))
            }
        }
        _ => Err(invalid("block kind must be ip, ip-port, or connection")),
    }
}

fn parse_endpoint_target(target: &str) -> Result<(IpAddr, u16, Option<u8>), NetDetectError> {
    if target.contains('|') {
        let parts: Vec<&str> = target.split('|').map(str::trim).collect();
        if parts.len() < 2 {
            return Err(invalid("ip-port target must contain IP and port"));
        }
        let addr = parse_ip(parts[0])?;
        let port = parse_port(parts[1], true)?;
        let protocol = match parts.get(2).map(|p| p.trim()).filter(|p| !p.is_empty()) {
            Some(proto) => Some(parse_protocol_required(proto)?),
            None => None,
        };
        return Ok((addr, port, protocol));
    }

    let (protocol, rest) = match target.split_once('/') {
        Some((proto, rest)) => (Some(parse_protocol_required(proto)?), rest.trim()),
        None => (None, target),
    };

    let (host, port_text) = split_host_port(rest)?;
    let addr = parse_ip(host)?;
    let port = parse_port(port_text, true)?;
    Ok((addr, port, protocol))
}

fn split_host_port(rest: &str) -> Result<(&str, &str), NetDetectError> {
    if let Some(after_bracket) = rest.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| invalid("invalid bracketed IP address"))?;
        let host = &after_bracket[..end];
        let remainder = &after_bracket[end + 1..];
        let port = remainder
            .strip_prefix(':')
            .ok_or_else(|| invalid("missing port"))?;
        Ok((host, port))
    } else {
        let (host, port) = rest
            .rsplit_once(':')
            .ok_or_else(|| invalid("missing port"))?;
        if host.contains(':') {
            return Err(invalid("IPv6 address must be bracketed when using a port"));
        }
        Ok((host, port))
    }
}

fn parse_ip(text: &str) -> Result<IpAddr, NetDetectError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(invalid("IP address is empty"));
    }
    trimmed
        .parse::<IpAddr>()
        .map_err(|_| invalid(format!("invalid IP address: {trimmed}")))
}

fn parse_port(text: &str, require_nonzero: bool) -> Result<u16, NetDetectError> {
    let trimmed = text.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(format!("invalid port: {trimmed}")));
    }
    let port = trimmed
        .parse::<u16>()
        .map_err(|_| invalid(format!("invalid port: {trimmed}")))?;
    if require_nonzero && port == 0 {
        return Err(invalid("port must be 1-65535"));
    }
    Ok(port)
}

fn parse_protocol_required(text: &str) -> Result<u8, NetDetectError> {
    match text.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(6),
        "udp" => Ok(17),
        other => Err(invalid(format!("unsupported protocol: {other}"))),
    }
}

fn ensure_allowed(addr: IpAddr) -> Result<(), NetDetectError> {
    match addr {
        IpAddr::V4(v4) => ensure_allowed_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return ensure_allowed_v4(mapped);
            }
            ensure_allowed_v6(v6)
        }
    }
}

fn ensure_allowed_v4(v4: Ipv4Addr) -> Result<(), NetDetectError> {
    let b = v4.octets();
    if v4.is_loopback() || b[0] == 0 || b[0] >= 224 {
        return Err(invalid(
            "refusing to block loopback, multicast, broadcast, or unspecified address",
        ));
    }
    Ok(())
}

fn ensure_allowed_v6(v6: Ipv6Addr) -> Result<(), NetDetectError> {
    let segments = v6.segments();
    let link_local = (segments[0] & 0xffc0) == 0xfe80;
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || link_local {
        return Err(invalid(
            "refusing to block loopback, multicast, or unspecified address",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ip_kind() {
        assert_eq!(
            validate_network_block("ip", "203.0.113.10").unwrap(),
            ("203.0.113.10".to_string(), 0, None)
        );
        assert_eq!(
            validate_network_block("IP", " 10.0.0.5 ").unwrap(),
            ("10.0.0.5".to_string(), 0, None)
        );
        assert_eq!(
            validate_network_block("ip", "2001:db8::1").unwrap(),
            ("2001:db8::1".to_string(), 0, None)
        );
        for bad in [
            "",
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "999.1.1.1",
            "1.2.3.4:443",
            "::1",
            "::",
            "ff02::1",
            "fe80::1",
        ] {
            assert!(validate_network_block("ip", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn validates_ip_port_kind() {
        assert_eq!(
            validate_network_block("ip-port", "1.2.3.4:443").unwrap(),
            ("1.2.3.4".to_string(), 443, None)
        );
        assert_eq!(
            validate_network_block("ip-port", "tcp/1.2.3.4:443").unwrap(),
            ("1.2.3.4".to_string(), 443, Some(6))
        );
        assert_eq!(
            validate_network_block("ip-port", "UDP/1.2.3.4:53").unwrap(),
            ("1.2.3.4".to_string(), 53, Some(17))
        );
        assert_eq!(
            validate_network_block("ip-port", "1.2.3.4|8443|TCP").unwrap(),
            ("1.2.3.4".to_string(), 8443, Some(6))
        );
        assert_eq!(
            validate_network_block("ip-port", "[2001:db8::1]:443").unwrap(),
            ("2001:db8::1".to_string(), 443, None)
        );
        for bad in [
            "1.2.3.4",
            "1.2.3.4:0",
            "1.2.3.4:65536",
            "1.2.3.4:-1",
            "1.2.3.4:abc",
            "127.0.0.1:443",
            "224.0.0.1:443",
            "0.0.0.0:443",
            "999.1.1.1:443",
            "icmp/1.2.3.4:443",
            "tcp/1.2.3.4",
            "1.2.3.4|0|TCP",
        ] {
            assert!(validate_network_block("ip-port", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn validates_connection_kind() {
        assert_eq!(
            validate_network_block("connection", "tcp/1.2.3.4:443").unwrap(),
            ("1.2.3.4".to_string(), 443, Some(6))
        );
        assert_eq!(
            validate_network_block("connection", "udp/1.2.3.4:53").unwrap(),
            ("1.2.3.4".to_string(), 53, Some(17))
        );
        assert_eq!(
            validate_network_block("connection", "tcp|10.0.0.5|50000|1.2.3.4|443").unwrap(),
            ("1.2.3.4".to_string(), 443, Some(6))
        );
        assert_eq!(
            validate_network_block("connection", "udp|10.0.0.5|0|1.2.3.4|53").unwrap(),
            ("1.2.3.4".to_string(), 53, Some(17))
        );
        for bad in [
            "tcp|10.0.0.5|50000|127.0.0.1|443",
            "icmp|10.0.0.5|50000|1.2.3.4|443",
            "tcp|10.0.0.5|50000|1.2.3.4|0",
            "tcp|10.0.0.5|50000|1.2.3.4",
            "tcp/127.0.0.1:443",
            "tcp/1.2.3.4:0",
            "bad/1.2.3.4:443",
        ] {
            assert!(validate_network_block("connection", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_unknown_kind_and_empty_target() {
        assert!(validate_network_block("process", "1.2.3.4").is_err());
        assert!(validate_network_block("", "1.2.3.4").is_err());
        assert!(validate_network_block("ip", "").is_err());
        assert!(validate_network_block("ip-port", "   ").is_err());
    }
}
