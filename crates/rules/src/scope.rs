use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleProtocol {
    #[default]
    Any,
    Tcp,
    Udp,
}

impl RuleProtocol {
    pub fn from_token(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "" | "any" => Some(Self::Any),
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }

    pub fn token(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    pub const fn ip_protocol(self) -> Option<u8> {
        match self {
            Self::Any => None,
            Self::Tcp => Some(6),
            Self::Udp => Some(17),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RuleScope {
    pub protocol: RuleProtocol,
    pub port_from: u16,
    pub port_to: u16,
}

impl RuleScope {
    pub const ANY: Self = Self {
        protocol: RuleProtocol::Any,
        port_from: 0,
        port_to: 0,
    };

    pub fn new(protocol: RuleProtocol, port_from: u16, port_to: u16) -> Self {
        Self {
            protocol,
            port_from,
            port_to,
        }
    }

    pub fn has_port(self) -> bool {
        self.port_from > 0 || self.port_to > 0
    }

    pub fn is_any(self) -> bool {
        self.protocol == RuleProtocol::Any && !self.has_port()
    }

    pub fn validate(self) -> Result<(), String> {
        if self.has_port() && self.port_from == 0 {
            return Err("端口范围的起始值不能是 0。".to_string());
        }
        if self.has_port() && self.port_to == 0 {
            return Err("端口范围的结束值不能是 0。".to_string());
        }
        if self.has_port() && self.port_from > self.port_to {
            return Err("端口范围的起始值不能大于结束值。".to_string());
        }
        if self.has_port() && self.protocol == RuleProtocol::Any {
            return Err("指定端口时必须选择 TCP 或 UDP。".to_string());
        }
        Ok(())
    }

    pub fn encode(self) -> String {
        if self.is_any() {
            return String::new();
        }
        format!(
            "{}-{}-{}",
            self.protocol.token(),
            self.port_from,
            self.port_to
        )
    }

    pub fn parse(token: &str) -> Result<Self, String> {
        let token = token.trim();
        if token.is_empty() {
            return Ok(Self::ANY);
        }
        let parts: Vec<&str> = token.split('-').collect();
        if parts.len() != 3 && parts.len() != 4 {
            return Err(format!("作用范围格式不正确: {token}"));
        }
        let protocol = RuleProtocol::from_token(parts[0])
            .ok_or_else(|| format!("作用范围协议不认识: {}", parts[0]))?;
        let from: u16 = parts[1]
            .parse()
            .map_err(|_| format!("端口不合法: {}", parts[1]))?;
        let to: u16 = parts[2]
            .parse()
            .map_err(|_| format!("端口不合法: {}", parts[2]))?;
        let scope = Self::new(protocol, from, to);
        scope.validate()?;
        Ok(scope)
    }

    pub fn name_suffix(self) -> String {
        if self.is_any() {
            return String::new();
        }
        let mut out = String::new();
        if self.protocol != RuleProtocol::Any {
            out.push_str(self.protocol.token());
        }
        if self.has_port() {
            if self.port_from == self.port_to {
                out.push_str(&self.port_from.to_string());
            } else {
                out.push_str(&format!("{}-{}", self.port_from, self.port_to));
            }
        }
        out
    }
}

pub fn parse_scope_list(tokens: &[String]) -> Result<Vec<RuleScope>, String> {
    let mut scopes = Vec::new();
    for token in tokens {
        let scope = RuleScope::parse(token)?;
        if scope.is_any() {
            return Ok(Vec::new());
        }
        if !scopes.iter().any(|existing: &RuleScope| existing.encode() == scope.encode()) {
            scopes.push(scope);
        }
    }
    Ok(scopes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_scope_roundtrips_as_empty() {
        assert!(RuleScope::ANY.is_any());
        assert_eq!(RuleScope::ANY.encode(), "");
        assert_eq!(RuleScope::parse("").unwrap(), RuleScope::ANY);
        assert_eq!(RuleScope::parse("   ").unwrap(), RuleScope::ANY);
        assert_eq!(RuleScope::ANY.name_suffix(), "");
    }

    #[test]
    fn tcp_and_udp_scopes_roundtrip() {
        let tcp = RuleScope::new(RuleProtocol::Tcp, 443, 443);
        assert_eq!(tcp.encode(), "tcp-443-443");
        assert_eq!(RuleScope::parse("tcp-443-443").unwrap(), tcp);
        assert_eq!(tcp.name_suffix(), "tcp443");

        let udp = RuleScope::new(RuleProtocol::Udp, 8000, 8100);
        assert_eq!(udp.encode(), "udp-8000-8100");
        assert_eq!(RuleScope::parse("UDP-8000-8100").unwrap(), udp);
        assert_eq!(udp.name_suffix(), "udp8000-8100");
        // 兼容旧 4 段标记
        assert_eq!(RuleScope::parse("tcp-80-80-public").unwrap().port_from, 80);
    }

    #[test]
    fn invalid_scopes_are_rejected() {
        assert!(RuleScope::parse("tcp-0-443").is_err());
        assert!(RuleScope::parse("tcp-443-80").is_err());
        assert!(RuleScope::parse("icmp-1-2").is_err());
        assert!(RuleScope::parse("tcp-443").is_err());
        assert!(RuleScope::new(RuleProtocol::Any, 443, 443)
            .validate()
            .is_err());
        assert_eq!(RuleScope::new(RuleProtocol::Udp, 53, 53).validate(), Ok(()));
        assert_eq!(RuleProtocol::Tcp.ip_protocol(), Some(6));
        assert_eq!(RuleProtocol::Udp.ip_protocol(), Some(17));
        assert_eq!(RuleProtocol::Any.ip_protocol(), None);
    }
}
