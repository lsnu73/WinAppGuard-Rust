use crate::model::{RuleAction, RuleDirection};
use crate::scope::RuleScope;
use sha2::{Digest, Sha256};
use std::path::Path;

pub const RULE_PREFIX: &str = "AppGuard_";
pub const RULE_PREFIX_BLOCK: &str = "AppGuard_Block_";
pub const RULE_PREFIX_ALLOW: &str = "AppGuard_Allow_";
pub const RULE_PREFIX_BLOCK_IP: &str = "AppGuard_BlockIp_";
pub const RULE_PREFIX_POLICY_ALLOW: &str = "AppGuard_PolicyAllow_";
pub const RULE_PREFIX_POLICY_BLOCK: &str = "AppGuard_PolicyBlock_";

pub fn build_program_rule_name(action: RuleAction, program_path: &str, scope: RuleScope) -> String {
    let prefix = match action {
        RuleAction::Block => RULE_PREFIX_BLOCK,
        RuleAction::Allow => RULE_PREFIX_ALLOW,
    };
    let file_name = Path::new(program_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut safe: String = file_name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.chars().count() > 40 {
        safe = safe.chars().take(40).collect();
    }
    let base = format!("{prefix}{safe}_{}", short_hash(program_path));
    let suffix = scope.name_suffix();
    if suffix.is_empty() {
        base
    } else {
        format!("{base}_{suffix}")
    }
}

/// 带目标 IP 的程序规则名：无目标 IP 时与原 `build_program_rule_name` 完全一致，
/// 有目标 IP 时追加稳定的 `_to_<规范化 IP>` 后缀。
pub fn build_program_rule_name_target(
    action: RuleAction,
    program_path: &str,
    scope: RuleScope,
    remote_ip: &str,
) -> String {
    let base = build_program_rule_name(action, program_path, scope);
    let trimmed = remote_ip.trim();
    if trimmed.is_empty() {
        return base;
    }
    let normalized = match trimmed.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => trimmed.to_ascii_lowercase(),
    };
    let mut safe: String = normalized
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if safe.chars().count() > 45 {
        safe = safe.chars().take(45).collect();
    }
    format!("{base}_to_{safe}")
}

pub fn build_ip_rule_name(address: &str) -> String {
    format!("{RULE_PREFIX_BLOCK_IP}{address}")
}

pub fn build_policy_rule_name(
    action: RuleAction,
    all_programs: bool,
    programs: &[String],
    remote_ips: &[String],
    exclude_ips: &[String],
    scopes: &[RuleScope],
    direction: RuleDirection,
) -> String {
    let prefix = match action {
        RuleAction::Allow => RULE_PREFIX_POLICY_ALLOW,
        RuleAction::Block => RULE_PREFIX_POLICY_BLOCK,
    };
    let raw_label = if all_programs {
        "all".to_string()
    } else if let Some(first) = programs.first() {
        Path::new(first)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "program".to_string())
    } else if let Some(first) = remote_ips.first() {
        first.clone()
    } else {
        "rule".to_string()
    };
    let mut safe: String = raw_label
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.chars().count() > 32 {
        safe = safe.chars().take(32).collect();
    }
    let mut program_keys: Vec<String> = programs.iter().map(|p| p.to_lowercase()).collect();
    program_keys.sort();
    let mut ip_keys: Vec<String> = remote_ips
        .iter()
        .map(|ip| {
            ip.trim()
                .parse::<std::net::IpAddr>()
                .map(|addr| addr.to_string())
                .unwrap_or_else(|_| ip.trim().to_lowercase())
        })
        .collect();
    ip_keys.sort();
    let mut scope_keys: Vec<String> = scopes.iter().map(|scope| scope.encode()).collect();
    scope_keys.sort();
    let mut exclude_keys: Vec<String> = exclude_ips
        .iter()
        .map(|ip| ip.trim().to_lowercase())
        .collect();
    exclude_keys.sort();
    let program_seed = if all_programs {
        "all".to_string()
    } else {
        program_keys.join(",")
    };
    let seed = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        action.as_str(),
        program_seed,
        ip_keys.join(","),
        exclude_keys.join(","),
        scope_keys.join(","),
        direction.as_str(),
        if all_programs { "all" } else { "programs" }
    );
    format!("{prefix}{safe}_{}", short_hash(&seed))
}

pub fn short_hash(value: &str) -> String {
    let digest = Sha256::digest(value.to_lowercase().as_bytes());
    let bytes: Vec<String> = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    bytes.concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::RuleProtocol;

    #[test]
    fn program_rule_names_are_deterministic_and_sanitized() {
        let block = build_program_rule_name(
            RuleAction::Block,
            r"C:\Program Files\Chrome\chrome.exe",
            RuleScope::ANY,
        );
        let allow = build_program_rule_name(
            RuleAction::Allow,
            r"C:\Program Files\Chrome\chrome.exe",
            RuleScope::ANY,
        );
        assert!(block.starts_with("AppGuard_Block_chrome.exe_"));
        assert!(allow.starts_with("AppGuard_Allow_chrome.exe_"));
        assert_ne!(block, allow);
        assert_eq!(
            build_program_rule_name(
                RuleAction::Block,
                r"c:\program files\chrome\CHROME.EXE",
                RuleScope::ANY,
            ),
            block,
            "路径大小写不改变规则名"
        );
        assert!(block.ends_with(&short_hash(r"C:\Program Files\Chrome\chrome.exe")));
    }

    #[test]
    fn scope_and_ip_rules_have_distinct_names() {
        let scope = RuleScope::new(RuleProtocol::Tcp, 443, 443);
        let scoped = build_program_rule_name(RuleAction::Allow, r"C:\Tools\a.exe", scope);
        let any = build_program_rule_name(RuleAction::Allow, r"C:\Tools\a.exe", RuleScope::ANY);
        assert_ne!(scoped, any);
        assert!(scoped.ends_with("_tcp443"));
        assert_eq!(build_ip_rule_name("1.2.3.4"), "AppGuard_BlockIp_1.2.3.4");
    }

    #[test]
    fn long_file_names_are_truncated() {
        let long = format!(r"C:\Tools\{}.exe", "a".repeat(80));
        let name = build_program_rule_name(RuleAction::Block, &long, RuleScope::ANY);
        let file_part = name
            .strip_prefix(RULE_PREFIX_BLOCK)
            .unwrap()
            .split('_')
            .next()
            .unwrap();
        assert!(file_part.chars().count() <= 40);
    }

    #[test]
    fn target_names_extend_base_only_when_remote_ip_present() {
        let path = r"C:\Program Files\Chrome\chrome.exe";
        let base = build_program_rule_name(RuleAction::Block, path, RuleScope::ANY);
        assert_eq!(
            build_program_rule_name_target(RuleAction::Block, path, RuleScope::ANY, ""),
            base
        );
        assert_eq!(
            build_program_rule_name_target(RuleAction::Block, path, RuleScope::ANY, "   "),
            base
        );

        let target =
            build_program_rule_name_target(RuleAction::Block, path, RuleScope::ANY, "203.0.113.9");
        assert!(target.starts_with(&base));
        assert!(target.ends_with("_to_203.0.113.9"));
    }

    #[test]
    fn target_names_are_stable_and_distinguish_ips_and_scopes() {
        let path = r"C:\Tools\a.exe";
        let v4_a =
            build_program_rule_name_target(RuleAction::Allow, path, RuleScope::ANY, "203.0.113.9");
        let v4_b = build_program_rule_name_target(
            RuleAction::Allow,
            path,
            RuleScope::ANY,
            " 203.0.113.10 ",
        );
        assert_ne!(v4_a, v4_b);
        assert_eq!(
            v4_a,
            build_program_rule_name_target(RuleAction::Allow, path, RuleScope::ANY, "203.0.113.9")
        );

        let v6_lower =
            build_program_rule_name_target(RuleAction::Block, path, RuleScope::ANY, "2001:db8::1");
        let v6_upper =
            build_program_rule_name_target(RuleAction::Block, path, RuleScope::ANY, "2001:DB8::1");
        assert_eq!(v6_lower, v6_upper, "IPv6 大小写应规范化为同名");
        assert!(!v6_lower.contains(':'), "IPv6 冒号应替换为连字符");
        assert!(v6_lower.ends_with("_to_2001-db8--1"));
        assert_ne!(v6_lower, v4_a);

        let scope = RuleScope::new(RuleProtocol::Tcp, 443, 443);
        let scoped_v6 =
            build_program_rule_name_target(RuleAction::Allow, path, scope, "2001:db8::1");
        let any_v6 =
            build_program_rule_name_target(RuleAction::Allow, path, RuleScope::ANY, "2001:db8::1");
        assert_ne!(scoped_v6, any_v6);
    }
}
