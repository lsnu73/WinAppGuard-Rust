use crate::policy::{AccessLevel, CommandDecl};

/// 握手命令（P9 受保护模式接入签名后真正实现；P0 防御性拒绝）。
pub const AUTH_CHALLENGE: &str = "auth.challenge";
pub const PING: &str = "ping";
pub const STATUS: &str = "status";

/// 新程序隔离命令：唯一允许 `OwnerTemporaryWfp` 策略的命令前缀（P4 实现）。
pub const GUARD_NEW_PROGRAM_BLOCK: &str = "guard.new-program.block";
pub const GUARD_NEW_PROGRAM_RELEASE: &str = "guard.new-program.release";

/// 规则只读查询。
pub const RULES_LIST: &str = "rules.list";
pub const RULES_EXPORT: &str = "rules.export";

/// 规则写命令（Write 权限，需要提权客户端）。
pub const RULES_ADD_PROGRAM: &str = "write.rules.addProgram";
pub const RULES_ADD_IP: &str = "write.rules.addIp";
pub const RULES_ADD_FOLDER: &str = "write.rules.addFolder";
pub const RULES_DELETE: &str = "write.rules.delete";
pub const RULES_DELETE_FOR_PROGRAM: &str = "write.rules.deleteForProgram";
pub const RULES_DELETE_FOR_GROUP: &str = "write.rules.deleteForGroup";
pub const RULES_CLEAR_BLOCKLIST: &str = "write.rules.clearBlocklist";
pub const RULES_CLEAR_WHITELIST: &str = "write.rules.clearWhitelist";
pub const RULES_CLEAR_ALL: &str = "write.rules.clearAll";
pub const RULES_SET_GROUP: &str = "write.rules.setGroup";
pub const RULES_IMPORT: &str = "write.rules.import";
pub const RULES_PURGE_EXPIRED: &str = "write.rules.purgeExpired";

/// 审计、DNS 与本机配置完整性（P2）。
pub const QUERY_AUDIT: &str = "query.audit";
pub const AUDIT_CONFIGURE: &str = "write.audit.configure";
pub const AUDIT_CLEAR: &str = "write.audit.clear";
pub const QUERY_DNS: &str = "query.dns";
pub const CLEAR_DNS: &str = "write.dns.clear";
pub const QUERY_CONFIG_INTEGRITY: &str = "query.config-integrity";
pub const CLEAR_CONFIG_INTEGRITY: &str = "write.config-integrity.clear";
pub const REBASELINE_CONFIG_INTEGRITY: &str = "write.config-integrity.rebaseline";

/// 流量统计（P3）。
pub const QUERY_TRAFFIC: &str = "query.traffic";
pub const CLEAR_TRAFFIC: &str = "write.traffic.clear";
pub const CONFIGURE_TRAFFIC: &str = "write.traffic.configure";

/// 反扫描（P5）。
pub const QUERY_ANTISCAN: &str = "query.antiscan";
pub const CONFIGURE_ANTISCAN: &str = "write.antiscan.configure";
pub const RELEASE_ANTISCAN_BLOCK: &str = "write.antiscan.release";
pub const CLEAR_ANTISCAN: &str = "write.antiscan.clear";

/// 局域网安全（P6）。
pub const QUERY_LAN: &str = "query.lan";
pub const SCAN_LAN: &str = "lan.scan";
pub const STOP_LAN_SCAN: &str = "lan.scan.stop";
pub const CONFIGURE_LAN: &str = "write.lan.configure";
pub const CLEAR_LAN: &str = "write.lan.clear";
pub const TRUST_LAN: &str = "write.lan.trust";
pub const UNTRUST_LAN: &str = "write.lan.untrust";
pub const BLOCK_LAN_DHCP: &str = "write.lan.block";
pub const RESET_LAN_BASELINE: &str = "write.lan.reset-baseline";
pub const QUERY_DNS_SECURITY: &str = "query.dns-security";
pub const CLEAR_DNS_SECURITY: &str = "write.dns-security.clear";
pub const QUERY_IPV6_SECURITY: &str = "query.ipv6-security";
pub const CLEAR_IPV6_SECURITY: &str = "write.ipv6-security.clear";
pub const TRUST_IPV6: &str = "write.ipv6-security.trust";
pub const RESET_IPV6_BASELINE: &str = "write.ipv6-security.reset-baseline";
pub const BLOCK_IPV6: &str = "write.ipv6-security.block";
pub const QUERY_NAME_RESOLUTION: &str = "query.name-resolution";
pub const CLEAR_NAME_RESOLUTION: &str = "write.name-resolution.clear";

/// 严格模式与临时锁网。
pub const STRICT_ENABLE: &str = "write.strict.enable";
pub const STRICT_DISABLE: &str = "write.strict.disable";
pub const STRICT_REFRESH: &str = "write.strict.refresh";
pub const STRICT_LOCKDOWN: &str = "write.strict.lockdown";

/// 当前协议版本声明的全部命令。`CommandPolicyTable` 启动期会校验
/// “声明命令集合 == 已注册 Handler 集合”。
pub const DECLARED_COMMANDS: &[CommandDecl] = &[
    CommandDecl::new(AUTH_CHALLENGE, "control-plane", AccessLevel::Read),
    CommandDecl::new(PING, "system", AccessLevel::Read),
    CommandDecl::new(STATUS, "system", AccessLevel::Read),
    CommandDecl::new(RULES_LIST, "rules", AccessLevel::Read),
    CommandDecl::new(RULES_EXPORT, "rules", AccessLevel::Read),
    CommandDecl::new(RULES_ADD_PROGRAM, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_ADD_IP, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_ADD_FOLDER, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_DELETE, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_DELETE_FOR_PROGRAM, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_DELETE_FOR_GROUP, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_CLEAR_BLOCKLIST, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_CLEAR_WHITELIST, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_CLEAR_ALL, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_SET_GROUP, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_IMPORT, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_PURGE_EXPIRED, "rules", AccessLevel::Write),
    CommandDecl::new(STRICT_ENABLE, "strict", AccessLevel::Write),
    CommandDecl::new(STRICT_DISABLE, "strict", AccessLevel::Write),
    CommandDecl::new(STRICT_REFRESH, "strict", AccessLevel::Write),
    CommandDecl::new(STRICT_LOCKDOWN, "strict", AccessLevel::Write),
    CommandDecl::new(QUERY_AUDIT, "audit", AccessLevel::Read),
    CommandDecl::new(AUDIT_CONFIGURE, "audit", AccessLevel::Write),
    CommandDecl::new(AUDIT_CLEAR, "audit", AccessLevel::Write),
    CommandDecl::new(QUERY_DNS, "dns", AccessLevel::Read),
    CommandDecl::new(CLEAR_DNS, "dns", AccessLevel::Write),
    CommandDecl::new(
        QUERY_CONFIG_INTEGRITY,
        "config-integrity",
        AccessLevel::Read,
    ),
    CommandDecl::new(
        CLEAR_CONFIG_INTEGRITY,
        "config-integrity",
        AccessLevel::Write,
    ),
    CommandDecl::new(
        REBASELINE_CONFIG_INTEGRITY,
        "config-integrity",
        AccessLevel::Write,
    ),
    CommandDecl::new(QUERY_TRAFFIC, "traffic", AccessLevel::Read),
    CommandDecl::new(CLEAR_TRAFFIC, "traffic", AccessLevel::Write),
    CommandDecl::new(CONFIGURE_TRAFFIC, "traffic", AccessLevel::Write),
    CommandDecl::new(
        GUARD_NEW_PROGRAM_BLOCK,
        "new-program-guard",
        AccessLevel::OwnerTemporaryWfp,
    ),
    CommandDecl::new(
        GUARD_NEW_PROGRAM_RELEASE,
        "new-program-guard",
        AccessLevel::OwnerTemporaryWfp,
    ),
    CommandDecl::new(QUERY_ANTISCAN, "antiscan", AccessLevel::Read),
    CommandDecl::new(CONFIGURE_ANTISCAN, "antiscan", AccessLevel::Write),
    CommandDecl::new(RELEASE_ANTISCAN_BLOCK, "antiscan", AccessLevel::Write),
    CommandDecl::new(CLEAR_ANTISCAN, "antiscan", AccessLevel::Write),
    CommandDecl::new(QUERY_LAN, "lan", AccessLevel::Read),
    CommandDecl::new(SCAN_LAN, "lan", AccessLevel::Read),
    CommandDecl::new(STOP_LAN_SCAN, "lan", AccessLevel::Read),
    CommandDecl::new(CONFIGURE_LAN, "lan", AccessLevel::Write),
    CommandDecl::new(CLEAR_LAN, "lan", AccessLevel::Write),
    CommandDecl::new(TRUST_LAN, "lan", AccessLevel::Write),
    CommandDecl::new(UNTRUST_LAN, "lan", AccessLevel::Write),
    CommandDecl::new(BLOCK_LAN_DHCP, "lan", AccessLevel::Write),
    CommandDecl::new(RESET_LAN_BASELINE, "lan", AccessLevel::Write),
    CommandDecl::new(QUERY_DNS_SECURITY, "dns-security", AccessLevel::Read),
    CommandDecl::new(CLEAR_DNS_SECURITY, "dns-security", AccessLevel::Write),
    CommandDecl::new(QUERY_IPV6_SECURITY, "ipv6-security", AccessLevel::Read),
    CommandDecl::new(CLEAR_IPV6_SECURITY, "ipv6-security", AccessLevel::Write),
    CommandDecl::new(TRUST_IPV6, "ipv6-security", AccessLevel::Write),
    CommandDecl::new(RESET_IPV6_BASELINE, "ipv6-security", AccessLevel::Write),
    CommandDecl::new(BLOCK_IPV6, "ipv6-security", AccessLevel::Write),
    CommandDecl::new(QUERY_NAME_RESOLUTION, "name-resolution", AccessLevel::Read),
    CommandDecl::new(CLEAR_NAME_RESOLUTION, "name-resolution", AccessLevel::Write),
];

pub fn declared_commands() -> &'static [CommandDecl] {
    DECLARED_COMMANDS
}

pub fn is_guard_new_program_command(name: &str) -> bool {
    name == GUARD_NEW_PROGRAM_BLOCK || name == GUARD_NEW_PROGRAM_RELEASE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_commands_are_exposed_verbatim() {
        assert_eq!(declared_commands(), DECLARED_COMMANDS);
        assert!(declared_commands().len() > 3);
        assert!(declared_commands().iter().any(|c| c.name == STATUS));
        assert!(declared_commands().iter().any(|c| c.name == RULES_LIST));
        assert!(declared_commands()
            .iter()
            .any(|c| c.name == STRICT_LOCKDOWN));
        assert!(declared_commands().iter().all(|c| !c.name.is_empty()));
    }

    #[test]
    fn rule_and_strict_commands_have_write_policy() {
        for command in [
            RULES_ADD_PROGRAM,
            RULES_ADD_IP,
            RULES_ADD_FOLDER,
            RULES_DELETE,
            RULES_IMPORT,
            RULES_CLEAR_ALL,
            STRICT_ENABLE,
            STRICT_DISABLE,
            STRICT_LOCKDOWN,
        ] {
            let decl = DECLARED_COMMANDS
                .iter()
                .find(|c| c.name == command)
                .expect("declared");
            assert_eq!(decl.policy, AccessLevel::Write, "{command}");
        }
        for command in [RULES_LIST, RULES_EXPORT] {
            let decl = DECLARED_COMMANDS
                .iter()
                .find(|c| c.name == command)
                .expect("declared");
            assert_eq!(decl.policy, AccessLevel::Read, "{command}");
        }
    }

    #[test]
    fn guard_new_program_predicate_matches_exact_names_only() {
        assert!(is_guard_new_program_command(GUARD_NEW_PROGRAM_BLOCK));
        assert!(is_guard_new_program_command(GUARD_NEW_PROGRAM_RELEASE));
        assert!(!is_guard_new_program_command("guard.new-program"));
        assert!(!is_guard_new_program_command(
            "guard.new-program.block.extra"
        ));
        assert!(!is_guard_new_program_command(""));
        assert!(!is_guard_new_program_command(STATUS));
    }
}
