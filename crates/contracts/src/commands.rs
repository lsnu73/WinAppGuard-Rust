use crate::policy::{AccessLevel, CommandDecl};

/// 握手命令（P9 受保护模式接入签名后真正实现；P0 防御性拒绝）。
pub const AUTH_CHALLENGE: &str = "auth.challenge";
pub const AUTH_CHECK: &str = "auth.check";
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
pub const RULES_DELETE_INVALID: &str = "write.rules.deleteInvalid";
pub const RULES_DELETE_INVALID_PROGRAM: &str = "write.rules.deleteInvalidProgram";
pub const RULES_SET_GROUP: &str = "write.rules.setGroup";
pub const RULES_IMPORT: &str = "write.rules.import";
pub const RULES_PURGE_EXPIRED: &str = "write.rules.purgeExpired";
pub const RULES_SAVE_POLICY: &str = "write.rules.savePolicy";
pub const RULES_SET_ENABLED: &str = "write.rules.setEnabled";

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

/// IDS 与网络检测（P7）。
pub const QUERY_IDS_ALERTS: &str = "query.ids.alerts";
pub const CONFIGURE_IDS: &str = "write.ids.configure";
pub const ACK_IDS_ALERT: &str = "write.ids.ack";
pub const SUPPRESS_IDS_ALERT: &str = "write.ids.suppress";
pub const CLEAR_IDS: &str = "write.ids.clear";
pub const BLOCK_IDS_ALERT: &str = "write.ids.block";
pub const IMPORT_IDS_IOC: &str = "write.ids.import-ioc";
pub const ALERT_IDS_ACK: &str = "alert.ids.ack";
pub const ALERT_IDS_ACK_ALL: &str = "alert.ids.ack-all";
pub const ALERT_IDS_SUPPRESS: &str = "alert.ids.suppress";
pub const ALERT_IDS_CLEAR: &str = "alert.ids.clear";
pub const QUERY_NETWORK_DETECTION: &str = "query.network-detection";
pub const CONFIGURE_NETWORK_DETECTION: &str = "write.network-detection.configure";
pub const ACK_NETWORK_ALERT: &str = "write.network-detection.ack";
pub const CLEAR_NETWORK_ALERTS: &str = "write.network-detection.clear";
pub const BLOCK_NETWORK_ALERT: &str = "write.network-detection.block";
pub const RELEASE_NETWORK_BLOCK: &str = "write.network-detection.release";
pub const RELEASE_ALL_NETWORK_BLOCKS: &str = "write.network-detection.release-all";
pub const IMPORT_NETWORK_RULES: &str = "write.network-detection.import-rules";
pub const SET_NETWORK_SURICATA: &str = "write.network-detection.set-suricata";
pub const ALERT_NETWORK_ACK: &str = "alert.network.ack";
pub const ALERT_NETWORK_ACK_ALL: &str = "alert.network.ack-all";
pub const ALERT_NETWORK_CLEAR: &str = "alert.network.clear";
pub const QUERY_PROCESS_PATHS: &str = "query.process.paths";
pub const QUERY_PROCESS_PROFILES: &str = "query.process.profiles";
pub const QUERY_NETWORK_PERMISSIONS: &str = "query.network-permissions";

/// 独立可选 DNS 监控（DNS 绕过计数 + DNS TTL 追踪）。
pub const QUERY_DNS_MONITOR: &str = "query.dns-monitor";
pub const CONFIGURE_DNS_MONITOR: &str = "write.dns-monitor.configure";

/// 事件链（P8）。
pub const QUERY_INCIDENTS: &str = "query.incidents";
pub const QUERY_INCIDENT: &str = "query.incident";
pub const CONFIGURE_INCIDENTS: &str = "write.incident.configure";
pub const INCIDENT_VERDICT: &str = "write.incident.verdict";

/// 首次联网拦截询问（新增交互式防火墙功能）。
pub const QUERY_FIRST_REQUEST_PROMPTS: &str = "query.first-request-prompts";
pub const CONFIGURE_FIRST_REQUEST_PROMPTS: &str = "write.first-request-prompt.configure";
pub const DECIDE_FIRST_REQUEST_PROMPT: &str = "write.first-request-prompt.decide";

/// 严格模式与临时锁网。
pub const STRICT_ENABLE: &str = "write.strict.enable";
pub const STRICT_DISABLE: &str = "write.strict.disable";
pub const STRICT_REFRESH: &str = "write.strict.refresh";
pub const STRICT_LOCKDOWN: &str = "write.strict.lockdown";

/// 测试数据清理。
pub const CLEANUP_TEST_DATA: &str = "write.cleanup.test-data";

/// 健康度总控：统一切换各功能开关。
pub const SET_FEATURE_ENABLED: &str = "write.feature.set-enabled";

/// 当前协议版本声明的全部命令。`CommandPolicyTable` 启动期会校验
/// “声明命令集合 == 已注册 Handler 集合”。
pub const DECLARED_COMMANDS: &[CommandDecl] = &[
    CommandDecl::new(AUTH_CHALLENGE, "control-plane", AccessLevel::Read),
    CommandDecl::new(AUTH_CHECK, "control-plane", AccessLevel::Read),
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
    CommandDecl::new(RULES_DELETE_INVALID, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_DELETE_INVALID_PROGRAM, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_SET_GROUP, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_IMPORT, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_PURGE_EXPIRED, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_SAVE_POLICY, "rules", AccessLevel::Write),
    CommandDecl::new(RULES_SET_ENABLED, "rules", AccessLevel::Write),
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
    CommandDecl::new(QUERY_IDS_ALERTS, "ids", AccessLevel::Read),
    CommandDecl::new(CONFIGURE_IDS, "ids", AccessLevel::Write),
    CommandDecl::new(ACK_IDS_ALERT, "ids", AccessLevel::Write),
    CommandDecl::new(SUPPRESS_IDS_ALERT, "ids", AccessLevel::Write),
    CommandDecl::new(CLEAR_IDS, "ids", AccessLevel::Write),
    CommandDecl::new(BLOCK_IDS_ALERT, "ids", AccessLevel::Write),
    CommandDecl::new(IMPORT_IDS_IOC, "ids", AccessLevel::Write),
    CommandDecl::new(ALERT_IDS_ACK, "ids", AccessLevel::Alert),
    CommandDecl::new(ALERT_IDS_ACK_ALL, "ids", AccessLevel::Alert),
    CommandDecl::new(ALERT_IDS_SUPPRESS, "ids", AccessLevel::Alert),
    CommandDecl::new(ALERT_IDS_CLEAR, "ids", AccessLevel::Alert),
    CommandDecl::new(QUERY_NETWORK_DETECTION, "network", AccessLevel::Read),
    CommandDecl::new(CONFIGURE_NETWORK_DETECTION, "network", AccessLevel::Write),
    CommandDecl::new(ACK_NETWORK_ALERT, "network", AccessLevel::Write),
    CommandDecl::new(CLEAR_NETWORK_ALERTS, "network", AccessLevel::Write),
    CommandDecl::new(BLOCK_NETWORK_ALERT, "network", AccessLevel::Write),
    CommandDecl::new(RELEASE_NETWORK_BLOCK, "network", AccessLevel::Write),
    CommandDecl::new(RELEASE_ALL_NETWORK_BLOCKS, "network", AccessLevel::Write),
    CommandDecl::new(IMPORT_NETWORK_RULES, "network", AccessLevel::Write),
    CommandDecl::new(SET_NETWORK_SURICATA, "network", AccessLevel::Write),
    CommandDecl::new(ALERT_NETWORK_ACK, "network", AccessLevel::Alert),
    CommandDecl::new(ALERT_NETWORK_ACK_ALL, "network", AccessLevel::Alert),
    CommandDecl::new(ALERT_NETWORK_CLEAR, "network", AccessLevel::Alert),
    CommandDecl::new(QUERY_PROCESS_PATHS, "process", AccessLevel::Read),
    CommandDecl::new(QUERY_PROCESS_PROFILES, "process", AccessLevel::Read),
    CommandDecl::new(QUERY_NETWORK_PERMISSIONS, "process", AccessLevel::Read),
    CommandDecl::new(QUERY_DNS_MONITOR, "dns-monitor", AccessLevel::Read),
    CommandDecl::new(CONFIGURE_DNS_MONITOR, "dns-monitor", AccessLevel::Write),
    CommandDecl::new(QUERY_INCIDENTS, "incidents", AccessLevel::Read),
    CommandDecl::new(QUERY_INCIDENT, "incidents", AccessLevel::Read),
    CommandDecl::new(CONFIGURE_INCIDENTS, "incidents", AccessLevel::Write),
    CommandDecl::new(INCIDENT_VERDICT, "incidents", AccessLevel::Write),
    CommandDecl::new(
        QUERY_FIRST_REQUEST_PROMPTS,
        "first-request-guard",
        AccessLevel::Read,
    ),
    CommandDecl::new(
        CONFIGURE_FIRST_REQUEST_PROMPTS,
        "first-request-guard",
        AccessLevel::Write,
    ),
    CommandDecl::new(
        DECIDE_FIRST_REQUEST_PROMPT,
        "first-request-guard",
        AccessLevel::Alert,
    ),
    CommandDecl::new(CLEANUP_TEST_DATA, "cleanup", AccessLevel::Write),
    CommandDecl::new(SET_FEATURE_ENABLED, "features", AccessLevel::Write),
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
            RULES_DELETE_INVALID,
            RULES_DELETE_INVALID_PROGRAM,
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
    fn cleanup_test_data_command_is_declared_write() {
        let decl = DECLARED_COMMANDS
            .iter()
            .find(|c| c.name == CLEANUP_TEST_DATA)
            .expect("cleanup command declared");
        assert_eq!(decl.module, "cleanup");
        assert_eq!(decl.policy, AccessLevel::Write);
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
