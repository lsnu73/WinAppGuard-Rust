use crate::model::{paths_equal, Rule, RuleAction, RuleDirection, RuleKind};
use crate::scope::{RuleProtocol, RuleScope};
use contracts::{
    full_ip_ranges, ip_ranges_overlap, parse_ip_range_entry, subtract_ip_ranges, RuleConflictDto,
};
use std::collections::HashSet;
use std::net::IpAddr;

#[derive(Debug, Clone)]
struct Clause {
    rule_name: String,
    allow: bool,
    all_programs: bool,
    programs: Vec<String>,
    all_ips: bool,
    ip_ranges: Vec<(IpAddr, IpAddr)>,
    scopes: Vec<RuleScope>,
    outbound: bool,
    inbound: bool,
}

fn legacy_program_clause(rule: &Rule) -> Clause {
    let ip_ranges = rule
        .remote_ip
        .as_deref()
        .and_then(|raw| parse_ip_range_entry(raw).ok())
        .map(|entry| (entry.low, entry.high))
        .into_iter()
        .collect();
    Clause {
        rule_name: rule.name.clone(),
        allow: rule.action == RuleAction::Allow,
        all_programs: false,
        programs: vec![rule.value.clone()],
        all_ips: rule.remote_ip.is_none(),
        ip_ranges,
        scopes: vec![rule.scope],
        outbound: true,
        inbound: false,
    }
}

fn legacy_ip_clause(rule: &Rule) -> Clause {
    let ip_ranges = rule
        .value
        .trim()
        .parse::<IpAddr>()
        .ok()
        .map(|ip| (ip, ip))
        .into_iter()
        .collect();
    Clause {
        rule_name: rule.name.clone(),
        allow: rule.action == RuleAction::Allow,
        all_programs: true,
        programs: Vec::new(),
        all_ips: false,
        ip_ranges,
        scopes: vec![RuleScope::ANY],
        outbound: true,
        inbound: false,
    }
}

fn policy_clauses(rule: &Rule) -> Vec<Clause> {
    let allow = rule.action == RuleAction::Allow;
    let mut clauses = Vec::new();
    let all_ips = rule.remote_ips.is_empty() && rule.exclude_ips.is_empty();
    let ip_ranges: Vec<(IpAddr, IpAddr)> = if all_ips {
        Vec::new()
    } else {
        let include: Vec<(IpAddr, IpAddr)> = if rule.remote_ips.is_empty() {
            full_ip_ranges().to_vec()
        } else {
            rule.remote_ips
                .iter()
                .filter_map(|raw| parse_ip_range_entry(raw).ok())
                .map(|entry| (entry.low, entry.high))
                .collect()
        };
        let excludes: Vec<(IpAddr, IpAddr)> = rule
            .exclude_ips
            .iter()
            .filter_map(|raw| parse_ip_range_entry(raw).ok())
            .map(|entry| (entry.low, entry.high))
            .collect();
        subtract_ip_ranges(&include, &excludes)
    };
    let scopes = rule.effective_scopes();
    clauses.push(Clause {
        rule_name: rule.name.clone(),
        allow,
        all_programs: rule.all_programs,
        programs: rule.programs.clone(),
        all_ips,
        ip_ranges,
        scopes,
        outbound: rule.direction.includes_outbound(),
        inbound: rule.direction.includes_inbound(),
    });
    if allow {
        if let Some(opposite) = rule.direction.opposite() {
            clauses.push(Clause {
                rule_name: rule.name.clone(),
                allow: false,
                all_programs: rule.all_programs,
                programs: rule.programs.clone(),
                all_ips: true,
                ip_ranges: Vec::new(),
                scopes: vec![RuleScope::ANY],
                outbound: opposite == RuleDirection::Outbound,
                inbound: opposite == RuleDirection::Inbound,
            });
        }
    }
    clauses
}

fn clauses_for_rule(rule: &Rule) -> Vec<Clause> {
    if !rule.enabled {
        return Vec::new();
    }
    match rule.kind {
        RuleKind::Program => vec![legacy_program_clause(rule)],
        RuleKind::Ip => vec![legacy_ip_clause(rule)],
        RuleKind::Policy => policy_clauses(rule),
    }
}

fn programs_overlap(left: &Clause, right: &Clause) -> bool {
    if left.all_programs || right.all_programs {
        return true;
    }
    left.programs
        .iter()
        .any(|a| right.programs.iter().any(|b| paths_equal(a, b)))
}

fn ips_overlap(left: &Clause, right: &Clause) -> bool {
    if left.all_ips || right.all_ips {
        return true;
    }
    left.ip_ranges.iter().any(|(left_low, left_high)| {
        right.ip_ranges.iter().any(|(right_low, right_high)| {
            ip_ranges_overlap(*left_low, *left_high, *right_low, *right_high)
        })
    })
}

fn scope_overlaps(a: RuleScope, b: RuleScope) -> bool {
    if a.is_any() || b.is_any() {
        return true;
    }
    let proto_ok = a.protocol == RuleProtocol::Any
        || b.protocol == RuleProtocol::Any
        || a.protocol == b.protocol;
    if !proto_ok {
        return false;
    }
    if a.has_port() && b.has_port() {
        a.port_from.max(b.port_from) <= a.port_to.min(b.port_to)
    } else {
        true
    }
}

fn scopes_overlap(left: &Clause, right: &Clause) -> bool {
    left.scopes
        .iter()
        .any(|a| right.scopes.iter().any(|b| scope_overlaps(*a, *b)))
}

pub fn detect_conflicts(rules: &[Rule]) -> Vec<RuleConflictDto> {
    let clauses: Vec<Clause> = rules.iter().flat_map(clauses_for_rule).collect();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut conflicts = Vec::new();
    for left in &clauses {
        if !left.allow {
            continue;
        }
        for right in &clauses {
            if right.allow {
                continue;
            }
            if left.rule_name.eq_ignore_ascii_case(&right.rule_name) {
                continue;
            }
            let direction = match (
                left.outbound && right.outbound,
                left.inbound && right.inbound,
            ) {
                (true, true) => "both",
                (true, false) => "outbound",
                (false, true) => "inbound",
                (false, false) => continue,
            };
            if !programs_overlap(left, right)
                || !ips_overlap(left, right)
                || !scopes_overlap(left, right)
            {
                continue;
            }
            let allow_rule = if left.rule_name < right.rule_name {
                left.rule_name.clone()
            } else {
                right.rule_name.clone()
            };
            let block_rule = if left.rule_name < right.rule_name {
                right.rule_name.clone()
            } else {
                left.rule_name.clone()
            };
            if seen.insert((allow_rule.clone(), block_rule.clone(), direction.to_string())) {
                conflicts.push(RuleConflictDto {
                    allow_rule,
                    block_rule,
                    direction: direction.to_string(),
                });
            }
        }
    }
    conflicts.sort_by(|a, b| {
        (&a.allow_rule, &a.block_rule, &a.direction).cmp(&(
            &b.allow_rule,
            &b.block_rule,
            &b.direction,
        ))
    });
    conflicts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expiry::RuleExpiry;

    fn policy(
        name: &str,
        action: RuleAction,
        direction: RuleDirection,
        all_programs: bool,
        programs: Vec<String>,
        ips: Vec<String>,
        scopes: Vec<RuleScope>,
    ) -> Rule {
        let mut rule = Rule::new_policy(
            action,
            direction,
            all_programs,
            &programs,
            &ips,
            &scopes,
            RuleExpiry::Never,
            "",
        )
        .unwrap();
        rule.name = name.to_string();
        rule
    }

    #[test]
    fn detects_overlapping_policy_allow_and_block_with_direction() {
        let dir = std::env::temp_dir().join(format!("wag-conflict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("App.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let path = exe.to_string_lossy().into_owned();
        let allow = policy(
            "allow-1",
            RuleAction::Allow,
            RuleDirection::Outbound,
            false,
            vec![path.clone()],
            vec!["203.0.113.9".to_string()],
            vec![RuleScope::new(RuleProtocol::Tcp, 443, 443)],
        );
        let block = policy(
            "block-1",
            RuleAction::Block,
            RuleDirection::Outbound,
            false,
            vec![path.clone()],
            vec!["203.0.113.9".to_string()],
            vec![RuleScope::new(RuleProtocol::Tcp, 443, 443)],
        );
        let conflicts = detect_conflicts(&[allow, block]);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].allow_rule, "allow-1");
        assert_eq!(conflicts[0].block_rule, "block-1");
        assert_eq!(conflicts[0].direction, "outbound");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn excluded_ips_do_not_contribute_to_conflicts() {
        let dir = std::env::temp_dir().join(format!(
            "wag-conflict-exclude-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("App.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let path = exe.to_string_lossy().into_owned();
        let allow = Rule::new_policy_with_excludes(
            RuleAction::Allow,
            RuleDirection::Outbound,
            false,
            std::slice::from_ref(&path),
            &["203.0.113.9".to_string()],
            &["203.0.113.9".to_string()],
            &[],
            RuleExpiry::Never,
            "",
        );
        assert!(allow.is_err(), "排除后无剩余目标应被拒绝");
        let mut allow = Rule::new_policy_with_excludes(
            RuleAction::Allow,
            RuleDirection::Outbound,
            false,
            std::slice::from_ref(&path),
            &["203.0.113.0/24".to_string()],
            &["203.0.113.9".to_string()],
            &[],
            RuleExpiry::Never,
            "",
        )
        .unwrap();
        allow.name = "allow-1".to_string();
        let block = policy(
            "block-1",
            RuleAction::Block,
            RuleDirection::Outbound,
            false,
            vec![path.clone()],
            vec!["203.0.113.9".to_string()],
            vec![],
        );
        assert!(detect_conflicts(&[allow, block]).is_empty());

        let mut allow = Rule::new_policy_with_excludes(
            RuleAction::Allow,
            RuleDirection::Outbound,
            false,
            std::slice::from_ref(&path),
            &["203.0.113.0/24".to_string()],
            &["203.0.113.9".to_string()],
            &[],
            RuleExpiry::Never,
            "",
        )
        .unwrap();
        allow.name = "allow-1".to_string();
        let block_included = policy(
            "block-2",
            RuleAction::Block,
            RuleDirection::Outbound,
            false,
            vec![path],
            vec!["203.0.113.10".to_string()],
            vec![],
        );
        assert_eq!(
            detect_conflicts(&[allow, block_included]).len(),
            1,
            "未排除的 IP 重叠仍应识别冲突"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn all_programs_rule_conflicts_with_specific_and_direction_restriction_detected() {
        let dir = std::env::temp_dir().join(format!(
            "wag-conflict-all-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("App.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let path = exe.to_string_lossy().into_owned();
        let all_allow = policy(
            "all-allow",
            RuleAction::Allow,
            RuleDirection::Outbound,
            true,
            vec![],
            vec![],
            vec![],
        );
        let specific_inbound_allow = policy(
            "specific-inbound-allow",
            RuleAction::Allow,
            RuleDirection::Inbound,
            false,
            vec![path],
            vec![],
            vec![],
        );
        // 全程序“只出站”允许规则会隐式阻止入站，与针对该程序的仅入站允许规则冲突；
        // 反之该仅入站规则也会隐式阻止出站，与全程序允许出站规则冲突，因此双向各有一处。
        let conflicts = detect_conflicts(&[all_allow, specific_inbound_allow]);
        assert_eq!(conflicts.len(), 2);
        assert!(conflicts.iter().any(|item| item.direction == "inbound"));
        assert!(conflicts.iter().any(|item| item.direction == "outbound"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
