use crate::expiry::RuleExpiry;
use crate::naming::{
    build_ip_rule_name, build_policy_rule_name, build_program_rule_name,
    build_program_rule_name_target,
};
use crate::scope::RuleScope;
use contracts::RuleDto;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use wfp::WfpError;

pub const MAX_POLICY_PROGRAMS: usize = 64;
pub const MAX_POLICY_IPS: usize = 64;
pub const MAX_POLICY_SCOPES: usize = 8;
pub const MAX_POLICY_FILTERS: usize = 2048;

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_outbound_direction(direction: &RuleDirection) -> bool {
    *direction == RuleDirection::Outbound
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Program,
    Ip,
    Policy,
}

impl RuleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Program => "program",
            Self::Ip => "ip",
            Self::Policy => "policy",
        }
    }

    pub fn parse(token: &str) -> Result<Self, RuleError> {
        match token.trim().to_ascii_lowercase().as_str() {
            "program" => Ok(Self::Program),
            "ip" => Ok(Self::Ip),
            "policy" => Ok(Self::Policy),
            other => Err(RuleError::Invalid(format!("规则类型不认识: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleDirection {
    #[default]
    Outbound,
    Inbound,
    Both,
}

impl RuleDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
            Self::Both => "both",
        }
    }

    pub fn parse(token: &str) -> Result<Self, RuleError> {
        match token.trim().to_ascii_lowercase().as_str() {
            "" | "outbound" => Ok(Self::Outbound),
            "inbound" => Ok(Self::Inbound),
            "both" => Ok(Self::Both),
            other => Err(RuleError::Invalid(format!("规则方向不认识: {other}"))),
        }
    }

    pub const fn includes_outbound(self) -> bool {
        matches!(self, Self::Outbound | Self::Both)
    }

    pub const fn includes_inbound(self) -> bool {
        matches!(self, Self::Inbound | Self::Both)
    }

    pub const fn opposite(self) -> Option<Self> {
        match self {
            Self::Outbound => Some(Self::Inbound),
            Self::Inbound => Some(Self::Outbound),
            Self::Both => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Block,
    Allow,
}

impl RuleAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Allow => "allow",
        }
    }

    pub fn parse(token: &str) -> Result<Self, RuleError> {
        match token.trim().to_ascii_lowercase().as_str() {
            "block" => Ok(Self::Block),
            "allow" => Ok(Self::Allow),
            other => Err(RuleError::Invalid(format!("规则动作不认识: {other}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleError {
    Invalid(String),
    Protected(String),
    NotFound(String),
    Conflict(String),
    Backend(String),
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg) => f.write_str(msg),
            Self::Protected(msg) => f.write_str(msg),
            Self::NotFound(msg) => f.write_str(msg),
            Self::Conflict(msg) => f.write_str(msg),
            Self::Backend(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for RuleError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    pub kind: RuleKind,
    pub value: String,
    pub action: RuleAction,
    pub expiry: RuleExpiry,
    pub scope: RuleScope,
    pub group: String,
    pub enabled: bool,
    /// 可选目标 IP：仅对该远端 IP 生效。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub all_programs: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<RuleScope>,
    #[serde(default, skip_serializing_if = "is_outbound_direction")]
    pub direction: RuleDirection,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

fn normalize_target_ip(remote_ip: &str) -> Result<String, RuleError> {
    let ip: IpAddr = remote_ip
        .trim()
        .parse()
        .map_err(|_| RuleError::Invalid(format!("目标 IP 地址不合法: {remote_ip}")))?;
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
        return Err(RuleError::Invalid(format!(
            "目标 IP 不能是回环、组播或未指定地址: {ip}"
        )));
    }
    Ok(ip.to_string())
}

impl Rule {
    pub fn new_program(
        path: &str,
        action: RuleAction,
        expiry: RuleExpiry,
        scope: RuleScope,
        group: &str,
    ) -> Result<Self, RuleError> {
        scope.validate().map_err(RuleError::Invalid)?;
        let normalized = wfp::validate_program_path(path, action == RuleAction::Block).map_err(
            |err| match err {
                WfpError::ProtectedProcess(msg) => RuleError::Protected(msg),
                other => RuleError::Invalid(other.to_string()),
            },
        )?;
        let name = build_program_rule_name(action, &normalized, scope);
        Ok(Self {
            name,
            kind: RuleKind::Program,
            value: normalized,
            action,
            expiry,
            scope,
            group: normalize_group(group),
            enabled: true,
            remote_ip: None,
            programs: Vec::new(),
            all_programs: false,
            remote_ips: Vec::new(),
            exclude_ips: Vec::new(),
            scopes: Vec::new(),
            direction: RuleDirection::Outbound,
            comment: String::new(),
        })
    }

    pub fn new_program_target(
        path: &str,
        action: RuleAction,
        remote_ip: &str,
        expiry: RuleExpiry,
        scope: RuleScope,
        group: &str,
    ) -> Result<Self, RuleError> {
        scope.validate().map_err(RuleError::Invalid)?;
        let normalized = wfp::validate_program_path(path, action == RuleAction::Block).map_err(
            |err| match err {
                WfpError::ProtectedProcess(msg) => RuleError::Protected(msg),
                other => RuleError::Invalid(other.to_string()),
            },
        )?;
        let ip = normalize_target_ip(remote_ip)?;
        let name = build_program_rule_name_target(action, &normalized, scope, &ip);
        Ok(Self {
            name,
            kind: RuleKind::Program,
            value: normalized,
            action,
            expiry,
            scope,
            group: normalize_group(group),
            enabled: true,
            remote_ip: Some(ip),
            programs: Vec::new(),
            all_programs: false,
            remote_ips: Vec::new(),
            exclude_ips: Vec::new(),
            scopes: Vec::new(),
            direction: RuleDirection::Outbound,
            comment: String::new(),
        })
    }

    pub fn new_ip(address: &str, expiry: RuleExpiry, group: &str) -> Result<Self, RuleError> {
        let ip: IpAddr = address
            .trim()
            .parse()
            .map_err(|_| RuleError::Invalid(format!("IP 地址不合法: {address}")))?;
        let normalized = ip.to_string();
        Ok(Self {
            name: build_ip_rule_name(&normalized),
            kind: RuleKind::Ip,
            value: normalized,
            action: RuleAction::Block,
            expiry,
            scope: RuleScope::ANY,
            group: normalize_group(group),
            enabled: true,
            remote_ip: None,
            programs: Vec::new(),
            all_programs: false,
            remote_ips: Vec::new(),
            exclude_ips: Vec::new(),
            scopes: Vec::new(),
            direction: RuleDirection::Outbound,
            comment: String::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_policy(
        action: RuleAction,
        direction: RuleDirection,
        all_programs: bool,
        programs: &[String],
        remote_ips: &[String],
        scopes: &[RuleScope],
        expiry: RuleExpiry,
        group: &str,
    ) -> Result<Self, RuleError> {
        Self::new_policy_with_excludes(
            action,
            direction,
            all_programs,
            programs,
            remote_ips,
            &[],
            scopes,
            expiry,
            group,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_policy_with_excludes(
        action: RuleAction,
        direction: RuleDirection,
        all_programs: bool,
        programs: &[String],
        remote_ips: &[String],
        exclude_ips: &[String],
        scopes: &[RuleScope],
        expiry: RuleExpiry,
        group: &str,
    ) -> Result<Self, RuleError> {
        if all_programs && !programs.is_empty() {
            return Err(RuleError::Invalid(
                "选择对所有软件生效时不能再指定程序列表。".to_string(),
            ));
        }
        if !all_programs && programs.is_empty() {
            return Err(RuleError::Invalid(
                "请至少勾选一个生效程序，或选择对所有软件生效。".to_string(),
            ));
        }
        let for_blocking = action == RuleAction::Block
            || (action == RuleAction::Allow && direction != RuleDirection::Both);
        let mut normalized_programs = Vec::new();
        let mut seen_programs = std::collections::HashSet::new();
        for raw in programs {
            let normalized = wfp::validate_program_path(raw, for_blocking).map_err(|err| {
                match err {
                    WfpError::ProtectedProcess(msg) => RuleError::Protected(msg),
                    other => RuleError::Invalid(other.to_string()),
                }
            })?;
            let key = normalized.to_ascii_lowercase();
            if seen_programs.insert(key) {
                normalized_programs.push(normalized);
            }
        }
        if normalized_programs.len() > MAX_POLICY_PROGRAMS {
            return Err(RuleError::Invalid(format!(
                "一条策略规则最多选择 {MAX_POLICY_PROGRAMS} 个程序。"
            )));
        }

        let mut normalized_ips = Vec::new();
        let mut seen_ips = std::collections::HashSet::new();
        for raw in remote_ips {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed = contracts::parse_ip_range_entry(trimmed).map_err(RuleError::Invalid)?;
            if seen_ips.insert(parsed.normalized.clone()) {
                normalized_ips.push(parsed.normalized);
            }
        }
        if normalized_ips.len() > MAX_POLICY_IPS {
            return Err(RuleError::Invalid(format!(
                "一条策略规则最多添加 {MAX_POLICY_IPS} 个 IP。"
            )));
        }

        let mut normalized_excludes = Vec::new();
        let mut seen_excludes = std::collections::HashSet::new();
        for raw in exclude_ips {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed = contracts::parse_ip_range_entry(trimmed).map_err(RuleError::Invalid)?;
            if seen_excludes.insert(parsed.normalized.clone()) {
                normalized_excludes.push(parsed.normalized);
            }
        }
        if normalized_excludes.len() > MAX_POLICY_IPS {
            return Err(RuleError::Invalid(format!(
                "一条策略规则最多排除 {MAX_POLICY_IPS} 个 IP。"
            )));
        }
        if !normalized_excludes.is_empty() {
            let include_entries: Vec<contracts::IpRangeEntry> = if normalized_ips.is_empty() {
                contracts::full_ip_ranges()
                    .into_iter()
                    .map(|(low, high)| contracts::ip_range_entry_from_bounds(low, high))
                    .collect()
            } else {
                normalized_ips
                    .iter()
                    .map(|raw| contracts::parse_ip_range_entry(raw))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(RuleError::Invalid)?
            };
            let exclude_entries: Vec<contracts::IpRangeEntry> = normalized_excludes
                .iter()
                .map(|raw| contracts::parse_ip_range_entry(raw))
                .collect::<Result<Vec<_>, _>>()
                .map_err(RuleError::Invalid)?;
            let include_pairs: Vec<(IpAddr, IpAddr)> = include_entries
                .iter()
                .map(|entry| (entry.low, entry.high))
                .collect();
            let exclude_pairs: Vec<(IpAddr, IpAddr)> = exclude_entries
                .iter()
                .map(|entry| (entry.low, entry.high))
                .collect();
            if contracts::subtract_ip_ranges(&include_pairs, &exclude_pairs).is_empty() {
                return Err(RuleError::Invalid(
                    "排除 IP 后规则不再匹配任何远端地址。".to_string(),
                ));
            }
        }

        let mut normalized_scopes = Vec::new();
        let mut seen_scopes = std::collections::HashSet::new();
        for scope in scopes {
            scope.validate().map_err(RuleError::Invalid)?;
            if scope.is_any() {
                normalized_scopes.clear();
                seen_scopes.clear();
                break;
            }
            let encoded = scope.encode();
            if seen_scopes.insert(encoded) {
                normalized_scopes.push(*scope);
            }
        }
        if normalized_scopes.len() > MAX_POLICY_SCOPES {
            return Err(RuleError::Invalid(format!(
                "一条策略规则最多添加 {MAX_POLICY_SCOPES} 个端口范围。"
            )));
        }

        let program_count = if all_programs {
            1
        } else {
            normalized_programs.len().max(1)
        };
        let ip_count = if normalized_excludes.is_empty() {
            normalized_ips.len().max(1)
        } else {
            let include_pairs: Vec<(IpAddr, IpAddr)> = if normalized_ips.is_empty() {
                contracts::full_ip_ranges().to_vec()
            } else {
                normalized_ips
                    .iter()
                    .filter_map(|raw| contracts::parse_ip_range_entry(raw).ok())
                    .map(|entry| (entry.low, entry.high))
                    .collect()
            };
            let exclude_pairs: Vec<(IpAddr, IpAddr)> = normalized_excludes
                .iter()
                .filter_map(|raw| contracts::parse_ip_range_entry(raw).ok())
                .map(|entry| (entry.low, entry.high))
                .collect();
            contracts::subtract_ip_ranges(&include_pairs, &exclude_pairs)
                .len()
                .max(1)
        };
        let scope_count = normalized_scopes.len().max(1);
        let direction_count = if direction == RuleDirection::Both { 2 } else { 1 };
        let implicit_block = if action == RuleAction::Allow && direction != RuleDirection::Both {
            program_count
        } else {
            0
        };
        let estimated_filters =
            (program_count * ip_count * scope_count * direction_count + implicit_block) * 2;
        if estimated_filters > MAX_POLICY_FILTERS {
            return Err(RuleError::Invalid(format!(
                "规则展开后的过滤器数量 {estimated_filters} 超过上限 {MAX_POLICY_FILTERS}，请减少程序、IP 或端口组合。"
            )));
        }

        let name = build_policy_rule_name(
            action,
            all_programs,
            &normalized_programs,
            &normalized_ips,
            &normalized_excludes,
            &normalized_scopes,
            direction,
        );
        Ok(Self {
            name,
            kind: RuleKind::Policy,
            value: String::new(),
            action,
            expiry,
            scope: RuleScope::ANY,
            group: normalize_group(group),
            enabled: true,
            remote_ip: None,
            programs: normalized_programs,
            all_programs,
            remote_ips: normalized_ips,
            exclude_ips: normalized_excludes,
            scopes: normalized_scopes,
            direction,
            comment: String::new(),
        })
    }

    pub fn effective_scopes(&self) -> Vec<RuleScope> {
        if self.kind == RuleKind::Policy {
            if self.scopes.is_empty() {
                vec![RuleScope::ANY]
            } else {
                self.scopes.clone()
            }
        } else {
            vec![self.scope]
        }
    }

    pub fn is_policy(&self) -> bool {
        self.kind == RuleKind::Policy
    }

    pub fn to_dto(&self) -> RuleDto {
        let policy = self.kind == RuleKind::Policy;
        RuleDto {
            name: self.name.clone(),
            kind: self.kind.as_str().to_string(),
            value: self.value.clone(),
            action: self.action.as_str().to_string(),
            expiry: self.expiry.encode(),
            scope: if policy {
                self.scopes
                    .first()
                    .map(|scope| scope.encode())
                    .unwrap_or_default()
            } else {
                self.scope.encode()
            },
            group: self.group.clone(),
            enabled: self.enabled,
            remote_ip: self.remote_ip.clone(),
            programs: if policy {
                self.programs.clone()
            } else {
                Vec::new()
            },
            all_programs: policy && self.all_programs,
            remote_ips: if policy {
                self.remote_ips.clone()
            } else {
                Vec::new()
            },
            exclude_ips: if policy {
                self.exclude_ips.clone()
            } else {
                Vec::new()
            },
            scopes: if policy {
                self.scopes.iter().map(|scope| scope.encode()).collect()
            } else {
                Vec::new()
            },
            direction: if policy {
                self.direction.as_str().to_string()
            } else {
                String::new()
            },
            comment: self.comment.clone(),
        }
    }

    pub fn from_dto(dto: &RuleDto) -> Result<Self, RuleError> {
        let kind = RuleKind::parse(&dto.kind)?;
        let action = RuleAction::parse(&dto.action)?;
        let expiry = RuleExpiry::parse(&dto.expiry);
        let group = normalize_group(&dto.group);
        let scope = RuleScope::parse(&dto.scope).map_err(RuleError::Invalid)?;
        match kind {
            RuleKind::Program => {
                if !dto.exclude_ips.is_empty() {
                    return Err(RuleError::Invalid(
                        "程序规则不支持排除 IP。".to_string(),
                    ));
                }
                let mut rule = match dto.remote_ip.as_deref() {
                    Some(remote_ip) => Self::new_program_target(
                        &dto.value, action, remote_ip, expiry, scope, &group,
                    )?,
                    None => Self::new_program(&dto.value, action, expiry, scope, &group)?,
                };
                rule.enabled = dto.enabled;
                rule.comment = normalize_rule_comment(&dto.comment)?;
                Ok(rule)
            }
            RuleKind::Ip => {
                if action != RuleAction::Block {
                    return Err(RuleError::Invalid("IP 规则只支持阻止动作。".to_string()));
                }
                if dto.remote_ip.is_some() {
                    return Err(RuleError::Invalid(
                        "IP 规则不支持目标 IP 条件。".to_string(),
                    ));
                }
                if !dto.exclude_ips.is_empty() {
                    return Err(RuleError::Invalid("IP 规则不支持排除 IP。".to_string()));
                }
                let mut rule = Self::new_ip(&dto.value, expiry, &group)?;
                rule.enabled = dto.enabled;
                rule.comment = normalize_rule_comment(&dto.comment)?;
                Ok(rule)
            }
            RuleKind::Policy => {
                let direction = RuleDirection::parse(&dto.direction)?;
                let mut scopes = Vec::new();
                for token in &dto.scopes {
                    scopes.push(RuleScope::parse(token).map_err(RuleError::Invalid)?);
                }
                let mut rule = Self::new_policy_with_excludes(
                    action,
                    direction,
                    dto.all_programs,
                    &dto.programs,
                    &dto.remote_ips,
                    &dto.exclude_ips,
                    &scopes,
                    expiry,
                    &group,
                )?;
                rule.enabled = dto.enabled;
                rule.comment = normalize_rule_comment(&dto.comment)?;
                Ok(rule)
            }
        }
    }

    pub fn matches_program(&self, value: &str) -> bool {
        self.kind == RuleKind::Program && paths_equal(&self.value, value)
    }
}

pub fn normalize_group(group: &str) -> String {
    group.trim().chars().take(40).collect()
}

pub fn normalize_rule_name(name: &str) -> Result<String, RuleError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(RuleError::Invalid("规则名称不能为空。".to_string()));
    }
    if trimmed.chars().count() > 80 {
        return Err(RuleError::Invalid("规则名称不能超过 80 个字符。".to_string()));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(RuleError::Invalid("规则名称不能包含控制字符。".to_string()));
    }
    Ok(trimmed.to_string())
}

pub fn normalize_rule_comment(comment: &str) -> Result<String, RuleError> {
    let trimmed = comment.trim();
    if trimmed.chars().count() > 500 {
        return Err(RuleError::Invalid("规则注释不能超过 500 个字符。".to_string()));
    }
    Ok(trimmed.to_string())
}

pub fn paths_equal(a: &str, b: &str) -> bool {
    let normalize = |value: &str| {
        value
            .strip_prefix(r"\\?\")
            .unwrap_or(value)
            .to_ascii_lowercase()
    };
    let na = normalize(a);
    let nb = normalize(b);
    if na == nb {
        return true;
    }
    // 一侧可能是相对路径，尝试按当前目录补全后比较
    let full_a = std::path::absolute(a)
        .ok()
        .map(|p| normalize(&p.to_string_lossy()))
        .unwrap_or(na);
    let full_b = std::path::absolute(b)
        .ok()
        .map(|p| normalize(&p.to_string_lossy()))
        .unwrap_or(nb);
    full_a == full_b
}

pub fn program_path_exists_and_is_exe(path: &str) -> bool {
    let p = Path::new(path);
    p.is_file()
        && p.extension()
            .map(|e| e.eq_ignore_ascii_case("exe"))
            .unwrap_or(false)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleBook {
    pub rules: Vec<Rule>,
}

/// 清理无效程序路径的结果：整条删除的规则与仅移除无效程序后的更新规则。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InvalidProgramPrune {
    pub removed_rules: Vec<Rule>,
    /// (旧规则, 新规则)，规则名保持不变。
    pub updated_rules: Vec<(Rule, Rule)>,
}

impl InvalidProgramPrune {
    pub fn is_empty(&self) -> bool {
        self.removed_rules.is_empty() && self.updated_rules.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchOutcome {
    pub added: Vec<Rule>,
    pub skipped: usize,
    pub failed: usize,
}

impl RuleBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn list(&self) -> &[Rule] {
        &self.rules
    }

    pub fn find(&self, name: &str) -> Option<&Rule> {
        self.rules
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case(name.trim()))
    }

    pub fn find_mut(&mut self, name: &str) -> Option<&mut Rule> {
        self.rules
            .iter_mut()
            .find(|r| r.name.eq_ignore_ascii_case(name.trim()))
    }

    pub fn upsert(&mut self, rule: Rule) -> Option<Rule> {
        if let Some(existing) = self
            .rules
            .iter_mut()
            .find(|r| r.name.eq_ignore_ascii_case(&rule.name))
        {
            return Some(std::mem::replace(existing, rule));
        }
        self.rules.push(rule);
        None
    }

    pub fn add_program(
        &mut self,
        path: &str,
        action: RuleAction,
        expiry: RuleExpiry,
        scope: RuleScope,
        group: &str,
    ) -> Result<Rule, RuleError> {
        if path.trim().is_empty() {
            return Err(RuleError::Invalid("没有提供程序路径。".to_string()));
        }
        let rule = Rule::new_program(path, action, expiry, scope, group)?;
        self.upsert(rule.clone());
        Ok(rule)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_program_target(
        &mut self,
        path: &str,
        action: RuleAction,
        remote_ip: &str,
        expiry: RuleExpiry,
        scope: RuleScope,
        group: &str,
    ) -> Result<Rule, RuleError> {
        if path.trim().is_empty() {
            return Err(RuleError::Invalid("没有提供程序路径。".to_string()));
        }
        if remote_ip.trim().is_empty() {
            return self.add_program(path, action, expiry, scope, group);
        }
        let rule = Rule::new_program_target(path, action, remote_ip, expiry, scope, group)?;
        self.upsert(rule.clone());
        Ok(rule)
    }

    pub fn add_ip(
        &mut self,
        address: &str,
        expiry: RuleExpiry,
        group: &str,
    ) -> Result<Rule, RuleError> {
        if address.trim().is_empty() {
            return Err(RuleError::Invalid("没有提供 IP。".to_string()));
        }
        let rule = Rule::new_ip(address, expiry, group)?;
        self.upsert(rule.clone());
        Ok(rule)
    }

    pub fn delete_by_name(&mut self, name: &str) -> Result<Rule, RuleError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(RuleError::Invalid("没有提供规则名。".to_string()));
        }
        let Some(index) = self
            .rules
            .iter()
            .position(|r| r.name.eq_ignore_ascii_case(name))
        else {
            return Err(RuleError::NotFound(format!("没有找到规则：{name}")));
        };
        Ok(self.rules.remove(index))
    }

    pub fn delete_for_program(
        &mut self,
        value: &str,
        action: RuleAction,
    ) -> Result<Vec<Rule>, RuleError> {
        let value = value.trim();
        if value.is_empty() {
            return Err(RuleError::Invalid("没有提供程序路径。".to_string()));
        }
        let mut removed = Vec::new();
        let mut index = 0;
        while index < self.rules.len() {
            let rule = &self.rules[index];
            if rule.kind == RuleKind::Program
                && rule.action == action
                && paths_equal(&rule.value, value)
            {
                removed.push(self.rules.remove(index));
            } else {
                index += 1;
            }
        }
        if removed.is_empty() {
            return Err(RuleError::NotFound(match action {
                RuleAction::Block => "该程序当前没有被本工具阻止。".to_string(),
                RuleAction::Allow => "该程序当前不在白名单里。".to_string(),
            }));
        }
        Ok(removed)
    }

    pub fn delete_for_group(
        &mut self,
        group: &str,
        action: RuleAction,
    ) -> Result<Vec<Rule>, RuleError> {
        let group = normalize_group(group);
        if group.is_empty() {
            return Err(RuleError::Invalid("没有提供分组名。".to_string()));
        }
        let mut removed = Vec::new();
        let mut index = 0;
        while index < self.rules.len() {
            let rule = &self.rules[index];
            if rule.action == action && rule.group == group {
                removed.push(self.rules.remove(index));
            } else {
                index += 1;
            }
        }
        if removed.is_empty() {
            return Err(RuleError::NotFound(format!("分组「{group}」下没有规则。")));
        }
        Ok(removed)
    }

    pub fn clear_action(&mut self, action: RuleAction) -> Vec<Rule> {
        let mut removed = Vec::new();
        let mut index = 0;
        while index < self.rules.len() {
            if self.rules[index].action == action {
                removed.push(self.rules.remove(index));
            } else {
                index += 1;
            }
        }
        removed
    }

    pub fn clear_all(&mut self) -> Vec<Rule> {
        std::mem::take(&mut self.rules)
    }

    /// 从指定规则中移除一个已失效的程序路径：程序规则整条删除，策略规则仅移除该路径，
    /// 策略规则不再包含程序时整条删除。
    pub fn remove_invalid_program_path<F: Fn(&str) -> bool>(
        &mut self,
        rule_name: &str,
        path: &str,
        path_exists: F,
    ) -> Result<InvalidProgramPrune, RuleError> {
        let target = path.trim();
        if target.is_empty() {
            return Err(RuleError::Invalid("没有提供程序路径。".to_string()));
        }
        if path_exists(target) {
            return Err(RuleError::Invalid(
                "程序文件仍然存在，无需删除。".to_string(),
            ));
        }
        let rule = self
            .find(rule_name)
            .cloned()
            .ok_or_else(|| RuleError::NotFound(format!("没有找到规则：{}", rule_name.trim())))?;
        let mut outcome = InvalidProgramPrune::default();
        match rule.kind {
            RuleKind::Program => {
                if !paths_equal(&rule.value, target) {
                    return Err(RuleError::Invalid(
                        "该规则中不存在指定的程序路径。".to_string(),
                    ));
                }
                let removed = self.delete_by_name(&rule.name)?;
                outcome.removed_rules.push(removed);
            }
            RuleKind::Policy if !rule.all_programs => {
                if !rule.programs.iter().any(|item| paths_equal(item, target)) {
                    return Err(RuleError::Invalid(
                        "该规则中不存在指定的程序路径。".to_string(),
                    ));
                }
                let remaining: Vec<String> = rule
                    .programs
                    .iter()
                    .filter(|item| !paths_equal(item, target))
                    .cloned()
                    .collect();
                if remaining.is_empty() {
                    let removed = self.delete_by_name(&rule.name)?;
                    outcome.removed_rules.push(removed);
                } else {
                    let mut new_rule = rule.clone();
                    new_rule.programs = remaining;
                    self.upsert(new_rule.clone());
                    outcome.updated_rules.push((rule, new_rule));
                }
            }
            _ => {
                return Err(RuleError::Invalid(
                    "该规则不支持删除程序路径。".to_string(),
                ))
            }
        }
        Ok(outcome)
    }

    /// 清理引用无效程序路径的规则：程序规则整条删除；策略规则仅移除无效程序，
    /// 若策略规则不再包含任何有效程序则整条删除。
    pub fn prune_invalid_programs<F: Fn(&str) -> bool>(
        &mut self,
        path_exists: F,
    ) -> InvalidProgramPrune {
        let mut outcome = InvalidProgramPrune::default();
        let mut index = 0;
        while index < self.rules.len() {
            let rule = &self.rules[index];
            match rule.kind {
                RuleKind::Program => {
                    if !path_exists(&rule.value) {
                        let removed = self.rules.remove(index);
                        outcome.removed_rules.push(removed);
                    } else {
                        index += 1;
                    }
                }
                RuleKind::Policy if !rule.all_programs => {
                    let invalid = rule.programs.iter().any(|path| !path_exists(path));
                    if !invalid {
                        index += 1;
                        continue;
                    }
                    let valid_programs: Vec<String> = rule
                        .programs
                        .iter()
                        .filter(|path| path_exists(path))
                        .cloned()
                        .collect();
                    if valid_programs.is_empty() {
                        let removed = self.rules.remove(index);
                        outcome.removed_rules.push(removed);
                    } else {
                        let old = self.rules[index].clone();
                        let mut new_rule = old.clone();
                        new_rule.programs = valid_programs;
                        self.rules[index] = new_rule.clone();
                        outcome.updated_rules.push((old, new_rule));
                        index += 1;
                    }
                }
                _ => index += 1,
            }
        }
        outcome
    }

    pub fn set_group(&mut self, name: &str, group: &str) -> Result<(), RuleError> {
        let group = normalize_group(group);
        let rule = self
            .find_mut(name)
            .ok_or_else(|| RuleError::NotFound(format!("没有找到规则：{}", name.trim())))?;
        rule.group = group;
        Ok(())
    }

    pub fn purge_expired(
        &mut self,
        now_unix_ms: i64,
        current_boot_unix_ms: i64,
        fresh_logon: bool,
    ) -> Vec<Rule> {
        let mut expired = Vec::new();
        let mut index = 0;
        while index < self.rules.len() {
            let due =
                self.rules[index]
                    .expiry
                    .is_expired(now_unix_ms, current_boot_unix_ms, fresh_logon);
            if due {
                expired.push(self.rules.remove(index));
            } else {
                index += 1;
            }
        }
        expired
    }

    pub fn block_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|r| r.action == RuleAction::Block)
            .count()
    }

    pub fn allow_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|r| r.action == RuleAction::Allow)
            .count()
    }

    pub fn ip_block_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|r| r.kind == RuleKind::Ip && r.action == RuleAction::Block)
            .count()
    }

    pub fn to_dtos(&self) -> Vec<RuleDto> {
        self.rules.iter().map(Rule::to_dto).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wfp::build_filter_key;

    fn temp_exe(tag: &str, file_name: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "wag-rules-test-{tag}-{}-{}",
            std::process::id(),
            crate::naming::short_hash(&format!("{tag}-{file_name}"))
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(file_name);
        std::fs::write(&exe, b"MZ").unwrap();
        let path = exe.to_string_lossy().into_owned();
        (dir, path)
    }

    #[test]
    fn program_rules_upsert_idempotently_and_validate() {
        let (dir, path) = temp_exe("upsert", "App.exe");
        let mut book = RuleBook::new();
        let rule = book
            .add_program(
                &path,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "group1",
            )
            .unwrap();
        assert_eq!(book.block_count(), 1);
        assert!(rule.name.starts_with("AppGuard_Block_app.exe_"));

        let again = book
            .add_program(
                &path,
                RuleAction::Block,
                RuleExpiry::at_after(1_000_000, 1800),
                RuleScope::ANY,
                "group2",
            )
            .unwrap();
        assert_eq!(again.name, rule.name);
        assert_eq!(book.list().len(), 1, "同路径同范围规则应覆盖而非重复");
        assert_eq!(book.list()[0].group, "group2");

        assert!(matches!(
            book.add_program(
                "relative.exe",
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                ""
            ),
            Err(RuleError::Invalid(_))
        ));
        let lsass = dir.join("lsass.exe");
        std::fs::write(&lsass, b"MZ").unwrap();
        assert!(matches!(
            book.add_program(
                lsass.to_str().unwrap(),
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                ""
            ),
            Err(RuleError::Protected(_))
        ));
        assert!(book
            .add_program(
                lsass.to_str().unwrap(),
                RuleAction::Allow,
                RuleExpiry::Never,
                RuleScope::ANY,
                ""
            )
            .is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ip_rules_validate_and_delete() {
        let mut book = RuleBook::new();
        let v4 = book
            .add_ip("192.168.1.10", RuleExpiry::Never, "lan")
            .unwrap();
        assert_eq!(v4.name, "AppGuard_BlockIp_192.168.1.10");
        assert_eq!(v4.kind, RuleKind::Ip);
        assert_eq!(v4.action, RuleAction::Block);
        let v6 = book.add_ip("2001:db8::1", RuleExpiry::Never, "").unwrap();
        assert_eq!(v6.value, "2001:db8::1");
        assert_eq!(book.ip_block_count(), 2);
        assert!(book.add_ip("not-an-ip", RuleExpiry::Never, "").is_err());
        assert!(matches!(
            book.delete_by_name(&v4.name),
            Ok(rule) if rule.name == v4.name
        ));
        assert!(matches!(
            book.delete_by_name(&v4.name),
            Err(RuleError::NotFound(_))
        ));
        assert_eq!(book.block_count(), 1);
    }

    #[test]
    fn delete_for_program_only_removes_requested_action() {
        let (dir, path) = temp_exe("delete-program", "Tool.exe");
        let mut book = RuleBook::new();
        book.add_program(
            &path,
            RuleAction::Block,
            RuleExpiry::Never,
            RuleScope::ANY,
            "",
        )
        .unwrap();
        book.add_program(
            &path,
            RuleAction::Allow,
            RuleExpiry::Never,
            RuleScope::ANY,
            "",
        )
        .unwrap();
        assert_eq!(book.list().len(), 2);

        let removed = book
            .delete_for_program(&path.to_uppercase(), RuleAction::Block)
            .unwrap();
        assert_eq!(removed.len(), 1);
        assert_eq!(book.list().len(), 1);
        assert_eq!(book.list()[0].action, RuleAction::Allow);
        assert!(matches!(
            book.delete_for_program(&path, RuleAction::Block),
            Err(RuleError::NotFound(_))
        ));
        assert_eq!(
            book.delete_for_program(&path, RuleAction::Allow)
                .unwrap()
                .len(),
            1
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn group_operations_and_clear() {
        let (dir_a, a) = temp_exe("group-a", "A.exe");
        let (dir_b, b) = temp_exe("group-b", "B.exe");
        let mut book = RuleBook::new();
        let ra = book
            .add_program(
                &a,
                RuleAction::Allow,
                RuleExpiry::Never,
                RuleScope::ANY,
                "work",
            )
            .unwrap();
        let rb = book
            .add_program(
                &b,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "work",
            )
            .unwrap();
        book.set_group(&ra.name, "home").unwrap();
        assert_eq!(book.find(&ra.name).unwrap().group, "home");
        assert!(matches!(
            book.set_group("missing", "x"),
            Err(RuleError::NotFound(_))
        ));

        let removed = book.delete_for_group("work", RuleAction::Block).unwrap();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].name, rb.name);
        assert!(matches!(
            book.delete_for_group("work", RuleAction::Block),
            Err(RuleError::NotFound(_))
        ));

        book.add_program(&b, RuleAction::Block, RuleExpiry::Never, RuleScope::ANY, "")
            .unwrap();
        assert_eq!(book.clear_action(RuleAction::Allow).len(), 1);
        assert_eq!(book.clear_all().len(), 1);
        assert!(book.list().is_empty());
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[test]
    fn purge_expired_only_removes_due_rules() {
        let (dir, path) = temp_exe("expire", "E.exe");
        let mut book = RuleBook::new();
        book.add_program(
            &path,
            RuleAction::Block,
            RuleExpiry::at(1_000),
            RuleScope::ANY,
            "",
        )
        .unwrap();
        // 与上面同名覆盖；再建一条 scope 不同的永久规则
        book.add_program(
            &path,
            RuleAction::Block,
            RuleExpiry::Never,
            RuleScope::new(crate::scope::RuleProtocol::Tcp, 443, 443),
            "",
        )
        .unwrap();
        let expired = book.purge_expired(2_000, 0, false);
        assert_eq!(expired.len(), 1);
        assert_eq!(book.list().len(), 1);
        assert!(book.list()[0].expiry.is_permanent());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dto_roundtrip_and_type_parse() {
        let (dir, path) = temp_exe("dto", "D.exe");
        let rule = Rule::new_program(
            &path,
            RuleAction::Allow,
            RuleExpiry::at(1_700_000_000_000),
            RuleScope::new(crate::scope::RuleProtocol::Tcp, 443, 443),
            "grp",
        )
        .unwrap();
        let dto = rule.to_dto();
        assert_eq!(dto.kind, "program");
        assert_eq!(dto.action, "allow");
        assert!(dto.scope.contains("tcp"));
        let back = Rule::from_dto(&dto).unwrap();
        assert_eq!(back, rule);
        assert!(RuleAction::parse("ALLOW").is_ok());
        assert!(RuleAction::parse("drop").is_err());
        assert_eq!(RuleKind::parse("Program").unwrap(), RuleKind::Program);
        let key = build_filter_key("test");
        assert!(!wfp::guid_is_zero(&key));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn target_program_rules_add_upsert_and_validate() {
        let (dir, path) = temp_exe("target", "App.exe");
        let mut book = RuleBook::new();
        let allow_a = book
            .add_program_target(
                &path,
                RuleAction::Allow,
                "203.0.113.9",
                RuleExpiry::Never,
                RuleScope::ANY,
                "g1",
            )
            .unwrap();
        assert_eq!(allow_a.kind, RuleKind::Program);
        assert_eq!(allow_a.remote_ip.as_deref(), Some("203.0.113.9"));
        assert!(allow_a.name.ends_with("_to_203.0.113.9"));
        assert_eq!(book.list().len(), 1);

        // 同路径/动作/scope、不同目标 IP 生成不同规则
        let allow_b = book
            .add_program_target(
                &path,
                RuleAction::Allow,
                " 203.0.113.10 ",
                RuleExpiry::Never,
                RuleScope::ANY,
                "g1",
            )
            .unwrap();
        assert_ne!(allow_a.name, allow_b.name);
        assert_eq!(allow_b.remote_ip.as_deref(), Some("203.0.113.10"));
        assert_eq!(book.list().len(), 2);

        // 同目标 IP upsert 覆盖而不新增
        let again = book
            .add_program_target(
                &path,
                RuleAction::Allow,
                "203.0.113.9",
                RuleExpiry::at(1_000_000),
                RuleScope::ANY,
                "g2",
            )
            .unwrap();
        assert_eq!(again.name, allow_a.name);
        assert_eq!(book.list().len(), 2);
        assert_eq!(book.find(&allow_a.name).unwrap().group, "g2");

        // 普通规则与 target 规则并存
        let plain = book
            .add_program(
                &path,
                RuleAction::Allow,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        assert_eq!(plain.remote_ip, None);
        assert_ne!(plain.name, allow_a.name);
        assert_eq!(book.list().len(), 3);

        // IPv6 规范化为小写
        let v6 = book
            .add_program_target(
                &path,
                RuleAction::Block,
                " 2001:DB8::1 ",
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        assert_eq!(v6.remote_ip.as_deref(), Some("2001:db8::1"));
        assert!(!v6.name.contains(':'));
        assert!(v6.name.ends_with("_to_2001-db8--1"));

        // delete_for_program 删除该路径该动作的全部规则（含不同 remote_ip）
        let removed = book
            .delete_for_program(&path.to_uppercase(), RuleAction::Allow)
            .unwrap();
        assert_eq!(removed.len(), 3);
        assert!(book.list().len() == 1);
        assert_eq!(book.list()[0].remote_ip.as_deref(), Some("2001:db8::1"));

        // 拒绝坏 IP 与 loopback / 组播 / 未指定地址
        for bad in [
            "not-an-ip",
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "224.0.0.1",
            "ff02::1",
            "0.0.0.0",
            "::",
            "",
        ] {
            assert!(
                matches!(
                    Rule::new_program_target(
                        &path,
                        RuleAction::Allow,
                        bad,
                        RuleExpiry::Never,
                        RuleScope::ANY,
                        ""
                    ),
                    Err(RuleError::Invalid(_))
                ),
                "expected rejection for target ip {bad:?}"
            );
        }

        // 受保护进程只拒绝阻止规则
        let lsass = dir.join("lsass.exe");
        std::fs::write(&lsass, b"MZ").unwrap();
        assert!(matches!(
            Rule::new_program_target(
                lsass.to_str().unwrap(),
                RuleAction::Block,
                "203.0.113.9",
                RuleExpiry::Never,
                RuleScope::ANY,
                ""
            ),
            Err(RuleError::Protected(_))
        ));
        assert!(Rule::new_program_target(
            lsass.to_str().unwrap(),
            RuleAction::Allow,
            "203.0.113.9",
            RuleExpiry::Never,
            RuleScope::ANY,
            ""
        )
        .is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn target_rule_dto_roundtrip_and_compat_serde() {
        let (dir, path) = temp_exe("target-dto", "D.exe");
        let rule = Rule::new_program_target(
            &path,
            RuleAction::Allow,
            "203.0.113.9",
            RuleExpiry::at(1_700_000_000_000),
            RuleScope::new(crate::scope::RuleProtocol::Tcp, 443, 443),
            "grp",
        )
        .unwrap();

        let mut dto = rule.to_dto();
        assert_eq!(dto.remote_ip.as_deref(), Some("203.0.113.9"));
        let json = serde_json::to_string(&dto).unwrap();
        assert!(json.contains("\"remoteIp\":\"203.0.113.9\""));
        let decoded: RuleDto = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, dto);
        dto.enabled = false;
        let back = Rule::from_dto(&dto).unwrap();
        assert_eq!(back.remote_ip, rule.remote_ip);
        assert_eq!(back.name, rule.name);
        assert!(!back.enabled);

        // 普通规则 DTO 不输出 remoteIp，旧 JSON 也能反序列化为 None
        let plain = Rule::new_program(
            &path,
            RuleAction::Block,
            RuleExpiry::Never,
            RuleScope::ANY,
            "",
        )
        .unwrap();
        let plain_dto = plain.to_dto();
        assert_eq!(plain_dto.remote_ip, None);
        assert!(!serde_json::to_string(&plain_dto)
            .unwrap()
            .contains("remoteIp"));
        let old_json = r#"{"name":"old","kind":"program","value":"x","action":"block","expiry":"","scope":"","group":"","enabled":true}"#;
        let old_dto: RuleDto = serde_json::from_str(old_json).unwrap();
        assert_eq!(old_dto.remote_ip, None);

        // Rule 自身 serde 也对 None 省略 remote_ip
        assert!(!serde_json::to_string(&plain).unwrap().contains("remote_ip"));
        let rule_back: Rule = serde_json::from_str(&serde_json::to_string(&rule).unwrap()).unwrap();
        assert_eq!(rule_back, rule);

        // IP 规则不接受 remote_ip
        let mut ip_dto = plain_dto;
        ip_dto.kind = "ip".to_string();
        ip_dto.value = "203.0.113.9".to_string();
        ip_dto.remote_ip = Some("203.0.113.10".to_string());
        assert!(matches!(
            Rule::from_dto(&ip_dto),
            Err(RuleError::Invalid(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn group_is_trimmed_and_truncated_to_40_chars() {
        let long = format!("  {}  ", "x".repeat(60));
        let normalized = normalize_group(&long);
        assert_eq!(normalized.chars().count(), 40);
        assert_eq!(normalize_group("  work  "), "work");
    }

    #[test]
    fn policy_rule_validates_selectors_direction_and_roundtrips_dto() {
        let (dir_a, a) = temp_exe("policy-a", "A.exe");
        let (dir_b, b) = temp_exe("policy-b", "B.exe");
        let scopes = vec![
            RuleScope::new(crate::scope::RuleProtocol::Tcp, 80, 80),
            RuleScope::new(crate::scope::RuleProtocol::Udp, 53, 53),
        ];
        let rule = Rule::new_policy(
            RuleAction::Allow,
            RuleDirection::Inbound,
            false,
            &[a.clone(), b.clone()],
            &["203.0.113.9".to_string(), "203.0.113.9".to_string()],
            &scopes,
            RuleExpiry::Never,
            "web",
        )
        .unwrap();
        assert_eq!(rule.kind, RuleKind::Policy);
        assert!(rule.name.starts_with("AppGuard_PolicyAllow_"));
        assert_eq!(rule.programs.len(), 2);
        assert_eq!(rule.remote_ips, vec!["203.0.113.9"]);
        assert_eq!(rule.scopes.len(), 2);
        assert_eq!(rule.direction, RuleDirection::Inbound);
        assert!(rule.to_dto().direction == "inbound");
        let dto = rule.to_dto();
        let back = Rule::from_dto(&dto).unwrap();
        assert_eq!(back, rule);

        let scoped = Rule::new_policy_with_excludes(
            RuleAction::Allow,
            RuleDirection::Outbound,
            false,
            &[a.clone()],
            &["203.0.113.0/24".to_string()],
            &["203.0.113.9".to_string()],
            &scopes,
            RuleExpiry::Never,
            "web",
        )
        .unwrap();
        assert_eq!(scoped.exclude_ips, vec!["203.0.113.9".to_string()]);
        let scoped_dto = scoped.to_dto();
        assert_eq!(scoped_dto.exclude_ips, scoped.exclude_ips);
        let json = serde_json::to_string(&scoped_dto).unwrap();
        assert!(json.contains("\"excludeIps\""));
        assert_eq!(Rule::from_dto(&scoped_dto).unwrap(), scoped);
        let unique_name = Rule::new_policy_with_excludes(
            RuleAction::Allow,
            RuleDirection::Outbound,
            false,
            &[a.clone()],
            &["203.0.113.0/24".to_string()],
            &["203.0.113.10".to_string()],
            &scopes,
            RuleExpiry::Never,
            "web",
        )
        .unwrap();
        assert_ne!(scoped.name, unique_name.name);
        assert!(Rule::new_policy_with_excludes(
            RuleAction::Allow,
            RuleDirection::Outbound,
            false,
            &[a.clone()],
            &["203.0.113.9".to_string()],
            &["203.0.113.9".to_string()],
            &scopes,
            RuleExpiry::Never,
            "",
        )
        .is_err());

        let global = Rule::new_policy(
            RuleAction::Block,
            RuleDirection::Both,
            true,
            &[],
            &[],
            &[],
            RuleExpiry::Never,
            "",
        )
        .unwrap();
        assert!(global.all_programs);
        assert!(global.programs.is_empty());
        assert!(global.effective_scopes()[0].is_any());
        assert_eq!(
            Rule::new_policy(
                RuleAction::Allow,
                RuleDirection::Outbound,
                false,
                &[],
                &[],
                &[],
                RuleExpiry::Never,
                "",
            )
            .unwrap_err()
            .to_string()
            .contains("至少勾选"),
            true
        );
        assert!(matches!(
            Rule::new_policy(
                RuleAction::Block,
                RuleDirection::Outbound,
                true,
                &[a.clone()],
                &[],
                &[],
                RuleExpiry::Never,
                "",
            ),
            Err(RuleError::Invalid(_))
        ));
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    fn test_rule(
        name: &str,
        kind: RuleKind,
        value: &str,
        programs: &[&str],
        all_programs: bool,
    ) -> Rule {
        Rule {
            name: name.to_string(),
            kind,
            value: value.to_string(),
            action: RuleAction::Block,
            expiry: RuleExpiry::Never,
            scope: RuleScope::ANY,
            group: String::new(),
            enabled: true,
            remote_ip: None,
            programs: programs.iter().map(|p| p.to_string()).collect(),
            all_programs,
            remote_ips: Vec::new(),
            exclude_ips: Vec::new(),
            scopes: Vec::new(),
            direction: RuleDirection::Outbound,
            comment: String::new(),
        }
    }

    #[test]
    fn prune_invalid_programs_removes_rules_and_partial_policy_programs() {
        let mut book = RuleBook::default();
        book.rules.push(test_rule(
            "program-invalid",
            RuleKind::Program,
            "C:/missing.exe",
            &[],
            false,
        ));
        book.rules.push(test_rule(
            "program-valid",
            RuleKind::Program,
            "C:/valid.exe",
            &[],
            false,
        ));
        book.rules.push(test_rule(
            "policy-mixed",
            RuleKind::Policy,
            "",
            &["C:/valid.exe", "C:/missing.exe"],
            false,
        ));
        book.rules.push(test_rule(
            "policy-all-invalid",
            RuleKind::Policy,
            "",
            &["C:/missing.exe"],
            false,
        ));
        book.rules.push(test_rule(
            "policy-all-programs",
            RuleKind::Policy,
            "",
            &["C:/missing.exe"],
            true,
        ));

        let outcome = book.prune_invalid_programs(|path| path == "C:/valid.exe");
        assert_eq!(outcome.removed_rules.len(), 2);
        assert_eq!(outcome.updated_rules.len(), 1);
        assert_eq!(outcome.updated_rules[0].1.programs, vec!["C:/valid.exe"]);
        assert_eq!(book.rules.len(), 3);
        assert!(book.rules.iter().any(|r| r.name == "program-valid"));
        assert!(book.rules.iter().any(|r| r.name == "policy-all-programs"));
        let mixed = book
            .rules
            .iter()
            .find(|r| r.name == "policy-mixed")
            .unwrap();
        assert_eq!(mixed.programs, vec!["C:/valid.exe"]);

        let again = book.prune_invalid_programs(|path| path == "C:/valid.exe");
        assert!(again.is_empty());
    }

    #[test]
    fn remove_invalid_program_path_updates_policy_or_removes_rule() {
        let mut book = RuleBook::default();
        book.rules.push(test_rule(
            "program-invalid",
            RuleKind::Program,
            "C:/missing.exe",
            &[],
            false,
        ));
        book.rules.push(test_rule(
            "policy-mixed",
            RuleKind::Policy,
            "",
            &["C:/valid.exe", "C:/missing.exe"],
            false,
        ));

        let exists = |path: &str| path == "C:/valid.exe";
        let updated = book
            .remove_invalid_program_path("policy-mixed", "C:/missing.exe", exists)
            .unwrap();
        assert_eq!(updated.updated_rules.len(), 1);
        assert!(updated.removed_rules.is_empty());
        let policy = book.find("policy-mixed").unwrap();
        assert_eq!(policy.programs, vec!["C:/valid.exe"]);

        let removed = book
            .remove_invalid_program_path("program-invalid", "C:/missing.exe", exists)
            .unwrap();
        assert_eq!(removed.removed_rules.len(), 1);
        assert!(book.find("program-invalid").is_none());

        assert!(book
            .remove_invalid_program_path("policy-mixed", "C:/valid.exe", exists)
            .is_err());
        assert!(book
            .remove_invalid_program_path("policy-mixed", "C:/other.exe", exists)
            .is_err());
    }
}