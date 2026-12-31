use contracts::{
    RuleExportRequest, RuleExportResult, RuleWriteResult, RulesView, StrictStatusResult,
};
use corelib::{clock, AppPaths, FileLog, JsonStateFile};
use rules::{
    detect_conflicts, normalize_rule_comment, normalize_rule_name, parse_scope_list, paths_equal,
    plan_strict_entries, program_path_exists_and_is_exe, Rule, RuleAction, RuleBook, RuleDirection,
    RuleError, RuleExpiry, RuleKind, RuleProtocol, RuleScope,
};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use wfp::{
    build_filter_key, display_name, filter_description, format_guid, guid_eq, ip_filter_key,
    program_filter_key, program_target_filter_key, validate_program_path, FilterAction,
    FilterSpec, StrictAllowItem, StrictSession, WfpEngine, WfpError, INBOUND_LAYERS,
    OUTBOUND_LAYERS, WEIGHT_ALLOW, WEIGHT_ALLOW_TARGET, WEIGHT_BLOCK,
};
use windows_sys::core::GUID;

const RULES_SCHEMA: u32 = 1;

/// 首次联网弹窗决策创建的规则统一归入两个分组，便于在规则页集中管理。
pub const FIRST_REQUEST_ALLOW_GROUP: &str = "首次联网允许";
pub const FIRST_REQUEST_BLOCK_GROUP: &str = "首次联网禁止";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSummary {
    pub block_rule_count: u32,
    pub allow_rule_count: u32,
    pub ip_rule_count: u32,
    pub strict_mode_active: bool,
    pub strict_mode_permitted_count: u32,
    pub strict_mode_lockdown_active: bool,
    pub strict_mode_lockdown_remaining_seconds: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TickResult {
    pub expired_rules: usize,
    pub lockdown_expired: bool,
}

pub trait StrictSessionHandle: Send {
    fn refresh(&mut self, entries: &[StrictAllowItem]) -> Result<(), String>;
    fn permitted(&self) -> Vec<String>;
}

pub trait FirewallBackend: Send + Sync {
    fn apply_rule(&self, rule: &Rule) -> Result<(), String>;
    fn remove_rule(&self, rule: &Rule) -> Result<(), String>;
    fn start_strict(
        &self,
        entries: &[StrictAllowItem],
    ) -> Result<Box<dyn StrictSessionHandle>, String>;
    fn rule_present(&self, rule: &Rule) -> Result<bool, String>;
    fn sublayer_present(&self) -> Result<bool, String>;
    /// 子层缺失时重建并返回是否实际重建。
    fn ensure_sublayer_present(&self) -> Result<bool, String>;
}

struct WfpStrictHandle {
    session: StrictSession,
}

impl StrictSessionHandle for WfpStrictHandle {
    fn refresh(&mut self, entries: &[StrictAllowItem]) -> Result<(), String> {
        self.session.refresh(entries).map_err(|e| e.to_string())
    }

    fn permitted(&self) -> Vec<String> {
        self.session.permitted().to_vec()
    }
}

struct WfpBackend;

impl WfpBackend {
    fn open_static() -> Result<WfpEngine, String> {
        let engine = WfpEngine::open(false).map_err(|e| e.to_string())?;
        engine
            .ensure_sublayer(true)
            .map_err(|e| format!("确保 WFP 子层失败: {e}"))?;
        Ok(engine)
    }

    fn program_feature(action: RuleAction) -> &'static str {
        match action {
            RuleAction::Block => "RuleBlock",
            RuleAction::Allow => "RuleAllow",
        }
    }
}

/// 整程序拒绝权限标记：白名单模式下阻止由首次请求动态 block-all 承担，不写持久阻止过滤器。
fn is_permission_block_rule(rule: &Rule) -> bool {
    rule.kind == RuleKind::Program
        && rule.action == RuleAction::Block
        && rule.remote_ip.is_none()
        && rule.scope.is_any()
}

fn layer_ip_family_matches(layer: &GUID, ip: Option<&contracts::IpRangeEntry>) -> bool {
    match ip {
        None => true,
        Some(entry) if entry.low.is_ipv4() => {
            guid_eq(layer, &OUTBOUND_LAYERS[0]) || guid_eq(layer, &INBOUND_LAYERS[0])
        }
        Some(_) => {
            guid_eq(layer, &OUTBOUND_LAYERS[1]) || guid_eq(layer, &INBOUND_LAYERS[1])
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn policy_spec(
    feature: &str,
    description_detail: &str,
    layer: GUID,
    action: FilterAction,
    weight: u64,
    program: Option<&str>,
    ip: Option<&contracts::IpRangeEntry>,
    scope: RuleScope,
    inbound: bool,
) -> FilterSpec {
    let key_seed = format!(
        "policy|{}|{}|{}|{}|{}|{}|{}",
        feature,
        description_detail,
        program
            .map(|p| p.to_ascii_lowercase())
            .unwrap_or_else(|| "*".to_string()),
        ip.map(|value| value.normalized.clone())
            .unwrap_or_else(|| "*".to_string()),
        if scope.is_any() {
            "*".to_string()
        } else {
            scope.encode()
        },
        if inbound { "in" } else { "out" },
        format_guid(&layer)
    );
    let key = build_filter_key(&key_seed);
    let payload = format!(
        "{}|{}|{}",
        description_detail,
        program.unwrap_or("all"),
        ip.map(|value| value.normalized.as_str())
            .unwrap_or("any")
    );
    let mut spec = FilterSpec::new(key, display_name(feature), layer, action, weight)
        .with_description(filter_description(feature, &payload))
        .with_persistent(true);
    if let Some(path) = program {
        spec = spec.with_app_path(path.to_string());
    }
    if let Some(entry) = ip {
        if entry.low == entry.high {
            spec = spec.with_ip_address(entry.low);
        } else {
            spec = spec.with_ip_range(entry.low, entry.high);
        }
    }
    let protocol = scope.protocol.ip_protocol();
    if inbound {
        spec = spec.with_scope(protocol, None);
        if scope.has_port() {
            spec = spec.with_local_port_range((scope.port_from, scope.port_to));
        }
    } else if scope.has_port() {
        spec = spec.with_scope(protocol, Some((scope.port_from, scope.port_to)));
    } else {
        spec = spec.with_scope(protocol, None);
    }
    spec
}

fn policy_rule_specs(rule: &Rule) -> Result<Vec<FilterSpec>, String> {
    if rule.kind != RuleKind::Policy {
        return Err("不是策略规则。".to_string());
    }
    let programs: Vec<Option<&str>> = if rule.all_programs {
        vec![None]
    } else {
        rule.programs.iter().map(|path| Some(path.as_str())).collect()
    };
    let ips: Vec<Option<contracts::IpRangeEntry>> =
        if rule.remote_ips.is_empty() && rule.exclude_ips.is_empty() {
            vec![None]
        } else {
            let include: Vec<(IpAddr, IpAddr)> = if rule.remote_ips.is_empty() {
                contracts::full_ip_ranges().to_vec()
            } else {
                let mut values = Vec::new();
                for raw in &rule.remote_ips {
                    let entry = contracts::parse_ip_range_entry(raw)?;
                    values.push((entry.low, entry.high));
                }
                values
            };
            let excludes: Vec<(IpAddr, IpAddr)> = {
                let mut values = Vec::new();
                for raw in &rule.exclude_ips {
                    let entry = contracts::parse_ip_range_entry(raw)?;
                    values.push((entry.low, entry.high));
                }
                values
            };
            contracts::subtract_ip_ranges(&include, &excludes)
                .into_iter()
                .map(|(low, high)| Some(contracts::ip_range_entry_from_bounds(low, high)))
                .collect()
        };
    let scopes = rule.effective_scopes();
    let allow = rule.action == RuleAction::Allow;
    let action = if allow {
        FilterAction::Permit
    } else {
        FilterAction::Block
    };
    let weight = if allow { WEIGHT_ALLOW } else { WEIGHT_BLOCK };
    let feature = if allow {
        "RulePolicyAllow"
    } else {
        "RulePolicyBlock"
    };
    let mut specs = Vec::new();
    let directions: Vec<(bool, [GUID; 2])> = match rule.direction {
        RuleDirection::Outbound => vec![(false, OUTBOUND_LAYERS)],
        RuleDirection::Inbound => vec![(true, INBOUND_LAYERS)],
        RuleDirection::Both => vec![
            (false, OUTBOUND_LAYERS),
            (true, INBOUND_LAYERS),
        ],
    };
    for (inbound, layers) in &directions {
        for program in &programs {
            for ip in &ips {
                for layer in layers {
                    if !layer_ip_family_matches(layer, ip.as_ref()) {
                        continue;
                    }
                    for scope in &scopes {
                        specs.push(policy_spec(
                            feature,
                            &rule.name,
                            *layer,
                            action,
                            weight,
                            *program,
                            ip.as_ref(),
                            *scope,
                            *inbound,
                        ));
                    }
                }
            }
        }
    }
    if allow {
        if let Some(opposite) = rule.direction.opposite() {
            let inbound = opposite == RuleDirection::Inbound;
            let layers = if inbound {
                INBOUND_LAYERS
            } else {
                OUTBOUND_LAYERS
            };
            for program in &programs {
                for layer in &layers {
                    specs.push(policy_spec(
                        "RulePolicyFlowBlock",
                        &rule.name,
                        *layer,
                        FilterAction::Block,
                        WEIGHT_BLOCK,
                        *program,
                        None,
                        RuleScope::ANY,
                        inbound,
                    ));
                }
            }
        }
    }
    Ok(specs)
}

/// 新增或切换整程序权限时与现有整程序规则冲突的集合。
fn permission_conflicts(existing: &Rule, new_rule: &Rule) -> bool {
    if existing.kind != RuleKind::Program
        || new_rule.kind != RuleKind::Program
        || existing.name.eq_ignore_ascii_case(&new_rule.name)
        || !paths_equal(&existing.value, &new_rule.value)
        || new_rule.remote_ip.is_some()
        || !new_rule.scope.is_any()
    {
        return false;
    }
    match new_rule.action {
        RuleAction::Block => existing.action == RuleAction::Allow,
        RuleAction::Allow => {
            existing.action == RuleAction::Block
                && existing.remote_ip.is_none()
                && existing.scope.is_any()
        }
    }
}

fn resolve_permission_conflicts(book: &mut RuleBook) -> Vec<Rule> {
    let blocked_paths: Vec<String> = book
        .list()
        .iter()
        .filter(|rule| rule.enabled && is_permission_block_rule(rule))
        .map(|rule| rule.value.clone())
        .collect();
    if blocked_paths.is_empty() {
        return Vec::new();
    }
    let names: Vec<String> = book
        .list()
        .iter()
        .filter(|rule| {
            rule.kind == RuleKind::Program
                && rule.action == RuleAction::Allow
                && blocked_paths
                    .iter()
                    .any(|path| paths_equal(&rule.value, path))
        })
        .map(|rule| rule.name.clone())
        .collect();
    let mut removed = Vec::new();
    for name in names {
        if let Ok(rule) = book.delete_by_name(&name) {
            removed.push(rule);
        }
    }
    removed
}

impl FirewallBackend for WfpBackend {
    fn apply_rule(&self, rule: &Rule) -> Result<(), String> {
        if is_permission_block_rule(rule) {
            // 白名单模式下整程序“取消联网权限”只保留状态标记，阻止由首次请求动态 block-all 承担；
            // 同时清理旧版本遗留的持久 Block/Allow 过滤器，保证关闭防火墙后可以恢复联网。
            if let Ok(engine) = Self::open_static() {
                for layer in OUTBOUND_LAYERS {
                    for feature in ["RuleBlock", "RuleAllow"] {
                        let key = program_filter_key(feature, &rule.value, &layer);
                        let _ = engine.delete_filter_by_key(&key);
                    }
                }
            }
            return Ok(());
        }
        let engine = Self::open_static()?;
        let protocol = rule.scope.protocol.ip_protocol();
        let port_range = if rule.scope.has_port() {
            Some((rule.scope.port_from, rule.scope.port_to))
        } else {
            None
        };
        match rule.kind {
            RuleKind::Program => {
                if let Some(ip) = rule.remote_ip.as_deref() {
                    match rule.action {
                        RuleAction::Block => {
                            engine
                                .add_program_target_filter_scoped(
                                    "RuleBlock",
                                    &rule.value,
                                    ip,
                                    FilterAction::Block,
                                    WEIGHT_BLOCK,
                                    true,
                                    &rule.name,
                                    protocol,
                                    port_range,
                                )
                                .map_err(|e| e.to_string())?;
                        }
                        RuleAction::Allow => {
                            // 白名单模式只写目标放行；其余流量由默认阻止规则拦截，不再写黑名单式内部阻止过滤器。
                            let full_path = validate_program_path(&rule.value, false)
                                .map_err(|e| e.to_string())?;
                            for layer in OUTBOUND_LAYERS {
                                let key = program_target_filter_key(
                                    "RuleAllowOnlyBlock",
                                    &full_path,
                                    ip,
                                    &layer,
                                );
                                let _ = engine.delete_filter_by_key(&key);
                            }
                            engine
                                .add_program_target_filter_scoped(
                                    "RuleAllowTarget",
                                    &full_path,
                                    ip,
                                    FilterAction::Permit,
                                    WEIGHT_ALLOW_TARGET,
                                    true,
                                    &rule.name,
                                    protocol,
                                    port_range,
                                )
                                .map_err(|e| e.to_string())?;
                        }
                    }
                } else {
                    let (action, weight) = match rule.action {
                        RuleAction::Block => (FilterAction::Block, WEIGHT_BLOCK),
                        RuleAction::Allow => (FilterAction::Permit, WEIGHT_ALLOW),
                    };
                    engine
                        .add_program_filter_scoped(
                            Self::program_feature(rule.action),
                            &rule.value,
                            action,
                            weight,
                            true,
                            &rule.name,
                            protocol,
                            port_range,
                        )
                        .map_err(|e| e.to_string())?;
                }
            }
            RuleKind::Ip => {
                let ip: IpAddr = rule
                    .value
                    .parse()
                    .map_err(|_| format!("IP 地址不合法: {}", rule.value))?;
                engine
                    .add_ip_block("RuleIp", ip, true, &rule.name)
                    .map_err(|e| e.to_string())?;
            }
            RuleKind::Policy => {
                let specs = policy_rule_specs(rule)?;
                let keys: Vec<GUID> = specs.iter().map(|spec| spec.key).collect();
                engine
                    .replace_filters(&keys, &specs)
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    fn remove_rule(&self, rule: &Rule) -> Result<(), String> {
        let engine = WfpEngine::open(false).map_err(|e| e.to_string())?;
        match rule.kind {
            RuleKind::Program => {
                if let Some(ip) = rule.remote_ip.as_deref() {
                    match rule.action {
                        RuleAction::Block => {
                            engine
                                .delete_program_target_filter("RuleBlock", &rule.value, ip)
                                .map_err(|e| e.to_string())?;
                        }
                        RuleAction::Allow => {
                            for layer in OUTBOUND_LAYERS {
                                let key = program_target_filter_key(
                                    "RuleAllowOnlyBlock",
                                    &rule.value,
                                    ip,
                                    &layer,
                                );
                                engine
                                    .delete_filter_by_key(&key)
                                    .map_err(|e| e.to_string())?;
                            }
                            engine
                                .delete_program_target_filter("RuleAllowTarget", &rule.value, ip)
                                .map_err(|e| e.to_string())?;
                        }
                    }
                } else {
                    let feature = Self::program_feature(rule.action);
                    for layer in OUTBOUND_LAYERS {
                        let key = program_filter_key(feature, &rule.value, &layer);
                        engine
                            .delete_filter_by_key(&key)
                            .map_err(|e| e.to_string())?;
                    }
                }
            }
            RuleKind::Ip => {
                let ip: IpAddr = rule
                    .value
                    .parse()
                    .map_err(|_| format!("IP 地址不合法: {}", rule.value))?;
                engine
                    .delete_ip_filter("RuleIp", ip)
                    .map_err(|e| e.to_string())?;
            }
            RuleKind::Policy => {
                let specs = policy_rule_specs(rule)?;
                let keys: Vec<GUID> = specs.iter().map(|spec| spec.key).collect();
                engine
                    .replace_filters(&keys, &[])
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    fn start_strict(
        &self,
        entries: &[StrictAllowItem],
    ) -> Result<Box<dyn StrictSessionHandle>, String> {
        let session = StrictSession::start(entries).map_err(|e| e.to_string())?;
        Ok(Box::new(WfpStrictHandle { session }))
    }

    fn rule_present(&self, rule: &Rule) -> Result<bool, String> {
        if is_permission_block_rule(rule) {
            return Ok(true);
        }
        let engine = WfpEngine::open(false).map_err(|e| e.to_string())?;
        match rule.kind {
            RuleKind::Program => {
                let full_path =
                    validate_program_path(&rule.value, rule.action == RuleAction::Block)
                        .map_err(|e| e.to_string())?;
                if let Some(ip_raw) = rule.remote_ip.as_deref() {
                    let ip: IpAddr = ip_raw
                        .trim()
                        .parse()
                        .map_err(|_| format!("IP 地址不合法: {ip_raw}"))?;
                    let ip_text = ip.to_string();
                    let family_layer = if ip.is_ipv4() {
                        OUTBOUND_LAYERS[0]
                    } else {
                        OUTBOUND_LAYERS[1]
                    };
                    match rule.action {
                        RuleAction::Block => {
                            let key = program_target_filter_key(
                                "RuleBlock",
                                &full_path,
                                &ip_text,
                                &family_layer,
                            );
                            if !engine.filter_exists(&key).map_err(|e| e.to_string())? {
                                return Ok(false);
                            }
                        }
                        RuleAction::Allow => {
                            let key = program_target_filter_key(
                                "RuleAllowTarget",
                                &full_path,
                                &ip_text,
                                &family_layer,
                            );
                            if !engine.filter_exists(&key).map_err(|e| e.to_string())? {
                                return Ok(false);
                            }
                        }
                    }
                } else {
                    let feature = Self::program_feature(rule.action);
                    for layer in OUTBOUND_LAYERS {
                        let key = program_filter_key(feature, &full_path, &layer);
                        if !engine.filter_exists(&key).map_err(|e| e.to_string())? {
                            return Ok(false);
                        }
                    }
                }
            }
            RuleKind::Ip => {
                let ip: IpAddr = rule
                    .value
                    .trim()
                    .parse()
                    .map_err(|_| format!("IP 地址不合法: {}", rule.value))?;
                let layer = if ip.is_ipv4() {
                    OUTBOUND_LAYERS[0]
                } else {
                    OUTBOUND_LAYERS[1]
                };
                let key = ip_filter_key("RuleIp", &ip.to_string(), &layer);
                if !engine.filter_exists(&key).map_err(|e| e.to_string())? {
                    return Ok(false);
                }
            }
            RuleKind::Policy => {
                let specs = policy_rule_specs(rule)?;
                for spec in &specs {
                    if !engine
                        .filter_exists(&spec.key)
                        .map_err(|e| e.to_string())?
                    {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }

    fn sublayer_present(&self) -> Result<bool, String> {
        let engine = WfpEngine::open(false).map_err(|e| e.to_string())?;
        match engine.read_sublayer() {
            Ok(_) => Ok(true),
            Err(WfpError::NotFound { .. }) => Ok(false),
            Err(err) => Err(err.to_string()),
        }
    }

    fn ensure_sublayer_present(&self) -> Result<bool, String> {
        if self.sublayer_present()? {
            return Ok(false);
        }
        let engine = WfpEngine::open(false).map_err(|e| e.to_string())?;
        engine
            .ensure_sublayer(true)
            .map_err(|e| format!("重建 WFP 子层失败: {e}"))?;
        Ok(true)
    }
}

/// 测试与离线验证使用的内存后端，记录应用/删除/严格模式调用而不触碰 WFP。
#[derive(Debug)]
pub struct MemoryState {
    pub applied: Vec<String>,
    pub removed: Vec<String>,
    pub strict_active: bool,
    pub strict_starts: usize,
    pub strict_refreshes: usize,
    pub strict_permitted: Vec<String>,
    pub strict_items: Vec<StrictAllowItem>,
    pub present_rules: HashSet<String>,
    pub sublayer_present: bool,
    pub fail_apply: bool,
    pub fail_strict: bool,
    pub fail_rule_present: bool,
}

impl Default for MemoryState {
    fn default() -> Self {
        Self {
            applied: Vec::new(),
            removed: Vec::new(),
            strict_active: false,
            strict_starts: 0,
            strict_refreshes: 0,
            strict_permitted: Vec::new(),
            strict_items: Vec::new(),
            present_rules: HashSet::new(),
            sublayer_present: true,
            fail_apply: false,
            fail_strict: false,
            fail_rule_present: false,
        }
    }
}

#[derive(Clone, Default)]
pub struct MemoryBackend {
    state: Arc<Mutex<MemoryState>>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self) -> MemoryState {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        MemoryState {
            applied: s.applied.clone(),
            removed: s.removed.clone(),
            strict_active: s.strict_active,
            strict_starts: s.strict_starts,
            strict_refreshes: s.strict_refreshes,
            strict_permitted: s.strict_permitted.clone(),
            strict_items: s.strict_items.clone(),
            present_rules: s.present_rules.clone(),
            sublayer_present: s.sublayer_present,
            fail_apply: s.fail_apply,
            fail_strict: s.fail_strict,
            fail_rule_present: s.fail_rule_present,
        }
    }

    pub fn set_fail_apply(&self, fail: bool) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fail_apply = fail;
    }

    pub fn set_fail_strict(&self, fail: bool) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fail_strict = fail;
    }

    pub fn set_fail_rule_present(&self, fail: bool) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fail_rule_present = fail;
    }

    /// 模拟外部删除某条规则对应的过滤器（只影响巡检读取，不改权威规则）。
    pub fn drop_present_rule(&self, rule_name: &str) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .present_rules
            .retain(|name| !name.eq_ignore_ascii_case(rule_name));
    }

    /// 模拟 WFP 子层被外部删除 / 恢复。
    pub fn set_sublayer_present(&self, present: bool) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sublayer_present = present;
    }
}

fn distinct_strict_paths(entries: &[StrictAllowItem]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in entries {
        let trimmed = item.path.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed
            .strip_prefix(r"\\?\")
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        if seen.insert(key) {
            out.push(item.path.clone());
        }
    }
    out
}

struct MemoryStrictHandle {
    state: Arc<Mutex<MemoryState>>,
}

impl StrictSessionHandle for MemoryStrictHandle {
    fn refresh(&mut self, entries: &[StrictAllowItem]) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.strict_refreshes += 1;
        state.strict_items = entries.to_vec();
        state.strict_permitted = distinct_strict_paths(entries);
        Ok(())
    }

    fn permitted(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .strict_permitted
            .clone()
    }
}

impl Drop for MemoryStrictHandle {
    fn drop(&mut self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .strict_active = false;
    }
}

impl FirewallBackend for MemoryBackend {
    fn apply_rule(&self, rule: &Rule) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.fail_apply {
            return Err("模拟写入失败".to_string());
        }
        state.applied.push(rule.name.clone());
        state.present_rules.insert(rule.name.clone());
        Ok(())
    }

    fn remove_rule(&self, rule: &Rule) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.removed.push(rule.name.clone());
        state
            .present_rules
            .retain(|name| !name.eq_ignore_ascii_case(&rule.name));
        Ok(())
    }

    fn start_strict(
        &self,
        entries: &[StrictAllowItem],
    ) -> Result<Box<dyn StrictSessionHandle>, String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.fail_strict {
            return Err("模拟严格模式启动失败".to_string());
        }
        state.strict_active = true;
        state.strict_starts += 1;
        state.strict_items = entries.to_vec();
        state.strict_permitted = distinct_strict_paths(entries);
        drop(state);
        Ok(Box::new(MemoryStrictHandle {
            state: self.state.clone(),
        }))
    }

    fn rule_present(&self, rule: &Rule) -> Result<bool, String> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.fail_rule_present {
            return Err("模拟读取规则失败".to_string());
        }
        Ok(state
            .present_rules
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&rule.name)))
    }

    fn sublayer_present(&self) -> Result<bool, String> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(state.sublayer_present)
    }

    fn ensure_sublayer_present(&self) -> Result<bool, String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.sublayer_present {
            return Ok(false);
        }
        state.sublayer_present = true;
        Ok(true)
    }
}

struct RuleCore {
    book: RuleBook,
    revision: u64,
    strict: Option<Box<dyn StrictSessionHandle>>,
    lockdown_expires_unix_ms: Option<i64>,
    tamper_rebuilt: u64,
    last_tamper_unix_ms: Option<i64>,
}

/// 规则权威状态：内存 RuleBook + 持久化 JSON 状态文件 + WFP 后端同步 + 严格模式/临时锁网。
pub struct RuleManager {
    store: JsonStateFile<RuleBook>,
    log: FileLog,
    backend: Arc<dyn FirewallBackend>,
    core: Mutex<RuleCore>,
    firewall_active: AtomicBool,
}

mod manager;
mod strict;

pub fn parse_action(token: Option<&str>) -> Result<RuleAction, RuleError> {
    match token {
        Some(value) => RuleAction::parse(value),
        None => Ok(RuleAction::Block),
    }
}

pub fn parse_scope(token: Option<&str>) -> Result<RuleScope, RuleError> {
    match token {
        Some(value) => RuleScope::parse(value).map_err(RuleError::Invalid),
        None => Ok(RuleScope::ANY),
    }
}

pub fn parse_expiry(token: Option<&str>) -> RuleExpiry {
    match token.map(str::trim) {
        None | Some("") | Some("permanent") | Some("never") => RuleExpiry::Never,
        Some("30m") => expiry_30m(),
        Some("2h") => expiry_2h(),
        Some("next-boot") => expiry_next_boot(),
        Some(other) => RuleExpiry::parse(other),
    }
}

pub fn expiry_30m() -> RuleExpiry {
    RuleExpiry::at_after(clock::now_unix_ms(), 30 * 60)
}

pub fn expiry_2h() -> RuleExpiry {
    RuleExpiry::at_after(clock::now_unix_ms(), 2 * 3600)
}

pub fn expiry_next_boot() -> RuleExpiry {
    RuleExpiry::on_next_boot(clock::boot_time_unix_ms())
}

pub fn expiry_for_choice(choice: &str) -> RuleExpiry {
    match choice {
        "30m" => expiry_30m(),
        "2h" => expiry_2h(),
        "next-boot" => expiry_next_boot(),
        _ => RuleExpiry::Never,
    }
}

pub fn parse_protocol_token(token: &str) -> Option<u8> {
    RuleProtocol::from_token(token).and_then(|p| p.ip_protocol())
}

pub fn handle_export(
    manager: &RuleManager,
    request: RuleExportRequest,
) -> Result<RuleExportResult, RuleError> {
    manager.export(parse_action(request.action.as_deref())?)
}

#[cfg(test)]
mod tests;
