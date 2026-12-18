use contracts::{
    RuleExportRequest, RuleExportResult, RuleWriteResult, RulesView, StrictStatusResult,
};
use corelib::{clock, AppPaths, FileLog, JsonStateFile};
use rules::{
    paths_equal, plan_strict_entries, Rule, RuleAction, RuleBook, RuleError, RuleExpiry, RuleKind,
    RuleProtocol, RuleScope,
};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use wfp::{
    ip_filter_key, program_filter_key, program_target_filter_key, validate_program_path,
    FilterAction, StrictAllowItem, StrictSession, WfpEngine, WfpError, OUTBOUND_LAYERS,
    WEIGHT_ALLOW, WEIGHT_ALLOW_TARGET, WEIGHT_BLOCK,
};

const RULES_SCHEMA: u32 = 1;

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

impl RuleManager {
    pub fn new(paths: &AppPaths, log: FileLog, backend: Arc<dyn FirewallBackend>) -> Self {
        let store = JsonStateFile::new(paths.service_state_file("rules-state.json"), RULES_SCHEMA);
        let book = match store.load() {
            Ok(Some(outcome)) => outcome.value,
            Ok(None) => RuleBook::new(),
            Err(err) => {
                log.warn(
                    "WAG-RULE-901",
                    format!("读取规则状态失败，使用空规则集: {err}"),
                );
                RuleBook::new()
            }
        };
        Self {
            store,
            log,
            backend,
            core: Mutex::new(RuleCore {
                book,
                revision: 0,
                strict: None,
                lockdown_expires_unix_ms: None,
                tamper_rebuilt: 0,
                last_tamper_unix_ms: None,
            }),
            firewall_active: AtomicBool::new(false),
        }
    }

    pub fn new_with_wfp(paths: &AppPaths, log: FileLog) -> Self {
        Self::new(paths, log, Arc::new(WfpBackend))
    }

    fn lock(&self) -> MutexGuard<'_, RuleCore> {
        self.core.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn persist(&self, book: &RuleBook) -> Result<(), RuleError> {
        self.store
            .save(book)
            .map_err(|e| RuleError::Backend(format!("保存规则状态失败: {e}")))
    }

    fn bump(core: &mut RuleCore) {
        core.revision = core.revision.wrapping_add(1);
    }

    /// 启动时把持久化规则写入 WFP；个别失败只记录日志，不阻止控制面启动。
    pub fn load_and_apply(&self) -> String {
        let mut core = self.lock();
        let removed_conflicts = resolve_permission_conflicts(&mut core.book);
        if !removed_conflicts.is_empty() {
            for rule in &removed_conflicts {
                let _ = self.backend.remove_rule(rule);
            }
            Self::bump(&mut core);
            let _ = self.persist(&core.book);
            self.log.info(
                "WAG-RULE-922",
                format!(
                    "启动时清理与整程序禁止权限冲突的放行规则 {} 条",
                    removed_conflicts.len()
                ),
            );
        }
        let now = clock::now_unix_ms();
        let boot = clock::boot_time_unix_ms();
        let expired = core.book.purge_expired(now, boot, false);
        for rule in &expired {
            let _ = self.backend.remove_rule(rule);
        }
        if !expired.is_empty() {
            Self::bump(&mut core);
            let _ = self.persist(&core.book);
            self.log.info(
                "WAG-RULE-920",
                format!("启动时清理已到期规则 {} 条", expired.len()),
            );
        }
        let rules = core.book.list().to_vec();
        let mut applied = 0usize;
        let mut failed = 0usize;
        let mut first_error: Option<String> = None;
        for rule in &rules {
            match self.backend.apply_rule(rule) {
                Ok(()) => applied += 1,
                Err(err) => {
                    failed += 1;
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }
        if failed == 0 {
            self.log.info(
                "WAG-RULE-100",
                format!("规则模块已加载 {applied} 条规则并同步到 WFP"),
            );
            format!("已加载 {applied} 条规则")
        } else {
            let detail = format!(
                "已加载 {applied} 条规则，{failed} 条写入 WFP 失败: {}",
                first_error.unwrap_or_default()
            );
            self.log.warn("WAG-RULE-101", detail.clone());
            detail
        }
    }

    pub fn list(&self) -> RulesView {
        let core = self.lock();
        RulesView {
            rules: core.book.to_dtos(),
            revision: core.revision,
        }
    }

    /// 该程序是否已有整程序放行规则（白名单防火墙用于避免重复提示）。
    pub fn allows_program_any(&self, path: &str) -> bool {
        let core = self.lock();
        core.book.list().iter().any(|rule| {
            rule.enabled
                && rule.kind == RuleKind::Program
                && rule.action == RuleAction::Allow
                && rule.remote_ip.is_none()
                && paths_equal(&rule.value, path)
        })
    }

    /// 该程序是否被整程序取消联网权限；首次请求守卫据此不再弹出审批提示。
    pub fn blocks_program_any(&self, path: &str) -> bool {
        let core = self.lock();
        core.book.list().iter().any(|rule| {
            rule.enabled
                && rule.kind == RuleKind::Program
                && rule.action == RuleAction::Block
                && rule.remote_ip.is_none()
                && paths_equal(&rule.value, path)
        })
    }

    pub fn set_firewall_active(&self, active: bool) {
        self.firewall_active.store(active, Ordering::SeqCst);
    }

    /// 防火墙生效时断开已标记禁止程序的现有 IPv4 TCP 连接，避免旧连接继续传输。
    pub fn terminate_blocked_connections(&self) -> usize {
        if !self.firewall_active.load(Ordering::SeqCst) {
            return 0;
        }
        let paths: Vec<String> = {
            let core = self.lock();
            core.book
                .list()
                .iter()
                .filter(|rule| rule.enabled && is_permission_block_rule(rule))
                .map(|rule| rule.value.clone())
                .collect()
        };
        if paths.is_empty() {
            return 0;
        }
        corelib::close_tcp_connections_for_paths(&paths)
    }

    pub fn summary(&self) -> RuleSummary {
        let core = self.lock();
        let now = clock::now_unix_ms();
        let strict_active = core.strict.is_some();
        let permitted = core
            .strict
            .as_ref()
            .map(|s| s.permitted().len() as u32)
            .unwrap_or(0);
        let lockdown_active = core.lockdown_expires_unix_ms.is_some();
        let remaining = core
            .lockdown_expires_unix_ms
            .map(|exp| ((exp - now).max(0) + 999) / 1000)
            .unwrap_or(0) as u64;
        RuleSummary {
            block_rule_count: core.book.block_count() as u32,
            allow_rule_count: core.book.allow_count() as u32,
            ip_rule_count: core.book.ip_block_count() as u32,
            strict_mode_active: strict_active,
            strict_mode_permitted_count: permitted,
            strict_mode_lockdown_active: lockdown_active,
            strict_mode_lockdown_remaining_seconds: remaining,
        }
    }

    fn strict_extras() -> Vec<String> {
        let mut extras = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            extras.push(exe.to_string_lossy().into_owned());
            if let Some(dir) = exe.parent() {
                let ui = dir.join("ui.exe");
                if ui.is_file() {
                    extras.push(ui.to_string_lossy().into_owned());
                }
            }
        }
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        for name in ["svchost.exe", "lsass.exe", "services.exe", "wininit.exe"] {
            extras.push(format!(r"{root}\System32\{name}"));
        }
        extras
    }

    fn strict_items(book: &RuleBook) -> Vec<StrictAllowItem> {
        plan_strict_entries(book.list(), &Self::strict_extras())
            .into_iter()
            .map(|entry| {
                let scope = entry.scope;
                if scope.is_any() {
                    StrictAllowItem::any(entry.path)
                } else {
                    let port_range = if scope.has_port() {
                        Some((scope.port_from, scope.port_to))
                    } else {
                        None
                    };
                    StrictAllowItem::scoped(entry.path, scope.protocol.ip_protocol(), port_range)
                }
            })
            .collect()
    }

    fn refresh_strict_locked(&self, core: &mut RuleCore) {
        if core.strict.is_none() {
            return;
        }
        let items = Self::strict_items(&core.book);
        if let Some(strict) = core.strict.as_mut() {
            if let Err(err) = strict.refresh(&items) {
                self.log.warn(
                    "WAG-STRICT-003",
                    format!("严格模式白名单刷新失败（旧清单仍生效）: {err}"),
                );
            }
        }
    }

    fn refresh_strict_after_tamper_locked(&self, core: &mut RuleCore) {
        if core.strict.is_none() {
            return;
        }
        let items = Self::strict_items(&core.book);
        if let Some(strict) = core.strict.as_mut() {
            if let Err(err) = strict.refresh(&items) {
                self.log.warn(
                    "WAG-STRICT-019",
                    format!("篡改重建后严格模式白名单刷新失败（旧会话保留）: {err}"),
                );
            }
        }
    }

    fn commit(&self, core: &mut RuleCore, book: RuleBook) -> Result<(), RuleError> {
        self.persist(&book)?;
        core.book = book;
        Self::bump(core);
        Ok(())
    }

    pub fn add_program(
        &self,
        path: &str,
        action: RuleAction,
        expiry: RuleExpiry,
        scope: RuleScope,
        group: &str,
    ) -> Result<RuleWriteResult, RuleError> {
        if path.trim().is_empty() {
            return Err(RuleError::Invalid("没有提供程序路径。".to_string()));
        }
        let rule = Rule::new_program(path, action, expiry, scope, group)?;
        let mut core = self.lock();
        let conflicts: Vec<Rule> = core
            .book
            .list()
            .iter()
            .filter(|existing| permission_conflicts(existing, &rule))
            .cloned()
            .collect();
        let mut working = core.book.clone();
        for conflict in &conflicts {
            let _ = working.delete_by_name(&conflict.name);
        }
        working.upsert(rule.clone());
        if let Err(err) = self.backend.apply_rule(&rule) {
            return Err(RuleError::Backend(err));
        }
        let mut removed_done: Vec<&Rule> = Vec::new();
        for conflict in &conflicts {
            if let Err(err) = self.backend.remove_rule(conflict) {
                for done in removed_done.iter().rev() {
                    let _ = self.backend.apply_rule(done);
                }
                let _ = self.backend.remove_rule(&rule);
                return Err(RuleError::Backend(err));
            }
            removed_done.push(conflict);
        }
        self.commit(&mut core, working)?;
        if action == RuleAction::Allow {
            self.refresh_strict_locked(&mut core);
        }
        drop(core);
        if action == RuleAction::Block {
            let _ = self.terminate_blocked_connections();
        }
        self.log.info(
            "WAG-RULE-001",
            format!(
                "规则已添加: {} ({})，清理冲突规则 {} 条",
                rule.value,
                rule.name,
                conflicts.len()
            ),
        );
        Ok(RuleWriteResult {
            affected: 1 + conflicts.len(),
            skipped: 0,
            failed: 0,
            message: None,
        })
    }

    pub fn add_program_target(
        &self,
        path: &str,
        action: RuleAction,
        remote_ip: &str,
        expiry: RuleExpiry,
        scope: RuleScope,
        group: &str,
    ) -> Result<RuleWriteResult, RuleError> {
        if path.trim().is_empty() {
            return Err(RuleError::Invalid("没有提供程序路径。".to_string()));
        }
        if remote_ip.trim().is_empty() {
            return self.add_program(path, action, expiry, scope, group);
        }
        let mut core = self.lock();
        let mut working = core.book.clone();
        let rule = working.add_program_target(path, action, remote_ip, expiry, scope, group)?;
        self.backend.apply_rule(&rule).map_err(RuleError::Backend)?;
        self.commit(&mut core, working)?;
        if action == RuleAction::Allow {
            self.refresh_strict_locked(&mut core);
        }
        self.log.info(
            "WAG-RULE-001",
            format!(
                "目标规则已添加: {} ({} -> {})",
                rule.value,
                rule.name,
                rule.remote_ip.as_deref().unwrap_or("*")
            ),
        );
        Ok(RuleWriteResult {
            affected: 1,
            skipped: 0,
            failed: 0,
            message: None,
        })
    }

    /// 首次联网拦截询问的用户决策：白名单机制下清理该程序全部现有规则后按决策写入放行规则。
    ///
    /// 支持 `allow` / `block` / `allow_target` / `block_target` / `ignore` 调用方约定：
    /// - `allow`：允许该程序全部出站；
    /// - `allow_target`：仅允许该程序访问目标 IP，其余流量由默认阻止规则拦截；
    /// - `block`：移除该程序已有放行规则并写入整程序禁止权限标记，不写持久阻止过滤器；受保护进程跳过标记；
    /// - `block_target`：兼容旧动作，仅移除该程序已有规则。
    pub fn apply_first_request_decision(
        &self,
        path: &str,
        action: &str,
        target_ip: Option<&str>,
    ) -> Result<RuleWriteResult, RuleError> {
        let action_norm = action.trim().to_ascii_lowercase();
        let is_target_allow = action_norm == "allow_target";
        if !matches!(
            action_norm.as_str(),
            "allow" | "block" | "allow_target" | "block_target"
        ) {
            return Err(RuleError::Invalid(format!(
                "不支持的首请求决策动作: {action}"
            )));
        }
        if path.trim().is_empty() {
            return Err(RuleError::Invalid("没有提供程序路径。".to_string()));
        }
        let normalized = validate_program_path(path, false).map_err(|err| match err {
            WfpError::ProtectedProcess(msg) => RuleError::Protected(msg),
            other => RuleError::Invalid(other.to_string()),
        })?;
        let target = if is_target_allow {
            let ip = target_ip
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    RuleError::Invalid(format!("动作 {action_norm} 需要提供目标 IP。"))
                })?;
            Some(ip.to_string())
        } else {
            None
        };

        let mut core = self.lock();
        let removed: Vec<Rule> = core
            .book
            .list()
            .iter()
            .filter(|rule| rule.kind == RuleKind::Program && paths_equal(&rule.value, &normalized))
            .cloned()
            .collect();
        let removed_count = removed.len();

        let mut working = core.book.clone();
        for rule in &removed {
            let _ = working.delete_by_name(&rule.name);
        }

        let mut added: Vec<Rule> = Vec::new();
        match action_norm.as_str() {
            "allow" => {
                added.push(working.add_program(
                    &normalized,
                    RuleAction::Allow,
                    RuleExpiry::Never,
                    RuleScope::ANY,
                    "",
                )?);
            }
            "allow_target" => {
                added.push(working.add_program_target(
                    &normalized,
                    RuleAction::Allow,
                    target.as_deref().unwrap_or(""),
                    RuleExpiry::Never,
                    RuleScope::ANY,
                    "",
                )?);
            }
            "block" => {
                // 整程序拒绝权限写入状态标记，阻止由动态 block-all 承担；
                // 受保护进程仍遵守 INV-004，不创建阻止规则。
                if validate_program_path(&normalized, true).is_ok() {
                    added.push(working.add_program(
                        &normalized,
                        RuleAction::Block,
                        RuleExpiry::Never,
                        RuleScope::ANY,
                        "",
                    )?);
                }
            }
            "block_target" => {
                // 兼容旧动作：只清理已有规则，不创建黑名单规则。
            }
            _ => unreachable!(),
        }

        // 同名的旧规则会被新规则 upsert 覆盖：按相同后端 key 覆盖写入即可，无需再删除。
        let added_names: HashSet<String> = added
            .iter()
            .map(|rule| rule.name.to_ascii_lowercase())
            .collect();
        let to_remove: Vec<Rule> = removed
            .iter()
            .filter(|rule| !added_names.contains(&rule.name.to_ascii_lowercase()))
            .cloned()
            .collect();

        // 先应用新规则（upsert 幂等），再删除不再需要的旧规则；失败时尽力回滚。
        let mut applied_new: Vec<&Rule> = Vec::new();
        for rule in &added {
            if let Err(err) = self.backend.apply_rule(rule) {
                for done in applied_new.iter().rev() {
                    let _ = self.backend.remove_rule(done);
                }
                // 若覆盖了同名旧规则，尽力恢复旧过滤器。
                for old in &removed {
                    if added_names.contains(&old.name.to_ascii_lowercase()) {
                        let _ = self.backend.apply_rule(old);
                    }
                }
                return Err(RuleError::Backend(err));
            }
            applied_new.push(rule);
        }
        let mut removed_done: Vec<&Rule> = Vec::new();
        for rule in &to_remove {
            if let Err(err) = self.backend.remove_rule(rule) {
                for done in removed_done.iter().rev() {
                    let _ = self.backend.apply_rule(done);
                }
                for done in applied_new.iter().rev() {
                    let _ = self.backend.remove_rule(done);
                }
                for old in &removed {
                    if added_names.contains(&old.name.to_ascii_lowercase()) {
                        let _ = self.backend.apply_rule(old);
                    }
                }
                return Err(RuleError::Backend(err));
            }
            removed_done.push(rule);
        }

        self.commit(&mut core, working)?;
        let allow_changed = added.iter().any(|rule| rule.action == RuleAction::Allow)
            || removed.iter().any(|rule| rule.action == RuleAction::Allow);
        if allow_changed {
            self.refresh_strict_locked(&mut core);
        }
        drop(core);
        if action_norm == "block" {
            let _ = self.terminate_blocked_connections();
        }
        self.log.info(
            "WAG-RULE-011",
            format!(
                "首次请求决策 {action_norm}: {normalized}（新增 {}，清理 {}）",
                added.len(),
                removed_count
            ),
        );
        Ok(RuleWriteResult {
            affected: added.len() + removed_count,
            skipped: 0,
            failed: 0,
            message: Some(format!(
                "首次请求决策已应用：{action_norm}（新增 {} 条，清理 {} 条）",
                added.len(),
                removed_count
            )),
        })
    }

    pub fn add_ip(
        &self,
        address: &str,
        expiry: RuleExpiry,
        group: &str,
    ) -> Result<RuleWriteResult, RuleError> {
        if address.trim().is_empty() {
            return Err(RuleError::Invalid("没有提供 IP。".to_string()));
        }
        let rule = Rule::new_ip(address, expiry, group)?;
        let mut core = self.lock();
        let mut working = core.book.clone();
        working.upsert(rule.clone());
        self.backend.apply_rule(&rule).map_err(RuleError::Backend)?;
        self.commit(&mut core, working)?;
        self.log.info(
            "WAG-RULE-002",
            format!("IP 阻止规则已添加: {} ({})", rule.value, rule.name),
        );
        Ok(RuleWriteResult {
            affected: 1,
            skipped: 0,
            failed: 0,
            message: None,
        })
    }

    pub fn add_folder(
        &self,
        dir: &str,
        action: RuleAction,
        expiry: RuleExpiry,
        group: &str,
    ) -> Result<RuleWriteResult, RuleError> {
        let mut core = self.lock();
        let mut working = core.book.clone();
        let mut outcome = working.add_folder(dir, action, expiry, group)?;
        let mut backend_failed = 0usize;
        let mut added = Vec::new();
        for rule in outcome.added {
            match self.backend.apply_rule(&rule) {
                Ok(()) => added.push(rule),
                Err(_) => {
                    backend_failed += 1;
                    let _ = working.delete_by_name(&rule.name);
                }
            }
        }
        outcome.added = added;
        outcome.failed += backend_failed;
        self.commit(&mut core, working)?;
        if action == RuleAction::Allow && !outcome.added.is_empty() {
            self.refresh_strict_locked(&mut core);
        }
        Ok(RuleWriteResult {
            affected: outcome.added.len(),
            skipped: outcome.skipped,
            failed: outcome.failed,
            message: None,
        })
    }

    pub fn delete_rule(&self, name: &str) -> Result<RuleWriteResult, RuleError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(RuleError::Invalid("没有提供规则名。".to_string()));
        }
        let mut core = self.lock();
        let rule = core
            .book
            .find(name)
            .cloned()
            .ok_or_else(|| RuleError::NotFound(format!("没有找到规则：{name}")))?;
        self.backend
            .remove_rule(&rule)
            .map_err(RuleError::Backend)?;
        let mut working = core.book.clone();
        working.delete_by_name(name)?;
        self.commit(&mut core, working)?;
        if rule.action == RuleAction::Allow {
            self.refresh_strict_locked(&mut core);
        }
        self.log.info("WAG-RULE-003", format!("规则已删除: {name}"));
        Ok(RuleWriteResult {
            affected: 1,
            skipped: 0,
            failed: 0,
            message: None,
        })
    }

    fn remove_rules(
        &self,
        core: &mut RuleCore,
        working: RuleBook,
        removed: Vec<Rule>,
    ) -> Result<RuleWriteResult, RuleError> {
        for rule in &removed {
            self.backend.remove_rule(rule).map_err(RuleError::Backend)?;
        }
        self.commit(core, working)?;
        if removed.iter().any(|r| r.action == RuleAction::Allow) {
            self.refresh_strict_locked(core);
        }
        Ok(RuleWriteResult {
            affected: removed.len(),
            skipped: 0,
            failed: 0,
            message: None,
        })
    }

    pub fn delete_for_program(
        &self,
        value: &str,
        action: RuleAction,
    ) -> Result<RuleWriteResult, RuleError> {
        let mut core = self.lock();
        let mut working = core.book.clone();
        let removed = working.delete_for_program(value, action)?;
        self.remove_rules(&mut core, working, removed)
    }

    pub fn delete_for_group(
        &self,
        group: &str,
        action: RuleAction,
    ) -> Result<RuleWriteResult, RuleError> {
        let mut core = self.lock();
        let mut working = core.book.clone();
        let removed = working.delete_for_group(group, action)?;
        self.remove_rules(&mut core, working, removed)
    }

    pub fn clear_action(&self, action: RuleAction) -> Result<RuleWriteResult, RuleError> {
        let mut core = self.lock();
        let mut working = core.book.clone();
        let removed = working.clear_action(action);
        self.remove_rules(&mut core, working, removed)
    }

    pub fn clear_all(&self) -> Result<RuleWriteResult, RuleError> {
        let mut core = self.lock();
        let mut working = core.book.clone();
        let removed = working.clear_all();
        let result = self.remove_rules(&mut core, working, removed)?;
        self.log.info(
            "WAG-RULE-010",
            format!("已清空全部规则，共 {} 条", result.affected),
        );
        Ok(result)
    }

    pub fn set_group(&self, name: &str, group: &str) -> Result<RuleWriteResult, RuleError> {
        let mut core = self.lock();
        let mut working = core.book.clone();
        working.set_group(name, group)?;
        self.commit(&mut core, working)?;
        Ok(RuleWriteResult {
            affected: 1,
            skipped: 0,
            failed: 0,
            message: None,
        })
    }

    pub fn export(&self, action: RuleAction) -> Result<RuleExportResult, RuleError> {
        let core = self.lock();
        let exported_utc = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let json = core.book.export(action, &exported_utc)?;
        Ok(RuleExportResult { json })
    }

    pub fn import(&self, action: RuleAction, json: &str) -> Result<RuleWriteResult, RuleError> {
        let mut core = self.lock();
        let mut working = core.book.clone();
        let outcome = working.import(action, json)?;
        let mut applied = Vec::new();
        for rule in &outcome.added {
            if let Err(err) = self.backend.apply_rule(rule) {
                for done in &applied {
                    let _ = self.backend.remove_rule(done);
                }
                return Err(RuleError::Backend(err));
            }
            applied.push(rule.clone());
        }
        self.commit(&mut core, working)?;
        if action == RuleAction::Allow && !outcome.added.is_empty() {
            self.refresh_strict_locked(&mut core);
        }
        Ok(RuleWriteResult {
            affected: outcome.added.len(),
            skipped: outcome.skipped,
            failed: 0,
            message: None,
        })
    }

    pub fn purge_expired_command(&self) -> Result<RuleWriteResult, RuleError> {
        let tick = self.tick_at(clock::now_unix_ms(), clock::boot_time_unix_ms());
        Ok(RuleWriteResult {
            affected: tick.expired_rules,
            skipped: 0,
            failed: 0,
            message: None,
        })
    }

    pub fn tick_at(&self, now_unix_ms: i64, current_boot_unix_ms: i64) -> TickResult {
        let mut core = self.lock();
        let mut result = TickResult::default();
        let removed = core
            .book
            .purge_expired(now_unix_ms, current_boot_unix_ms, false);
        if !removed.is_empty() {
            for rule in &removed {
                if let Err(err) = self.backend.remove_rule(rule) {
                    self.log.warn(
                        "WAG-RULE-921",
                        format!("到期规则从 WFP 移除失败 {}: {err}", rule.name),
                    );
                }
            }
            let mut working = core.book.clone();
            for rule in &removed {
                let _ = working.delete_by_name(&rule.name);
            }
            if let Err(err) = self.commit(&mut core, working) {
                self.log
                    .warn("WAG-RULE-921", format!("到期规则状态保存失败: {err}"));
            }
            if removed.iter().any(|r| r.action == RuleAction::Allow) {
                self.refresh_strict_locked(&mut core);
            }
            result.expired_rules = removed.len();
            self.log.info(
                "WAG-RULE-920",
                format!("已自动解除到期规则 {} 条", removed.len()),
            );
        }

        if let Some(expires) = core.lockdown_expires_unix_ms {
            if now_unix_ms >= expires {
                core.lockdown_expires_unix_ms = None;
                if core.strict.take().is_some() {
                    result.lockdown_expired = true;
                    self.log.info(
                        "WAG-STRICT-008",
                        "临时锁网到期，已撤销严格模式动态会话并恢复联网",
                    );
                } else {
                    self.log.info(
                        "WAG-STRICT-008",
                        "临时锁网到期时会话已不再生效，网络保持正常",
                    );
                }
            }
        }
        result
    }

    /// 篡改巡检：对比权威规则与实际 WFP 过滤器，外部删除时重建并计数。
    /// 读取失败只记录日志并返回 0，不 panic。
    pub fn check_tamper(&self) -> usize {
        let (rules, revision) = {
            let core = self.lock();
            (core.book.list().to_vec(), core.revision)
        };
        if rules.is_empty() {
            return 0;
        }

        let sublayer_present = match self.backend.sublayer_present() {
            Ok(present) => present,
            Err(err) => {
                self.log
                    .warn("WAG-RULE-911", format!("篡改巡检读取 WFP 失败: {err}"));
                return 0;
            }
        };

        let mut missing = Vec::new();
        for rule in &rules {
            match self.backend.rule_present(rule) {
                Ok(true) => {}
                Ok(false) => missing.push(rule.clone()),
                Err(err) => {
                    self.log.warn(
                        "WAG-RULE-911",
                        format!("篡改巡检读取规则过滤器失败 {}: {err}", rule.name),
                    );
                    return 0;
                }
            }
        }

        if missing.is_empty() && sublayer_present {
            return 0;
        }

        let mut core = self.lock();
        if core.revision != revision {
            return 0;
        }

        let mut sublayer_rebuilt = false;
        if !sublayer_present {
            match self.backend.ensure_sublayer_present() {
                Ok(rebuilt) => {
                    if rebuilt {
                        sublayer_rebuilt = true;
                        self.log
                            .warn("WAG-RULE-910", "篡改防护：WFP 子层缺失，已重建");
                    }
                }
                Err(err) => {
                    self.log.warn(
                        "WAG-RULE-915",
                        format!("篡改防护：重建 WFP 子层失败: {err}"),
                    );
                    return 0;
                }
            }
        }

        let mut rebuilt = 0usize;
        for rule in &missing {
            match self.backend.apply_rule(rule) {
                Ok(()) => rebuilt += 1,
                Err(err) => {
                    self.log.warn(
                        "WAG-RULE-912",
                        format!("篡改防护：重建规则失败 {}: {err}", rule.name),
                    );
                }
            }
        }

        if rebuilt > 0 {
            core.tamper_rebuilt = core.tamper_rebuilt.saturating_add(rebuilt as u64);
            core.last_tamper_unix_ms = Some(clock::now_unix_ms());
            if missing.iter().any(|rule| rule.action == RuleAction::Allow) {
                self.refresh_strict_after_tamper_locked(&mut core);
            }
            self.log.warn(
                "WAG-RULE-913",
                format!(
                    "篡改防护：{} 条规则被外部删除，已重建 {} 条",
                    missing.len(),
                    rebuilt
                ),
            );
            return rebuilt;
        }
        if sublayer_rebuilt {
            core.last_tamper_unix_ms = Some(clock::now_unix_ms());
        }
        0
    }

    pub fn tamper_rebuilt_count(&self) -> u64 {
        self.lock().tamper_rebuilt
    }

    pub fn last_tamper_unix_ms(&self) -> Option<i64> {
        self.lock().last_tamper_unix_ms
    }

    fn strict_status_locked(core: &RuleCore, message: String) -> StrictStatusResult {
        let now = clock::now_unix_ms();
        let remaining = core
            .lockdown_expires_unix_ms
            .map(|exp| ((exp - now).max(0) + 999) / 1000)
            .unwrap_or(0) as u64;
        StrictStatusResult {
            strict_mode_active: core.strict.is_some(),
            permitted_count: core
                .strict
                .as_ref()
                .map(|s| s.permitted().len())
                .unwrap_or(0),
            lockdown_active: core.lockdown_expires_unix_ms.is_some(),
            lockdown_remaining_seconds: remaining,
            message,
        }
    }

    pub fn enable_strict(&self) -> Result<StrictStatusResult, RuleError> {
        let mut core = self.lock();
        if core.strict.is_some() {
            return Err(RuleError::Conflict("严格模式已经在生效了。".to_string()));
        }
        let items = Self::strict_items(&core.book);
        let session = self
            .backend
            .start_strict(&items)
            .map_err(RuleError::Backend)?;
        let count = session.permitted().len();
        core.strict = Some(session);
        core.lockdown_expires_unix_ms = None;
        self.log.info(
            "WAG-STRICT-001",
            format!("严格模式已开启，放行 {count} 个程序"),
        );
        Ok(Self::strict_status_locked(
            &core,
            format!("严格模式已开启：放行 {count} 个程序。"),
        ))
    }

    pub fn disable_strict(&self) -> Result<StrictStatusResult, RuleError> {
        let mut core = self.lock();
        let Some(session) = core.strict.take() else {
            return Err(RuleError::Conflict(
                "严格模式当前没有生效，无需关闭。".to_string(),
            ));
        };
        drop(session);
        core.lockdown_expires_unix_ms = None;
        self.log
            .info("WAG-STRICT-002", "严格模式已关闭，网络访问恢复");
        Ok(Self::strict_status_locked(
            &core,
            "严格模式已关闭：所有程序恢复联网。".to_string(),
        ))
    }

    pub fn refresh_strict(&self) -> Result<StrictStatusResult, RuleError> {
        let mut core = self.lock();
        if core.strict.is_none() {
            return Ok(Self::strict_status_locked(
                &core,
                "严格模式未开启，无需刷新。".to_string(),
            ));
        }
        let items = Self::strict_items(&core.book);
        if let Some(strict) = core.strict.as_mut() {
            strict.refresh(&items).map_err(RuleError::Backend)?;
        }
        let count = core
            .strict
            .as_ref()
            .map(|s| s.permitted().len())
            .unwrap_or(0);
        Ok(Self::strict_status_locked(
            &core,
            format!("严格模式已刷新：放行 {count} 个程序。"),
        ))
    }

    pub fn lockdown(&self, seconds: u32) -> Result<StrictStatusResult, RuleError> {
        if !(60..=24 * 3600).contains(&seconds) {
            return Err(RuleError::Invalid(
                "临时锁网时长必须在 60～86400 秒之间。".to_string(),
            ));
        }
        let mut core = self.lock();
        if core.strict.is_some() {
            let message = if core.lockdown_expires_unix_ms.is_some() {
                "临时锁网已经在进行中。"
            } else {
                "严格模式已经开启，无需临时锁网。"
            };
            return Err(RuleError::Conflict(message.to_string()));
        }
        let items = Self::strict_items(&core.book);
        let session = self
            .backend
            .start_strict(&items)
            .map_err(RuleError::Backend)?;
        core.strict = Some(session);
        core.lockdown_expires_unix_ms = Some(clock::now_unix_ms() + seconds as i64 * 1000);
        self.log.info(
            "WAG-STRICT-006",
            format!("临时锁网已开启：{seconds} 秒后自动恢复联网"),
        );
        Ok(Self::strict_status_locked(
            &core,
            format!("临时锁网已开启：{seconds} 秒后自动恢复联网。"),
        ))
    }

    pub fn strict_status(&self) -> StrictStatusResult {
        let core = self.lock();
        let message = if core.strict.is_some() {
            "严格模式正在生效。"
        } else {
            "严格模式当前未开启。"
        };
        Self::strict_status_locked(&core, message.to_string())
    }
}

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
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_paths(tag: &str) -> (std::path::PathBuf, AppPaths, FileLog) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-rules-mgr-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", base.join("logs"), 1);
        (base, paths, log)
    }

    fn temp_exe(tag: &str, name: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "wag-rules-mgr-exe-{tag}-{}-{}",
            std::process::id(),
            AtomicU32::new(0).fetch_add(1, Ordering::Relaxed)
        ));
        // 用时间戳避免同进程并发同 tag 重名
        let dir = dir.join(format!(
            "{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(name);
        std::fs::write(&exe, b"MZ").unwrap();
        (dir, exe.to_string_lossy().into_owned())
    }

    #[test]
    fn add_delete_clear_and_persist_roundtrip() {
        let (base, paths, log) = temp_paths("basic");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log.clone(), Arc::new(backend.clone()));

        let (dir, exe) = temp_exe("a", "Tool.exe");
        let r = manager
            .add_program(
                &exe,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "work",
            )
            .unwrap();
        assert_eq!(r.affected, 1);
        assert_eq!(manager.list().rules.len(), 1);
        assert!(backend
            .state()
            .applied
            .iter()
            .any(|n| n.starts_with("AppGuard_Block_tool.exe_")));

        let ip = manager
            .add_ip("10.0.0.1", RuleExpiry::Never, "servers")
            .unwrap();
        assert_eq!(ip.affected, 1);
        let summary = manager.summary();
        assert_eq!(summary.block_rule_count, 2);
        assert_eq!(summary.ip_rule_count, 1);

        // 新 manager 从状态文件恢复
        let reloaded = RuleManager::new(&paths, log.clone(), Arc::new(MemoryBackend::new()));
        assert_eq!(reloaded.list().rules.len(), 2);
        assert_eq!(reloaded.summary().ip_rule_count, 1);

        manager.delete_rule("AppGuard_BlockIp_10.0.0.1").unwrap();
        assert_eq!(manager.summary().block_rule_count, 1);
        assert_eq!(
            backend.state().removed.len(),
            1,
            "删除一条规则应通知后端一次"
        );

        manager.clear_all().unwrap();
        assert!(manager.list().rules.is_empty());
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn backend_failure_keeps_state_unchanged() {
        let (base, paths, log) = temp_paths("fail");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("fail", "Fail.exe");
        backend.set_fail_apply(true);
        let err = manager
            .add_program(
                &exe,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap_err();
        assert!(matches!(err, RuleError::Backend(_)));
        assert!(manager.list().rules.is_empty());
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn strict_mode_enable_refresh_disable_and_allow_rule_refresh() {
        let (base, paths, log) = temp_paths("strict");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("strict", "AllowMe.exe");

        let status = manager.enable_strict().unwrap();
        assert!(status.strict_mode_active);
        assert!(backend.state().strict_active);
        assert_eq!(backend.state().strict_starts, 1);
        // 重复开启被拒绝
        assert!(matches!(
            manager.enable_strict(),
            Err(RuleError::Conflict(_))
        ));

        // 添加白名单立即刷新严格模式放行清单
        manager
            .add_program(
                &exe,
                RuleAction::Allow,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        let state = backend.state();
        assert_eq!(state.strict_refreshes, 1);
        assert!(state
            .strict_permitted
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&exe)));

        let refreshed = manager.refresh_strict().unwrap();
        assert!(refreshed.strict_mode_active);
        assert!(backend.state().strict_refreshes >= 2);

        let off = manager.disable_strict().unwrap();
        assert!(!off.strict_mode_active);
        assert!(!backend.state().strict_active);
        assert!(matches!(
            manager.disable_strict(),
            Err(RuleError::Conflict(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn lockdown_validates_duration_expires_and_cancels_on_disable() {
        let (base, paths, log) = temp_paths("lockdown");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));

        assert!(matches!(manager.lockdown(30), Err(RuleError::Invalid(_))));
        assert!(matches!(
            manager.lockdown(90000),
            Err(RuleError::Invalid(_))
        ));

        let status = manager.lockdown(1800).unwrap();
        assert!(status.strict_mode_active);
        assert!(status.lockdown_active);
        assert!(status.lockdown_remaining_seconds > 1700);
        assert!(matches!(manager.lockdown(60), Err(RuleError::Conflict(_))));

        // 提前到期：tick 前还生效
        let tick = manager.tick_at(clock::now_unix_ms(), clock::boot_time_unix_ms());
        assert!(!tick.lockdown_expired);
        let tick = manager.tick_at(clock::now_unix_ms() + 2_000_000, clock::boot_time_unix_ms());
        assert!(tick.lockdown_expired);
        assert!(!backend.state().strict_active);
        assert!(!manager.strict_status().strict_mode_active);

        // 开启后手动关闭会取消到期
        manager.lockdown(60).unwrap();
        manager.disable_strict().unwrap();
        assert!(!manager.strict_status().lockdown_active);
        let tick = manager.tick_at(clock::now_unix_ms() + 100_000, clock::boot_time_unix_ms());
        assert!(!tick.lockdown_expired);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn strict_failure_and_lockdown_with_manual_strict_conflict() {
        let (base, paths, log) = temp_paths("strictfail");
        let backend = MemoryBackend::new();
        backend.set_fail_strict(true);
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        assert!(matches!(
            manager.enable_strict(),
            Err(RuleError::Backend(_))
        ));
        assert!(!manager.strict_status().strict_mode_active);

        backend.set_fail_strict(false);
        manager.enable_strict().unwrap();
        assert!(matches!(manager.lockdown(60), Err(RuleError::Conflict(_))));
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn expired_rules_are_purged_by_tick_and_command() {
        let (base, paths, log) = temp_paths("expire");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("expire", "Tmp.exe");
        let expiry = RuleExpiry::at_after(1_000_000, 1800);
        manager
            .add_program(&exe, RuleAction::Block, expiry, RuleScope::ANY, "")
            .unwrap();
        let tick = manager.tick_at(1_000_000 + 1000, 0);
        assert_eq!(tick.expired_rules, 0);
        let tick = manager.tick_at(1_000_000 + 1_800_000, 0);
        assert_eq!(tick.expired_rules, 1);
        assert!(manager.list().rules.is_empty());
        assert_eq!(backend.state().removed.len(), 1);

        let (dir2, exe2) = temp_exe("expire2", "Tmp2.exe");
        manager
            .add_program(
                &exe2,
                RuleAction::Allow,
                RuleExpiry::at(0),
                RuleScope::ANY,
                "",
            )
            .unwrap();
        let res = manager.purge_expired_command().unwrap();
        assert_eq!(res.affected, 1);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn folder_import_export_group_operations() {
        let (base, paths, log) = temp_paths("io");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let (dir, _) = temp_exe("io", "One.exe");
        std::fs::write(dir.join("Two.exe"), b"MZ").unwrap();

        let folder = manager
            .add_folder(
                dir.to_str().unwrap(),
                RuleAction::Allow,
                RuleExpiry::Never,
                "",
            )
            .unwrap();
        assert_eq!(folder.affected, 2);
        let state = backend.state();
        assert_eq!(state.strict_refreshes, 0, "未开启严格模式不刷新");

        manager.enable_strict().unwrap();
        let before = backend.state().strict_refreshes;
        let again = manager
            .add_folder(
                dir.to_str().unwrap(),
                RuleAction::Allow,
                RuleExpiry::Never,
                "",
            )
            .unwrap();
        assert_eq!(again.affected, 0);
        assert_eq!(again.skipped, 2);
        assert_eq!(backend.state().strict_refreshes, before);

        let export = manager.export(RuleAction::Allow).unwrap();
        assert!(export.json.contains("WinAppGuard.Rules"));
        manager.clear_action(RuleAction::Allow).unwrap();
        assert_eq!(manager.summary().allow_rule_count, 0);
        let imported = manager.import(RuleAction::Allow, &export.json).unwrap();
        assert_eq!(imported.affected, 2);
        assert_eq!(manager.summary().allow_rule_count, 2);

        let names: Vec<String> = manager
            .list()
            .rules
            .iter()
            .map(|r| r.name.clone())
            .collect();
        manager.set_group(&names[0], "grp").unwrap();
        let after = manager.list();
        assert_eq!(
            after
                .rules
                .iter()
                .find(|r| r.name == names[0])
                .unwrap()
                .group,
            "grp"
        );
        let cleared = manager.delete_for_group("grp", RuleAction::Allow).unwrap();
        assert_eq!(cleared.affected, 1);
        let second_path = manager
            .list()
            .rules
            .iter()
            .find(|r| r.value.to_ascii_lowercase().ends_with("two.exe"))
            .expect("Two.exe rule")
            .value
            .clone();
        let by_program = manager
            .delete_for_program(&second_path, RuleAction::Allow)
            .unwrap();
        assert_eq!(by_program.affected, 1);
        assert!(manager.list().rules.is_empty());

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn delete_for_program_and_expiry_choice_helpers() {
        let (base, paths, log) = temp_paths("deleteprog");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend));
        let (dir, exe) = temp_exe("deleteprog", "Prog.exe");
        manager
            .add_program(
                &exe,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        assert!(manager.blocks_program_any(&exe));
        manager
            .add_program(
                &exe,
                RuleAction::Allow,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        assert_eq!(manager.summary().allow_rule_count, 1);
        assert_eq!(manager.summary().block_rule_count, 0);
        assert!(matches!(
            manager.delete_for_program(&exe, RuleAction::Block),
            Err(RuleError::NotFound(_))
        ));
        manager
            .add_program(
                &exe,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        assert_eq!(manager.summary().allow_rule_count, 0);
        let removed = manager.delete_for_program(&exe, RuleAction::Block).unwrap();
        assert_eq!(removed.affected, 1);
        assert_eq!(manager.summary().block_rule_count, 0);

        assert_eq!(expiry_for_choice(""), RuleExpiry::Never);
        assert!(matches!(expiry_for_choice("30m"), RuleExpiry::At { .. }));
        assert!(matches!(expiry_for_choice("2h"), RuleExpiry::At { .. }));
        assert!(matches!(
            expiry_for_choice("next-boot"),
            RuleExpiry::OnNextBoot { .. }
        ));
        assert_eq!(parse_protocol_token("tcp"), Some(6));
        assert_eq!(parse_protocol_token("udp"), Some(17));
        assert_eq!(parse_protocol_token("any"), None);
        assert!(parse_scope(Some("tcp-443-443")).is_ok());
        assert!(parse_scope(Some("bad")).is_err());
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn add_program_target_rule_and_errors() {
        let (base, paths, log) = temp_paths("target");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("target", "Target.exe");

        let result = manager
            .add_program_target(
                &exe,
                RuleAction::Block,
                "198.51.100.20",
                RuleExpiry::Never,
                RuleScope::ANY,
                "net",
            )
            .unwrap();
        assert_eq!(result.affected, 1);
        let rules = manager.list().rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].remote_ip.as_deref(), Some("198.51.100.20"));
        assert_eq!(rules[0].action, "block");
        assert!(backend.state().applied[0].contains("_to_198.51.100.20"));

        // 仅允许目标
        let allow = manager
            .add_program_target(
                &exe,
                RuleAction::Allow,
                "198.51.100.21",
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        assert_eq!(allow.affected, 1);
        assert!(manager
            .list()
            .rules
            .iter()
            .any(|r| r.action == "allow" && r.remote_ip.as_deref() == Some("198.51.100.21")));

        // 非法目标 IP、回环地址、空路径
        assert!(matches!(
            manager.add_program_target(
                &exe,
                RuleAction::Block,
                "not-an-ip",
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            ),
            Err(RuleError::Invalid(_))
        ));
        assert!(manager
            .add_program_target(
                &exe,
                RuleAction::Block,
                "127.0.0.1",
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .is_err());
        assert!(matches!(
            manager.add_program_target(
                "",
                RuleAction::Block,
                "198.51.100.20",
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            ),
            Err(RuleError::Invalid(_))
        ));

        // 删除带 remote_ip 规则也走 remove_rule
        let rule_name = manager
            .list()
            .rules
            .iter()
            .find(|r| r.remote_ip.as_deref() == Some("198.51.100.20"))
            .unwrap()
            .name
            .clone();
        manager.delete_rule(&rule_name).unwrap();
        assert!(!manager
            .list()
            .rules
            .iter()
            .any(|r| r.remote_ip.as_deref() == Some("198.51.100.20")));
        assert!(!backend.state().removed.is_empty());

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn permission_block_removes_allow_rules_and_allow_clears_block() {
        let (base, paths, log) = temp_paths("legacy-clean");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log.clone(), Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("legacy-clean", "Legacy.exe");
        manager
            .add_program_target(
                &exe,
                RuleAction::Allow,
                "198.51.100.12",
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        manager
            .add_program(
                &exe,
                RuleAction::Allow,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        let result = manager
            .add_program(
                &exe,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        assert_eq!(result.affected, 3);
        let rules = manager.list().rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, "block");
        assert!(!manager.allows_program_any(&exe));
        assert!(manager.blocks_program_any(&exe));

        manager
            .add_program(
                &exe,
                RuleAction::Allow,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        let rules = manager.list().rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, "allow");
        assert!(manager.allows_program_any(&exe));
        assert!(!manager.blocks_program_any(&exe));

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn load_and_apply_removes_allow_rules_conflicting_with_permission_block() {
        let (base, paths, log) = temp_paths("legacy-block");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log.clone(), Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("legacy-block", "Blocked.exe");
        {
            let mut core = manager.lock();
            let block = Rule::new_program(
                &exe,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
            let allow = Rule::new_program(
                &exe,
                RuleAction::Allow,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
            core.book.upsert(block);
            core.book.upsert(allow);
            manager.persist(&core.book).unwrap();
        }
        drop(manager);

        let reloaded = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let detail = reloaded.load_and_apply();
        assert!(!detail.is_empty());
        let rules = reloaded.list().rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, "block");
        assert!(reloaded.blocks_program_any(&exe));
        assert!(!reloaded.allows_program_any(&exe));
        assert!(backend
            .state()
            .removed
            .iter()
            .any(|name| name.starts_with("AppGuard_Allow_")));

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn first_request_decisions_replace_existing_program_rules() {
        let (base, paths, log) = temp_paths("firstreq");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("firstreq", "Fresh.exe");

        // 初始给程序一条 Block 规则，决策 allow 应清理旧规则
        manager
            .add_program(
                &exe,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        assert_eq!(manager.list().rules.len(), 1);

        let result = manager
            .apply_first_request_decision(&exe, "allow", None)
            .unwrap();
        assert_eq!(result.affected, 2, "1 cleaned + 1 added");
        assert!(result.message.is_some());
        let rules = manager.list().rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, "allow");
        assert!(rules[0].remote_ip.is_none());

        // 拒绝联网：移除旧 allow，不创建任何黑名单规则
        manager
            .apply_first_request_decision(&exe, "block_target", Some("203.0.113.5"))
            .unwrap();
        let rules: Vec<_> = manager
            .list()
            .rules
            .into_iter()
            .filter(|r| r.value.eq_ignore_ascii_case(&exe))
            .collect();
        assert!(rules.is_empty(), "白名单模式拒绝时不写入黑名单规则");

        // 再切换到 allow_target：仅写入目标 allow
        manager
            .apply_first_request_decision(&exe, "allow_target", Some("203.0.113.6"))
            .unwrap();
        let rules = manager.list().rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, "allow");
        assert_eq!(rules[0].remote_ip.as_deref(), Some("203.0.113.6"));

        // 再切换到 block：清理目标 allow，写入整程序禁止权限标记
        manager
            .apply_first_request_decision(&exe, "block", None)
            .unwrap();
        let rules = manager.list().rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, "block");
        assert!(rules[0].remote_ip.is_none());
        assert!(manager.blocks_program_any(&exe));
        assert!(!manager.allows_program_any(&exe));

        // 非法动作 / 缺少目标
        assert!(matches!(
            manager.apply_first_request_decision(&exe, "whatever", None),
            Err(RuleError::Invalid(_))
        ));
        assert!(matches!(
            manager.apply_first_request_decision(&exe, "allow_target", None),
            Err(RuleError::Invalid(_))
        ));
        assert!(manager
            .apply_first_request_decision(&exe, "block_target", Some("  "))
            .is_ok());

        // 受保护进程允许联网仍可写入 Allow；拒绝联网不创建阻止规则
        let protected_dir = std::env::temp_dir().join(format!(
            "wag-rules-protected-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&protected_dir).unwrap();
        let lsass = protected_dir.join("lsass.exe");
        std::fs::write(&lsass, b"MZ").unwrap();
        manager
            .apply_first_request_decision(&lsass.to_string_lossy(), "block", None)
            .unwrap();
        assert!(manager.list().rules.is_empty());
        manager
            .apply_first_request_decision(&lsass.to_string_lossy(), "allow", None)
            .unwrap();
        assert_eq!(manager.list().rules.len(), 1);
        assert_eq!(manager.list().rules[0].action, "allow");
        manager
            .apply_first_request_decision(&lsass.to_string_lossy(), "block", None)
            .unwrap();
        assert!(manager.list().rules.is_empty());

        // backend 失败时返回 Backend 错误且旧规则保持
        manager
            .apply_first_request_decision(&exe, "allow", None)
            .unwrap();
        backend.set_fail_apply(true);
        let err = manager
            .apply_first_request_decision(&exe, "allow_target", Some("203.0.113.7"))
            .unwrap_err();
        assert!(matches!(err, RuleError::Backend(_)), "{err}");
        assert_eq!(manager.list().rules.len(), 1);
        assert_eq!(manager.list().rules[0].action, "allow");
        assert!(manager.list().rules[0].remote_ip.is_none());

        let _ = std::fs::remove_dir_all(protected_dir);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn tamper_rebuilds_deleted_rules_and_refreshes_strict_session() {
        let (base, paths, log) = temp_paths("tamper");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("tamper", "Tamper.exe");

        // 空规则集直接返回 0
        assert_eq!(manager.check_tamper(), 0);
        assert_eq!(manager.tamper_rebuilt_count(), 0);
        assert_eq!(manager.last_tamper_unix_ms(), None);

        manager.enable_strict().unwrap();
        manager
            .add_program(
                &exe,
                RuleAction::Allow,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        let allow_name = manager
            .list()
            .rules
            .iter()
            .find(|r| r.action == "allow")
            .unwrap()
            .name
            .clone();
        let state = backend.state();
        assert_eq!(state.strict_refreshes, 1);
        assert!(state.present_rules.contains(&allow_name));
        let applied_before = state.applied.len();
        let refreshes_before = state.strict_refreshes;

        // 模拟外部删除允许规则的过滤器
        backend.drop_present_rule(&allow_name);
        assert!(!backend.state().present_rules.contains(&allow_name));

        assert_eq!(manager.check_tamper(), 1);
        let state = backend.state();
        assert!(state.present_rules.contains(&allow_name));
        assert!(state.applied.len() > applied_before);
        assert_eq!(state.strict_refreshes, refreshes_before + 1);
        assert!(state
            .strict_permitted
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&exe)));
        assert_eq!(manager.tamper_rebuilt_count(), 1);
        assert!(manager.last_tamper_unix_ms().is_some());
        // 已恢复后再巡检无缺失
        assert_eq!(manager.check_tamper(), 0);
        assert_eq!(manager.tamper_rebuilt_count(), 1);

        // 阻止规则被外部删除也重建，但无需刷新严格模式
        manager
            .add_program(
                &exe,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        let block_name = manager
            .list()
            .rules
            .iter()
            .find(|r| r.action == "block")
            .unwrap()
            .name
            .clone();
        let refreshes_before = backend.state().strict_refreshes;
        backend.drop_present_rule(&block_name);
        assert_eq!(manager.check_tamper(), 1);
        assert_eq!(manager.tamper_rebuilt_count(), 2);
        assert!(backend.state().present_rules.contains(&block_name));
        assert_eq!(backend.state().strict_refreshes, refreshes_before);

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn tamper_recreates_missing_sublayer_without_rules() {
        let (base, paths, log) = temp_paths("tamper-sublayer");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("tamper-sublayer", "Sub.exe");

        manager
            .add_program(
                &exe,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        assert_eq!(backend.state().applied.len(), 1);
        backend.set_sublayer_present(false);
        assert!(!backend.state().sublayer_present);

        assert_eq!(manager.check_tamper(), 0);
        let state = backend.state();
        assert!(state.sublayer_present);
        assert_eq!(state.applied.len(), 1, "规则未缺失时不应重复写入");
        assert_eq!(manager.tamper_rebuilt_count(), 0);
        assert!(manager.last_tamper_unix_ms().is_some());

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);

        // 规则为空时按授权快照语义直接返回 0，不探测/重建子层
        let (base_empty, paths_empty, log_empty) = temp_paths("tamper-empty");
        let backend_empty = MemoryBackend::new();
        let manager_empty =
            RuleManager::new(&paths_empty, log_empty, Arc::new(backend_empty.clone()));
        backend_empty.set_sublayer_present(false);
        assert_eq!(manager_empty.check_tamper(), 0);
        assert!(!backend_empty.state().sublayer_present);
        let _ = std::fs::remove_dir_all(base_empty);
    }

    #[test]
    fn tamper_read_failure_returns_zero_without_rebuilding() {
        let (base, paths, log) = temp_paths("tamper-fail");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("tamper-fail", "Fail.exe");

        manager
            .add_program(
                &exe,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        backend.set_fail_rule_present(true);
        assert_eq!(manager.check_tamper(), 0);
        assert_eq!(manager.tamper_rebuilt_count(), 0);
        assert_eq!(manager.last_tamper_unix_ms(), None);
        assert_eq!(backend.state().applied.len(), 1);

        // 读取恢复且规则仍在：不误建
        backend.set_fail_rule_present(false);
        assert_eq!(manager.check_tamper(), 0);
        assert_eq!(backend.state().applied.len(), 1);

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }
}
