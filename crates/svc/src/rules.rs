use contracts::{
    RuleExportRequest, RuleExportResult, RuleWriteResult, RulesView, StrictStatusResult,
};
use corelib::{clock, AppPaths, FileLog, JsonStateFile};
use rules::{
    plan_strict_permitted, Rule, RuleAction, RuleBook, RuleError, RuleExpiry, RuleKind,
    RuleProtocol, RuleScope,
};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use wfp::{
    program_filter_key, FilterAction, StrictSession, WfpEngine, OUTBOUND_LAYERS, WEIGHT_ALLOW,
    WEIGHT_BLOCK,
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
    fn refresh(&mut self, permitted: &[String]) -> Result<(), String>;
    fn permitted(&self) -> Vec<String>;
}

pub trait FirewallBackend: Send + Sync {
    fn apply_rule(&self, rule: &Rule) -> Result<(), String>;
    fn remove_rule(&self, rule: &Rule) -> Result<(), String>;
    fn start_strict(&self, permitted: &[String]) -> Result<Box<dyn StrictSessionHandle>, String>;
}

struct WfpStrictHandle {
    session: StrictSession,
}

impl StrictSessionHandle for WfpStrictHandle {
    fn refresh(&mut self, permitted: &[String]) -> Result<(), String> {
        self.session.refresh(permitted).map_err(|e| e.to_string())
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

impl FirewallBackend for WfpBackend {
    fn apply_rule(&self, rule: &Rule) -> Result<(), String> {
        let engine = Self::open_static()?;
        match rule.kind {
            RuleKind::Program => {
                let (action, weight) = match rule.action {
                    RuleAction::Block => (FilterAction::Block, WEIGHT_BLOCK),
                    RuleAction::Allow => (FilterAction::Permit, WEIGHT_ALLOW),
                };
                let protocol = rule.scope.protocol.ip_protocol();
                let port_range = if rule.scope.has_port() {
                    Some((rule.scope.port_from, rule.scope.port_to))
                } else {
                    None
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
                let feature = Self::program_feature(rule.action);
                for layer in OUTBOUND_LAYERS {
                    let key = program_filter_key(feature, &rule.value, &layer);
                    engine
                        .delete_filter_by_key(&key)
                        .map_err(|e| e.to_string())?;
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

    fn start_strict(&self, permitted: &[String]) -> Result<Box<dyn StrictSessionHandle>, String> {
        let session = StrictSession::start(permitted).map_err(|e| e.to_string())?;
        Ok(Box::new(WfpStrictHandle { session }))
    }
}

/// 测试与离线验证使用的内存后端，记录应用/删除/严格模式调用而不触碰 WFP。
#[derive(Debug, Default)]
pub struct MemoryState {
    pub applied: Vec<String>,
    pub removed: Vec<String>,
    pub strict_active: bool,
    pub strict_starts: usize,
    pub strict_refreshes: usize,
    pub strict_permitted: Vec<String>,
    pub fail_apply: bool,
    pub fail_strict: bool,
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
            fail_apply: s.fail_apply,
            fail_strict: s.fail_strict,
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
}

struct MemoryStrictHandle {
    state: Arc<Mutex<MemoryState>>,
}

impl StrictSessionHandle for MemoryStrictHandle {
    fn refresh(&mut self, permitted: &[String]) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.strict_refreshes += 1;
        state.strict_permitted = permitted.to_vec();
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
        Ok(())
    }

    fn remove_rule(&self, rule: &Rule) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.removed.push(rule.name.clone());
        Ok(())
    }

    fn start_strict(&self, permitted: &[String]) -> Result<Box<dyn StrictSessionHandle>, String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.fail_strict {
            return Err("模拟严格模式启动失败".to_string());
        }
        state.strict_active = true;
        state.strict_starts += 1;
        state.strict_permitted = permitted.to_vec();
        drop(state);
        Ok(Box::new(MemoryStrictHandle {
            state: self.state.clone(),
        }))
    }
}

struct RuleCore {
    book: RuleBook,
    revision: u64,
    strict: Option<Box<dyn StrictSessionHandle>>,
    lockdown_expires_unix_ms: Option<i64>,
}

/// 规则权威状态：内存 RuleBook + 持久化 JSON 状态文件 + WFP 后端同步 + 严格模式/临时锁网。
pub struct RuleManager {
    store: JsonStateFile<RuleBook>,
    log: FileLog,
    backend: Arc<dyn FirewallBackend>,
    core: Mutex<RuleCore>,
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
            }),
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

    fn permitted_list(core: &RuleCore) -> Vec<String> {
        plan_strict_permitted(core.book.list(), &Self::strict_extras())
    }

    fn refresh_strict_locked(&self, core: &mut RuleCore) {
        if core.strict.is_none() {
            return;
        }
        let permitted = Self::permitted_list(core);
        if let Some(strict) = core.strict.as_mut() {
            if let Err(err) = strict.refresh(&permitted) {
                self.log.warn(
                    "WAG-STRICT-003",
                    format!("严格模式白名单刷新失败（旧清单仍生效）: {err}"),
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
        let mut working = core.book.clone();
        working.upsert(rule.clone());
        self.backend.apply_rule(&rule).map_err(RuleError::Backend)?;
        self.commit(&mut core, working)?;
        if action == RuleAction::Allow {
            self.refresh_strict_locked(&mut core);
        }
        self.log.info(
            "WAG-RULE-001",
            format!("规则已添加: {} ({})", rule.value, rule.name),
        );
        Ok(RuleWriteResult {
            affected: 1,
            skipped: 0,
            failed: 0,
            message: None,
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
        let permitted = Self::permitted_list(&core);
        let session = self
            .backend
            .start_strict(&permitted)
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
        let permitted = Self::permitted_list(&core);
        if let Some(strict) = core.strict.as_mut() {
            strict.refresh(&permitted).map_err(RuleError::Backend)?;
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
        let permitted = Self::permitted_list(&core);
        let session = self
            .backend
            .start_strict(&permitted)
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
        manager
            .add_program(
                &exe,
                RuleAction::Allow,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        let removed = manager.delete_for_program(&exe, RuleAction::Block).unwrap();
        assert_eq!(removed.affected, 1);
        assert_eq!(manager.summary().allow_rule_count, 1);
        assert_eq!(manager.summary().block_rule_count, 0);
        assert!(matches!(
            manager.delete_for_program(&exe, RuleAction::Block),
            Err(RuleError::NotFound(_))
        ));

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
}
