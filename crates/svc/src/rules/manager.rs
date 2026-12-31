use super::*;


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

    pub(super) fn lock(&self) -> MutexGuard<'_, RuleCore> {
        self.core.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn persist(&self, book: &RuleBook) -> Result<(), RuleError> {
        self.store
            .save(book)
            .map_err(|e| RuleError::Backend(format!("保存规则状态失败: {e}")))
    }

    pub(super) fn bump(core: &mut RuleCore) {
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
            if !rule.enabled {
                continue;
            }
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
            conflicts: detect_conflicts(core.book.list()),
        }
    }

    /// 该程序是否已有整程序放行规则（白名单防火墙用于避免重复提示）。
    pub fn allows_program_any(&self, path: &str) -> bool {
        let core = self.lock();
        core.book.list().iter().any(|rule| {
            if !rule.enabled || rule.action != RuleAction::Allow {
                return false;
            }
            match rule.kind {
                RuleKind::Program => rule.remote_ip.is_none() && paths_equal(&rule.value, path),
                RuleKind::Policy => {
                    rule.direction.includes_outbound()
                        && rule.remote_ips.is_empty()
                        && rule.exclude_ips.is_empty()
                        && rule.effective_scopes().iter().all(|scope| scope.is_any())
                        && (rule.all_programs
                            || rule.programs.iter().any(|item| paths_equal(item, path)))
                }
                RuleKind::Ip => false,
            }
        })
    }

    /// 该程序是否被整程序取消联网权限；首次请求守卫据此不再弹出审批提示。
    pub fn blocks_program_any(&self, path: &str) -> bool {
        let core = self.lock();
        core.book.list().iter().any(|rule| {
            if !rule.enabled || rule.action != RuleAction::Block {
                return false;
            }
            match rule.kind {
                RuleKind::Program => rule.remote_ip.is_none() && paths_equal(&rule.value, path),
                RuleKind::Policy => {
                    rule.direction.includes_outbound()
                        && rule.remote_ips.is_empty()
                        && rule.exclude_ips.is_empty()
                        && rule.effective_scopes().iter().all(|scope| scope.is_any())
                        && (rule.all_programs
                            || rule.programs.iter().any(|item| paths_equal(item, path)))
                }
                RuleKind::Ip => false,
            }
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

    pub(super) fn strict_extras() -> Vec<String> {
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

    pub(super) fn strict_items(book: &RuleBook) -> Vec<StrictAllowItem> {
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

    pub(super) fn refresh_strict_locked(&self, core: &mut RuleCore) {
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

    pub(super) fn refresh_strict_after_tamper_locked(&self, core: &mut RuleCore) {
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

    pub(super) fn commit(&self, core: &mut RuleCore, book: RuleBook) -> Result<(), RuleError> {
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
                    FIRST_REQUEST_ALLOW_GROUP,
                )?);
            }
            "allow_target" => {
                added.push(working.add_program_target(
                    &normalized,
                    RuleAction::Allow,
                    target.as_deref().unwrap_or(""),
                    RuleExpiry::Never,
                    RuleScope::ANY,
                    FIRST_REQUEST_ALLOW_GROUP,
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
                        FIRST_REQUEST_BLOCK_GROUP,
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

    pub fn save_policy(
        &self,
        request: &contracts::RulePolicyRequest,
    ) -> Result<RuleWriteResult, RuleError> {
        let action = RuleAction::parse(&request.action)?;
        let direction = RuleDirection::parse(&request.direction)?;
        let scopes = parse_scope_list(&request.scopes).map_err(RuleError::Invalid)?;
        let expiry = RuleExpiry::parse(request.expiry.as_deref().unwrap_or(""));
        let mut rule = Rule::new_policy_with_excludes(
            action,
            direction,
            request.all_programs,
            &request.programs,
            &request.remote_ips,
            &request.exclude_ips,
            &scopes,
            expiry,
            &request.group,
        )?;
        let custom_name = request.name.as_deref().map(str::trim).unwrap_or("");
        let using_custom_name = !custom_name.is_empty();
        if using_custom_name {
            rule.name = normalize_rule_name(custom_name)?;
        }
        rule.comment = normalize_rule_comment(request.comment.as_deref().unwrap_or(""))?;
        let replace_name = request
            .replace_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty());
        let mut core = self.lock();
        if let Some(existing) = core.book.find(&rule.name) {
            let is_old = replace_name.is_some_and(|name| existing.name.eq_ignore_ascii_case(name));
            if !is_old && (using_custom_name || replace_name.is_some()) {
                return Err(RuleError::Conflict(format!(
                    "规则名称已存在：{}",
                    rule.name
                )));
            }
        }
        let old_rule = match replace_name {
            Some(name) => Some(
                core.book
                    .find(name)
                    .cloned()
                    .ok_or_else(|| RuleError::NotFound(format!("没有找到规则：{name}")))?,
            ),
            None => core.book.find(&rule.name).cloned(),
        };
        // 编辑旧式程序/IP 规则时允许替换为策略规则；同名策略规则仍按覆盖处理。
        let old_rule_for_cleanup = match (&old_rule, replace_name.is_some()) {
            (Some(old), true) => {
                if old.name.eq_ignore_ascii_case(&rule.name) && old.is_policy() {
                    None
                } else {
                    Some(old.clone())
                }
            }
            (Some(old), false) if !old.name.eq_ignore_ascii_case(&rule.name) => Some(old.clone()),
            _ => None,
        };
        let mut working = core.book.clone();
        if let Some(old) = &old_rule_for_cleanup {
            if !old.name.eq_ignore_ascii_case(&rule.name) {
                let _ = working.delete_by_name(&old.name);
            }
        }
        working.upsert(rule.clone());
        self.backend.apply_rule(&rule).map_err(RuleError::Backend)?;
        if let Some(old) = &old_rule_for_cleanup {
            if let Err(err) = self.backend.remove_rule(old) {
                let _ = self.backend.remove_rule(&rule);
                return Err(RuleError::Backend(err));
            }
        }
        self.commit(&mut core, working)?;
        if action == RuleAction::Allow
            || old_rule
                .as_ref()
                .is_some_and(|old| old.action == RuleAction::Allow)
        {
            self.refresh_strict_locked(&mut core);
        }
        let conflicts = detect_conflicts(core.book.list());
        drop(core);
        if action == RuleAction::Block {
            let _ = self.terminate_blocked_connections();
        }
        self.log.info(
            "WAG-RULE-012",
            format!(
                "策略规则已保存: {} ({})，冲突 {} 处",
                rule.name,
                action.as_str(),
                conflicts.len()
            ),
        );
        Ok(RuleWriteResult {
            affected: 1 + usize::from(old_rule_for_cleanup.is_some()),
            skipped: 0,
            failed: 0,
            message: if conflicts.is_empty() {
                None
            } else {
                Some(format!(
                    "规则已保存，但检测到 {} 处规则冲突；默认按阻止生效，请在规则页处理。",
                    conflicts.len()
                ))
            },
        })
    }

    pub fn set_enabled(
        &self,
        name: &str,
        enabled: bool,
    ) -> Result<RuleWriteResult, RuleError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(RuleError::Invalid("没有提供规则名。".to_string()));
        }
        let mut core = self.lock();
        let existing = core
            .book
            .find(name)
            .cloned()
            .ok_or_else(|| RuleError::NotFound(format!("没有找到规则：{name}")))?;
        if existing.enabled == enabled {
            return Ok(RuleWriteResult {
                affected: 0,
                skipped: 0,
                failed: 0,
                message: None,
            });
        }
        if enabled {
            self.backend
                .apply_rule(&existing)
                .map_err(RuleError::Backend)?;
        } else {
            self.backend
                .remove_rule(&existing)
                .map_err(RuleError::Backend)?;
        }
        let mut working = core.book.clone();
        if let Some(rule) = working.find_mut(name) {
            rule.enabled = enabled;
        }
        self.commit(&mut core, working)?;
        if existing.action == RuleAction::Allow {
            self.refresh_strict_locked(&mut core);
        }
        self.log.info(
            "WAG-RULE-013",
            format!(
                "规则已{}: {name}",
                if enabled { "启用" } else { "停用" }
            ),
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

    pub(super) fn remove_rules(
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

    fn apply_invalid_prune(
        &self,
        core: &mut RuleCore,
        working: RuleBook,
        outcome: rules::InvalidProgramPrune,
        log_message: &str,
    ) -> Result<RuleWriteResult, RuleError> {
        if outcome.is_empty() {
            return Ok(RuleWriteResult {
                affected: 0,
                skipped: 0,
                failed: 0,
                message: None,
            });
        }
        let mut allow_changed = false;
        for (old, new) in &outcome.updated_rules {
            if old.action == RuleAction::Allow || new.action == RuleAction::Allow {
                allow_changed = true;
            }
            if old.enabled {
                self.backend.remove_rule(old).map_err(RuleError::Backend)?;
                if let Err(err) = self.backend.apply_rule(new) {
                    let _ = self.backend.apply_rule(old);
                    return Err(RuleError::Backend(err));
                }
            }
        }
        for rule in &outcome.removed_rules {
            if rule.action == RuleAction::Allow {
                allow_changed = true;
            }
            self.backend.remove_rule(rule).map_err(RuleError::Backend)?;
        }
        let affected = outcome.removed_rules.len() + outcome.updated_rules.len();
        self.commit(core, working)?;
        if allow_changed {
            self.refresh_strict_locked(core);
        }
        self.log.info("WAG-RULE-014", log_message);
        Ok(RuleWriteResult {
            affected,
            skipped: 0,
            failed: 0,
            message: None,
        })
    }

    /// 删除引用已不存在程序文件的规则：程序规则整条删除，策略规则仅移除无效程序。
    pub fn delete_invalid_programs(&self) -> Result<RuleWriteResult, RuleError> {
        let mut core = self.lock();
        let mut working = core.book.clone();
        let outcome = working.prune_invalid_programs(program_path_exists_and_is_exe);
        let affected = outcome.removed_rules.len() + outcome.updated_rules.len();
        self.apply_invalid_prune(
            &mut core,
            working,
            outcome,
            &format!("已清理无效进程规则 {affected} 条"),
        )
    }

    /// 从指定规则中删除一个无效程序路径。
    pub fn delete_invalid_program(
        &self,
        rule_name: &str,
        path: &str,
    ) -> Result<RuleWriteResult, RuleError> {
        let mut core = self.lock();
        let mut working = core.book.clone();
        let outcome =
            working.remove_invalid_program_path(rule_name, path, program_path_exists_and_is_exe)?;
        self.apply_invalid_prune(
            &mut core,
            working,
            outcome,
            &format!("已删除无效进程路径: {rule_name} -> {}", path.trim()),
        )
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
            (
                core.book
                    .list()
                    .iter()
                    .filter(|rule| rule.enabled)
                    .cloned()
                    .collect::<Vec<_>>(),
                core.revision,
            )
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
}
