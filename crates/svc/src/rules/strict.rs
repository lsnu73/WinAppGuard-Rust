use super::*;

impl RuleManager {
pub(super) fn strict_status_locked(core: &RuleCore, message: String) -> StrictStatusResult {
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
