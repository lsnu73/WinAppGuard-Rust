//! 新程序临时阻止（P4）：基于动态 WFP 会话的程序级出站阻断。
//!
//! 所有过滤器均写入动态会话（`WfpEngine::open(true)`），服务停止或会话关闭时由
//! WFP 自动清除，不产生任何持久化对象。

use contracts::GuardResult;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use wfp::{
    description_prefix, program_filter_key, validate_program_path, FilterAction, WfpEngine,
    WfpError, OUTBOUND_LAYERS, WEIGHT_BLOCK,
};

const FEATURE: &str = "NewProgramGuard";
const DETAIL: &str = "临时阻止";
const NO_SESSION_MESSAGE: &str =
    "当前没有活动的临时 WFP 会话，请先阻止新程序或确认服务处于管理员权限。";

fn map_wfp_error(err: WfpError) -> String {
    if err.is_access_denied() {
        format!("需要管理员权限才能管理临时 WFP 过滤器: {err}")
    } else if matches!(
        err,
        WfpError::ProtectedProcess(_) | WfpError::InvalidProgramPath(_)
    ) {
        err.to_string()
    } else {
        format!("WFP 操作失败: {err}")
    }
}

/// 新程序隔离服务：持有按需创建/关闭的动态 WFP 会话。
pub struct NewProgramGuardService {
    engine: Mutex<Option<WfpEngine>>,
}

impl NewProgramGuardService {
    pub fn new() -> Self {
        Self {
            engine: Mutex::new(None),
        }
    }

    fn lock_engine(&self) -> MutexGuard<'_, Option<WfpEngine>> {
        self.engine.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 惰性打开动态会话并确保非持久子层存在。
    fn with_engine<T>(
        &self,
        op: impl FnOnce(&WfpEngine) -> wfp::WfpResult<T>,
    ) -> Result<T, String> {
        let mut guard = self.lock_engine();
        if guard.is_none() {
            let engine = WfpEngine::open(true).map_err(map_wfp_error)?;
            engine.ensure_sublayer(false).map_err(map_wfp_error)?;
            *guard = Some(engine);
        }
        let engine = guard.as_ref().expect("动态 WFP 会话已初始化");
        op(engine).map_err(map_wfp_error)
    }

    /// 临时阻止指定程序（重复调用幂等：同一确定性 key 会被覆盖）。
    pub fn block(&self, value: &str) -> Result<GuardResult, String> {
        let full_path = validate_program_path(value, true).map_err(map_wfp_error)?;
        let _ids = self
            .with_engine(|engine| {
                engine.add_program_filter(
                    FEATURE,
                    &full_path,
                    FilterAction::Block,
                    WEIGHT_BLOCK,
                    false,
                    DETAIL,
                )
            })
            .map_err(|err| {
                if err.contains("管理员权限") {
                    err
                } else {
                    format!("临时阻止程序失败: {err}")
                }
            })?;
        Ok(GuardResult {
            affected: 1,
            message: format!("已临时阻止新程序运行: {full_path}"),
        })
    }

    /// 释放临时阻止。`value` 为空时删除本动态会话中全部 NewProgramGuard 过滤器；
    /// 否则仅按规范化绝对路径删除 V4/V6 两层对应的确定性 key。
    pub fn release(&self, value: &str) -> Result<GuardResult, String> {
        let trimmed = value.trim();
        let guard = self.lock_engine();
        let Some(engine) = guard.as_ref() else {
            return Err(NO_SESSION_MESSAGE.to_string());
        };

        if trimmed.is_empty() {
            let prefix = description_prefix(FEATURE);
            let removed = engine
                .remove_filters_with_prefix(&prefix)
                .map_err(map_wfp_error)?;
            let message = if removed > 0 {
                format!("已释放全部临时阻止（{removed} 条过滤器）")
            } else {
                "当前没有需要释放的临时阻止过滤器".to_string()
            };
            return Ok(GuardResult {
                affected: removed,
                message,
            });
        }

        let full = std::path::absolute(Path::new(trimmed))
            .map_err(|err| format!("程序路径格式不正确：{trimmed}（{err}）"))?;
        let full = full.to_string_lossy().into_owned();
        let mut affected = 0usize;
        for layer in OUTBOUND_LAYERS {
            let key = program_filter_key(FEATURE, &full, &layer);
            match engine.delete_filter_by_key(&key) {
                Ok(true) => affected += 1,
                Ok(false) => {}
                Err(WfpError::NotFound { .. }) => {}
                Err(err) => return Err(map_wfp_error(err)),
            }
        }
        let message = if affected > 0 {
            format!("已释放临时阻止: {full}（{affected} 条过滤器）")
        } else {
            format!("未找到该程序的临时阻止过滤器: {full}")
        };
        Ok(GuardResult { affected, message })
    }

    /// 释放动态会话：非持久过滤器随之被 WFP 清除。
    pub fn stop(&self) {
        let _ = self.lock_engine().take();
    }

    /// 是否持有活动动态会话（测试/诊断用）。
    pub fn has_active_session(&self) -> bool {
        self.lock_engine().is_some()
    }
}

impl Default for NewProgramGuardService {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for NewProgramGuardService {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wag-new-program-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn block_rejects_empty_and_protected_paths_without_touching_wfp() {
        let service = NewProgramGuardService::new();
        let err = service.block("   ").unwrap_err();
        assert!(err.contains("不能为空"), "{err}");
        assert!(!service.has_active_session());

        let dir = temp_dir("protected");
        let lsass = dir.join("lsass.exe");
        fs::write(&lsass, b"MZ").unwrap();
        let err = service.block(&lsass.to_string_lossy()).unwrap_err();
        assert!(err.contains("受保护") || err.contains("不允许"), "{err}");
        assert!(!service.has_active_session());

        let txt = dir.join("note.txt");
        fs::write(&txt, b"x").unwrap();
        let err = service.block(&txt.to_string_lossy()).unwrap_err();
        assert!(err.contains("exe") || err.contains("只能"), "{err}");
        assert!(!service.has_active_session());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn release_without_session_reports_clear_error() {
        let service = NewProgramGuardService::new();
        let err = service.release("").unwrap_err();
        assert!(err.contains("没有活动"), "{err}");
        let err = service
            .release(r"C:\Windows\System32\notepad.exe")
            .unwrap_err();
        assert!(err.contains("没有活动"), "{err}");
    }

    #[test]
    fn block_without_admin_returns_clear_error_or_succeeds_when_elevated() {
        let dir = temp_dir("block");
        let app = dir.join("DemoApp.exe");
        fs::write(&app, b"MZ").unwrap();
        let service = NewProgramGuardService::new();

        match service.block(&app.to_string_lossy()) {
            Ok(result) => {
                // 提权环境：WFP 可用，验证幂等与释放路径。
                assert_eq!(result.affected, 1);
                assert!(result.message.contains("DemoApp.exe"));
                assert!(service.has_active_session());
                let again = service.block(&app.to_string_lossy()).unwrap();
                assert_eq!(again.affected, 1);

                let released = service.release(&app.to_string_lossy()).unwrap();
                assert_eq!(released.affected, 2, "{}", released.message);

                let released_all = service.release("").unwrap();
                assert_eq!(released_all.affected, 0, "{}", released_all.message);
                service.stop();
                assert!(!service.has_active_session());
            }
            Err(err) => {
                // 非管理员环境：应返回包含权限提示的清晰错误。
                assert!(
                    err.contains("管理员") || err.contains("WFP"),
                    "unexpected error: {err}"
                );
                // 失败可能发生在动态会话创建后的写过滤器阶段；错误信息需清晰可读。
                assert!(err.contains("拒绝") || err.contains("管理员"), "{err}");
            }
        }

        // stop 可重复调用且 Drop 安全
        service.stop();
        service.stop();
        let _ = fs::remove_dir_all(dir);
    }
}
