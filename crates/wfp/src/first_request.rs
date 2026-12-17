use crate::engine::{FilterAction, FilterSpec, WfpEngine, OUTBOUND_LAYERS};
use crate::error::WfpResult;
use crate::guid::{build_filter_key, format_guid, WEIGHT_ALLOW, WEIGHT_BLOCK_ALL};
use crate::naming::{display_name, filter_description};
use crate::strict::normalize_programs;
use std::collections::HashSet;
use windows_sys::core::GUID;

/// 首次联网拦截动态会话：放行已许可程序（权重 `WEIGHT_ALLOW`）+ 无条件低权重阻止全部
/// （权重 `WEIGHT_BLOCK_ALL`），让未知程序首次出站时被拦截并触发用户决策。
/// 动态会话随引擎句柄关闭自动撤销，不落盘。
pub struct FirstRequestSession {
    engine: WfpEngine,
    keys: Vec<GUID>,
    block_filter_ids: HashSet<u64>,
    permitted: Vec<String>,
}

impl FirstRequestSession {
    pub fn start(permitted: &[String]) -> WfpResult<Self> {
        let permitted = normalize_programs(permitted);
        let engine = WfpEngine::open(true)?;
        engine.ensure_sublayer(false)?;
        let specs = build_specs(&permitted);
        let ids = engine.replace_filters(&[], &specs)?;
        debug_assert_eq!(ids.len(), specs.len());
        let keys = specs.iter().map(|s| s.key).collect();
        let block_filter_ids = block_filter_ids(&specs, &ids);
        Ok(Self {
            engine,
            keys,
            block_filter_ids,
            permitted,
        })
    }

    /// 在同一动态会话里事务替换放行清单；失败回滚保留旧过滤器与旧状态。
    pub fn refresh(&mut self, permitted: &[String]) -> WfpResult<()> {
        let permitted = normalize_programs(permitted);
        let specs = build_specs(&permitted);
        let ids = self.engine.replace_filters(&self.keys, &specs)?;
        debug_assert_eq!(ids.len(), specs.len());
        self.keys = specs.iter().map(|s| s.key).collect();
        self.block_filter_ids = block_filter_ids(&specs, &ids);
        self.permitted = permitted;
        Ok(())
    }

    pub fn permitted(&self) -> &[String] {
        &self.permitted
    }

    pub fn block_filter_ids(&self) -> &HashSet<u64> {
        &self.block_filter_ids
    }

    pub fn is_block_filter(&self, filter_id: u64) -> bool {
        self.block_filter_ids.contains(&filter_id)
    }

    /// 停止首次请求守卫：关闭动态引擎会话即自动撤销全部动态过滤器。
    pub fn stop(self) {}
}

fn block_filter_ids(specs: &[FilterSpec], ids: &[u64]) -> HashSet<u64> {
    specs
        .iter()
        .zip(ids.iter())
        .filter(|(spec, _)| spec.action == FilterAction::Block)
        .map(|(_, id)| *id)
        .collect()
}

pub(crate) fn build_specs(permitted: &[String]) -> Vec<FilterSpec> {
    let mut specs =
        Vec::with_capacity(permitted.len() * OUTBOUND_LAYERS.len() + OUTBOUND_LAYERS.len());
    for path in permitted {
        for layer in OUTBOUND_LAYERS {
            let key = build_filter_key(&format!(
                "first-request|allow|{path}|{}",
                format_guid(&layer)
            ));
            specs.push(
                FilterSpec::new(
                    key,
                    display_name("FirstRequestAllow"),
                    layer,
                    FilterAction::Permit,
                    WEIGHT_ALLOW,
                )
                .with_description(filter_description("FirstRequestAllow", path))
                .with_app_path(path.clone())
                .with_persistent(false),
            );
        }
    }
    for layer in OUTBOUND_LAYERS {
        let key = build_filter_key(&format!("first-request|blockall|{}", format_guid(&layer)));
        specs.push(
            FilterSpec::new(
                key,
                display_name("FirstRequestBlockAll"),
                layer,
                FilterAction::Block,
                WEIGHT_BLOCK_ALL,
            )
            .with_description(filter_description("FirstRequestBlockAll", "blockall"))
            .with_persistent(false),
        );
    }
    specs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guid::guid_eq;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_exe(tag: &str, name: &str) -> (std::path::PathBuf, String) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wag-wfp-first-request-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, b"MZ").unwrap();
        (dir, path.to_string_lossy().into_owned())
    }

    #[test]
    fn build_specs_creates_allow_per_path_and_two_unconditional_blockall() {
        let (dir, exe) = temp_exe("spec", "Allow.exe");
        let specs = build_specs(std::slice::from_ref(&exe));
        assert_eq!(specs.len(), 4);

        let allow_specs: Vec<&FilterSpec> = specs
            .iter()
            .filter(|s| s.action == FilterAction::Permit)
            .collect();
        assert_eq!(allow_specs.len(), 2);
        for (index, spec) in allow_specs.iter().enumerate() {
            let layer = OUTBOUND_LAYERS[index];
            assert!(guid_eq(&spec.layer_key, &layer));
            assert_eq!(spec.weight, WEIGHT_ALLOW);
            assert_eq!(spec.app_path.as_deref(), Some(exe.as_str()));
            assert!(spec.ip_address.is_none());
            assert!(spec.protocol.is_none());
            assert!(spec.port_range.is_none());
            assert!(!spec.persistent);
            assert_eq!(
                spec.description.as_deref(),
                Some(filter_description("FirstRequestAllow", &exe).as_str())
            );
            assert!(guid_eq(
                &spec.key,
                &build_filter_key(&format!(
                    "first-request|allow|{exe}|{}",
                    format_guid(&layer)
                ))
            ));
        }

        let block_specs: Vec<&FilterSpec> = specs
            .iter()
            .filter(|s| s.action == FilterAction::Block)
            .collect();
        assert_eq!(block_specs.len(), 2);
        assert_eq!(WEIGHT_BLOCK_ALL, 0);
        for (index, spec) in block_specs.iter().enumerate() {
            let layer = OUTBOUND_LAYERS[index];
            assert!(guid_eq(&spec.layer_key, &layer));
            assert_eq!(spec.weight, WEIGHT_BLOCK_ALL);
            assert!(spec.app_path.is_none());
            assert!(spec.ip_address.is_none());
            assert!(spec.protocol.is_none());
            assert!(spec.port_range.is_none());
            assert!(!spec.persistent);
            assert_eq!(
                spec.description.as_deref(),
                Some(filter_description("FirstRequestBlockAll", "blockall").as_str())
            );
            assert!(guid_eq(
                &spec.key,
                &build_filter_key(&format!("first-request|blockall|{}", format_guid(&layer)))
            ));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn normalize_filters_missing_and_dedupes_case_insensitively() {
        let (dir_a, a) = temp_exe("a", "A.exe");
        let (dir_b, b) = temp_exe("b", "B.exe");
        let normalized = normalize_programs(&[
            a.clone(),
            a.to_uppercase(),
            r"C:\definitely\missing\first-request.exe".to_string(),
            "   ".to_string(),
            b.clone(),
        ]);
        assert_eq!(normalized.len(), 2);
        assert_eq!(normalized[0], a);
        assert_eq!(normalized[1], b);
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[test]
    fn start_requires_admin_or_opens_dynamic_session() {
        match FirstRequestSession::start(&[]) {
            Ok(mut session) => {
                assert!(session.permitted().is_empty());
                assert_eq!(session.block_filter_ids().len(), 2);
                for id in session.block_filter_ids() {
                    assert!(session.is_block_filter(*id));
                }
                assert!(!session.is_block_filter(0));
                assert!(session.refresh(&[]).is_ok());
                assert_eq!(session.block_filter_ids().len(), 2);
                session.stop();
            }
            Err(err) => assert!(
                err.is_access_denied() || matches!(err, crate::WfpError::Api { .. }),
                "unexpected error: {err}"
            ),
        }
    }
}
