use crate::engine::{FilterAction, FilterSpec, WfpEngine, OUTBOUND_LAYERS};
use crate::error::WfpResult;
use crate::guid::{build_filter_key, format_guid, WEIGHT_ALLOW, WEIGHT_BLOCK_ALL};
use crate::naming::filter_description;
use std::collections::HashSet;
use std::path::Path;
use windows_sys::core::GUID;

/// 严格模式动态会话：白名单程序放行（权重 0x1000）+ 阻止全部（权重 0）。
/// 动态会话随引擎句柄关闭自动撤销，不落盘。
pub struct StrictSession {
    engine: WfpEngine,
    keys: Vec<GUID>,
    permitted: Vec<String>,
}

impl StrictSession {
    pub fn start(programs: &[String]) -> WfpResult<Self> {
        let permitted = normalize_programs(programs);
        let engine = WfpEngine::open(true)?;
        engine.ensure_sublayer(false)?;
        let specs = build_specs(&permitted);
        let ids = engine.replace_filters(&[], &specs)?;
        debug_assert_eq!(ids.len(), specs.len());
        let keys = specs.iter().map(|s| s.key).collect();
        Ok(Self {
            engine,
            keys,
            permitted,
        })
    }

    /// 在同一动态会话里事务替换白名单；失败回滚保留旧过滤器。
    pub fn refresh(&mut self, programs: &[String]) -> WfpResult<()> {
        let permitted = normalize_programs(programs);
        let specs = build_specs(&permitted);
        let ids = self.engine.replace_filters(&self.keys, &specs)?;
        debug_assert_eq!(ids.len(), specs.len());
        self.keys = specs.iter().map(|s| s.key).collect();
        self.permitted = permitted;
        Ok(())
    }

    pub fn permitted(&self) -> &[String] {
        &self.permitted
    }
}

/// 去重并只保留存在的程序路径；保持首次出现顺序。
pub fn normalize_programs(programs: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in programs {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !Path::new(trimmed).is_file() {
            continue;
        }
        let key = trimmed
            .strip_prefix(r"\\?\")
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        if seen.insert(key) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn build_specs(permitted: &[String]) -> Vec<FilterSpec> {
    let mut specs = Vec::with_capacity(permitted.len() * 2 + 2);
    for path in permitted {
        for layer in OUTBOUND_LAYERS {
            let key = build_filter_key(&format!("strict|allow|{path}|{}", format_guid(&layer)));
            specs.push(
                FilterSpec::new(
                    key,
                    format!("WinAppGuard 严格模式放行：{path}"),
                    layer,
                    FilterAction::Permit,
                    WEIGHT_ALLOW,
                )
                .with_description(filter_description("StrictAllow", path))
                .with_app_path(path.clone())
                .with_persistent(false),
            );
        }
    }
    for layer in OUTBOUND_LAYERS {
        let key = build_filter_key(&format!("strict|blockall|{}", format_guid(&layer)));
        specs.push(
            FilterSpec::new(
                key,
                "WinAppGuard 严格模式：阻止全部出站",
                layer,
                FilterAction::Block,
                WEIGHT_BLOCK_ALL,
            )
            .with_description(filter_description("StrictBlockAll", "blockall"))
            .with_persistent(false),
        );
    }
    specs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_exe(tag: &str, name: &str) -> (std::path::PathBuf, String) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wag-wfp-strict-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, b"MZ").unwrap();
        (dir, path.to_string_lossy().into_owned())
    }

    #[test]
    fn normalize_filters_missing_and_dedupes_case_insensitively() {
        let (dir_a, a) = temp_exe("a", "A.exe");
        let (dir_b, b) = temp_exe("b", "B.exe");
        let programs = vec![
            a.clone(),
            a.to_uppercase(),
            r"C:\missing\nope.exe".to_string(),
            "   ".to_string(),
            b.clone(),
        ];
        let normalized = normalize_programs(&programs);
        assert_eq!(normalized.len(), 2);
        assert_eq!(normalized[0], a);
        assert_eq!(normalized[1], b);
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[test]
    fn strict_specs_put_allow_above_block_all_on_both_layers() {
        let (dir, exe) = temp_exe("spec", "Allow.exe");
        let specs = build_specs(std::slice::from_ref(&exe));
        assert_eq!(specs.len(), 4);
        let v4 = OUTBOUND_LAYERS[0];
        let v6 = OUTBOUND_LAYERS[1];
        assert!(specs.iter().any(|s| crate::guid::guid_eq(&s.layer_key, &v4)
            && s.action == FilterAction::Permit
            && s.weight == WEIGHT_ALLOW
            && s.app_path.as_deref() == Some(exe.as_str())));
        assert!(specs.iter().any(|s| crate::guid::guid_eq(&s.layer_key, &v6)
            && s.action == FilterAction::Permit
            && s.weight == WEIGHT_ALLOW));
        let block_specs: Vec<&FilterSpec> = specs
            .iter()
            .filter(|s| s.action == FilterAction::Block)
            .collect();
        assert_eq!(block_specs.len(), 2);
        for spec in block_specs {
            assert_eq!(spec.weight, WEIGHT_BLOCK_ALL);
            assert!(spec.app_path.is_none());
            assert!(spec.ip_address.is_none());
            assert!(spec.protocol.is_none());
            assert!(spec.port_range.is_none());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn strict_start_requires_admin_or_open_session() {
        match StrictSession::start(&[]) {
            Ok(session) => {
                assert!(session.permitted().is_empty());
            }
            Err(err) => assert!(
                err.is_access_denied() || matches!(err, crate::WfpError::Api { .. }),
                "unexpected error: {err}"
            ),
        }
    }
}
