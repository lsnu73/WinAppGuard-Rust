use crate::engine::{FilterAction, FilterSpec, WfpEngine, OUTBOUND_LAYERS};
use crate::error::WfpResult;
use crate::guid::{build_filter_key, format_guid, WEIGHT_ALLOW, WEIGHT_BLOCK_ALL};
use crate::naming::filter_description;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use windows_sys::core::GUID;

/// 严格模式的一条放行项：程序路径 + 可选协议/远端端口范围。
/// `protocol == None && port_range == None` 表示整程序任意范围放行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictAllowItem {
    pub path: String,
    pub protocol: Option<u8>,
    pub port_range: Option<(u16, u16)>,
}

impl StrictAllowItem {
    /// 整程序任意范围放行。
    pub fn any(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            protocol: None,
            port_range: None,
        }
    }

    /// 指定协议/远端端口范围的放行。
    pub fn scoped(
        path: impl Into<String>,
        protocol: Option<u8>,
        port_range: Option<(u16, u16)>,
    ) -> Self {
        Self {
            path: path.into(),
            protocol,
            port_range,
        }
    }

    pub fn is_any(&self) -> bool {
        self.protocol.is_none() && self.port_range.is_none()
    }
}

/// 整程序任意范围放行项的便利构造函数。
pub fn strict_any(path: impl Into<String>) -> StrictAllowItem {
    StrictAllowItem::any(path)
}

/// 严格模式放行清单输入：以 `StrictAllowItem` 切片/数组/Vec 为主，
/// 同时兼容旧的纯程序路径清单（自动视为任意范围）。
pub trait StrictAllowSource {
    fn to_allow_items(&self) -> Vec<StrictAllowItem>;
}

impl StrictAllowSource for [StrictAllowItem] {
    fn to_allow_items(&self) -> Vec<StrictAllowItem> {
        self.to_vec()
    }
}

impl StrictAllowSource for Vec<StrictAllowItem> {
    fn to_allow_items(&self) -> Vec<StrictAllowItem> {
        self.clone()
    }
}

impl<const N: usize> StrictAllowSource for [StrictAllowItem; N] {
    fn to_allow_items(&self) -> Vec<StrictAllowItem> {
        self.to_vec()
    }
}

impl StrictAllowSource for [String] {
    fn to_allow_items(&self) -> Vec<StrictAllowItem> {
        self.iter()
            .map(|path| StrictAllowItem::any(path.clone()))
            .collect()
    }
}

impl StrictAllowSource for Vec<String> {
    fn to_allow_items(&self) -> Vec<StrictAllowItem> {
        self.iter()
            .map(|path| StrictAllowItem::any(path.clone()))
            .collect()
    }
}

/// 严格模式动态会话：白名单程序放行（权重 0x1000）+ 阻止全部（权重 0）。
/// 动态会话随引擎句柄关闭自动撤销，不落盘。
pub struct StrictSession {
    engine: WfpEngine,
    keys: Vec<GUID>,
    permitted: Vec<String>,
}

impl StrictSession {
    pub fn start<E: StrictAllowSource + ?Sized>(entries: &E) -> WfpResult<Self> {
        let items = entries.to_allow_items();
        let normalized = normalize_items(&items);
        let permitted = distinct_programs(&normalized);
        let engine = WfpEngine::open(true)?;
        engine.ensure_sublayer(false)?;
        let specs = build_specs(&normalized);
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
    pub fn refresh<E: StrictAllowSource + ?Sized>(&mut self, entries: &E) -> WfpResult<()> {
        let items = entries.to_allow_items();
        let normalized = normalize_items(&items);
        let permitted = distinct_programs(&normalized);
        let specs = build_specs(&normalized);
        let ids = self.engine.replace_filters(&self.keys, &specs)?;
        debug_assert_eq!(ids.len(), specs.len());
        self.keys = specs.iter().map(|s| s.key).collect();
        self.permitted = permitted;
        Ok(())
    }

    /// 去重后的程序路径（不区分范围；用于状态计数）。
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

/// 严格模式放行项去重：只保留存在的路径；同路径有任意范围项时覆盖所有窄范围项；
/// 否则按路径（大小写不敏感）、协议、端口范围去重；保持首次出现顺序。
pub fn normalize_items(entries: &[StrictAllowItem]) -> Vec<StrictAllowItem> {
    struct ProgramEntry {
        path: String,
        any: bool,
        scoped: Vec<StrictAllowItem>,
    }

    let mut order: Vec<String> = Vec::new();
    let mut programs: HashMap<String, ProgramEntry> = HashMap::new();

    for item in entries {
        let trimmed = item.path.trim();
        if trimmed.is_empty() || !Path::new(trimmed).is_file() {
            continue;
        }
        let key = trimmed
            .strip_prefix(r"\\?\")
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        if !programs.contains_key(&key) {
            order.push(key.clone());
            programs.insert(
                key.clone(),
                ProgramEntry {
                    path: trimmed.to_string(),
                    any: false,
                    scoped: Vec::new(),
                },
            );
        }
        let entry = programs.get_mut(&key).expect("entry inserted above");
        if entry.any {
            continue;
        }
        if item.is_any() {
            entry.any = true;
            entry.scoped.clear();
            continue;
        }
        let duplicate = entry.scoped.iter().any(|existing| {
            existing.protocol == item.protocol && existing.port_range == item.port_range
        });
        if !duplicate {
            entry.scoped.push(StrictAllowItem {
                path: entry.path.clone(),
                protocol: item.protocol,
                port_range: item.port_range,
            });
        }
    }

    let mut out = Vec::new();
    for key in order {
        let Some(entry) = programs.remove(&key) else {
            continue;
        };
        if entry.any {
            out.push(StrictAllowItem::any(entry.path));
        } else {
            out.extend(entry.scoped);
        }
    }
    out
}

fn distinct_programs(items: &[StrictAllowItem]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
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

fn scope_token(item: &StrictAllowItem) -> String {
    if item.is_any() {
        return String::new();
    }
    let protocol = match item.protocol {
        Some(6) => "tcp".to_string(),
        Some(17) => "udp".to_string(),
        Some(other) => format!("proto{other}"),
        None => "any".to_string(),
    };
    match item.port_range {
        Some((from, to)) => format!("{protocol}-{from}-{to}"),
        None => protocol,
    }
}

fn build_specs(entries: &[StrictAllowItem]) -> Vec<FilterSpec> {
    let mut specs = Vec::with_capacity(entries.len() * OUTBOUND_LAYERS.len() + 2);
    for item in entries {
        let token = scope_token(item);
        let is_any = token.is_empty();
        for layer in OUTBOUND_LAYERS {
            // Any 保持旧 key 格式 `strict|allow|{path}|{layer}`；
            // 窄范围追加 scope token 以区分同程序不同范围。
            let seed = if is_any {
                format!("strict|allow|{}|{}", item.path, format_guid(&layer))
            } else {
                format!(
                    "strict|allow|{}|{}|{}",
                    item.path,
                    token,
                    format_guid(&layer)
                )
            };
            let key = build_filter_key(&seed);
            let name = if is_any {
                format!("WinAppGuard 严格模式放行：{}", item.path)
            } else {
                format!("WinAppGuard 严格模式放行：{}（{}）", item.path, token)
            };
            let detail = if is_any {
                item.path.clone()
            } else {
                format!("{}|{}", item.path, token)
            };
            let mut spec = FilterSpec::new(key, name, layer, FilterAction::Permit, WEIGHT_ALLOW)
                .with_description(filter_description("StrictAllow", &detail))
                .with_app_path(item.path.clone())
                .with_persistent(false);
            if !is_any {
                spec = spec.with_scope(item.protocol, item.port_range);
            }
            specs.push(spec);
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
    fn normalize_items_dedupes_paths_and_scopes() {
        let (dir_a, a) = temp_exe("items-a", "A.exe");
        let (dir_b, b) = temp_exe("items-b", "B.exe");
        let tcp = Some(6);
        let udp = Some(17);
        let entries = vec![
            StrictAllowItem::scoped(&a, tcp, Some((443, 443))),
            StrictAllowItem::scoped(a.to_uppercase(), tcp, Some((443, 443))),
            StrictAllowItem::scoped(&a, udp, Some((53, 53))),
            StrictAllowItem::scoped(&b, tcp, Some((443, 443))),
            StrictAllowItem::any(r"C:\missing\nope.exe"),
            StrictAllowItem::scoped("   ", tcp, Some((443, 443))),
        ];
        let normalized = normalize_items(&entries);
        assert_eq!(normalized.len(), 3);
        assert_eq!(normalized[0], entries[0]);
        assert_eq!(normalized[1], entries[2]);
        assert_eq!(normalized[2], entries[3]);
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[test]
    fn normalize_items_any_overrides_scoped_for_same_path() {
        let (dir, a) = temp_exe("items-any", "A.exe");
        let scoped = StrictAllowItem::scoped(&a, Some(6), Some((443, 443)));
        let any = StrictAllowItem::any(a.to_uppercase());
        let normalized = normalize_items(&[scoped.clone(), any]);
        assert_eq!(normalized.len(), 1);
        assert_eq!(normalized[0].path, a);
        assert!(normalized[0].is_any());

        let normalized = normalize_items(&[StrictAllowItem::any(&a), scoped]);
        assert_eq!(normalized.len(), 1);
        assert!(normalized[0].is_any());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn strict_specs_put_allow_above_block_all_on_both_layers() {
        let (dir, exe) = temp_exe("spec", "Allow.exe");
        let specs = build_specs(&[StrictAllowItem::any(exe.clone())]);
        assert_eq!(specs.len(), 4);
        let v4 = OUTBOUND_LAYERS[0];
        let v6 = OUTBOUND_LAYERS[1];
        assert!(specs.iter().any(|s| crate::guid::guid_eq(&s.layer_key, &v4)
            && s.action == FilterAction::Permit
            && s.weight == WEIGHT_ALLOW
            && s.protocol.is_none()
            && s.port_range.is_none()
            && s.app_path.as_deref() == Some(exe.as_str())));
        assert!(specs.iter().any(|s| crate::guid::guid_eq(&s.layer_key, &v6)
            && s.action == FilterAction::Permit
            && s.weight == WEIGHT_ALLOW));
        // Any 保持旧 key 格式
        let expected_any_key =
            crate::guid::build_filter_key(&format!("strict|allow|{exe}|{}", format_guid(&v4)));
        assert!(specs
            .iter()
            .any(|s| crate::guid::guid_eq(&s.key, &expected_any_key)));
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
    fn mixed_any_and_scoped_generate_expected_specs_and_distinct_keys() {
        let (dir_any, any_exe) = temp_exe("mixed-any", "Any.exe");
        let (dir_scoped, scoped_exe) = temp_exe("mixed-scoped", "Scoped.exe");
        let items = vec![
            StrictAllowItem::any(any_exe.clone()),
            StrictAllowItem::scoped(scoped_exe.clone(), Some(6), Some((443, 443))),
            StrictAllowItem::scoped(scoped_exe.clone(), Some(17), Some((53, 53))),
        ];
        let specs = build_specs(&items);
        // 1 个 Any * 2 层 + 2 个 scoped * 2 层 + 2 条 blockall = 8
        assert_eq!(specs.len(), 8);
        let allow_specs: Vec<&FilterSpec> = specs
            .iter()
            .filter(|s| s.action == FilterAction::Permit)
            .collect();
        assert_eq!(allow_specs.len(), 6);

        let scoped_tcp: Vec<&FilterSpec> = allow_specs
            .iter()
            .copied()
            .filter(|s| s.app_path.as_deref() == Some(scoped_exe.as_str()) && s.protocol == Some(6))
            .collect();
        assert_eq!(scoped_tcp.len(), 2);
        for spec in scoped_tcp {
            assert_eq!(spec.port_range, Some((443, 443)));
            assert_eq!(spec.weight, WEIGHT_ALLOW);
            assert_eq!(
                crate::naming::feature_of(spec.description.as_deref().unwrap()),
                Some("StrictAllow")
            );
        }
        let scoped_udp: Vec<&FilterSpec> = allow_specs
            .iter()
            .copied()
            .filter(|s| {
                s.app_path.as_deref() == Some(scoped_exe.as_str()) && s.protocol == Some(17)
            })
            .collect();
        assert_eq!(scoped_udp.len(), 2);
        for spec in scoped_udp {
            assert_eq!(spec.port_range, Some((53, 53)));
        }
        // 同路径不同 scope 的 key 不同，且 Any 与 scoped 也不同
        let all_keys: Vec<GUID> = allow_specs.iter().map(|s| s.key).collect();
        for i in 0..all_keys.len() {
            for j in (i + 1)..all_keys.len() {
                assert!(
                    !crate::guid::guid_eq(&all_keys[i], &all_keys[j]),
                    "allow specs keys must be unique"
                );
            }
        }
        let _ = std::fs::remove_dir_all(dir_any);
        let _ = std::fs::remove_dir_all(dir_scoped);
    }

    #[test]
    fn strict_start_requires_admin_or_open_session() {
        let empty: &[StrictAllowItem] = &[];
        match StrictSession::start(empty) {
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
