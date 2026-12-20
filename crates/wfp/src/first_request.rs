use crate::engine::{FilterAction, FilterSpec, WfpEngine, OUTBOUND_LAYERS};
use crate::error::WfpResult;
use crate::guid::{build_filter_key, format_guid, WEIGHT_ALLOW, WEIGHT_BLOCK_ALL};
use crate::naming::{display_name, filter_description};
use crate::strict::normalize_programs;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::core::GUID;

/// 首次联网拦截动态会话：放行内置/已许可程序（权重 `WEIGHT_ALLOW`）、可选放行局域网与回环范围，
/// 再写无条件低权重阻止全部（权重 `WEIGHT_BLOCK_ALL`），让未放行程序出站时被拦截并提示用户决策。
/// 动态会话随引擎句柄关闭自动撤销，不落盘。
pub struct FirstRequestSession {
    engine: WfpEngine,
    keys: Vec<GUID>,
    block_filter_ids: HashSet<u64>,
    permitted: Vec<String>,
    allow_lan: bool,
}

impl FirstRequestSession {
    pub fn start(permitted: &[String], allow_lan: bool) -> WfpResult<Self> {
        let permitted = normalize_programs(permitted);
        let engine = WfpEngine::open(true)?;
        engine.ensure_sublayer(false)?;
        let specs = build_specs(&permitted, allow_lan);
        let ids = engine.replace_filters(&[], &specs)?;
        debug_assert_eq!(ids.len(), specs.len());
        let keys = specs.iter().map(|s| s.key).collect();
        let block_filter_ids = block_filter_ids(&specs, &ids);
        Ok(Self {
            engine,
            keys,
            block_filter_ids,
            permitted,
            allow_lan,
        })
    }

    /// 在同一动态会话里事务替换放行清单与局域网放行开关；失败回滚保留旧过滤器与旧状态。
    pub fn refresh(&mut self, permitted: &[String], allow_lan: bool) -> WfpResult<()> {
        let permitted = normalize_programs(permitted);
        let specs = build_specs(&permitted, allow_lan);
        let ids = self.engine.replace_filters(&self.keys, &specs)?;
        debug_assert_eq!(ids.len(), specs.len());
        self.keys = specs.iter().map(|s| s.key).collect();
        self.block_filter_ids = block_filter_ids(&specs, &ids);
        self.permitted = permitted;
        self.allow_lan = allow_lan;
        Ok(())
    }

    pub fn permitted(&self) -> &[String] {
        &self.permitted
    }

    pub fn allow_lan(&self) -> bool {
        self.allow_lan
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

pub(crate) fn build_specs(permitted: &[String], allow_lan: bool) -> Vec<FilterSpec> {
    let mut specs =
        Vec::with_capacity(permitted.len() * OUTBOUND_LAYERS.len() + OUTBOUND_LAYERS.len() + 16);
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
    if allow_lan {
        specs.extend(lan_range_specs());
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

pub fn lan_ipv4_ranges() -> [(Ipv4Addr, Ipv4Addr); 7] {
    [
        (Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 255, 255, 255)),
        (
            Ipv4Addr::new(172, 16, 0, 0),
            Ipv4Addr::new(172, 31, 255, 255),
        ),
        (
            Ipv4Addr::new(192, 168, 0, 0),
            Ipv4Addr::new(192, 168, 255, 255),
        ),
        (
            Ipv4Addr::new(169, 254, 0, 0),
            Ipv4Addr::new(169, 254, 255, 255),
        ),
        (
            Ipv4Addr::new(127, 0, 0, 0),
            Ipv4Addr::new(127, 255, 255, 255),
        ),
        (
            Ipv4Addr::new(224, 0, 0, 0),
            Ipv4Addr::new(239, 255, 255, 255),
        ),
        (
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(255, 255, 255, 255),
        ),
    ]
}

pub fn lan_ipv6_ranges() -> [(Ipv6Addr, Ipv6Addr); 4] {
    [
        (
            Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(
                0xfdff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
        ),
        (
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(
                0xfebf, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
        ),
        (
            Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(
                0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
        ),
        (
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
        ),
    ]
}

fn lan_range_specs() -> Vec<FilterSpec> {
    let mut specs = Vec::new();
    let v4_layer = OUTBOUND_LAYERS[0];
    for (low, high) in lan_ipv4_ranges() {
        let low = IpAddr::V4(low);
        let high = IpAddr::V4(high);
        let key = build_filter_key(&format!(
            "first-request|lan-allow|{low}|{high}|{}",
            format_guid(&v4_layer)
        ));
        specs.push(
            FilterSpec::new(
                key,
                display_name("FirstRequestLanAllow"),
                v4_layer,
                FilterAction::Permit,
                WEIGHT_ALLOW,
            )
            .with_description(filter_description(
                "FirstRequestLanAllow",
                &format!("{low}-{high}"),
            ))
            .with_ip_range(low, high)
            .with_persistent(false),
        );
    }
    let v6_layer = OUTBOUND_LAYERS[1];
    for (low, high) in lan_ipv6_ranges() {
        let low = IpAddr::V6(low);
        let high = IpAddr::V6(high);
        let key = build_filter_key(&format!(
            "first-request|lan-allow|{low}|{high}|{}",
            format_guid(&v6_layer)
        ));
        specs.push(
            FilterSpec::new(
                key,
                display_name("FirstRequestLanAllow"),
                v6_layer,
                FilterAction::Permit,
                WEIGHT_ALLOW,
            )
            .with_description(filter_description(
                "FirstRequestLanAllow",
                &format!("{low}-{high}"),
            ))
            .with_ip_range(low, high)
            .with_persistent(false),
        );
    }
    specs
}

/// 判断远端地址是否属于局域网/本机/链路本地/组播等内网范围。
pub fn is_lan_address(address: &str) -> bool {
    let Ok(ip) = address.trim().parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let value = u32::from(v4);
            lan_ipv4_ranges()
                .iter()
                .any(|(low, high)| value >= u32::from(*low) && value <= u32::from(*high))
        }
        IpAddr::V6(v6) => {
            let value = u128::from(v6);
            lan_ipv6_ranges()
                .iter()
                .any(|(low, high)| value >= u128::from(*low) && value <= u128::from(*high))
        }
    }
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
        let specs = build_specs(std::slice::from_ref(&exe), false);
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
            assert!(spec.ip_range.is_none());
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
            assert!(spec.ip_range.is_none());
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
    fn allow_lan_adds_permit_ranges_above_block_all() {
        let (dir, exe) = temp_exe("lan", "Lan.exe");
        let specs = build_specs(std::slice::from_ref(&exe), true);
        let lan_specs: Vec<&FilterSpec> = specs
            .iter()
            .filter(|s| {
                s.description
                    .as_deref()
                    .map(|d| d.contains("FirstRequestLanAllow"))
                    .unwrap_or(false)
            })
            .collect();
        assert_eq!(lan_specs.len(), 11);
        for spec in lan_specs {
            assert_eq!(spec.action, FilterAction::Permit);
            assert_eq!(spec.weight, WEIGHT_ALLOW);
            assert!(spec.ip_address.is_none());
            assert!(spec.ip_range.is_some());
            assert!(spec.app_path.is_none());
            assert!(!spec.persistent);
            let (low, high) = spec.ip_range.unwrap();
            assert_eq!(low.is_ipv4(), high.is_ipv4());
            let layer_is_v4 = crate::guid::guid_eq(&spec.layer_key, &OUTBOUND_LAYERS[0]);
            assert_eq!(low.is_ipv4(), layer_is_v4);
        }
        let block_count = specs
            .iter()
            .filter(|s| s.action == FilterAction::Block)
            .count();
        assert_eq!(block_count, 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lan_address_classification_covers_private_and_loopback_and_excludes_public() {
        for address in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.1.2",
            "127.0.0.1",
            "127.255.255.254",
            "224.0.0.251",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::1",
        ] {
            assert!(is_lan_address(address), "{address} 应属于局域网/回环放行范围");
        }
        for address in [
            "8.8.8.8",
            "203.0.113.9",
            "172.32.0.1",
            "2001:db8::1",
            "",
            "bad",
        ] {
            assert!(!is_lan_address(address), "{address} 不应属于局域网/回环放行范围");
        }
    }

    #[test]
    fn loopback_ranges_are_generated_for_both_address_families() {
        let specs = lan_range_specs();
        assert!(specs.iter().any(|spec| {
            spec.ip_range == Some((
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
                IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255)),
            ))
        }));
        assert!(specs.iter().any(|spec| {
            let loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
            spec.ip_range == Some((loopback, loopback))
        }));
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
        match FirstRequestSession::start(&[], false) {
            Ok(mut session) => {
                assert!(session.permitted().is_empty());
                assert!(!session.allow_lan());
                assert_eq!(session.block_filter_ids().len(), 2);
                for id in session.block_filter_ids() {
                    assert!(session.is_block_filter(*id));
                }
                assert!(!session.is_block_filter(0));
                assert!(session.refresh(&[], false).is_ok());
                assert_eq!(session.block_filter_ids().len(), 2);
                assert!(session.refresh(&[], true).is_ok());
                assert!(session.allow_lan());
                session.stop();
            }
            Err(err) => assert!(
                err.is_access_denied() || matches!(err, crate::WfpError::Api { .. }),
                "unexpected error: {err}"
            ),
        }
    }
}
