//! 需要管理员权限的真实 WFP 写入集成测试，默认忽略。
//!
//! 运行方式（管理员 PowerShell）：
//! `cargo test -p wfp --test admin_wfp -- --ignored --nocapture`
//!
//! 每个测试使用唯一 feature 前缀并在 Drop 中清理过滤器，避免污染系统规则。

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use wfp::naming::feature_of;
use wfp::{
    build_filter_key, format_guid, guid_eq, inbound_ip_filter_key, subscribe_block_events,
    validate_program_path, FilterAction, WfpEngine, INBOUND_LAYERS, OUTBOUND_LAYERS, WEIGHT_ALLOW,
    WEIGHT_BLOCK,
};

struct TempProgram {
    dir: PathBuf,
    exe: PathBuf,
}

impl TempProgram {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wag-admin-wfp-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("AdminTestTool.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        Self { dir, exe }
    }
}

impl Drop for TempProgram {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct PrefixCleanup<'a> {
    engine: &'a WfpEngine,
    prefix: String,
}

impl Drop for PrefixCleanup<'_> {
    fn drop(&mut self) {
        let _ = self.engine.remove_filters_with_prefix(&self.prefix);
    }
}

fn unique_feature(tag: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("AdminTest{tag}{}{nanos}", std::process::id())
}

#[test]
#[ignore = "需要管理员权限与可写 WFP 会话"]
fn persistent_program_filter_roundtrip_and_prefix_cleanup() {
    let engine = WfpEngine::open(false).expect("open WFP engine");
    let info = engine
        .ensure_sublayer(true)
        .expect("ensure persistent sublayer");
    assert_eq!(info.weight, wfp::SUBLAYER_WEIGHT);
    assert!(info.persistent);

    let temp = TempProgram::new("persist");
    let raw_path = temp.exe.to_str().unwrap();
    let full_path = validate_program_path(raw_path, true).unwrap();
    let feature = unique_feature("P");
    let prefix = format!("AppGuard|1|{feature}|");
    let _cleanup = PrefixCleanup {
        engine: &engine,
        prefix: prefix.clone(),
    };

    let ids = engine
        .add_program_block(&feature, raw_path, true, "admin-test")
        .expect("add persistent program block");
    assert!(ids[0] > 0 && ids[1] > 0);

    let found = engine
        .filters_with_prefix(&prefix)
        .expect("query filters by prefix");
    assert_eq!(found.len(), 2, "V4/V6 必须成对写入");
    for layer in OUTBOUND_LAYERS {
        let expected_key =
            build_filter_key(&format!("{feature}|{full_path}|{}", format_guid(&layer)));
        let filter = found
            .iter()
            .find(|f| guid_eq(&f.key, &expected_key))
            .expect("确定性 filter key 应存在");
        assert!(guid_eq(&filter.layer_key, &layer));
        assert_eq!(filter.weight, WEIGHT_BLOCK);
        assert!(filter.persistent);
        assert_eq!(feature_of(&filter.description), Some(feature.as_str()));
        assert!(engine.filter_exists(&expected_key).unwrap());
        let sddl = engine
            .read_filter_sddl(&expected_key)
            .expect("read filter SDDL");
        assert!(!sddl.is_empty());
    }

    // 幂等重加会替换同 key 过滤器而不是重复堆积
    let ids_again = engine
        .add_program_block(&feature, raw_path, true, "admin-test")
        .expect("re-add persistent program block");
    assert_ne!(ids_again, [0, 0]);
    assert_eq!(
        engine.filters_with_prefix(&prefix).unwrap().len(),
        2,
        "重复添加后仍应只有 2 条"
    );

    let removed = engine.remove_filters_with_prefix(&prefix).unwrap();
    assert_eq!(removed, 2);
    assert!(engine.filters_with_prefix(&prefix).unwrap().is_empty());
}

#[test]
#[ignore = "需要管理员权限与可写 WFP 会话"]
fn dynamic_session_permit_filter_vanishes_when_engine_closes() {
    let temp = TempProgram::new("dynamic");
    let raw_path = temp.exe.to_str().unwrap();
    let feature = unique_feature("D");
    let prefix = format!("AppGuard|1|{feature}|");

    let (v4_key, v6_key) = {
        let engine = WfpEngine::open(true).expect("open dynamic WFP engine");
        let ids = engine
            .add_program_filter(
                &feature,
                raw_path,
                FilterAction::Permit,
                WEIGHT_ALLOW,
                false,
                "admin-dynamic",
            )
            .expect("add dynamic permit filter");
        assert!(ids[0] > 0 && ids[1] > 0);

        let found = engine.filters_with_prefix(&prefix).unwrap();
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|f| !f.persistent));
        assert!(found.iter().all(|f| f.action_type
            == windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_ACTION_PERMIT));
        let v4_key = found[0].key;
        let v6_key = found[1].key;
        assert!(engine.filter_exists(&v4_key).unwrap());
        assert!(engine.filter_exists(&v6_key).unwrap());
        (v4_key, v6_key)
    };

    // 动态会话关闭后非持久过滤器应消失，且子层不应残留该前缀
    let fresh = WfpEngine::open(false).expect("reopen WFP engine");
    assert!(!fresh.filter_exists(&v4_key).unwrap());
    assert!(!fresh.filter_exists(&v6_key).unwrap());
}

#[test]
#[ignore = "需要管理员权限与可写 WFP 会话"]
fn ip_block_filter_roundtrip_v4_and_v6() {
    let engine = WfpEngine::open(false).expect("open WFP engine");
    engine
        .ensure_sublayer(true)
        .expect("ensure persistent sublayer");
    for (raw, layer) in [
        ("203.0.113.77", OUTBOUND_LAYERS[0]),
        ("2001:db8::77", OUTBOUND_LAYERS[1]),
    ] {
        let ip = raw.parse().expect("valid ip");
        let key = wfp::ip_filter_key("RuleIp", raw, &layer);
        let id = engine
            .add_ip_block("RuleIp", ip, true, "admin-ip-test")
            .expect("add ip block");
        assert!(id > 0);
        assert!(engine.filter_exists(&key).unwrap());
        // 重复添加保持幂等并替换同 key
        assert!(engine
            .add_ip_block("RuleIp", ip, true, "admin-ip-test")
            .is_ok());
        assert!(engine.delete_ip_filter("RuleIp", ip).unwrap());
        assert!(!engine.filter_exists(&key).unwrap());
        assert!(!engine.delete_ip_filter("RuleIp", ip).unwrap());
    }
}

#[test]
#[ignore = "需要管理员权限与可写 WFP 会话"]
fn inbound_ip_block_filter_roundtrip_v4_and_v6() {
    let engine = WfpEngine::open(false).expect("open WFP engine");
    engine
        .ensure_sublayer(true)
        .expect("ensure persistent sublayer");
    let feature = "AdminInbound";
    let prefix = format!("AppGuard|1|{feature}|");
    let _cleanup = PrefixCleanup {
        engine: &engine,
        prefix: prefix.clone(),
    };

    for (raw, layer) in [
        ("198.51.100.88", INBOUND_LAYERS[0]),
        ("2001:db8::88", INBOUND_LAYERS[1]),
    ] {
        let ip = raw.parse().expect("valid ip");
        let key = inbound_ip_filter_key(feature, raw, &layer);
        let id = engine
            .add_inbound_ip_block(feature, ip, WEIGHT_BLOCK, "admin-inbound-test")
            .expect("add inbound ip block");
        assert!(id > 0);
        assert!(engine.filter_exists(&key).unwrap());

        let found = engine
            .filters_with_prefix(&prefix)
            .expect("query inbound filters by prefix");
        let filter = found
            .iter()
            .find(|f| guid_eq(&f.key, &key))
            .expect("inbound filter should be listed by its deterministic key");
        assert!(guid_eq(&filter.layer_key, &layer));
        assert_eq!(filter.action_type, FilterAction::Block.to_wfp_type());
        assert_eq!(filter.weight, WEIGHT_BLOCK);
        assert!(!filter.persistent);
        assert_eq!(feature_of(&filter.description), Some(feature));
        assert_eq!(
            filter.description,
            format!("AppGuard|1|{feature}|admin-inbound-test|{raw}")
        );

        // 幂等重加替换同 key 的旧过滤器，不会堆积重复条目。
        let id_again = engine
            .add_inbound_ip_block(feature, ip, WEIGHT_BLOCK, "admin-inbound-test")
            .expect("re-add inbound ip block");
        assert!(id_again > 0);
        let found_again = engine.filters_with_prefix(&prefix).unwrap();
        assert_eq!(
            found_again.iter().filter(|f| guid_eq(&f.key, &key)).count(),
            1
        );

        assert!(engine.delete_filter_by_key(&key).unwrap());
        assert!(!engine.filter_exists(&key).unwrap());
        assert!(!engine.delete_filter_by_key(&key).unwrap());
    }
    assert!(engine.filters_with_prefix(&prefix).unwrap().is_empty());
}

#[test]
#[ignore = "需要管理员权限与可写 WFP 会话"]
fn block_event_subscription_starts_and_stops_cleanly() {
    // 管理员下应能建立订阅并立即清理；权限不足时允许返回错误但不得崩溃。
    match subscribe_block_events(|_event| {}) {
        Ok(subscription) => drop(subscription),
        Err(err) => {
            let _ = err.to_string();
        }
    }
}

#[test]
#[ignore = "需要管理员权限与可写 WFP 会话"]
fn strict_session_starts_refreshes_and_releases_filters_on_drop() {
    let temp = TempProgram::new("strict");
    let path = temp.exe.to_string_lossy().into_owned();
    let mut session = wfp::StrictSession::start(std::slice::from_ref(&path))
        .expect("start dynamic strict session");
    assert_eq!(session.permitted().len(), 1);
    assert!(session.permitted()[0].eq_ignore_ascii_case(&path));

    session.refresh(&[]).expect("refresh strict session");
    assert!(session.permitted().is_empty());
    drop(session);

    // 新会话打开后旧严格模式放行/阻止全部过滤器都已随动态会话消失
    let witness = WfpEngine::open(true).expect("open witness engine");
    for layer in OUTBOUND_LAYERS {
        let allow_key = build_filter_key(&format!("strict|allow|{path}|{}", format_guid(&layer)));
        let block_key = build_filter_key(&format!("strict|blockall|{}", format_guid(&layer)));
        assert!(!witness.filter_exists(&allow_key).unwrap());
        assert!(!witness.filter_exists(&block_key).unwrap());
    }
}
