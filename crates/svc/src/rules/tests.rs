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
        assert_eq!(rules[0].group, FIRST_REQUEST_ALLOW_GROUP);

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
        assert_eq!(rules[0].group, FIRST_REQUEST_ALLOW_GROUP);

        // 再切换到 block：清理目标 allow，写入整程序禁止权限标记
        manager
            .apply_first_request_decision(&exe, "block", None)
            .unwrap();
        let rules = manager.list().rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, "block");
        assert!(rules[0].remote_ip.is_none());
        assert_eq!(rules[0].group, FIRST_REQUEST_BLOCK_GROUP);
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

    #[test]
    fn save_policy_can_replace_program_rule_with_policy_rule() {
        let (base, paths, log) = temp_paths("replace-program");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("replace-program", "Blocked.exe");
        manager
            .add_program(
                &exe,
                RuleAction::Block,
                RuleExpiry::Never,
                RuleScope::ANY,
                "auto",
            )
            .unwrap();
        let old = manager.list().rules.into_iter().next().unwrap();
        assert_eq!(old.kind, "program");
        let request = contracts::RulePolicyRequest {
            replace_name: Some(old.name.clone()),
            name: Some(old.name.clone()),
            comment: Some("edited".to_string()),
            action: "block".to_string(),
            direction: "outbound".to_string(),
            all_programs: false,
            programs: vec![exe.clone()],
            remote_ips: Vec::new(),
            exclude_ips: Vec::new(),
            scopes: Vec::new(),
            expiry: Some("permanent".to_string()),
            group: "首次联网禁止".to_string(),
        };
        let result = manager.save_policy(&request).unwrap();
        assert_eq!(result.affected, 2);
        let view = manager.list();
        assert_eq!(view.rules.len(), 1);
        assert_eq!(view.rules[0].kind, "policy");
        assert_eq!(view.rules[0].name, old.name);
        assert_eq!(view.rules[0].comment, "edited");
        assert_eq!(view.rules[0].group, "首次联网禁止");
        assert!(manager.blocks_program_any(&exe));
        assert!(backend
            .state()
            .removed
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&old.name)));

        // 编辑旧 IP 规则：转换为全软件策略规则并移除旧规则
        manager
            .add_ip("198.51.100.7", RuleExpiry::Never, "ip-group")
            .unwrap();
        let ip_rule = manager
            .list()
            .rules
            .into_iter()
            .find(|rule| rule.kind == "ip")
            .unwrap();
        let ip_request = contracts::RulePolicyRequest {
            replace_name: Some(ip_rule.name.clone()),
            name: Some("所有软件阻止 198.51.100.7".to_string()),
            comment: None,
            action: "block".to_string(),
            direction: "outbound".to_string(),
            all_programs: true,
            programs: Vec::new(),
            remote_ips: vec!["198.51.100.7".to_string()],
            exclude_ips: Vec::new(),
            scopes: Vec::new(),
            expiry: Some("permanent".to_string()),
            group: "ip-group".to_string(),
        };
        manager.save_policy(&ip_request).unwrap();
        let view = manager.list();
        assert!(view.rules.iter().all(|rule| rule.kind == "policy"));
        assert!(view.rules.iter().any(|rule| {
            rule.kind == "policy"
                && rule.all_programs
                && rule.remote_ips == vec!["198.51.100.7".to_string()]
        }));

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn save_policy_validates_conflicts_and_toggles_enabled() {
        let (base, paths, log) = temp_paths("policy");
        let backend = MemoryBackend::new();
        let manager = RuleManager::new(&paths, log, Arc::new(backend.clone()));
        let (dir, exe) = temp_exe("policy", "Browser.exe");

        let allow = contracts::RulePolicyRequest {
            replace_name: None,
            name: Some("浏览器 HTTPS".to_string()),
            comment: Some("只允许浏览器访问指定地址".to_string()),
            action: "allow".to_string(),
            direction: "outbound".to_string(),
            all_programs: false,
            programs: vec![exe.clone()],
            remote_ips: vec!["203.0.113.9".to_string()],
            exclude_ips: vec![],
            scopes: vec!["tcp-443-443".to_string()],
            expiry: Some("permanent".to_string()),
            group: "web".to_string(),
        };
        let saved = manager.save_policy(&allow).unwrap();
        assert_eq!(saved.affected, 1);
        let view = manager.list();
        assert_eq!(view.rules.len(), 1);
        let rule = &view.rules[0];
        assert_eq!(rule.name, "浏览器 HTTPS");
        assert_eq!(rule.comment, "只允许浏览器访问指定地址");
        assert_eq!(rule.kind, "policy");
        assert_eq!(rule.direction, "outbound");
        assert_eq!(rule.programs, vec![exe.clone()]);
        assert_eq!(rule.remote_ips, vec!["203.0.113.9".to_string()]);
        assert_eq!(rule.scopes, vec!["tcp-443-443".to_string()]);
        assert!(view.conflicts.is_empty());

        let duplicate = manager.save_policy(&allow);
        assert!(matches!(duplicate, Err(RuleError::Conflict(_))));

        let block = contracts::RulePolicyRequest {
            replace_name: None,
            name: None,
            comment: None,
            action: "block".to_string(),
            direction: "outbound".to_string(),
            all_programs: false,
            programs: vec![exe.clone()],
            remote_ips: vec!["203.0.113.9".to_string()],
            exclude_ips: vec![],
            scopes: vec!["tcp-443-443".to_string()],
            expiry: Some("permanent".to_string()),
            group: String::new(),
        };
        let saved_block = manager.save_policy(&block).unwrap();
        assert!(saved_block
            .message
            .as_deref()
            .is_some_and(|message| message.contains("冲突")));
        let view = manager.list();
        assert_eq!(view.rules.len(), 2);
        assert_eq!(view.conflicts.len(), 1);
        assert_eq!(view.conflicts[0].direction, "outbound");

        let allow_name = rule.name.clone();
        let toggle = manager.set_enabled(&allow_name, false).unwrap();
        assert_eq!(toggle.affected, 1);
        assert!(!manager.list().rules.iter().any(|item| item.name == allow_name && item.enabled));
        assert!(backend.state().removed.iter().any(|name| name == &allow_name));
        let toggle_back = manager.set_enabled(&allow_name, true).unwrap();
        assert_eq!(toggle_back.affected, 1);
        assert!(manager
            .list()
            .rules
            .iter()
            .any(|item| item.name == allow_name && item.enabled));

        let mut edited = allow.clone();
        edited.replace_name = Some(allow_name.clone());
        edited.name = Some("浏览器全协议".to_string());
        edited.comment = Some("已编辑".to_string());
        edited.action = "block".to_string();
        edited.direction = "both".to_string();
        edited.remote_ips.clear();
        edited.scopes.clear();
        let saved_edit = manager.save_policy(&edited).unwrap();
        assert_eq!(saved_edit.affected, 2);
        assert!(!manager.list().rules.iter().any(|item| item.name == allow_name));
        assert!(manager
            .list()
            .rules
            .iter()
            .any(|item| item.name == "浏览器全协议"
                && item.comment == "已编辑"
                && item.kind == "policy"
                && item.action == "block"
                && item.direction == "both"));

        let invalid = contracts::RulePolicyRequest {
            action: "allow".to_string(),
            direction: "outbound".to_string(),
            all_programs: false,
            programs: vec![],
            ..Default::default()
        };
        assert!(manager.save_policy(&invalid).is_err());

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn policy_specs_expand_direction_ports_and_implicit_opposite_block() {
        let dir = std::env::temp_dir().join(format!(
            "wag-rules-policy-specs-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("App.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let path = exe.to_string_lossy().into_owned();

        let allow = Rule::new_policy(
            RuleAction::Allow,
            RuleDirection::Outbound,
            false,
            std::slice::from_ref(&path),
            &["203.0.113.9".to_string()],
            &[RuleScope::new(RuleProtocol::Tcp, 443, 443)],
            RuleExpiry::Never,
            "",
        )
        .unwrap();
        let specs = policy_rule_specs(&allow).unwrap();
        assert_eq!(specs.len(), 3, "出站 IPv4 放行 1 条 + 隐式入站阻止 2 条");
        let allow_spec = specs
            .iter()
            .find(|spec| spec.action == FilterAction::Permit)
            .unwrap();
        assert!(wfp::guid_eq(&allow_spec.layer_key, &OUTBOUND_LAYERS[0]));
        assert_eq!(allow_spec.app_path.as_deref(), Some(path.as_str()));
        assert_eq!(
            allow_spec.ip_address,
            Some("203.0.113.9".parse::<IpAddr>().unwrap())
        );
        assert_eq!(allow_spec.protocol, Some(6));
        assert_eq!(allow_spec.port_range, Some((443, 443)));
        assert!(allow_spec.local_port_range.is_none());
        assert_eq!(allow_spec.weight, WEIGHT_ALLOW);
        let implicit: Vec<_> = specs
            .iter()
            .filter(|spec| spec.action == FilterAction::Block)
            .collect();
        assert_eq!(implicit.len(), 2);
        for spec in implicit {
            assert_eq!(spec.weight, WEIGHT_BLOCK);
            assert!(spec.ip_address.is_none());
            assert!(spec.port_range.is_none());
            assert!(INBOUND_LAYERS
                .iter()
                .any(|layer| wfp::guid_eq(&spec.layer_key, layer)));
        }

        let both = Rule::new_policy(
            RuleAction::Allow,
            RuleDirection::Both,
            true,
            &[],
            &["203.0.113.9".to_string(), "2001:db8::1".to_string()],
            &[RuleScope::new(RuleProtocol::Udp, 53, 53)],
            RuleExpiry::Never,
            "",
        )
        .unwrap();
        let specs = policy_rule_specs(&both).unwrap();
        assert_eq!(specs.len(), 4, "双向 IPv4/IPv6 各一出一入");
        assert!(specs.iter().all(|spec| spec.app_path.is_none()));
        let out = specs
            .iter()
            .find(|spec| wfp::guid_eq(&spec.layer_key, &OUTBOUND_LAYERS[0]))
            .unwrap();
        assert_eq!(out.port_range, Some((53, 53)));
        assert!(out.local_port_range.is_none());
        let inbound = specs
            .iter()
            .find(|spec| {
                spec.action == FilterAction::Permit
                    && wfp::guid_eq(&spec.layer_key, &INBOUND_LAYERS[0])
            })
            .unwrap();
        assert!(inbound.port_range.is_none());
        assert_eq!(inbound.local_port_range, Some((53, 53)));
        assert_eq!(inbound.protocol, Some(17));

        let again = policy_rule_specs(&both).unwrap();
        let keys: Vec<_> = specs.iter().map(|spec| spec.key).collect();
        let again_keys: Vec<_> = again.iter().map(|spec| spec.key).collect();
        assert_eq!(keys.len(), again_keys.len());
        for (left, right) in keys.iter().zip(again_keys.iter()) {
            assert!(wfp::guid_eq(left, right));
        }

        let cidr = Rule::new_policy(
            RuleAction::Allow,
            RuleDirection::Outbound,
            true,
            &[],
            &["192.168.1.1/24".to_string()],
            &[],
            RuleExpiry::Never,
            "",
        )
        .unwrap();
        assert_eq!(cidr.remote_ips, vec!["192.168.1.0/24".to_string()]);
        let specs = policy_rule_specs(&cidr).unwrap();
        let permit = specs
            .iter()
            .find(|spec| spec.action == FilterAction::Permit)
            .unwrap();
        assert!(permit.ip_address.is_none());
        assert_eq!(
            permit.ip_range,
            Some((
                "192.168.1.0".parse::<IpAddr>().unwrap(),
                "192.168.1.255".parse::<IpAddr>().unwrap()
            ))
        );

        let excluded = Rule::new_policy_with_excludes(
            RuleAction::Allow,
            RuleDirection::Outbound,
            true,
            &[],
            &["203.0.113.0/24".to_string()],
            &["203.0.113.9".to_string()],
            &[],
            RuleExpiry::Never,
            "",
        )
        .unwrap();
        let specs = policy_rule_specs(&excluded).unwrap();
        let permits: Vec<_> = specs
            .iter()
            .filter(|spec| spec.action == FilterAction::Permit)
            .collect();
        assert_eq!(permits.len(), 2, "排除单个 IP 后应拆成两段范围");
        assert_eq!(
            permits[0].ip_range,
            Some((
                "203.0.113.0".parse::<IpAddr>().unwrap(),
                "203.0.113.8".parse::<IpAddr>().unwrap()
            ))
        );
        assert_eq!(
            permits[1].ip_range,
            Some((
                "203.0.113.10".parse::<IpAddr>().unwrap(),
                "203.0.113.255".parse::<IpAddr>().unwrap()
            ))
        );
        let _ = std::fs::remove_dir_all(dir);
    }
