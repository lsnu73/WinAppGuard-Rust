use super::*;

    fn temp_paths(tag: &str) -> (std::path::PathBuf, AppPaths, FileLog) {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-process-svc-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        (base, paths, log)
    }

    #[test]
    fn profile_save_and_reload_roundtrip() {
        let (base, paths, log) = temp_paths("profile");
        let service = ProcessService::new(&paths, log.clone());
        {
            let mut store = service.lock_profiles();
            store.observe_process(r"C:\Apps\Demo.exe", "Demo.exe", 1000);
            store.save().unwrap();
        }
        let reloaded = ProcessService::new(&paths, log);
        assert!(reloaded.profile_count() >= 1);
        let store = reloaded.lock_profiles();
        assert!(store.get(r"C:\Apps\Demo.exe").is_some());
        drop(store);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn query_process_paths_returns_current_process() {
        let (base, paths, log) = temp_paths("query");
        let service = ProcessService::new(&paths, log);
        let pid = std::process::id();
        let map = service.query_process_paths(&[pid]);
        assert!(map.contains_key(&pid), "应能查询到当前进程路径: {map:?}");
        let all = service.query_process_paths(&[]);
        assert!(!all.is_empty());
        let _ = std::fs::remove_dir_all(base);
    }

    fn start_event(path: &str, name: &str, lolbin_rule: Option<&str>) -> ProcessEvent {
        ProcessEvent::Start {
            observed_unix_ms: 5000,
            pid: 4321,
            parent_pid: 0,
            parent_start_unix_ms: None,
            process_start_unix_ms: 4000,
            name: name.to_string(),
            path: Some(path.to_string()),
            command_line: None,
            lolbin_rule: lolbin_rule.map(str::to_string),
            is_seeded: false,
        }
    }

    fn stop_event() -> ProcessEvent {
        ProcessEvent::Stop {
            observed_unix_ms: 6000,
            pid: 4321,
            process_start_unix_ms: 4000,
            stop_unix_ms: 6000,
        }
    }

    #[test]
    fn health_reflects_profiles_and_event_counters() {
        let (base, paths, log) = temp_paths("health");
        let service = ProcessService::new(&paths, log);
        let initial = service.health();
        assert!(!initial.monitor_running);
        assert_eq!(initial.events_seen, 0);
        assert_eq!(initial.events_lost, 0);
        assert_eq!(initial.lolbin_matches, 0);
        assert_eq!(initial.profile_count, 0);
        assert_eq!(initial.table_entries, service.table_snapshot().len());

        {
            let mut store = service.lock_profiles();
            store.observe_process(r"C:\Apps\Shell.exe", "Shell.exe", 1000);
            store.set_lolbin_rule(r"C:\Apps\Shell.exe", "lolbin:cmd", 1000);
        }
        let recorder = EventRecorder {
            events_seen: service.events_seen.clone(),
            lolbin_matches: service.lolbin_matches.clone(),
        };
        recorder.record(&start_event(
            r"C:\Apps\Shell.exe",
            "Shell.exe",
            Some("lolbin:cmd"),
        ));
        recorder.record(&start_event(r"C:\Apps\Plain.exe", "Plain.exe", None));
        recorder.record(&stop_event());

        let health = service.health();
        assert!(!health.monitor_running);
        assert_eq!(health.events_seen, 3);
        assert_eq!(health.events_lost, 0);
        assert_eq!(health.lolbin_matches, 1);
        assert_eq!(health.profile_count, 1);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn query_profiles_maps_fields_and_sorts_deterministically() {
        let (base, paths, log) = temp_paths("profiles");
        let service = ProcessService::new(&paths, log);
        {
            let mut store = service.lock_profiles();
            store.observe_process(r"C:\C\Old.exe", "Old.exe", 1000);
            store.observe_process(r"C:\B\App.exe", "App.exe", 2000);
            store.observe_process(r"C:\A\Tool.exe", "Tool.exe", 2000);
            store.observe_child(r"C:\B\App.exe", "cmd.exe", 2100);
            store.observe_network(r"C:\B\App.exe", 2200, Some(443), Some("example.com"));
            store.set_lolbin_rule(r"C:\B\App.exe", "lolbin:cmd", 2200);
        }
        let view = service.query_profiles();
        assert_eq!(view.total, 3);
        assert_eq!(view.profiles.len(), 3);
        let order: Vec<&str> = view.profiles.iter().map(|p| p.path.as_str()).collect();
        assert_eq!(
            order,
            vec![r"C:\B\App.exe", r"C:\A\Tool.exe", r"C:\C\Old.exe"]
        );
        let app = &view.profiles[0];
        assert_eq!(app.name, "App.exe");
        assert_eq!(app.first_seen_unix_ms, 2000);
        assert_eq!(app.last_seen_unix_ms, 2200);
        assert_eq!(app.run_count, 1);
        assert_eq!(app.child_names, vec!["cmd.exe".to_string()]);
        assert_eq!(app.observed_ports, vec![443]);
        assert_eq!(app.domains, vec!["example.com".to_string()]);
        assert_eq!(app.lolbin_rule.as_deref(), Some("lolbin:cmd"));
        assert_eq!(view.profiles[1].lolbin_rule, None);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn network_permissions_merge_profiles_rules_and_prompts() {
        let profile = ProcessProfileDto {
            path: r"C:\Apps\Blocked.exe".to_string(),
            name: "Blocked.exe".to_string(),
            last_seen_unix_ms: 1000,
            domains: vec!["example.com".to_string()],
            ..Default::default()
        };
        let allowed_profile = ProcessProfileDto {
            path: r"C:\Apps\Allowed.exe".to_string(),
            name: "Allowed.exe".to_string(),
            ..Default::default()
        };
        let observed_profile = ProcessProfileDto {
            path: r"C:\Apps\Observed.exe".to_string(),
            name: "Observed.exe".to_string(),
            ..Default::default()
        };
        let rules = vec![
            RuleDto {
                name: "allow-1".to_string(),
                kind: "program".to_string(),
                value: r"C:\Apps\Allowed.exe".to_string(),
                action: "allow".to_string(),
                expiry: "permanent".to_string(),
                scope: "all".to_string(),
                group: "Work".to_string(),
                enabled: true,
                remote_ip: None,
                ..Default::default()
            },
            RuleDto {
                name: "block-rule".to_string(),
                kind: "program".to_string(),
                value: r"C:\Apps\ExplicitBlock.exe".to_string(),
                action: "block".to_string(),
                expiry: "permanent".to_string(),
                scope: "all".to_string(),
                group: String::new(),
                enabled: true,
                remote_ip: None,
                ..Default::default()
            },
        ];
        let prompts = FirstRequestPromptView {
            pending: vec![contracts::FirstRequestPromptDto {
                process_path: r"C:\Apps\Pending.exe".to_string(),
                process_name: "Pending.exe".to_string(),
                time_unix_ms: 3000,
                status: "pending".to_string(),
                ..Default::default()
            }],
            history: vec![contracts::FirstRequestPromptDto {
                process_path: r"C:\Apps\Blocked.exe".to_string(),
                process_name: "Blocked.exe".to_string(),
                time_unix_ms: 2000,
                status: "blocked".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let view = build_network_permissions(
            &[profile, allowed_profile, observed_profile],
            &rules,
            &prompts,
        );
        assert_eq!(view.pending_count, 1);
        assert_eq!(view.allowed_count, 1);
        let find = |path: &str| {
            view.programs
                .iter()
                .find(|program| program.path == path)
                .unwrap_or_else(|| panic!("missing {path}"))
        };
        assert_eq!(find(r"C:\Apps\Blocked.exe").state, "blocked");
        assert_eq!(find(r"C:\Apps\Blocked.exe").blocked_count, 1);
        assert_eq!(find(r"C:\Apps\Pending.exe").state, "pending");
        assert_eq!(find(r"C:\Apps\Allowed.exe").state, "allowed");
        assert_eq!(find(r"C:\Apps\Allowed.exe").group, "Work");
        assert_eq!(find(r"C:\Apps\ExplicitBlock.exe").state, "blocked");
        assert_eq!(find(r"C:\Apps\Observed.exe").state, "observed");
    }

    #[test]
    fn network_permissions_prefer_block_over_stale_allow() {
        let rules = vec![
            RuleDto {
                name: "allow-stale".to_string(),
                kind: "program".to_string(),
                value: r"C:\Apps\Revoked.exe".to_string(),
                action: "allow".to_string(),
                expiry: "permanent".to_string(),
                scope: "all".to_string(),
                group: String::new(),
                enabled: true,
                remote_ip: None,
                ..Default::default()
            },
            RuleDto {
                name: "block-revoked".to_string(),
                kind: "program".to_string(),
                value: r"C:\Apps\Revoked.exe".to_string(),
                action: "block".to_string(),
                expiry: "permanent".to_string(),
                scope: "all".to_string(),
                group: String::new(),
                enabled: true,
                remote_ip: None,
                ..Default::default()
            },
        ];
        let view = build_network_permissions(&[], &rules, &FirstRequestPromptView::default());
        let revoked = view
            .programs
            .iter()
            .find(|program| program.path == r"C:\Apps\Revoked.exe")
            .unwrap();
        assert_eq!(revoked.state, "blocked");
        assert!(revoked.blocked);
        assert!(!revoked.allowed);
        assert_eq!(view.blocked_count, 1);
        assert_eq!(view.allowed_count, 0);
    }

    #[test]
    fn process_start_event_records_lolbin_rule_on_profile() {
        let (base, paths, log) = temp_paths("event");
        let shared = ServiceShared::new(paths, log);
        let profiles = shared.process.profiles.clone();
        handle_process_event(
            &shared,
            &profiles,
            start_event(
                r"C:\Windows\System32\cmd.exe",
                "cmd.exe",
                Some("lolbin:cmd"),
            ),
        );
        handle_process_event(
            &shared,
            &profiles,
            start_event(r"C:\Windows\notepad.exe", "notepad.exe", None),
        );
        let view = shared.process.query_profiles();
        assert_eq!(view.total, 2);
        let cmd = view
            .profiles
            .iter()
            .find(|profile| profile.path == r"C:\Windows\System32\cmd.exe")
            .expect("cmd profile");
        assert_eq!(cmd.lolbin_rule.as_deref(), Some("lolbin:cmd"));
        assert_eq!(cmd.run_count, 1);
        let notepad = view
            .profiles
            .iter()
            .find(|profile| profile.path == r"C:\Windows\notepad.exe")
            .expect("notepad profile");
        assert_eq!(notepad.lolbin_rule, None);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn health_reports_monitor_lifecycle_start_and_stop() {
        let (base, paths, log) = temp_paths("health-monitor");
        let shared = ServiceShared::new(paths, log);
        assert!(!shared.process.health().monitor_running);
        shared.process.start(&shared).expect("process start");
        let running = shared.process.health();
        assert!(running.monitor_running);
        assert!(running.table_entries > 0);
        assert_eq!(running.events_lost, 0);
        shared.process.stop();
        let stopped = shared.process.health();
        assert!(!stopped.monitor_running);
        assert_eq!(stopped.events_lost, 0);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn module_start_stop_is_idempotent_and_non_admin_safe() {
        let (base, paths, log) = temp_paths("module");
        let shared = ServiceShared::new(paths, log);
        let module = ProcessModule::new();
        let detail = module.start(&shared).expect("process start");
        assert!(!detail.is_empty());
        // 重复 start 幂等
        let detail_again = module.start(&shared).expect("process start again");
        assert!(!detail_again.is_empty());
        std::thread::sleep(Duration::from_millis(120));
        module.stop();
        module.stop();
        // 重启后再停止
        let _ = module.start(&shared).expect("restart");
        module.stop();
        let _ = std::fs::remove_dir_all(base);
    }
