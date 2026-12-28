use super::*;
    use crate::rules::{MemoryBackend, RuleManager};
    use contracts::{FirstRequestPromptConfigureRequest, FirstRequestPromptDecisionRequest};
    use rules::{RuleAction, RuleExpiry, RuleScope};
    use std::sync::atomic::AtomicU32;

    fn temp_setup(
        tag: &str,
    ) -> (
        std::path::PathBuf,
        AppPaths,
        FileLog,
        Arc<RuleManager>,
        MemoryBackend,
    ) {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "wag-firstreq-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let paths = AppPaths::with_roots(base.join("svc"), base.join("local"));
        let log = FileLog::new("test", paths.service_logs_dir(), 1);
        let backend = MemoryBackend::new();
        let rules = Arc::new(RuleManager::new(
            &paths,
            log.clone(),
            Arc::new(backend.clone()),
        ));
        (base, paths, log, rules, backend)
    }

    fn temp_exe(tag: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "wag-firstreq-exe-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("Fresh.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        (dir, exe.to_string_lossy().into_owned())
    }

    fn block_event(path: &str, port: u16) -> BlockEvent {
        BlockEvent {
            time_unix_ms: 12345,
            process_path: path.to_string(),
            remote_address: "203.0.113.9".to_string(),
            remote_port: port,
            protocol: 6,
            filter_id: 1,
            layer_id: 0,
        }
    }

    #[test]
    fn baseline_dedup_and_extra_skip() {
        let (base, paths, log, rules, _backend) = temp_setup("baseline");
        let service = FirstRequestGuardService::new(&paths, log.clone(), rules.clone());
        // 默认 enabled=true
        let view = service.query();
        assert!(view.enabled);

        // 当前 exe（自身 extras）应被跳过
        let current = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        service.ingest_block_event_for_test(block_event(&current, 443), 1000);
        assert!(
            service.query().pending.is_empty(),
            "extras 不应进入 pending"
        );

        let (dir, exe) = temp_exe("dedup");
        service.ingest_block_event_for_test(block_event(&exe, 443), 1000);
        service.ingest_block_event_for_test(block_event(&exe.to_uppercase(), 443), 1001);
        let view = service.query();
        assert_eq!(view.pending.len(), 1);
        assert_eq!(view.pending[0].id, "fr-1");
        assert_eq!(view.pending[0].protocol, "TCP");
        assert_eq!(view.pending[0].process_name, "Fresh.exe");
        assert_eq!(view.pending[0].remote_address, "203.0.113.9");
        assert_eq!(view.pending[0].remote_port, 443);

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn legacy_baseline_paths_do_not_bypass_whitelist() {
        let (base, paths, log, rules, _backend) = temp_setup("state-baseline");
        let (dir, exe) = temp_exe("state");
        let state = serde_json::json!({
            "schema": 1,
            "data": {
                "enabled": true,
                "baselinePaths": [exe],
                "pending": [],
                "history": [],
                "seq": 0
            }
        });
        paths.ensure_service_dirs().unwrap();
        std::fs::write(
            paths.service_state_file(STATE_FILE_NAME),
            serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();
        let service = FirstRequestGuardService::new(&paths, log, rules);
        assert_eq!(service.query().baseline_count, 0);
        service.ingest_block_event_for_test(block_event(&exe, 80), 1000);
        assert_eq!(service.query().pending.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn four_decisions_ignore_and_rule_effects() {
        let (base, paths, log, rules, _backend) = temp_setup("decisions");
        let service = FirstRequestGuardService::new(&paths, log, rules.clone());

        let (dir1, exe1) = temp_exe("allow");
        service.ingest_block_event_for_test(block_event(&exe1, 443), 1000);
        let id = service.query().pending[0].id.clone();
        let view = service
            .decide(&FirstRequestPromptDecisionRequest {
                prompt_id: id,
                action: "allow".to_string(),
                target_ip: None,
            })
            .unwrap();
        assert!(view.pending.is_empty());
        assert_eq!(view.history.last().unwrap().status, "allowed");
        assert_eq!(view.history.last().unwrap().process_path, exe1);
        assert!(view.history.last().unwrap().decision_target.is_none());
        let listed = rules.list().rules;
        assert!(listed.iter().any(|r| r.value.eq_ignore_ascii_case(&exe1)
            && r.action == "allow"
            && r.remote_ip.is_none()));

        let (dir2, exe2) = temp_exe("block");
        service.ingest_block_event_for_test(block_event(&exe2, 443), 2000);
        let id = service.query().pending[0].id.clone();
        service
            .decide(&FirstRequestPromptDecisionRequest {
                prompt_id: id,
                action: "block".to_string(),
                target_ip: None,
            })
            .unwrap();
        let rules2: Vec<_> = rules
            .list()
            .rules
            .into_iter()
            .filter(|r| r.value.eq_ignore_ascii_case(&exe2))
            .collect();
        assert_eq!(rules2.len(), 1);
        assert_eq!(rules2[0].action, "block");
        assert!(rules.blocks_program_any(&exe2));
        // 已拒绝联网的程序后续拦截不再重复弹窗
        service.ingest_block_event_for_test(block_event(&exe2, 443), 2500);
        assert!(service.query().pending.is_empty());

        let (dir3, exe3) = temp_exe("allow_target");
        service.ingest_block_event_for_test(block_event(&exe3, 443), 3000);
        let id = service.query().pending[0].id.clone();
        service
            .decide(&FirstRequestPromptDecisionRequest {
                prompt_id: id,
                action: "allow_target".to_string(),
                target_ip: Some("198.51.100.7".to_string()),
            })
            .unwrap();
        assert!(rules.list().rules.iter().any(|r| {
            r.value.eq_ignore_ascii_case(&exe3)
                && r.action == "allow"
                && r.remote_ip.as_deref() == Some("198.51.100.7")
        }));

        let (dir4, exe4) = temp_exe("block_target");
        service.ingest_block_event_for_test(block_event(&exe4, 443), 4000);
        let id = service.query().pending[0].id.clone();
        service
            .decide(&FirstRequestPromptDecisionRequest {
                prompt_id: id,
                action: "block_target".to_string(),
                target_ip: None, // 使用提示里的 remote_address
            })
            .unwrap();
        let rules4: Vec<_> = rules
            .list()
            .rules
            .into_iter()
            .filter(|r| r.value.eq_ignore_ascii_case(&exe4))
            .collect();
        assert!(rules4.is_empty(), "白名单模式不创建黑名单规则");

        let (dir5, exe5) = temp_exe("ignore");
        service.ingest_block_event_for_test(block_event(&exe5, 443), 5000);
        let id = service.query().pending[0].id.clone();
        let view = service
            .decide(&FirstRequestPromptDecisionRequest {
                prompt_id: id,
                action: "ignore".to_string(),
                target_ip: None,
            })
            .unwrap();
        assert_eq!(view.history.last().unwrap().status, "ignored");
        assert!(!rules
            .list()
            .rules
            .iter()
            .any(|r| r.value.eq_ignore_ascii_case(&exe5)));

        // 未知 prompt / 非法动作 / 缺少目标
        assert!(service
            .decide(&FirstRequestPromptDecisionRequest {
                prompt_id: "fr-999".to_string(),
                action: "allow".to_string(),
                target_ip: None,
            })
            .unwrap_err()
            .contains("未找到"));
        assert!(service
            .decide(&FirstRequestPromptDecisionRequest {
                prompt_id: "fr-1".to_string(),
                action: "whatever".to_string(),
                target_ip: None,
            })
            .is_err());

        for dir in [dir1, dir2, dir3, dir4, dir5] {
            let _ = std::fs::remove_dir_all(dir);
        }
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn decisions_replace_old_rules_for_same_program() {
        let (base, paths, log, rules, _backend) = temp_setup("replace");
        let service = FirstRequestGuardService::new(&paths, log, rules.clone());
        let (dir, exe) = temp_exe("replace");
        service.ingest_block_event_for_test(block_event(&exe, 443), 1000);
        let id = service.query().pending[0].id.clone();
        service
            .decide(&FirstRequestPromptDecisionRequest {
                prompt_id: id,
                action: "allow_target".to_string(),
                target_ip: Some("198.51.100.8".to_string()),
            })
            .unwrap();
        let rules_for_exe: Vec<_> = rules
            .list()
            .rules
            .into_iter()
            .filter(|r| r.value.eq_ignore_ascii_case(&exe))
            .collect();
        assert_eq!(rules_for_exe.len(), 1);
        assert_eq!(rules_for_exe[0].remote_ip.as_deref(), Some("198.51.100.8"));

        // 仅目标放行不跳过该程序其他目标的拦截提示；改为整程序允许应替换旧规则。
        service.ingest_block_event_for_test(block_event(&exe, 443), 2000);
        let id = service.query().pending[0].id.clone();
        service
            .decide(&FirstRequestPromptDecisionRequest {
                prompt_id: id,
                action: "allow".to_string(),
                target_ip: None,
            })
            .unwrap();
        let rules_for_exe: Vec<_> = rules
            .list()
            .rules
            .into_iter()
            .filter(|r| r.value.eq_ignore_ascii_case(&exe))
            .collect();
        assert_eq!(rules_for_exe.len(), 1);
        assert_eq!(rules_for_exe[0].action, "allow");
        assert!(rules_for_exe[0].remote_ip.is_none());
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn non_program_paths_do_not_create_prompts() {
        let (base, paths, log, rules, _backend) = temp_setup("invalid-path");
        let service = FirstRequestGuardService::new(&paths, log, rules);
        for path in [
            "System",
            r"\System",
            r"C:\Windows\System32\drivers\ndis.sys",
            r"relative\app.exe",
        ] {
            service.ingest_block_event_for_test(block_event(path, 0), 1000);
        }
        assert!(
            service.query().pending.is_empty(),
            "非绝对路径或非 exe 路径不应生成联网申请"
        );
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn revoked_program_does_not_prompt_again() {
        let (base, paths, log, rules, _backend) = temp_setup("revoked");
        let service = FirstRequestGuardService::new(&paths, log, rules.clone());
        let (dir, exe) = temp_exe("revoked");
        rules
            .add_program(
                &exe,
                rules::RuleAction::Block,
                rules::RuleExpiry::Never,
                rules::RuleScope::ANY,
                "",
            )
            .unwrap();
        service.ingest_block_event_for_test(block_event(&exe, 443), 1000);
        let view = service.query();
        assert!(view.pending.is_empty(), "已取消联网权限的程序不再弹出申请");
        assert!(rules.blocks_program_any(&exe));
        assert!(!rules.allows_program_any(&exe));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn allow_lan_setting_controls_lan_prompts_and_persists() {
        let (base, paths, log, rules, _backend) = temp_setup("allow-lan");
        let service = FirstRequestGuardService::new(&paths, log.clone(), rules.clone());
        let (dir1, exe1) = temp_exe("lan-deny");
        service.ingest_block_event_for_test(
            BlockEvent {
                remote_address: "192.168.1.20".to_string(),
                ..block_event(&exe1, 443)
            },
            1000,
        );
        assert_eq!(service.query().pending.len(), 1);
        assert!(!service.query().allow_lan);

        let view = service.configure(&FirstRequestPromptConfigureRequest {
            enabled: None,
            allow_lan: Some(true),
            reset_baseline: None,
        });
        assert!(view.allow_lan);

        let (dir2, exe2) = temp_exe("lan-allow");
        service.ingest_block_event_for_test(
            BlockEvent {
                remote_address: "192.168.1.21".to_string(),
                ..block_event(&exe2, 443)
            },
            2000,
        );
        assert_eq!(
            service.query().pending.len(),
            1,
            "allow_lan 开启后局域网请求不弹窗"
        );

        let (dir_loopback, exe_loopback) = temp_exe("loopback");
        for address in ["127.0.0.1", "::1"] {
            service.ingest_block_event_for_test(
                BlockEvent {
                    remote_address: address.to_string(),
                    ..block_event(&exe_loopback, 19495)
                },
                2500,
            );
        }
        assert_eq!(
            service.query().pending.len(),
            1,
            "allow_lan 开启后 IPv4/IPv6 回环请求不弹窗"
        );

        let (dir3, exe3) = temp_exe("public");
        service.ingest_block_event_for_test(block_event(&exe3, 443), 3000);
        assert_eq!(service.query().pending.len(), 2, "公网请求仍需弹窗");

        let reloaded = FirstRequestGuardService::new(&paths, log.clone(), rules.clone());
        assert!(reloaded.query().allow_lan);

        let (dir4, exe4) = temp_exe("allow-rule");
        rules
            .add_program(
                &exe4,
                RuleAction::Allow,
                RuleExpiry::Never,
                RuleScope::ANY,
                "",
            )
            .unwrap();
        service.ingest_block_event_for_test(block_event(&exe4, 443), 4000);
        assert_eq!(
            service.query().pending.len(),
            2,
            "已有整程序放行规则的程序不弹窗"
        );

        for dir in [dir1, dir2, dir_loopback, dir3, dir4] {
            let _ = std::fs::remove_dir_all(dir);
        }
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn persistence_corrupt_disable_cleanup_and_caps() {
        let (base, paths, log, rules, _backend) = temp_setup("persist");
        {
            let service = FirstRequestGuardService::new(&paths, log.clone(), rules.clone());
            let (dir, exe) = temp_exe("persist");
            service.ingest_block_event_for_test(block_event(&exe, 443), 1000);
            assert_eq!(service.query().pending.len(), 1);
            service.stop();
            // 重载后 pending 保留（stop 不清 pending）
            let reloaded = FirstRequestGuardService::new(&paths, log.clone(), rules.clone());
            assert_eq!(reloaded.query().pending.len(), 1);
            assert_eq!(reloaded.query().pending[0].process_path, exe);

            // 禁用时清空 pending
            let view = reloaded.configure(&FirstRequestPromptConfigureRequest {
                enabled: Some(false),
                allow_lan: None,
                reset_baseline: None,
            });
            assert!(!view.enabled);
            assert!(view.pending.is_empty());
            assert!(!view.active);
            let _ = std::fs::remove_dir_all(dir);
        }
        // 上限：pending 最多 64
        {
            let service = FirstRequestGuardService::new(&paths, log.clone(), rules.clone());
            service.configure(&FirstRequestPromptConfigureRequest {
                enabled: Some(true),
                allow_lan: None,
                reset_baseline: None,
            });
            let mut dirs = Vec::new();
            for i in 0..70 {
                let (dir, exe) = temp_exe(&format!("cap{i}"));
                service.ingest_block_event_for_test(block_event(&exe, 443), 1000 + i);
                dirs.push(dir);
            }
            assert_eq!(service.query().pending.len(), MAX_PENDING);
            for dir in dirs {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        // 损坏状态文件：备份并使用默认值
        {
            paths.ensure_service_dirs().unwrap();
            std::fs::write(paths.service_state_file(STATE_FILE_NAME), b"{not json").unwrap();
            let service = FirstRequestGuardService::new(&paths, log.clone(), rules.clone());
            let view = service.query();
            assert!(view.enabled);
            assert!(view.pending.is_empty());
            let backups = std::fs::read_dir(paths.service_data_dir())
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"))
                .count();
            assert_eq!(backups, 1);
        }
        // history 上限 200：预置 205 条后决策一次应裁剪到 200
        {
            let history: Vec<serde_json::Value> = (0..205)
                .map(|i| {
                    serde_json::json!({
                        "id": format!("old-{i}"),
                        "processPath": format!(r"C:\Old\p{i}.exe"),
                        "status": "ignored"
                    })
                })
                .collect();
            let state = serde_json::json!({
                "schema": 1,
                "data": {"enabled": true, "baselinePaths": [], "pending": [], "history": history, "seq": 0}
            });
            std::fs::write(
                paths.service_state_file(STATE_FILE_NAME),
                serde_json::to_vec(&state).unwrap(),
            )
            .unwrap();
            let service = FirstRequestGuardService::new(&paths, log.clone(), rules.clone());
            let (dir, exe) = temp_exe("histcap");
            service.ingest_block_event_for_test(block_event(&exe, 443), 1000);
            let id = service.query().pending[0].id.clone();
            let view = service
                .decide(&FirstRequestPromptDecisionRequest {
                    prompt_id: id,
                    action: "ignore".to_string(),
                    target_ip: None,
                })
                .unwrap();
            assert_eq!(view.history.len(), MAX_HISTORY);
            assert_eq!(view.history.last().unwrap().process_path, exe);
            let _ = std::fs::remove_dir_all(dir);
        }
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn module_start_stop_non_admin_safe_and_idempotent() {
        let (base, paths, log, rules, _backend) = temp_setup("module");
        let shared = ServiceShared::with_rules(paths, log, rules);
        // 禁用状态启动不应触碰 WFP
        let _ = shared
            .first_request
            .configure(&FirstRequestPromptConfigureRequest {
                enabled: Some(false),
                allow_lan: None,
                reset_baseline: None,
            });
        let module = FirstRequestGuardModule::new();
        assert_eq!(module.name(), "first-request-guard");
        assert_eq!(module.order(), 97);
        let detail = module.start(&shared).expect("module start should be Ok");
        assert!(!detail.is_empty());
        module.stop();
        module.stop();
        let _ = std::fs::remove_dir_all(base);
    }

    fn tcp_conn(
        local: &str,
        remote: &str,
        state: corelib::TcpState,
        path: &str,
    ) -> corelib::TcpConnection {
        corelib::TcpConnection {
            ipv6: local.starts_with('['),
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            state,
            pid: 42,
            process: corelib::ProcessIdentity {
                pid: 42,
                path: path.to_string(),
                process_name: if path.is_empty() {
                    String::new()
                } else {
                    "app.exe".to_string()
                },
            },
        }
    }

    #[test]
    fn lan_termination_candidate_covers_only_ipv4_lan_remote_connections() {
        let exe = r"C:\Apps\app.exe";
        assert!(is_lan_connection_candidate(&tcp_conn(
            "10.72.70.57:18236",
            "10.72.70.102:33044",
            corelib::TcpState::Established,
            exe,
        )));
        assert!(is_lan_connection_candidate(&tcp_conn(
            "192.168.1.2:50000",
            "127.0.0.1:8080",
            corelib::TcpState::Established,
            exe,
        )));
        assert!(!is_lan_connection_candidate(&tcp_conn(
            "10.72.70.57:18236",
            "203.0.113.9:443",
            corelib::TcpState::Established,
            exe,
        )));
        assert!(!is_lan_connection_candidate(&tcp_conn(
            "[fe80::1]:50000",
            "[fe80::2]:443",
            corelib::TcpState::Established,
            exe,
        )));
        assert!(!is_lan_connection_candidate(&tcp_conn(
            "10.72.70.57:18236",
            "10.72.70.102:33044",
            corelib::TcpState::Listen,
            exe,
        )));
        assert!(!is_lan_connection_candidate(&tcp_conn(
            "10.72.70.57:18236",
            "10.72.70.102:33044",
            corelib::TcpState::Established,
            "",
        )));
    }
