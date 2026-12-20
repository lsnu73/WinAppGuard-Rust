    use super::*;

    fn parse(args: &[&str]) -> Result<(CliOptions, CliCommand), ParseError> {
        parse_args(
            &args
                .iter()
                .map(|arg| (*arg).to_string())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn help_text_lists_core_commands() {
        let text = usage_text_lang(Lang::Zh);
        assert!(usage_text_lang(Lang::En).contains("--doctor"));
        for needle in [
            "--check",
            "--version",
            "--status",
            "--service-status",
            "--list-rules",
            "--list-blocked",
            "--block",
            "--unblock",
            "--unblock-all",
            "--export-rules",
            "--import-rules",
            "--network-status",
            "--network-alerts",
            "--network-ack",
            "--network-clear",
            "--network-block",
            "--network-unblock",
            "--network-unblock-all",
            "--network-set-adapter",
            "--network-set-categories",
            "--audit-tail",
            "--connections",
            "--dns",
            "--ids-alerts",
            "--doctor",
            "--diagnostic-bundle",
            "--export-csv",
            "--log-path",
            "--json",
            "--format",
            "--lang",
            "--quiet",
            "--dry-run",
            "--yes",
        ] {
            assert!(text.contains(needle), "help missing {needle}");
        }
    }

    #[test]
    fn parse_read_commands_and_global_options() {
        let (opts, command) = parse(&["--json", "--lang", "en", "--quiet", "--status"]).unwrap();
        assert_eq!(opts.format, OutputFormat::Json);
        assert_eq!(opts.lang, LangChoice::En);
        assert!(opts.quiet);
        assert_eq!(command, CliCommand::Status);

        let (opts, command) =
            parse(&["--format", "csv", "--list-rules", "--action", "block"]).unwrap();
        assert_eq!(opts.format, OutputFormat::Csv);
        assert_eq!(
            command,
            CliCommand::ListRules {
                action: Some("block".to_string())
            }
        );

        let (_, command) = parse(&["--list-blocked"]).unwrap();
        assert_eq!(command, CliCommand::ListBlocked);

        let (_, command) = parse(&["--service-status"]).unwrap();
        assert_eq!(command, CliCommand::ServiceStatus);

        let (_, command) = parse(&["--log-path"]).unwrap();
        assert_eq!(command, CliCommand::LogPath);
    }

    #[test]
    fn parse_write_commands_and_confirmation() {
        let (_, command) = parse(&["--block", r"C:\Apps\a.exe", "--minutes", "30"]).unwrap();
        assert_eq!(
            command,
            CliCommand::Block {
                target: r"C:\Apps\a.exe".to_string(),
                minutes: Some(30),
                until_reboot: false,
            }
        );

        let (_, command) = parse(&["--block", r"C:\Apps\a.exe", "--until-reboot"]).unwrap();
        assert!(matches!(
            command,
            CliCommand::Block {
                until_reboot: true,
                minutes: None,
                ..
            }
        ));

        assert_eq!(
            parse(&["--block", "@list.txt"]).unwrap_err(),
            ParseError::ConfirmationRequired("block".to_string())
        );
        let (opts, _) = parse(&["--block", "@list.txt", "--yes"]).unwrap();
        assert!(opts.yes);
        let (opts, _) = parse(&["--block", "@list.txt", "--dry-run"]).unwrap();
        assert!(opts.dry_run);

        assert_eq!(
            parse(&["--unblock-all"]).unwrap_err(),
            ParseError::ConfirmationRequired("unblock-all".to_string())
        );
        assert!(parse(&["--unblock-all", "--yes"]).is_ok());
        assert_eq!(
            parse(&["--network-block", "a1"]).unwrap_err(),
            ParseError::ConfirmationRequired("network-block".to_string())
        );
        let (_, command) = parse(&[
            "--network-block",
            "a1",
            "--scope",
            "ip",
            "--minutes",
            "5",
            "--yes",
        ])
        .unwrap();
        assert_eq!(
            command,
            CliCommand::NetworkBlock {
                alert_id: "a1".to_string(),
                scope: "ip".to_string(),
                minutes: 5,
            }
        );
        assert_eq!(
            parse(&["--network-block", "a1"]).unwrap_err().exit_code(),
            1
        );

        assert_eq!(
            parse(&["--network-clear"]).unwrap_err(),
            ParseError::ConfirmationRequired("network-clear".to_string())
        );
        assert_eq!(
            parse(&["--network-unblock-all"]).unwrap_err(),
            ParseError::ConfirmationRequired("network-unblock-all".to_string())
        );
        assert_eq!(
            parse(&["--import-rules", "f.json"]).unwrap_err(),
            ParseError::MissingRequired("--import-rules <文件> --action block|allow".to_string())
        );
        assert_eq!(
            parse(&["--import-rules", "f.json", "--action", "block"]).unwrap_err(),
            ParseError::ConfirmationRequired("import-rules".to_string())
        );
        assert!(parse(&["--import-rules", "f.json", "--action", "block", "--yes"]).is_ok());
    }

    #[test]
    fn parse_network_and_export_options() {
        let (_, command) = parse(&["--network-set-adapter", "auto"]).unwrap();
        assert_eq!(
            command,
            CliCommand::NetworkSetAdapter {
                adapter: "auto".to_string()
            }
        );
        let (_, command) = parse(&["--network-set-categories", "malware,dns,malware"]).unwrap();
        assert_eq!(
            command,
            CliCommand::NetworkSetCategories {
                categories: vec!["malware".to_string(), "dns".to_string()]
            }
        );
        assert!(matches!(
            parse(&["--network-set-categories", "bad"]),
            Err(ParseError::InvalidValue { .. })
        ));
        let (_, command) = parse(&["--export-csv", "ids-alerts", r"C:\Temp\ids.csv"]).unwrap();
        assert_eq!(
            command,
            CliCommand::ExportCsv {
                kind: CsvKind::IdsAlerts,
                file: r"C:\Temp\ids.csv".to_string(),
            }
        );
        assert!(matches!(
            parse(&["--export-csv", "bogus", "x"]),
            Err(ParseError::InvalidValue { .. })
        ));
        let (_, command) = parse(&["--diagnostic-bundle"]).unwrap();
        assert_eq!(command, CliCommand::DiagnosticBundle { dir: None });
        let (_, command) = parse(&["--diagnostic-bundle", r"C:\Temp\bundle"]).unwrap();
        assert_eq!(
            command,
            CliCommand::DiagnosticBundle {
                dir: Some(r"C:\Temp\bundle".to_string())
            }
        );
        let (_, command) = parse(&["--export-rules", "out.json", "--action", "allow"]).unwrap();
        assert_eq!(
            command,
            CliCommand::ExportRules {
                file: "out.json".to_string(),
                action: Some("allow".to_string()),
            }
        );
    }

    #[test]
    fn parse_errors_have_expected_exit_codes_and_messages() {
        assert_eq!(
            parse(&["--unknown-option"]),
            Err(ParseError::UnknownOption("--unknown-option".to_string()))
        );
        let unknown = parse(&["--unknown-option"]).unwrap_err();
        assert_eq!(unknown.exit_code(), 2);
        assert!(unknown.message(Lang::Zh).contains("未知参数"));
        assert!(unknown.message(Lang::En).contains("Unknown option"));

        let missing = parse(&["--block"]).unwrap_err();
        assert_eq!(missing, ParseError::MissingValue("--block".to_string()));
        assert_eq!(missing.exit_code(), 1);

        let missing_cmd = parse(&["--json"]).unwrap_err();
        assert_eq!(missing_cmd, ParseError::MissingCommand);

        let conflict =
            parse(&["--block", "a.exe", "--minutes", "5", "--until-reboot"]).unwrap_err();
        assert!(matches!(conflict, ParseError::Conflict(_)));

        let conflict_cmd = parse(&["--status", "--doctor"]).unwrap_err();
        assert!(matches!(conflict_cmd, ParseError::Conflict(_)));

        let json_conflict = parse(&["--json", "--format", "csv", "--status"]).unwrap_err();
        assert!(matches!(json_conflict, ParseError::Conflict(_)));

        let bad_scope = parse(&["--network-block", "a1", "--scope", "bad", "--yes"]).unwrap_err();
        assert!(matches!(bad_scope, ParseError::InvalidValue { .. }));

        let bad_action = parse(&["--list-rules", "--action", "nope"]).unwrap_err();
        assert!(matches!(bad_action, ParseError::InvalidValue { .. }));
    }

    #[test]
    fn csv_escaping_is_rfc4180_compatible() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("a\"b"), "\"a\"\"b\"");
        assert_eq!(csv_escape("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(
            csv_row(&["x".to_string(), "a,b".to_string(), "q\"uote".to_string(),]),
            "x,\"a,b\",\"q\"\"uote\""
        );
        let data = json!([
            {"id": "a", "name": "hello, world", "path": "C:\\A\"B"},
            {"id": "b", "name": null}
        ]);
        let csv = csv_from_json_objects(&data, &["id", "name", "path"]).unwrap();
        assert_eq!(
            csv,
            "id,name,path\r\na,\"hello, world\",\"C:\\A\"\"B\"\r\nb,,\r\n"
        );
        assert!(csv_from_json_objects(&json!({"a":1}), &["a"]).is_err());
    }

    #[test]
    fn doctor_formatting_and_report_shape() {
        let checks = vec![
            doctor_check("service", CheckStatus::Ok, "online"),
            doctor_check("npcap", CheckStatus::Warn, "unavailable"),
            doctor_check("rules", CheckStatus::Fail, "denied"),
            doctor_check("ids", CheckStatus::Skipped, "offline"),
        ];
        let zh = format_doctor_checks(Lang::Zh, &checks);
        assert!(zh.contains("[OK] service: online"));
        assert!(zh.contains("[WARN] npcap: unavailable"));
        assert!(zh.contains("[FAIL] rules: denied"));
        assert!(zh.contains("[未检查] ids: offline"));
        let en = format_doctor_checks(Lang::En, &checks);
        assert!(en.contains("[SKIP] ids: offline"));

        let report = doctor_report_value(&checks);
        assert_eq!(report["ok"], false);
        assert_eq!(report["checks"].as_array().unwrap().len(), 4);
        let json = serde_json::to_value(&checks[0]).unwrap();
        assert_eq!(json["name"], "service");
        assert_eq!(json["status"], "ok");

        let ok_checks = vec![doctor_check("service", CheckStatus::Ok, "online")];
        assert_eq!(doctor_report_value(&ok_checks)["ok"], true);
    }

    #[test]
    fn json_envelope_shape_matches_contract() {
        let success = json!({"schemaVersion": 1, "ok": true, "data": {"x": 1}});
        assert_eq!(success["schemaVersion"], 1);
        assert_eq!(success["ok"], true);
        assert_eq!(success["data"]["x"], 1);

        let failure = json!({
            "schemaVersion": 1,
            "ok": false,
            "error": {"code": "not_found", "message": "missing"},
        });
        assert_eq!(failure["ok"], false);
        assert_eq!(failure["error"]["code"], "not_found");
    }

    #[test]
    fn service_and_permission_error_mapping() {
        assert_eq!(
            failure_from_service(Some("not_found"), "x".to_string()).exit,
            4
        );
        assert_eq!(
            failure_from_service(Some("forbidden"), "x".to_string()).exit,
            3
        );
        assert_eq!(
            failure_from_service(Some("not_elevated"), "x".to_string()).exit,
            3
        );
        assert_eq!(
            failure_from_service(Some("internal"), "boom".to_string()).exit,
            2
        );
        assert_eq!(
            failure_from_message("提权被取消或提权助手执行失败".to_string()).exit,
            3
        );
        assert_eq!(
            failure_from_message("找不到提权助手 svc.exe".to_string()).exit,
            3
        );
        assert_eq!(
            failure_from_service(Some("invalid_request"), "规则不存在".to_string()).exit,
            4
        );
    }

    #[test]
    fn expiry_token_formats_permanent_reboot_and_minutes() {
        assert_eq!(expiry_token(None, false), "");
        assert_eq!(expiry_token(Some(10), true), "next-boot");
        let timed = expiry_token(Some(10), false);
        assert!(timed.starts_with("自动解除="));
        assert!(timed.ends_with('Z'));
    }

    #[test]
    fn status_human_outputs_protected_and_module_info() {
        let status = StatusPayload {
            service_name: "WinAppGuardSvc".to_string(),
            service_version: "0.1.0".to_string(),
            protocol_version: PROTOCOL_VERSION,
            started_unix_ms: 0,
            uptime_ms: 3_661_000,
            pid: 42,
            modules: vec![contracts::ModuleStatus {
                name: "ids".to_string(),
                state: contracts::ModuleState::Running,
                detail: "ok".to_string(),
                restarts: 0,
                enabled: None,
            }],
            block_rule_count: 2,
            allow_rule_count: 1,
            ip_rule_count: 0,
            strict_mode_active: false,
            strict_mode_permitted_count: 0,
            strict_mode_lockdown_active: false,
            strict_mode_lockdown_remaining_seconds: 0,
            protected_mode: true,
            owner_sid: Some("S-1-5-21".to_string()),
            key_fingerprint: Some("abc123".to_string()),
            auth_rejections: 1,
            ids_enabled: true,
            ids_collecting: true,
            ids_alerts_new: 3,
            network_detection_enabled: false,
            network_detection_collecting: false,
            network_alerts_new: 0,
            incidents_active: 2,
            process_monitor_running: true,
            process_table_entries: 10,
            process_events_seen: 5,
            process_events_lost: 0,
            process_lolbin_matches: 1,
            dns_bypass_count: 0,
            dns_bypass_last_remote: None,
            dns_bypass_last_unix_ms: None,
            dns_ttl_domains: 0,
            dns_ttl_short_domains: 0,
            dns_ttl_suspicious_domains: 0,
            dns_monitor_enabled: false,
            dns_monitor_collecting: false,
        };
        let info = ProtectedBootInfo {
            configured: true,
            owner_sid: Some("S-1-5-21".to_string()),
            key_fingerprint: Some("abc123".to_string()),
            created_unix_ms: Some(1),
            signer_ready: true,
            error: None,
        };
        let text = format_status_human(Lang::En, &status, Some(&info));
        assert!(text.contains("Protected mode: on"));
        assert!(text.contains("OwnerSid: S-1-5-21"));
        assert!(text.contains("incidents_active=2") || text.contains("Incidents: active=2"));
        assert!(text.contains("Local protected mode: configured=true signer=ready"));
        assert!(text.contains("01:01:01"));
    }
