use contracts::{AntiScanSettingsDto, IdsStatusDto, RuleDto};

#[cfg(test)]
fn collect_groups(rules: &[RuleDto]) -> Vec<String> {
    let mut groups: Vec<String> = rules
        .iter()
        .map(|r| r.group.trim().to_string())
        .filter(|g| !g.is_empty())
        .collect();
    groups.sort();
    groups.dedup();
    groups
}

#[cfg(test)]
fn group_matches(group: &str, filter: &str) -> bool {
    match filter {
        GROUP_ALL => true,
        GROUP_UNGROUPED => group.trim().is_empty(),
        other => group.eq_ignore_ascii_case(other),
    }
}

#[cfg(test)]
fn group_filter_label(filter: &str, lang: Lang) -> String {
    match filter {
        GROUP_ALL => lang.pick("全部分组", "All groups").to_string(),
        GROUP_UNGROUPED => lang.pick("未分组", "Ungrouped").to_string(),
        other => other.to_string(),
    }
}

    use super::*;
    use std::collections::HashSet;

    #[test]
    fn uptime_and_seconds_formatting() {
        assert_eq!(format_uptime(0), "00:00:00");
        assert_eq!(format_uptime(999), "00:00:00");
        assert_eq!(format_uptime(59_999), "00:00:59");
        assert_eq!(format_uptime(60_000), "00:01:00");
        assert_eq!(format_uptime(3_661_000), "01:01:01");
        assert_eq!(format_uptime(90_061_000), "25:01:01");
        assert_eq!(format_seconds(0), "00:00:00");
        assert_eq!(format_seconds(1800), "00:30:00");
        assert_eq!(format_seconds(7200), "02:00:00");
        assert_eq!(format_seconds(3661), "01:01:01");
    }

    #[test]
    fn legacy_csharp_ui_settings_with_bom_loads_without_corrupt_backup() {
        let dir = std::env::temp_dir().join(format!(
            "wag-ui-legacy-settings-{}-{}",
            std::process::id(),
            corelib::clock::compact_timestamp()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(
            br#"{"IpOwnershipEnabled":true,"DarkModeEnabled":false,"AuditRetentionDays":7}"#,
        );
        std::fs::write(&path, bytes).unwrap();
        let store = JsonStateFile::<UiSettings>::new(&path, SETTINGS_SCHEMA);
        let loaded = store.load().unwrap().expect("legacy settings load");
        assert_eq!(loaded.value.theme_mode, ThemeMode::Auto);
        assert_eq!(loaded.value.language, "zh");
        // 旧 C# 的 IpOwnershipEnabled 不应绕过 Rust 版默认关闭的隐私选择。
        assert!(!loaded.value.ip_ownership_enabled);
        let corrupts = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"))
            .count();
        assert_eq!(corrupts, 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn settings_default_and_serde_roundtrip() {
        let defaults: UiSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults.language, "zh");
        assert_eq!(defaults.theme_mode, ThemeMode::Auto);
        assert!(!defaults.new_program_mode_enabled);
        assert!(!defaults.new_program_auto_block);

        let legacy: UiSettings = serde_json::from_str(r#"{"language":"en","dark":false}"#).unwrap();
        assert_eq!(legacy.language, "en");
        assert_eq!(legacy.theme_mode, ThemeMode::Light);
        assert!(!legacy.new_program_mode_enabled);
        assert!(!legacy.new_program_auto_block);
        assert!(!legacy.ip_ownership_enabled);
        assert!(!legacy.ip_ownership_notice_shown);

        let legacy_dark: UiSettings = serde_json::from_str(r#"{"dark":true}"#).unwrap();
        assert_eq!(legacy_dark.theme_mode, ThemeMode::Dark);

        let explicit: UiSettings =
            serde_json::from_str(r#"{"themeMode":"dark","dark":false}"#).unwrap();
        assert_eq!(explicit.theme_mode, ThemeMode::Dark);

        let custom = UiSettings {
            language: "en".to_string(),
            theme_mode: ThemeMode::Dark,
            new_program_mode_enabled: true,
            new_program_auto_block: true,
            ip_ownership_enabled: false,
            ip_ownership_notice_shown: false,
            close_action: Some(CloseAction::MinimizeToTray),
            run_as_admin: true,
        };
        let json = serde_json::to_string(&custom).unwrap();
        assert!(json.contains("\"themeMode\":\"dark\""));
        assert!(!json.contains("\"dark\":"));
        let parsed: UiSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.language, "en");
        assert_eq!(parsed.theme_mode, ThemeMode::Dark);
        assert!(parsed.new_program_mode_enabled);
        assert!(parsed.new_program_auto_block);
        assert!(!parsed.ip_ownership_enabled);
        assert_eq!(parsed.close_action, Some(CloseAction::MinimizeToTray));
        assert!(parsed.run_as_admin);
    }

    #[test]
    fn ui_settings_ip_ownership_defaults_off_and_roundtrips() {
        let default = UiSettings::default();
        assert!(!default.ip_ownership_enabled);
        assert!(!default.ip_ownership_notice_shown);
        assert_eq!(default.close_action, None);
        assert!(!default.run_as_admin);
        let legacy: UiSettings =
            serde_json::from_str(r#"{"language":"zh","themeMode":"auto"}"#).unwrap();
        assert!(!legacy.ip_ownership_enabled);
        assert_eq!(legacy.close_action, None);
        let enabled: UiSettings = serde_json::from_str(
            r#"{"language":"zh","themeMode":"dark","ip_ownership_enabled":true,"ip_ownership_notice_shown":true,"close_action":"minimize_to_tray"}"#,
        )
        .unwrap();
        assert!(enabled.ip_ownership_enabled);
        assert!(enabled.ip_ownership_notice_shown);
        assert_eq!(enabled.close_action, Some(CloseAction::MinimizeToTray));
        let close_remembered: UiSettings =
            serde_json::from_str(r#"{"close_action":"close"}"#).unwrap();
        assert_eq!(close_remembered.close_action, Some(CloseAction::Close));
        let direct: UiSettings = serde_json::from_str(
            r#"{"close_action":"exit_directly","run_as_admin":true}"#,
        )
        .unwrap();
        assert_eq!(direct.close_action, Some(CloseAction::ExitDirectly));
        assert!(direct.run_as_admin);
    }

    #[test]
    fn settings_persist_via_state_file() {
        let dir = std::env::temp_dir().join(format!(
            "wag-ui-settings-{}-{}",
            std::process::id(),
            corelib::clock::compact_timestamp()
        ));
        let path = dir.join("settings.json");
        let store = JsonStateFile::<UiSettings>::new(&path, SETTINGS_SCHEMA);
        let value = UiSettings {
            language: "en".to_string(),
            theme_mode: ThemeMode::Light,
            new_program_mode_enabled: true,
            new_program_auto_block: true,
            ip_ownership_enabled: false,
            ip_ownership_notice_shown: false,
            close_action: Some(CloseAction::Close),
            run_as_admin: true,
        };
        store.save(&value).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("\"themeMode\": \"light\""));
        assert!(raw.contains("\"close_action\": \"close\""));
        assert!(!raw.contains("\"dark\":"));
        let loaded = store.load().unwrap().expect("settings file");
        assert_eq!(loaded.value.language, value.language);
        assert_eq!(loaded.value.theme_mode, value.theme_mode);
        assert_eq!(loaded.value.close_action, Some(CloseAction::Close));
        assert!(loaded.value.run_as_admin);
        assert_eq!(
            loaded.value.new_program_mode_enabled,
            value.new_program_mode_enabled
        );
        assert_eq!(
            loaded.value.new_program_auto_block,
            value.new_program_auto_block
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pages_have_unique_non_empty_titles_in_both_languages() {
        assert_eq!(UiPage::ALL.len(), 12);
        for lang in Lang::ALL {
            let titles: Vec<&str> = UiPage::ALL.iter().map(|p| p.title(lang)).collect();
            assert!(titles.iter().all(|t| !t.is_empty()));
            let unique: HashSet<&str> = titles.iter().copied().collect();
            assert_eq!(unique.len(), titles.len(), "{lang:?} 页签标题应唯一");
        }
        assert_eq!(UiPage::Profiles.title(Lang::Zh), "联网权限");
        assert_eq!(UiPage::Profiles.title(Lang::En), "Network Permissions");
        assert_eq!(UiPage::NetworkDetection.title(Lang::Zh), "网络检测");
        assert_eq!(
            UiPage::NetworkDetection.title(Lang::En),
            "Network Detection"
        );
        assert_eq!(UiPage::Incidents.title(Lang::Zh), "事件链");
        assert_eq!(UiPage::Incidents.title(Lang::En), "Incidents");
    }

    #[test]
    fn connection_helpers_map_states_companies_and_targets() {
        assert_eq!(tcp_state_label(TcpState::Established, Lang::Zh), "已建立");
        assert_eq!(tcp_state_label(TcpState::Listen, Lang::Zh), "监听");
        assert_eq!(tcp_state_label(TcpState::TimeWait, Lang::Zh), "时间等待");
        assert_eq!(tcp_state_label(TcpState::Unknown(99), Lang::Zh), "未知");
        assert_eq!(
            tcp_state_label(TcpState::Established, Lang::En),
            "Established"
        );

        let mut companies: HashMap<String, Option<String>> = HashMap::new();
        companies.insert(
            r"C:\Tools\App.exe".to_string(),
            Some(" Acme Corp ".to_string()),
        );
        companies.insert(r"C:\Tools\Empty.exe".to_string(), Some("   ".to_string()));
        companies.insert(r"C:\Tools\None.exe".to_string(), None);
        assert_eq!(
            company_tooltip(r"C:\Tools\App.exe", &companies),
            Some("Acme Corp")
        );
        assert_eq!(company_tooltip(r"C:\Tools\Empty.exe", &companies), None);
        assert_eq!(company_tooltip(r"C:\Tools\None.exe", &companies), None);
        assert_eq!(company_tooltip(r"C:\Missing.exe", &companies), None);

        assert_eq!(
            blockable_target_ip("203.0.113.9".parse().unwrap()).as_deref(),
            Some("203.0.113.9")
        );
        assert_eq!(blockable_target_ip("127.0.0.1".parse().unwrap()), None);
        assert_eq!(blockable_target_ip("::1".parse().unwrap()), None);
        assert_eq!(blockable_target_ip("224.0.0.1".parse().unwrap()), None);
        assert_eq!(blockable_target_ip("0.0.0.0".parse().unwrap()), None);

        let mut summary = crate::p1::ProgramSummary {
            key: "k".to_string(),
            process_name: "App.exe".to_string(),
            path: r"C:\Tools\App.exe".to_string(),
            pids: vec![1],
            connection_count: 1,
            remote_endpoints: vec!["203.0.113.5:443".to_string()],
            established_count: 1,
            listening_count: 0,
        };
        assert_eq!(
            summary_context_target_ip(&summary).as_deref(),
            Some("203.0.113.5")
        );
        summary.remote_endpoints =
            vec!["203.0.113.5:443".to_string(), "203.0.113.6:443".to_string()];
        assert_eq!(summary_context_target_ip(&summary), None);
        summary.remote_endpoints = vec!["127.0.0.1:80".to_string()];
        assert_eq!(summary_context_target_ip(&summary), None);

        let mut signatures = HashMap::new();
        signatures.insert(r"C:\Tools\App.exe".to_string(), SignatureStatus::Verified);
        assert_eq!(
            signature_cell_text(&signatures, r"C:\Tools\App.exe", Lang::Zh),
            "已签名"
        );
        assert_eq!(
            signature_cell_text(&signatures, r"C:\Tools\Other.exe", Lang::Zh),
            "检查中…"
        );
        assert_eq!(
            signature_cell_text(&signatures, r"C:\Tools\Other.exe", Lang::En),
            "Checking…"
        );
        assert_eq!(
            signature_cell_text(&signatures, "", Lang::Zh),
            "进程受保护，无法检查"
        );
        assert_eq!(
            signature_cell_text(&signatures, "   ", Lang::En),
            "Protected process; cannot verify"
        );
    }

    #[test]
    fn service_process_paths_fill_unknown_connections() {
        let addr: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let connection = |pid: u32| TcpConnection {
            ipv6: false,
            local: addr,
            remote: addr,
            state: TcpState::Established,
            pid,
            process: corelib::ProcessIdentity {
                pid,
                path: String::new(),
                process_name: String::new(),
            },
        };
        let mut connections = vec![connection(5408), connection(5332)];
        assert_eq!(missing_process_pids(&connections), vec![5408, 5332]);

        let payload = json!({
            "paths": {
                "5332": r"C:\Windows\System32\svchost.exe",
                "bad": r"C:\Bad.exe"
            }
        });
        let paths = parse_process_paths_payload(&payload);
        assert_eq!(
            paths.get(&5332).map(String::as_str),
            Some(r"C:\Windows\System32\svchost.exe")
        );
        assert_eq!(paths.len(), 1);
        assert_eq!(apply_unknown_process_paths(&mut connections, &paths), 1);
        assert!(connections[0].process.path.is_empty());
        assert_eq!(
            connections[1].process.path,
            r"C:\Windows\System32\svchost.exe"
        );
        assert_eq!(connections[1].process.process_name, "svchost.exe");
        assert!(missing_process_pids(&connections) == vec![5408]);
    }

    #[test]
    fn connection_column_visibility_and_widths_fill_viewport() {
        let all = ConnectionColumns::default();
        assert_eq!(active_connection_columns(false, all).len(), 7);
        assert_eq!(active_connection_columns(true, all).len(), 7);
        assert!(active_connection_columns(false, all).contains(&ConnectionColumn::Local));
        assert!(!active_connection_columns(true, all).contains(&ConnectionColumn::Local));
        assert!(active_connection_columns(true, all).contains(&ConnectionColumn::Connections));

        let mut hidden = all;
        hidden.local = false;
        hidden.sign = false;
        let raw = active_connection_columns(false, hidden);
        assert!(!raw.contains(&ConnectionColumn::Local));
        assert!(!raw.contains(&ConnectionColumn::Sign));

        let mut none = all;
        for column in ConnectionColumn::RAW {
            none.set(column, false);
        }
        assert_eq!(
            active_connection_columns(false, none),
            vec![ConnectionColumn::Path]
        );

        let widths = connection_column_widths(&ConnectionColumn::RAW, 1400.0, 8.0);
        let spacing = 8.0 * widths.len() as f32 + widths.len() as f32;
        let total: f32 = widths.iter().map(|(_, width)| *width).sum::<f32>() + spacing;
        assert!(total >= 1400.0, "表格总宽度不应小于窗口宽度: {total}");
        let narrow = connection_column_widths(&ConnectionColumn::RAW, 500.0, 8.0);
        let narrow_total: f32 = narrow.iter().map(|(_, width)| *width).sum::<f32>() + spacing;
        assert!(
            narrow_total > 500.0,
            "窄窗口允许超过窗口宽度: {narrow_total}"
        );
        assert_eq!(ConnectionColumn::State.default_width(), 90.0);
        assert!(ConnectionColumn::State.default_width() < 150.0);
    }

    #[test]
    fn fit_table_widths_expands_shrinks_and_respects_min() {
        assert!(fit_table_widths(&[], 10.0, 510.0).is_empty());
        assert_eq!(
            fit_table_widths(&[100.0, 200.0], 10.0, 510.0),
            vec![100.0, 400.0]
        );
        let fitted = fit_table_widths(&[400.0, 100.0], 20.0, 300.0);
        assert!((fitted.iter().sum::<f32>() - 280.0).abs() < 0.01);
        assert!(fitted[0] > fitted[1]);
        assert!(fitted.iter().all(|width| *width >= TABLE_MIN_COL_WIDTH));
        let clamped = fit_table_widths(&[10.0, 500.0], 10.0, 400.0);
        assert_eq!(clamped[0], TABLE_MIN_COL_WIDTH);
        assert!((clamped.iter().sum::<f32>() - 390.0).abs() < 0.01);
        assert_eq!(
            fit_table_widths(&[100.0, 100.0, 100.0], 10.0, 80.0),
            vec![TABLE_MIN_COL_WIDTH; 3]
        );
    }

    #[test]
    fn table_fit_width_reserves_scroll_bar_and_stays_positive() {
        assert!((table_fit_width(1000.0, 16.0) - 982.0).abs() < 0.01);
        assert!((table_fit_width(1000.0, 0.0) - 998.0).abs() < 0.01);
        assert_eq!(table_fit_width(10.0, 16.0), 0.0);
        // 列宽按扣掉滚动条后的宽度分配，总和不超过表格可用宽度，才不会挤出横向滚动条。
        let target = table_fit_width(600.0, 16.0);
        let widths = fit_table_widths(&[300.0, 300.0], 12.0, target);
        assert!(widths.iter().sum::<f32>() + 12.0 <= 600.0 - 16.0);
    }

    #[test]
    fn toast_expires_after_five_seconds() {
        assert_eq!(TOAST_DURATION_MS, 5_000);
        assert!(!toast_expired(1_000, 1_000));
        assert!(!toast_expired(1_000, 5_999));
        assert!(toast_expired(1_000, 6_000));
        assert!(toast_expired(1_000, 7_000));
        assert!(!toast_expired(5_000, 0));
    }

    #[test]
    fn local_cleanup_preserves_ui_settings_only() {
        assert!(should_preserve_local_data_file("settings.json"));
        assert!(should_preserve_local_data_file("SETTINGS.JSON"));
        assert!(!should_preserve_local_data_file("exports"));
        assert!(!should_preserve_local_data_file("ui-state.json"));
    }

    #[test]
    fn nav_menu_lists_all_pages_in_order() {
        let expected_zh = [
            "网络连接",
            "联网权限",
            "规则",
            "流量统计",
            "记录",
            "防护",
            "DNS",
            "IDS",
            "网络检测",
            "事件链",
            "健康度",
            "设置",
        ];
        let zh_items = nav_menu_items(Lang::Zh);
        let zh_titles: Vec<&str> = zh_items.iter().map(|(title, _)| *title).collect();
        assert_eq!(zh_titles, expected_zh);
        for lang in Lang::ALL {
            let items = nav_menu_items(lang);
            assert_eq!(items.len(), UiPage::ALL.len());
            for ((title, page), expected) in items.iter().zip(UiPage::ALL.iter()) {
                assert_eq!(page, expected);
                assert_eq!(*title, page.title(lang));
            }
        }
    }

    #[test]
    fn first_request_error_lines_and_window_size_handle_errors() {
        assert!(first_request_error_lines(None, None).is_empty());
        assert!(first_request_error_lines(Some("  "), Some("")).is_empty());
        let lines = first_request_error_lines(Some("查询失败"), Some("决策失败"));
        assert_eq!(lines, vec!["决策失败", "查询失败"]);

        let base = first_request_dialog_inner_size(false);
        let with_error = first_request_dialog_inner_size(true);
        assert_eq!(base, first_request_dialog_metrics().inner_size);
        assert_eq!(with_error[0], base[0]);
        assert!(with_error[1] > base[1]);
    }

    #[test]
    fn first_request_remote_clickable_only_for_public_enabled_ip() {
        assert!(first_request_remote_clickable(true, "8.8.8.8"));
        assert!(first_request_remote_clickable(true, "::ffff:8.8.8.8"));
        assert!(first_request_remote_clickable(true, "[2001:4860:4860::8888]"));
        assert!(!first_request_remote_clickable(true, "192.168.1.10"));
        assert!(!first_request_remote_clickable(true, "127.0.0.1"));
        assert!(!first_request_remote_clickable(true, "fe80::1"));
        assert!(!first_request_remote_clickable(false, "8.8.8.8"));
        assert!(!first_request_remote_clickable(true, "not-an-ip"));
        assert!(!first_request_remote_clickable(true, ""));
    }

    #[test]
    fn status_bar_texts_omit_app_title_and_format_values() {
        assert_eq!(status_uptime_text(3_661_000, Lang::Zh), "运行时间 01:01:01");
        assert_eq!(status_uptime_text(3_661_000, Lang::En), "Uptime 01:01:01");
        assert_eq!(status_rule_counts_text(5, Lang::Zh), "白名单 5");
        assert_eq!(status_rule_counts_text(5, Lang::En), "Whitelist 5");
        assert_eq!(status_modules_text(2, 3, 0, Lang::Zh), "模块 2/3");
        assert_eq!(
            status_modules_text(2, 3, 1, Lang::En),
            "Modules 2/3 (failed 1)"
        );
        for lang in Lang::ALL {
            for text in [
                lang.text(Text::StatusOnline),
                lang.text(Text::StatusOffline),
                lang.text(Text::StatusConnecting),
                status_uptime_text(0, lang).as_str(),
                status_rule_counts_text(0, lang).as_str(),
                status_modules_text(0, 0, 0, lang).as_str(),
            ] {
                assert!(!text.contains("WinAppGuard"), "状态栏文案不应包含标题");
            }
        }
    }

    #[test]
    fn group_filters_and_labels() {
        let rules = vec![RuleDto {
            name: "n".to_string(),
            kind: "program".to_string(),
            value: "v".to_string(),
            action: "block".to_string(),
            expiry: String::new(),
            scope: String::new(),
            group: "work".to_string(),
            enabled: true,
            remote_ip: None,
            ..Default::default()
        }];
        assert_eq!(collect_groups(&rules), vec!["work".to_string()]);
        assert!(group_matches("work", "work"));
        assert!(!group_matches("home", "work"));
        assert!(group_matches("", GROUP_UNGROUPED));
        assert!(!group_matches("work", GROUP_UNGROUPED));
        assert!(group_matches("anything", GROUP_ALL));
        assert_eq!(group_filter_label(GROUP_ALL, Lang::Zh), "全部分组");
        assert_eq!(group_filter_label(GROUP_UNGROUPED, Lang::En), "Ungrouped");
        assert_eq!(group_filter_label("work", Lang::En), "work");
        assert_eq!(EXPIRY_VALUES.len(), 4);
    }

    #[test]
    fn audit_and_dns_query_params_omit_empty_filters() {
        let params = audit_query_params("blocked", " chrome ", 2);
        assert_eq!(params["kind"], "blocked");
        assert_eq!(params["search"], "chrome");
        assert_eq!(params["page"], 2);
        assert_eq!(params["size"], 100);

        let params = audit_query_params("", "", 1);
        assert!(params.get("kind").is_none());
        assert!(params.get("search").is_none());
        assert_eq!(params["page"], 1);
        assert_eq!(params["size"], 100);

        let params = dns_query_params("", 500);
        assert!(params.get("search").is_none());
        assert_eq!(params["limit"], 500);
        assert_eq!(params["offset"], 500);

        let params = dns_query_params("example", 0);
        assert_eq!(params["search"], "example");
        assert_eq!(params["offset"], 0);
    }

    #[test]
    fn retention_choices_map_between_index_and_days() {
        assert_eq!(RETENTION_VALUES.len(), 5);
        for (index, days) in RETENTION_VALUES.iter().enumerate() {
            assert_eq!(retention_value(index), *days);
            assert_eq!(retention_index(*days), index);
        }
        assert_eq!(retention_index(999), 3);
        assert_eq!(retention_value(999), 7);
        assert!(retention_label(0, Lang::Zh).contains("5000"));
        assert!(retention_label(3, Lang::En).contains('7'));
        assert_eq!(retention_label(1, Lang::En), "1 day");
        assert_eq!(retention_label(2, Lang::En), "3 days");
    }

    #[test]
    fn local_time_and_audit_labels_format_safely() {
        assert!(!format_local_time(0).is_empty());
        assert!(!format_local_time(1_700_000_000_000).is_empty());
        assert_eq!(format_local_time(i64::MAX), "-");
        assert_eq!(audit_kind_label("connect", Lang::Zh), "连接");
        assert_eq!(audit_kind_label("blocked", Lang::En), "Blocked");
        assert_eq!(audit_kind_label("", Lang::En), "-");
        assert_eq!(audit_kind_label("weird", Lang::Zh), "其它");
        assert_eq!(
            audit_process_placeholder("blocked", Lang::Zh),
            Some("系统/内核流量")
        );
        assert_eq!(
            audit_process_placeholder("blocked", Lang::En),
            Some("System/kernel traffic")
        );
        assert_eq!(
            audit_process_placeholder("connect", Lang::Zh),
            Some("（系统/受保护进程）")
        );
        assert_eq!(audit_process_placeholder("weird", Lang::Zh), None);
        assert_eq!(audit_filter_label("", Lang::En), "All");
        assert_eq!(audit_filter_label("blocked", Lang::Zh), "拦截");
    }

    #[test]
    fn process_names_and_domain_labels() {
        assert_eq!(
            display_file_name(r"C:\Apps\Browser.exe"),
            Some("Browser.exe")
        );
        assert_eq!(
            display_file_name(r"\\?\C:\Apps\Browser.exe"),
            Some("Browser.exe")
        );
        assert_eq!(display_file_name(""), None);
        assert_eq!(display_file_name("   "), None);
        assert_eq!(
            audit_domain_label(Some("example.com"), true, Lang::Zh),
            "example.com (推测)"
        );
        assert_eq!(
            audit_domain_label(Some("example.com"), false, Lang::En),
            "example.com"
        );
        assert_eq!(audit_domain_label(None, false, Lang::En), "-");
        assert_eq!(audit_domain_label(Some("   "), true, Lang::En), "-");
    }

    #[test]
    fn config_scope_and_dns_status_are_human_readable() {
        assert_eq!(
            config_scope_display("hosts", "", Lang::Zh, None),
            "本机全局"
        );
        assert_eq!(
            config_scope_display("hosts", "  ", Lang::En, None),
            "Whole PC"
        );
        assert_eq!(
            config_scope_display("proxy", "S-1-5-21-100", Lang::Zh, Some("CORP\\alice")),
            "用户账户（CORP\\alice）"
        );
        assert_eq!(
            config_scope_display("proxy", "S-1-5-21-100", Lang::Zh, None),
            "用户账户"
        );
        assert_eq!(
            config_scope_display("pac", "S-1-5-21-100", Lang::En, Some("CORP\\alice")),
            "User account (CORP\\alice)"
        );
        assert_eq!(
            config_scope_display("dns", "{GUID-1}", Lang::Zh, Some("以太网")),
            "网络接口（以太网）"
        );
        assert_eq!(
            config_scope_display("dns", "{GUID-1}", Lang::Zh, None),
            "网络接口"
        );
        assert_eq!(
            config_scope_display("dns", "{GUID-1}", Lang::En, Some("Ethernet")),
            "Network adapter (Ethernet)"
        );
        assert_eq!(
            config_scope_display("dns", "{GUID-1}", Lang::En, None),
            "Network adapter"
        );
        let no_id = config_scope_display("dns", "{d6eb10aa-9422-482d-9ec1-fe2872f4ec90}", Lang::Zh, None);
        assert!(!no_id.contains("d6eb10aa"));
        assert_eq!(
            config_scope_display("custom", "raw-scope", Lang::Zh, None),
            "raw-scope"
        );
        assert_eq!(
            config_scope_display("custom", "", Lang::Zh, None),
            "本机全局"
        );

        assert_eq!(dns_status_label("OK", Lang::Zh), "成功");
        assert_eq!(dns_status_label("ok", Lang::En), "OK");
        assert_eq!(dns_status_label("NXDOMAIN", Lang::Zh), "域名不存在");
        assert_eq!(dns_status_label("nxdomain", Lang::En), "Domain not found");
        assert_eq!(dns_status_label("SERVFAIL", Lang::Zh), "服务器故障");
        assert_eq!(dns_status_label("NO_RECORDS", Lang::Zh), "无记录");
        assert_eq!(dns_status_label("TIMEOUT", Lang::Zh), "超时");
        assert_eq!(dns_status_label("REFUSED", Lang::En), "Refused");
        assert_eq!(dns_status_label("0x00000057", Lang::Zh), "参数错误");
        assert_eq!(dns_status_label("0x57", Lang::En), "Invalid parameter");
        assert_eq!(dns_status_label("0x000025E5", Lang::Zh), "记录不存在");
        assert_eq!(dns_status_label("9701", Lang::En), "Record does not exist");
        assert_eq!(dns_status_label("0x8007232B", Lang::Zh), "域名不存在");
        assert_eq!(dns_status_label("1460", Lang::Zh), "超时");
        assert_eq!(
            dns_status_label("0x00001234", Lang::Zh),
            "未知错误（0x1234）"
        );
        assert_eq!(
            dns_status_label("0x00001234", Lang::En),
            "Unknown error (0x1234)"
        );
        assert_eq!(dns_status_label("WEIRD", Lang::Zh), "未知状态（WEIRD）");
        assert_eq!(dns_status_label("", Lang::Zh), "-");
        assert_eq!(dns_status_label("  ", Lang::En), "-");
        assert_eq!(dns_status_tone("OK"), crate::design::Tone::Ok);
        assert_eq!(dns_status_tone("NXDOMAIN"), crate::design::Tone::Warn);
        assert_eq!(dns_status_tone("0x000025E5"), crate::design::Tone::Bad);
        assert_eq!(dns_status_tone("0x00000057"), crate::design::Tone::Bad);
        assert_eq!(dns_status_tone("0xDEAD"), crate::design::Tone::Mute);
    }

    #[test]
    fn network_capture_device_labels_are_user_friendly() {
        let devices = vec![
            NetworkCaptureDeviceDto {
                device: r"\Device\NPF_{AAA}".to_string(),
                name: "Intel Ethernet".to_string(),
                active: true,
            },
            NetworkCaptureDeviceDto {
                device: r"\Device\NPF_{BBB}".to_string(),
                name: String::new(),
                active: false,
            },
        ];
        assert_eq!(
            network_capture_selected_label("", &devices, Lang::Zh),
            "自动选择"
        );
        assert_eq!(
            network_capture_selected_label("", &devices, Lang::En),
            "Automatic"
        );
        assert_eq!(
            network_capture_selected_label(r"\Device\NPF_{AAA}", &devices, Lang::Zh),
            "Intel Ethernet"
        );
        assert_eq!(
            network_capture_device_label(&devices[0]),
            "Intel Ethernet"
        );
        assert_eq!(
            network_capture_device_label(&devices[1]),
            r"\Device\NPF_{BBB}"
        );
        assert_eq!(
            network_capture_selected_label("missing-id", &devices, Lang::Zh),
            "不可用设备（missing-id）"
        );
        assert_eq!(
            network_capture_selected_label("missing-id", &devices, Lang::En),
            "Unavailable device (missing-id)"
        );
    }

    #[test]
    fn p2_dtos_parse_from_json() {
        let audit: AuditQueryResult = serde_json::from_value(json!({
            "events": [{
                "timeUnixMs": 1_700_000_000_000i64,
                "kind": "connect",
                "processPath": r"C:\Apps\Browser.exe",
                "processId": 42,
                "remoteAddress": "93.184.216.34",
                "remotePort": 443,
                "domain": "example.com",
                "domainIsGuess": true
            }],
            "total": 1,
            "page": 1,
            "size": 100,
            "settings": {
                "enabled": true,
                "domainLookup": false,
                "retentionDays": 7,
                "dnsRetentionDays": 3
            },
            "collecting": true
        }))
        .unwrap();
        assert_eq!(audit.events.len(), 1);
        assert_eq!(audit.events[0].kind, "connect");
        assert_eq!(audit.events[0].remote_port, 443);
        assert_eq!(audit.events[0].domain.as_deref(), Some("example.com"));
        assert!(audit.events[0].domain_is_guess);
        assert_eq!(audit.settings.dns_retention_days, 3);
        assert!(audit.settings.dns_enabled);
        assert_eq!(audit.page, 1);
        assert!(audit.collecting);
        assert!(audit.last_error.is_none());

        let dns: DnsQueryResult = serde_json::from_value(json!({
            "records": [{
                "timeUnixMs": 1_700_000_000_000i64,
                "pid": 7,
                "processName": "svc.exe",
                "queryName": "example.com",
                "status": "ok"
            }],
            "total": 1,
            "collecting": false,
            "retentionDays": 7
        }))
        .unwrap();
        assert_eq!(dns.records.len(), 1);
        assert_eq!(dns.records[0].query_name, "example.com");
        assert_eq!(dns.records[0].pid, 7);
        assert_eq!(dns.retention_days, 7);
        assert!(!dns.collecting);
        assert!(dns.enabled);

        let config: ConfigIntegrityView = serde_json::from_value(json!({
            "status": {
                "baselineReady": true,
                "baselineUnixMs": 1_700_000_000_000i64,
                "itemCount": 2,
                "changedCount": 1,
                "eventCount": 1
            },
            "items": [{
                "kind": "dns",
                "scope": "system",
                "current": "1.1.1.1",
                "baseline": "8.8.8.8",
                "baselineExists": true,
                "changed": true,
                "severity": "high"
            }],
            "events": [{
                "timeUnixMs": 1_700_000_000_000i64,
                "kind": "dns",
                "scope": "system",
                "summary": "dns changed",
                "oldValue": "8.8.8.8",
                "newValue": "1.1.1.1"
            }]
        }))
        .unwrap();
        assert!(config.status.baseline_ready);
        assert_eq!(config.status.item_count, 2);
        assert_eq!(config.status.changed_count, 1);
        assert_eq!(config.items.len(), 1);
        assert_eq!(config.items[0].kind, "dns");
        assert!(config.items[0].changed);
        assert_eq!(config.events.len(), 1);
        assert_eq!(config.events[0].summary, "dns changed");
        assert_eq!(config.events[0].new_value, "1.1.1.1");
    }

    fn sample_program(name: &str, path: Option<&str>, pids: Vec<u32>) -> TrafficProgramDto {
        TrafficProgramDto {
            key: path
                .map(|value| value.to_ascii_lowercase())
                .unwrap_or_else(|| "unattributed".to_string()),
            path: path.map(str::to_string),
            name: name.to_string(),
            is_path_known: path.is_some(),
            pids,
            bytes_in: 0,
            bytes_out: 0,
            tcp_bytes_in: 0,
            tcp_bytes_out: 0,
            udp_bytes_in: 0,
            udp_bytes_out: 0,
            packets_in: 0,
            packets_out: 0,
            last_seen_unix_ms: 0,
        }
    }

    #[test]
    fn rules_download_button_label_shows_progress_and_install_stage() {
        assert_eq!(
            rules_download_button_label(Lang::Zh, None),
            "自动下载并安装 ET Open 规则"
        );
        assert_eq!(
            rules_download_button_label(Lang::En, None),
            "Download and install ET Open rules"
        );
        assert_eq!(download_percent(0, 0), None);
        assert_eq!(download_percent(0, 100), Some(0));
        assert_eq!(download_percent(50, 100), Some(50));
        assert_eq!(download_percent(1, 3), Some(33));
        assert_eq!(download_percent(150, 100), Some(100));

        let half = RulesDownloadSnapshot {
            received: 512 * 1024,
            total: Some(1024 * 1024),
            installing: false,
        };
        assert_eq!(
            rules_download_button_label(Lang::Zh, Some(half)),
            "正在下载 ET Open 规则… 50%（512.0 KB / 1.0 MB）"
        );
        assert_eq!(
            rules_download_button_label(Lang::En, Some(half)),
            "Downloading ET Open rules… 50% (512.0 KB / 1.0 MB)"
        );

        let unknown_total = RulesDownloadSnapshot {
            received: 1024,
            total: None,
            installing: false,
        };
        assert_eq!(
            rules_download_button_label(Lang::Zh, Some(unknown_total)),
            "正在下载 ET Open 规则… 1.0 KB"
        );
        let installing = RulesDownloadSnapshot {
            received: 1024,
            total: Some(1024),
            installing: true,
        };
        assert_eq!(
            rules_download_button_label(Lang::Zh, Some(installing)),
            "正在安装 ET Open 规则…"
        );
    }

    #[test]
    fn network_missing_rules_toast_and_error_classification() {
        let missing = vec!["all.rules".to_string()];
        assert_eq!(
            network_missing_rules_toast(Lang::Zh, false, r"C:\data\rules", &missing),
            r"缺少 Suricata 规则文件：C:\data\rules (all.rules)"
        );
        assert_eq!(
            network_missing_rules_toast(Lang::En, false, r"C:\data\rules", &missing),
            r"Suricata rule files missing: C:\data\rules (all.rules)"
        );
        let partial = vec!["dns.rules".to_string(), "other.rules".to_string()];
        assert_eq!(
            network_missing_rules_toast(Lang::Zh, true, r"C:\data\rules", &partial),
            r"部分 Suricata 规则分类缺失：C:\data\rules (dns.rules, other.rules)"
        );
        assert_eq!(
            network_missing_rules_toast(Lang::Zh, false, r"C:\data\rules", &[]),
            r"缺少 Suricata 规则文件：C:\data\rules"
        );
        assert!(is_missing_rules_error_message(
            r"准备 Suricata 规则失败: missing rules file: missing full rules file: C:\rules\all.rules"
        ));
        assert!(is_missing_rules_error_message(
            r"准备 Suricata 规则失败: no rule files: C:\rules"
        ));
        assert!(!is_missing_rules_error_message(
            "准备 Suricata 规则失败: I/O error: access denied"
        ));
        assert!(!is_missing_rules_error_message("写入生效规则失败: denied"));
    }

    #[test]
    fn traffic_byte_formatting() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1), "1 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(1_572_864), "1.5 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.0 GB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.0 GB");
    }

    #[test]
    fn traffic_filter_matches_name_path_and_pid_case_insensitively() {
        let programs = vec![
            sample_program("Browser.exe", Some(r"C:\Apps\Browser.exe"), vec![42]),
            sample_program("svc.exe", Some(r"C:\Windows\System32\svc.exe"), vec![7]),
            sample_program("unattributed", None, vec![]),
        ];
        assert_eq!(filtered_traffic_programs(&programs, "").len(), 3);
        assert_eq!(filtered_traffic_programs(&programs, "   ").len(), 3);
        assert_eq!(filtered_traffic_programs(&programs, "BROWSER").len(), 1);
        assert_eq!(filtered_traffic_programs(&programs, "system32").len(), 1);
        assert_eq!(filtered_traffic_programs(&programs, "42").len(), 1);
        assert_eq!(
            filtered_traffic_programs(&programs, "unattributed").len(),
            1
        );
        assert!(filtered_traffic_programs(&programs, "does-not-exist").is_empty());

        let names: Vec<&str> = filtered_traffic_programs(&programs, "exe")
            .iter()
            .map(|program| program.name.as_str())
            .collect();
        assert_eq!(names, vec!["Browser.exe", "svc.exe"]);
    }

    #[test]
    fn traffic_series_normalization_is_safe() {
        assert!(normalize_series(&[], 100).is_empty());
        assert!(normalize_series(&[0, 5], 0)
            .iter()
            .all(|value| value.abs() < 1e-6));

        let normalized = normalize_series(&[0, 50, 100], 100);
        assert_eq!(normalized.len(), 3);
        assert!((normalized[0] - 0.0).abs() < 1e-6);
        assert!((normalized[1] - 0.5).abs() < 1e-6);
        assert!((normalized[2] - 1.0).abs() < 1e-6);

        let clamped = normalize_series(&[200], 100);
        assert_eq!(clamped.len(), 1);
        assert!((clamped[0] - 1.0).abs() < 1e-6);
    }

    #[test]
    fn traffic_time_axis_ticks_are_per_minute() {
        let zh = traffic_time_axis_ticks(Lang::Zh, 600);
        assert_eq!(zh.len(), 11);
        assert_eq!(zh[0], (0.0, "-10m".to_string()));
        assert_eq!(zh[5], (0.5, "-5m".to_string()));
        assert_eq!(zh[10], (1.0, "现在".to_string()));
        for (index, (fraction, _)) in zh.iter().enumerate() {
            assert!((*fraction - index as f32 / 10.0).abs() < 1e-6);
        }
        let en = traffic_time_axis_ticks(Lang::En, 600);
        assert_eq!(en[10].1, "now");
        let short = traffic_time_axis_ticks(Lang::Zh, 0);
        assert_eq!(short.len(), 2);
        assert_eq!(short[0].1, "-1m");
        assert_eq!(short[1].1, "现在");
    }

    #[test]
    fn p3_traffic_view_parses_from_json() {
        let view: TrafficView = serde_json::from_value(json!({
            "programs": [{
                "key": r"c:\apps\browser.exe",
                "path": r"C:\Apps\Browser.exe",
                "name": "Browser.exe",
                "isPathKnown": true,
                "pids": [42, 43],
                "bytesIn": 2048,
                "bytesOut": 1024,
                "tcpBytesIn": 2048,
                "tcpBytesOut": 1024,
                "udpBytesIn": 0,
                "udpBytesOut": 0,
                "packetsIn": 10,
                "packetsOut": 8,
                "lastSeenUnixMs": 1_700_000_000_000i64
            }],
            "status": {
                "collecting": true,
                "paused": false,
                "npcapAvailable": true,
                "npcapVersion": "1.79",
                "wpcapPath": r"C:\Windows\System32\Npcap\wpcap.dll",
                "defaultRouteOnly": true,
                "startedUnixMs": 1_700_000_000_000i64,
                "adapterCount": 2,
                "failedAdapterCount": 1,
                "rateInBps": 4096,
                "rateOutBps": 1024,
                "pps": 30,
                "sampled": true,
                "dropped": 2
            },
            "series": {
                "startUnixMs": 1_700_000_000_000i64,
                "intervalMs": 1000,
                "bytesIn": [0, 100, 200],
                "bytesOut": [10, 20]
            },
            "adapters": [{
                "device": r"\Device\NPF_{1}",
                "name": "Ethernet",
                "state": "running",
                "bytesIn": 100,
                "bytesOut": 50,
                "tcpBytesIn": 100,
                "tcpBytesOut": 50,
                "udpBytesIn": 0,
                "udpBytesOut": 0,
                "tcpPackets": 3,
                "udpPackets": 0,
                "received": 5,
                "dropped": 1
            }]
        }))
        .unwrap();
        assert_eq!(view.programs.len(), 1);
        assert_eq!(view.programs[0].pids, vec![42, 43]);
        assert_eq!(view.programs[0].bytes_in, 2048);
        assert_eq!(view.programs[0].bytes_out, 1024);
        assert!(view.programs[0].is_path_known);
        assert_eq!(view.programs[0].last_seen_unix_ms, 1_700_000_000_000);
        assert!(view.status.collecting);
        assert!(!view.status.paused);
        assert!(view.status.npcap_available);
        assert_eq!(view.status.npcap_version.as_deref(), Some("1.79"));
        assert_eq!(view.status.adapter_count, 2);
        assert_eq!(view.status.failed_adapter_count, 1);
        assert_eq!(view.status.rate_in_bps, 4096);
        assert!(view.status.sampled);
        assert_eq!(view.series.interval_ms, 1000);
        assert_eq!(view.series.bytes_in, vec![0, 100, 200]);
        assert_eq!(view.series.bytes_out, vec![10, 20]);
        assert_eq!(view.adapters.len(), 1);
        assert_eq!(view.adapters[0].tcp_packets, 3);
        assert_eq!(view.adapters[0].received, 5);
        assert!(view.adapters[0].last_error.is_none());

        let minimal: TrafficView = serde_json::from_value(json!({
            "programs": [],
            "status": {
                "collecting": false,
                "paused": false,
                "npcapAvailable": false,
                "defaultRouteOnly": false,
                "startedUnixMs": 0,
                "adapterCount": 0,
                "failedAdapterCount": 0,
                "rateInBps": 0,
                "rateOutBps": 0,
                "pps": 0,
                "dropped": 0
            },
            "series": {
                "startUnixMs": 0,
                "intervalMs": 1000,
                "bytesIn": [],
                "bytesOut": []
            },
            "adapters": []
        }))
        .unwrap();
        assert!(minimal.programs.is_empty());
        assert!(!minimal.status.npcap_available);
        assert!(!minimal.status.sampled);
        assert!(normalize_series(&minimal.series.bytes_in, 0).is_empty());
    }

    #[test]
    fn allow_list_parsing_trims_dedups_and_splits_separators() {
        let parsed = parse_allow_list(" 1.1.1.1 , 2.2.2.2\n1.1.1.1;\n , 3.3.3.3 ");
        assert_eq!(parsed, vec!["1.1.1.1", "2.2.2.2", "3.3.3.3"]);
        assert!(parse_allow_list("  ,, ").is_empty());
        assert!(parse_allow_list("").is_empty());
    }

    #[test]
    fn allow_list_added_ignores_blank_and_duplicate_entries() {
        let entries = vec!["192.168.1.1".to_string(), "10.0.0.9".to_string()];
        assert_eq!(
            allow_list_added(&entries, " 10.0.0.9 , 172.16.0.1 "),
            Some(vec![
                "192.168.1.1".to_string(),
                "10.0.0.9".to_string(),
                "172.16.0.1".to_string()
            ])
        );
        assert_eq!(allow_list_added(&entries, "   "), None);
        assert_eq!(allow_list_added(&entries, "192.168.1.1"), None);
        assert_eq!(
            allow_list_added(&[], "10.0.0.9"),
            Some(vec!["10.0.0.9".to_string()])
        );
    }

    #[test]
    fn allow_list_removed_only_drops_existing_index() {
        let entries = vec!["a".to_string(), "b".to_string()];
        assert_eq!(allow_list_removed(&entries, 0), vec!["b".to_string()]);
        assert_eq!(allow_list_removed(&entries, 5).len(), 2);
        assert_eq!(allow_list_join(&entries), "a\nb");
        assert_eq!(allow_list_join(&[]), "");
        let restored = parse_allow_list(&allow_list_join(&entries));
        assert_eq!(restored, entries);
    }

    #[test]
    fn allow_list_summary_previews_entries_and_handles_empty() {
        assert_eq!(
            allow_list_summary(&[], Lang::Zh),
            "未设置，点击管理"
        );
        assert_eq!(allow_list_summary(&[], Lang::En), "None, click to manage");
        let entries = vec![
            "192.168.1.1".to_string(),
            "10.0.0.9".to_string(),
            "172.16.0.1".to_string(),
            "8.8.8.8".to_string(),
        ];
        assert_eq!(
            allow_list_summary(&entries, Lang::Zh),
            "4 项 · 192.168.1.1、10.0.0.9、172.16.0.1…"
        );
        assert_eq!(
            allow_list_summary(&entries[..2], Lang::En),
            "2 entries · 192.168.1.1, 10.0.0.9"
        );
    }

    #[test]
    fn antiscan_allow_params_append_source_and_keep_other_settings() {
        let settings = AntiScanSettingsDto {
            enabled: true,
            sensitivity: "conservative".to_string(),
            detect_udp: false,
            detect_icmp: true,
            auto_block: true,
            block_ttl_minutes: 30,
            allow_list: vec!["192.168.1.1".to_string()],
        };
        let params = antiscan_allow_list_params(&settings, " 10.0.0.9 ").expect("new source");
        assert_eq!(params["enabled"], json!(true));
        assert_eq!(params["sensitivity"], json!("conservative"));
        assert_eq!(params["detectUdp"], json!(false));
        assert_eq!(params["detectIcmp"], json!(true));
        assert_eq!(params["autoBlock"], json!(true));
        assert_eq!(params["blockTtlMinutes"], json!(30));
        assert_eq!(params["allowList"], json!(["192.168.1.1", "10.0.0.9"]));

        assert!(antiscan_allow_list_params(&settings, "192.168.1.1").is_none());
        assert!(antiscan_allow_list_params(&settings, "  ").is_none());
    }

    #[test]
    fn ids_rule_labels_are_chinese_and_keep_unknown_names() {
        assert_eq!(ids_rule_label("beaconing", "Beaconing", Lang::Zh), "周期性外联");
        assert_eq!(ids_rule_label("scan", "Port scan", Lang::Zh), "端口扫描");
        assert_eq!(ids_rule_label("lateral", "Lateral movement", Lang::Zh), "横向移动");
        assert_eq!(ids_rule_label("dns", "DNS anomaly", Lang::Zh), "DNS 异常");
        assert_eq!(
            ids_rule_label("ioc", "ThreatFox IOC (botnet_cc)", Lang::Zh),
            "威胁情报命中"
        );
        assert_eq!(ids_rule_label("beaconing", "Beaconing", Lang::En), "Periodic beaconing");
        assert_eq!(ids_rule_label("custom", "Custom rule", Lang::Zh), "Custom rule");
        assert_eq!(ids_rule_label("custom", "  ", Lang::Zh), "custom");
        for label in [
            ids_rule_label("beaconing", "", Lang::Zh),
            ids_rule_label("scan", "", Lang::Zh),
            ids_rule_label("lateral", "", Lang::Zh),
            ids_rule_label("dns", "", Lang::Zh),
            ids_rule_label("ioc", "", Lang::Zh),
        ] {
            assert!(!label.is_ascii());
        }
    }

    #[test]
    fn dns_monitor_detail_merges_metrics_into_module_detail() {
        let text = dns_monitor_detail_text(
            "npcap available（enabled=true）",
            true,
            true,
            3,
            12,
            2,
            1,
            Lang::Zh,
        );
        assert_eq!(text, "npcap available · 采集中 · 绕过 3 · TTL 域名 12 · 短/可疑 TTL 2/1");
        let disabled =
            dns_monitor_detail_text("", false, false, 0, 0, 0, 0, Lang::En);
        assert_eq!(
            disabled,
            "Disabled · Bypass 0 · TTL domains 0 · Short/suspicious TTL 0/0"
        );
        let enabled_idle = dns_monitor_detail_text("", true, false, 0, 0, 0, 0, Lang::Zh);
        assert!(enabled_idle.starts_with("已启用 · 绕过 0"));
        assert!(enabled_idle.contains(" · 绕过 0 · "));
    }

    #[test]
    fn protection_tabs_and_lan_subtabs_have_unique_labels() {
        assert_eq!(ProtectionTab::default(), ProtectionTab::ConfigIntegrity);
        assert_eq!(LanSubTab::default(), LanSubTab::Devices);
        for lang in Lang::ALL {
            let labels: HashSet<&str> = ProtectionTab::ALL.iter().map(|t| t.label(lang)).collect();
            assert_eq!(labels.len(), ProtectionTab::ALL.len());
            let sub_labels: HashSet<&str> = LanSubTab::ALL.iter().map(|t| t.label(lang)).collect();
            assert_eq!(sub_labels.len(), LanSubTab::ALL.len());
        }
    }

    #[test]
    fn p5_p6_dtos_parse_from_json() {
        let anti: AntiScanView = serde_json::from_value(json!({
            "status": {
                "enabled": true,
                "collecting": true,
                "npcapAvailable": true,
                "blockedCount": 1,
                "eventCount": 2,
                "lastError": "boom"
            },
            "settings": {
                "enabled": true,
                "sensitivity": "conservative",
                "autoBlock": true,
                "blockTtlMinutes": 30,
                "allowList": ["10.0.0.1"]
            },
            "events": [{
                "id": "e1",
                "timeUnixMs": 1_700_000_000_000i64,
                "sourceIp": "10.0.0.9",
                "severity": "high",
                "uniquePorts": 12,
                "uniqueLocalIps": 2,
                "summary": "port scan"
            }],
            "blocks": [{
                "sourceIp": "10.0.0.9",
                "createdUnixMs": 1_700_000_000_000i64,
                "expiresUnixMs": 1_700_000_600_000i64,
                "summary": "auto block"
            }]
        }))
        .unwrap();
        assert!(anti.status.enabled);
        assert_eq!(anti.status.blocked_count, 1);
        assert_eq!(anti.settings.allow_list, vec!["10.0.0.1"]);
        assert_eq!(anti.events[0].unique_ports, 12);
        assert_eq!(anti.blocks[0].source_ip, "10.0.0.9");
        assert_eq!(anti.status.last_error.as_deref(), Some("boom"));

        let lan: LanView = serde_json::from_value(json!({
            "status": {
                "enabled": true,
                "collecting": true,
                "npcapAvailable": false,
                "deviceCount": 1,
                "eventCount": 1,
                "trustedCount": 1,
                "blockedCount": 0
            },
            "settings": {
                "enabled": true,
                "autoBlockDhcp": false,
                "retentionDays": 7
            },
            "devices": [{
                "mac": "AA:BB:CC:DD:EE:FF",
                "ip": "192.168.1.20",
                "hostname": "host",
                "vendor": "Acme",
                "firstSeenUnixMs": 1,
                "lastSeenUnixMs": 2
            }],
            "events": [{
                "id": "l1",
                "timeUnixMs": 3,
                "category": "dhcp",
                "severity": "medium",
                "sourceIp": "192.168.1.99",
                "sourceMac": "00:11:22:33:44:55",
                "summary": "rogue dhcp"
            }],
            "trusted": ["AA:BB:CC:DD:EE:FF"],
            "scanning": true
        }))
        .unwrap();
        assert_eq!(lan.devices.len(), 1);
        assert_eq!(lan.events[0].category, "dhcp");
        assert_eq!(lan.trusted, vec!["AA:BB:CC:DD:EE:FF"]);
        assert!(lan.scanning);
        assert_eq!(lan.settings.retention_days, 7);

        let security: SecurityView = serde_json::from_value(json!({
            "status": {
                "enabled": true,
                "collecting": false,
                "npcapAvailable": true,
                "deviceCount": 0,
                "eventCount": 1,
                "trustedCount": 1,
                "blockedCount": 1
            },
            "events": [{
                "id": "s1",
                "timeUnixMs": 4,
                "category": "ipv6",
                "severity": "info",
                "summary": "ra"
            }],
            "trusted": ["fe80::1"],
            "blocks": [{
                "sourceIp": "fe80::2",
                "category": "ipv6",
                "createdUnixMs": 5,
                "expiresUnixMs": 6,
                "summary": "block"
            }]
        }))
        .unwrap();
        assert_eq!(security.events[0].category, "ipv6");
        assert_eq!(security.trusted, vec!["fe80::1"]);
        assert_eq!(security.blocks[0].category, "ipv6");
    }

    fn sample_ids_alert(id: &str, status: &str) -> IdsAlertDto {
        IdsAlertDto {
            id: id.to_string(),
            time_unix_ms: 1_700_000_000_000,
            severity: "high".to_string(),
            rule_id: "ids.beaconing".to_string(),
            rule_name: "Beaconing".to_string(),
            pid: 42,
            process_name: "evil.exe".to_string(),
            process_path: Some(r"C:\Temp\evil.exe".to_string()),
            target: "api.example.com".to_string(),
            evidence: "periodic".to_string(),
            status: status.to_string(),
            remote_address: Some("203.0.113.5".to_string()),
            remote_port: 443,
            ..Default::default()
        }
    }

    #[test]
    fn ids_alert_filters_search_unread_and_params() {
        let alerts = vec![
            sample_ids_alert("a1", "new"),
            sample_ids_alert("a2", "acked"),
        ];
        assert_eq!(filtered_ids_alerts(&alerts, "", false).len(), 2);
        assert_eq!(filtered_ids_alerts(&alerts, "", true).len(), 1);
        assert_eq!(filtered_ids_alerts(&alerts, "", true)[0].id, "a1");
        assert_eq!(filtered_ids_alerts(&alerts, "EVIL", false).len(), 2);
        assert_eq!(filtered_ids_alerts(&alerts, "beaconing", false).len(), 2);
        assert!(filtered_ids_alerts(&alerts, "nomatch", false).is_empty());
        assert!(ids_alert_unread("new"));
        assert!(ids_alert_unread(""));
        assert!(!ids_alert_unread("acked"));
        assert_eq!(ids_alert_status_label("new", Lang::Zh), "未读");
        assert_eq!(ids_alert_status_label("acked", Lang::En), "Acked");
        assert_eq!(ids_sensitivity_label("conservative", Lang::Zh), "保守");
        assert_eq!(ids_suppress_duration_label(2, Lang::En), "Permanent");
    }

    #[test]
    fn ioc_panel_state_does_not_report_parse_failure_when_ids_disabled() {
        let mut status = IdsStatusDto {
            enabled: true,
            ioc_enabled: true,
            ioc_loaded: false,
            ioc_file_exists: true,
            ..Default::default()
        };
        assert_eq!(ioc_panel_state(&status), IocPanelState::NoEntries);
        status.ioc_file_exists = false;
        assert_eq!(ioc_panel_state(&status), IocPanelState::MissingFile);
        status.ioc_loaded = true;
        assert_eq!(ioc_panel_state(&status), IocPanelState::Hidden);

        let disabled = IdsStatusDto {
            enabled: false,
            ioc_enabled: true,
            ioc_loaded: false,
            ioc_file_exists: true,
            ..Default::default()
        };
        assert_eq!(ioc_panel_state(&disabled), IocPanelState::IdsDisabled);

        let rule_off = IdsStatusDto {
            enabled: true,
            ioc_enabled: false,
            ioc_loaded: false,
            ioc_file_exists: true,
            ..Default::default()
        };
        assert_eq!(ioc_panel_state(&rule_off), IocPanelState::RuleDisabled);
    }

    #[test]
    fn close_action_choices_have_labels_for_every_saved_state() {
        assert_eq!(CLOSE_ACTION_CHOICES.len(), 4);
        for lang in Lang::ALL {
            for choice in CLOSE_ACTION_CHOICES {
                assert!(!close_action_choice_label(choice, lang).is_empty());
            }
        }
        assert_eq!(
            close_action_choice_label(Some(CloseAction::MinimizeToTray), Lang::Zh),
            "最小化到托盘"
        );
        assert_eq!(
            close_action_choice_label(Some(CloseAction::ExitDirectly), Lang::En),
            "Exit directly"
        );
        assert_eq!(close_action_choice_label(None, Lang::Zh), "每次询问");
    }

    #[test]
    fn antiscan_labels_are_chinese_meaningful_and_status_is_single_item() {
        assert_eq!(
            antiscan_sensitivity_label("standard", Lang::Zh),
            "标准（较灵敏，默认）"
        );
        assert_eq!(
            antiscan_sensitivity_label("conservative", Lang::Zh),
            "保守（阈值更严，误报少）"
        );
        assert_eq!(
            antiscan_sensitivity_label("conservative", Lang::En),
            "Conservative (stricter, fewer false positives)"
        );
        assert_eq!(
            antiscan_sensitivity_label("unknown", Lang::Zh),
            "标准（较灵敏，默认）"
        );

        assert_eq!(antiscan_status_text(false, false, Lang::Zh), "未启用");
        assert_eq!(antiscan_status_text(true, false, Lang::Zh), "已启用");
        assert_eq!(antiscan_status_text(true, true, Lang::Zh), "采集中");
        assert_eq!(antiscan_status_text(false, true, Lang::En), "Collecting");
    }

    #[test]
    fn tooltips_have_text_in_both_languages() {
        for lang in Lang::ALL {
            for tip in ALL_TIPS {
                let text = tip_text(*tip, lang);
                assert!(!text.trim().is_empty(), "{tip:?} {lang:?} 提示为空");
            }
        }
        assert!(tip_text(Tip::Npcap, Lang::Zh).contains("Npcap"));
        assert!(tip_text(Tip::IdsCollecting, Lang::En).contains("IDS"));
        assert!(tip_text(Tip::IncidentStory, Lang::Zh).contains("Story"));
        assert!(tip_text(Tip::IdsIocMinConfidence, Lang::Zh).contains("置信度"));
    }

    #[test]
    fn incident_running_and_module_display_labels_are_localized() {
        assert_eq!(incident_running_text(false, true, Lang::Zh), "未启用");
        assert_eq!(incident_running_text(true, true, Lang::Zh), "已启用");
        assert_eq!(incident_running_text(true, false, Lang::Zh), "未启动");
        assert_eq!(incident_running_text(false, false, Lang::En), "Disabled");
        assert_eq!(incident_running_text(true, true, Lang::En), "Enabled");
        assert_eq!(incident_running_text(true, false, Lang::En), "Not started");

        assert_eq!(module_display_name("storage", Lang::Zh), "存储与数据目录");
        assert_eq!(module_display_name("storage", Lang::En), "storage");
        assert_eq!(module_display_name("unknown-module", Lang::Zh), "未知模块");
        assert_eq!(module_display_name("unknown-module", Lang::En), "unknown-module");
    }

    #[test]
    fn feature_toggle_labels_are_localized() {
        assert_eq!(feature_toggle_button_label(true, Lang::Zh), "关闭");
        assert_eq!(feature_toggle_button_label(false, Lang::Zh), "启用");
        assert_eq!(feature_toggle_button_label(true, Lang::En), "Disable");
        assert_eq!(feature_toggle_button_label(false, Lang::En), "Enable");
        assert_eq!(
            feature_switch_action_label("antiscan", true, Lang::Zh),
            "开启反扫描"
        );
        assert_eq!(
            feature_switch_action_label("ids", false, Lang::Zh),
            "关闭IDS 入侵检测"
        );
        assert_eq!(
            feature_switch_action_label("ids", true, Lang::En),
            "Enable ids"
        );
    }

    #[test]
    fn rule_editor_parsers_and_labels_cover_policy_fields() {
        let rows = vec![
            RulePortRow {
                protocol: "tcp".to_string(),
                from: "443".to_string(),
                to: String::new(),
            },
            RulePortRow {
                protocol: "tcp".to_string(),
                from: "8000".to_string(),
                to: "8100".to_string(),
            },
            RulePortRow {
                protocol: "udp".to_string(),
                from: "53".to_string(),
                to: String::new(),
            },
        ];
        assert_eq!(
            collect_rule_scopes(&rows).unwrap(),
            vec![
                "tcp-443-443".to_string(),
                "tcp-8000-8100".to_string(),
                "udp-53-53".to_string()
            ]
        );
        assert!(!rule_port_row_valid(&RulePortRow {
            protocol: "tcp".to_string(),
            from: "9000".to_string(),
            to: "8000".to_string(),
        }));
        assert!(!rule_port_row_valid(&RulePortRow {
            protocol: "tcp".to_string(),
            from: "0".to_string(),
            to: String::new(),
        }));
        assert!(!rule_port_row_valid(&RulePortRow {
            protocol: "tcp".to_string(),
            from: String::new(),
            to: "443".to_string(),
        }));
        assert_eq!(
            collect_rule_ips_named(
                &[
                    "203.0.113.9".to_string(),
                    "2001:db8::1".to_string(),
                    "192.168.1.1/24".to_string(),
                    "203.0.113.9".to_string(),
                    String::new(),
                ],
                "目标 IP",
            )
            .unwrap(),
            vec![
                "203.0.113.9".to_string(),
                "2001:db8::1".to_string(),
                "192.168.1.0/24".to_string()
            ]
        );
        assert!(collect_rule_ips_named(&["not-an-ip".to_string()], "目标 IP").is_err());
        assert!(collect_rule_ips_named(&["127.0.0.1".to_string()], "目标 IP").is_err());
        assert!(collect_rule_ips_named(&["192.168.1.0/33".to_string()], "目标 IP").is_err());
        assert!(rule_ip_row_valid("203.0.113.9"));
        assert!(rule_ip_row_valid("192.168.1.1/24"));
        assert!(rule_ip_row_valid("192.168.1.10-192.168.1.20"));
        assert!(!rule_ip_row_valid("203.0.113.999"));
        assert!(!rule_ip_row_valid("127.0.0.1/24"));
        assert_eq!(
            port_rows_from_scopes(&["tcp-443-443".to_string(), "udp-53-54".to_string()]),
            vec![
                RulePortRow {
                    protocol: "tcp".to_string(),
                    from: "443".to_string(),
                    to: String::new(),
                },
                RulePortRow {
                    protocol: "udp".to_string(),
                    from: "53".to_string(),
                    to: "54".to_string(),
                }
            ]
        );
        assert_eq!(rule_direction_label("inbound", Lang::Zh), "仅入站");
        assert_eq!(rule_direction_label("both", Lang::En), "Both");
        let rule = RuleDto {
            name: "p".to_string(),
            kind: "policy".to_string(),
            action: "allow".to_string(),
            programs: vec![r"C:\Apps\Browser.exe".to_string()],
            remote_ips: vec!["203.0.113.9".to_string()],
            scopes: vec!["tcp-443-443".to_string()],
            direction: "outbound".to_string(),
            enabled: true,
            ..Default::default()
        };
        assert_eq!(rule_programs_display(&rule, Lang::Zh), "Browser.exe");
        assert_eq!(rule_ips_display(&rule, Lang::Zh), "203.0.113.9");
        assert_eq!(rule_ports_display(&rule, Lang::Zh), "TCP 443");
        assert!(rule_matches_search(&rule, "browser"));
        assert!(rule_matches_search(&rule, "tcp-443"));
        assert!(!rule_matches_search(&rule, "nomatch"));
        let mut editor = RuleEditorState::default();
        load_rule_editor(&mut editor, &rule);
        assert_eq!(editor.replace_name.as_deref(), Some("p"));
        assert_eq!(editor.programs, rule.programs);
        assert_eq!(editor.remote_ips, rule.remote_ips);
        assert_eq!(
            editor.port_rows,
            vec![RulePortRow {
                protocol: "tcp".to_string(),
                from: "443".to_string(),
                to: String::new(),
            }]
        );
    }

    #[test]
    fn auto_groups_are_derived_from_program_names_and_collected() {
        assert_eq!(auto_rule_group(r"C:\Apps\Demo.exe"), "Demo.exe");
        assert_eq!(auto_rule_group(r"C:\Apps\Demo.exe"), "Demo.exe");
        assert_eq!(auto_rule_group("  "), "");
        let long = format!(r"C:\Apps\{}.exe", "a".repeat(60));
        assert_eq!(auto_rule_group(&long).chars().count(), 40);

        let rules = vec![
            RuleDto {
                group: "Web".to_string(),
                ..Default::default()
            },
            RuleDto {
                group: String::new(),
                ..Default::default()
            },
            RuleDto {
                group: "web".to_string(),
                ..Default::default()
            },
            RuleDto {
                group: "Apps".to_string(),
                ..Default::default()
            },
        ];
        assert_eq!(collect_rule_groups(&rules), vec!["Apps", "Web"]);
    }

    #[test]
    fn rule_filters_cover_action_direction_group_status_and_search() {
        let policy = RuleDto {
            name: "browser-https".to_string(),
            kind: "policy".to_string(),
            action: "allow".to_string(),
            direction: "outbound".to_string(),
            group: "Web".to_string(),
            enabled: true,
            programs: vec![r"C:\Apps\Browser.exe".to_string()],
            ..Default::default()
        };
        let disabled_block = RuleDto {
            name: "old-block".to_string(),
            kind: "program".to_string(),
            action: "block".to_string(),
            group: String::new(),
            enabled: false,
            value: r"C:\Apps\Old.exe".to_string(),
            ..Default::default()
        };

        assert!(rule_matches_filters(&policy, "", "", "", "", ""));
        assert!(rule_matches_filters(&policy, "browser", "allow", "outbound", "web", "enabled"));
        assert!(!rule_matches_filters(&policy, "browser", "block", "", "", ""));
        assert!(!rule_matches_filters(&policy, "", "", "inbound", "", ""));
        assert!(!rule_matches_filters(&policy, "", "", "", RULE_GROUP_UNGROUPED, ""));
        assert!(!rule_matches_filters(&policy, "", "", "", "", "disabled"));
        assert!(rule_matches_filters(&disabled_block, "old", "block", "outbound", RULE_GROUP_UNGROUPED, "disabled"));
        assert!(!rule_matches_filters(&disabled_block, "", "block", "inbound", "", ""));
    }

    #[test]
    fn rule_editor_prefill_and_exclude_ips_are_collected() {
        let editor = rule_editor_prefill(
            Some(r"C:\Apps\Demo.exe"),
            Some("203.0.113.9"),
            Some(443),
        );
        assert_eq!(editor.programs, vec![r"C:\Apps\Demo.exe".to_string()]);
        assert_eq!(editor.remote_ips, vec!["203.0.113.9".to_string()]);
        assert_eq!(
            editor.port_rows,
            vec![RulePortRow {
                protocol: "tcp".to_string(),
                from: "443".to_string(),
                to: String::new(),
            }]
        );
        let skipped = rule_editor_prefill(None, Some("127.0.0.1"), Some(80));
        assert!(skipped.remote_ips.is_empty());
        assert!(skipped.port_rows.is_empty());

        let mut editor = RuleEditorState::default();
        editor.programs = vec![r"C:\Apps\Demo.exe".to_string()];
        editor.remote_ips = vec!["203.0.113.0/24".to_string()];
        editor.exclude_ips = vec!["203.0.113.9".to_string(), "203.0.113.9".to_string()];
        let request = rule_policy_request_from_editor(&editor).unwrap();
        assert_eq!(request.exclude_ips, vec!["203.0.113.9".to_string()]);
        assert_eq!(request.remote_ips, vec!["203.0.113.0/24".to_string()]);

        editor.exclude_ips = vec!["127.0.0.1".to_string()];
        assert!(rule_policy_request_from_editor(&editor).is_err());

        let mut rule = RuleDto {
            kind: "policy".to_string(),
            remote_ips: vec!["203.0.113.0/24".to_string()],
            exclude_ips: vec!["203.0.113.9".to_string()],
            ..Default::default()
        };
        assert_eq!(
            rule_ips_display(&rule, Lang::Zh),
            "203.0.113.0/24；排除：203.0.113.9"
        );
        rule.remote_ips.clear();
        assert_eq!(rule_ips_display(&rule, Lang::En), "Any IP; excluding: 203.0.113.9");
    }

    #[test]
    fn conflict_helpers_find_related_rules_and_detail_rows() {
        let conflicts = vec![
            RuleConflictDto {
                allow_rule: "allow-1".to_string(),
                block_rule: "block-1".to_string(),
                direction: "outbound".to_string(),
            },
            RuleConflictDto {
                allow_rule: "allow-2".to_string(),
                block_rule: "block-2".to_string(),
                direction: "inbound".to_string(),
            },
        ];
        assert_eq!(conflicts_for_rule("allow-1", &conflicts).len(), 1);
        assert_eq!(conflicts_for_rule("block-2", &conflicts).len(), 1);
        assert!(conflicts_for_rule("other", &conflicts).is_empty());

        let rule = RuleDto {
            name: "allow-1".to_string(),
            kind: "policy".to_string(),
            action: "allow".to_string(),
            direction: "outbound".to_string(),
            group: "Web".to_string(),
            enabled: true,
            programs: vec![r"C:\Apps\Browser.exe".to_string()],
            remote_ips: vec!["203.0.113.0/24".to_string()],
            exclude_ips: vec!["203.0.113.9".to_string()],
            scopes: vec!["tcp-443-443".to_string()],
            ..Default::default()
        };
        let rows = conflict_rule_detail_rows(&rule, Lang::Zh);
        let find = |label: &str| rows.iter().find(|(key, _)| *key == label).unwrap().1.clone();
        assert_eq!(find("规则名称"), "allow-1");
        assert_eq!(find("动作"), "允许");
        assert_eq!(find("方向"), "仅出站");
        assert_eq!(find("生效软件"), "Browser.exe");
        assert_eq!(find("目标 IP"), "203.0.113.0/24；排除：203.0.113.9");
        assert_eq!(find("协议 / 端口"), "TCP 443");
        assert_eq!(find("分组"), "Web");
        assert_eq!(find("状态"), "启用");

        let policy = RuleDto {
            kind: "policy".to_string(),
            programs: vec![
                r"C:\Apps\Browser.exe".to_string(),
                r"C:\Program Files\Mail\mail.exe".to_string(),
            ],
            ..Default::default()
        };
        assert_eq!(
            rule_programs_display(&policy, Lang::Zh),
            "Browser.exe, mail.exe"
        );
        assert_eq!(
            rule_programs_tooltip(&policy, Lang::Zh),
            "C:\\Apps\\Browser.exe\nC:\\Program Files\\Mail\\mail.exe"
        );
        let program = RuleDto {
            kind: "program".to_string(),
            value: r"C:\Program Files\Demo\demo.exe".to_string(),
            ..Default::default()
        };
        assert_eq!(rule_programs_display(&program, Lang::Zh), "demo.exe");
        assert_eq!(
            rule_programs_tooltip(&program, Lang::Zh),
            r"C:\Program Files\Demo\demo.exe"
        );
        let all = RuleDto {
            kind: "policy".to_string(),
            all_programs: true,
            programs: vec![r"C:\Ignored.exe".to_string()],
            ..Default::default()
        };
        assert_eq!(rule_programs_tooltip(&all, Lang::Zh), "所有软件");
        assert_eq!(rule_programs_tooltip(&all, Lang::En), "All programs");
        let empty_policy = RuleDto {
            kind: "policy".to_string(),
            ..Default::default()
        };
        assert_eq!(rule_programs_tooltip(&empty_policy, Lang::Zh), "—");
        let ip_rule = RuleDto {
            kind: "ip".to_string(),
            value: "203.0.113.9".to_string(),
            ..Default::default()
        };
        assert_eq!(rule_programs_tooltip(&ip_rule, Lang::En), "All programs");
    }

    fn sample_network_alert(id: &str, confidence: i32, category: &str) -> NetworkAlertDto {
        NetworkAlertDto {
            id: id.to_string(),
            time_unix_ms: 1_700_000_000_000,
            severity: "high".to_string(),
            category: String::new(),
            rule_category: category.to_string(),
            confidence,
            protocol: "tcp".to_string(),
            local_address: "192.168.1.2".to_string(),
            local_port: 50000,
            remote_address: "203.0.113.9".to_string(),
            remote_port: 443,
            process_name: "browser.exe".to_string(),
            evidence: "et notice".to_string(),
            status: "new".to_string(),
            block_state: "none".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn network_alert_filters_and_block_targets() {
        let alerts = vec![
            sample_network_alert("n1", 85, "malware"),
            sample_network_alert("n2", 60, ""),
            sample_network_alert("n3", 40, "dns"),
        ];
        assert_eq!(filtered_network_alerts(&alerts, "", 0, "").len(), 3);
        assert_eq!(filtered_network_alerts(&alerts, "", 60, "").len(), 2);
        assert_eq!(filtered_network_alerts(&alerts, "", 80, "").len(), 1);
        assert_eq!(
            filtered_network_alerts(&alerts, "", 0, NETWORK_UNCATEGORIZED).len(),
            1
        );
        assert_eq!(filtered_network_alerts(&alerts, "", 0, "malware").len(), 1);
        assert_eq!(filtered_network_alerts(&alerts, "browser", 0, "").len(), 3);
        assert_eq!(filtered_network_alerts(&alerts, "n3", 0, "").len(), 1);

        let alert = &alerts[0];
        assert_eq!(
            network_block_target_for(alert, "ip-port").as_deref(),
            Some("203.0.113.9:443")
        );
        assert_eq!(
            network_block_target_for(alert, "ip").as_deref(),
            Some("203.0.113.9")
        );
        assert_eq!(
            network_block_target_for(alert, "connection").as_deref(),
            Some("192.168.1.2:50000 -> 203.0.113.9:443")
        );
        assert_eq!(network_profile_label("full", Lang::Zh), "全量");
        assert_eq!(network_block_kind_label("ip-port", Lang::En), "IP:port");
        assert_eq!(network_category_label("coinminer", Lang::Zh), "挖矿");
    }

    fn sample_incident(id: i64, status: &str, confidence: i32) -> IncidentDto {
        IncidentDto {
            id,
            story: "script_delivery".to_string(),
            title: format!("incident {id}"),
            status: status.to_string(),
            confidence,
            ..Default::default()
        }
    }

    #[test]
    fn incident_query_params_and_filters() {
        assert!(incidents_query_params("all", "all", 0).is_null());
        let params = incidents_query_params("active", "lolbin_c2", 80);
        assert_eq!(params["status"], "active");
        assert_eq!(params["story"], "lolbin_c2");
        assert_eq!(params["minConfidence"], 80);

        let incidents = vec![
            sample_incident(1, "active", 90),
            sample_incident(2, "resolved", 70),
            sample_incident(3, "dismissed", 85),
        ];
        assert_eq!(filtered_incidents(&incidents, "", "all", "all", 0).len(), 3);
        assert_eq!(
            filtered_incidents(&incidents, "", "active", "all", 0).len(),
            1
        );
        assert_eq!(
            filtered_incidents(&incidents, "", "all", "script_delivery", 80).len(),
            2
        );
        assert_eq!(
            filtered_incidents(&incidents, "incident 2", "all", "all", 0).len(),
            1
        );
        assert!(filtered_incidents(&incidents, "missing", "all", "all", 0).is_empty());

        let mut seen = HashSet::new();
        let first = detect_new_active_incidents(&incidents, &mut seen);
        assert_eq!(first.map(|incident| incident.id), Some(1));
        assert!(detect_new_active_incidents(&incidents, &mut seen).is_none());
        let more = vec![
            sample_incident(1, "active", 90),
            sample_incident(4, "active", 79),
            sample_incident(5, "active", 80),
        ];
        assert_eq!(
            detect_new_active_incidents(&more, &mut seen).map(|incident| incident.id),
            Some(5)
        );
    }

    #[test]
    fn incident_timeline_and_tree_text_render_nodes() {
        let incident = IncidentDto {
            id: 9,
            story: "script_delivery".to_string(),
            title: "chain".to_string(),
            status: "active".to_string(),
            confidence: 85,
            root_pid: 100,
            nodes: vec![
                contracts::IncidentNodeDto {
                    id: 1,
                    kind: "process".to_string(),
                    observed_unix_ms: 1000,
                    source: "process".to_string(),
                    exe_path: Some(r"C:\Windows\System32\cmd.exe".to_string()),
                    pid: 100,
                    confidence: 80,
                    verdict: "none".to_string(),
                    ..Default::default()
                },
                contracts::IncidentNodeDto {
                    id: 2,
                    kind: "network".to_string(),
                    observed_unix_ms: 2000,
                    source: "net".to_string(),
                    remote: Some("203.0.113.1".to_string()),
                    remote_port: 443,
                    domain: Some("example.com".to_string()),
                    confidence: 90,
                    uncertain: true,
                    verdict: "none".to_string(),
                    ..Default::default()
                },
            ],
            edges: vec![contracts::IncidentEdgeDto {
                from_node_id: 1,
                to_node_id: 2,
                relation: "spawned".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let timeline = incident_timeline_text(&incident, Lang::En);
        let lines: Vec<&str> = timeline.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("cmd.exe"));
        assert!(lines[1].contains("203.0.113.1:443"));
        assert!(lines[1].contains("example.com"));
        assert!(lines[1].contains("uncertain"));

        let tree = incident_tree_text(&incident, Lang::Zh);
        let lines: Vec<&str> = tree.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("#1"));
        assert!(lines[1].starts_with("  #2"));
        assert!(incident_timeline_text(&IncidentDto::default(), Lang::Zh).contains("暂无"));
    }

    #[test]
    fn first_request_decision_params_include_target_ip() {
        let prompt = FirstRequestPromptDto {
            id: "p1".to_string(),
            pid: 7,
            process_name: "app.exe".to_string(),
            process_path: r"C:\Apps\app.exe".to_string(),
            remote_address: "203.0.113.4".to_string(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            time_unix_ms: 1,
            ..Default::default()
        };
        let params = first_request_decision_params(&prompt, "allow_target");
        assert_eq!(params["promptId"], "p1");
        assert_eq!(params["action"], "allow_target");
        assert_eq!(params["targetIp"], "203.0.113.4");
        assert_eq!(prompt_display_name(&prompt), "app.exe");
        assert_eq!(first_request_action_label("allow_target").1, "allow_target");
        assert_eq!(first_request_action_label("unknown").1, "decide");
        assert!(first_request_prompt_matches(&prompt, ""));
        assert!(first_request_prompt_matches(&prompt, "APP.EXE"));
        assert!(first_request_prompt_matches(&prompt, "203.0.113.4"));
        assert!(first_request_prompt_matches(&prompt, "7"));
        assert!(!first_request_prompt_matches(&prompt, "missing"));
    }

    #[test]
    fn first_request_detail_rows_keep_order_and_labels() {
        let prompt = FirstRequestPromptDto {
            id: "p2".to_string(),
            pid: 4242,
            process_name: "qoder cn.exe".to_string(),
            process_path: r"C:\Program Files\Qoder\qoder cn.exe".to_string(),
            remote_address: "188.142.116.47".to_string(),
            remote_port: 47873,
            protocol: " TCP ".to_string(),
            time_unix_ms: 1,
            ..Default::default()
        };

        let zh = first_request_detail_rows(&prompt, Lang::Zh);
        let zh_labels: Vec<&str> = zh.iter().map(|row| row.label).collect();
        assert_eq!(
            zh_labels,
            vec!["程序", "完整路径", "进程 PID", "远端地址", "协议", "时间"]
        );
        assert_eq!(zh[0].value, "qoder cn.exe");
        assert!(zh[0].strong);
        assert_eq!(zh[1].value, r"C:\Program Files\Qoder\qoder cn.exe");
        assert_eq!(zh[2].value, "4242");
        assert_eq!(zh[3].value, "188.142.116.47:47873");
        assert_eq!(zh[4].value, "TCP");
        assert_eq!(zh[5].value, format_local_time(1));
        let zh_monospace: Vec<bool> = zh.iter().map(|row| row.monospace).collect();
        assert_eq!(
            zh_monospace,
            vec![false, true, false, true, false, true]
        );

        let en = first_request_detail_rows(&prompt, Lang::En);
        let en_labels: Vec<&str> = en.iter().map(|row| row.label).collect();
        assert_eq!(
            en_labels,
            vec![
                "Program",
                "Full path",
                "Process PID",
                "Remote address",
                "Protocol",
                "Time"
            ]
        );
    }

    #[test]
    fn first_request_detail_rows_fall_back_for_missing_values() {
        let empty = FirstRequestPromptDto::default();
        let rows = first_request_detail_rows(&empty, Lang::Zh);
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[0].value, "(unknown)");
        assert_eq!(rows[1].value, "-");
        assert_eq!(rows[2].value, "0");
        assert_eq!(rows[3].value, "-");
        assert_eq!(rows[4].value, "-");

        let ipv6 = FirstRequestPromptDto {
            remote_address: "2001:db8::1".to_string(),
            remote_port: 8443,
            protocol: "  ".to_string(),
            ..Default::default()
        };
        let rows = first_request_detail_rows(&ipv6, Lang::En);
        assert_eq!(rows[3].value, "[2001:db8::1]:8443");
        assert_eq!(rows[4].value, "-");
    }

    #[test]
    fn first_request_action_specs_cover_decisions_in_order() {
        let zh = first_request_action_specs(Lang::Zh);
        let actions: Vec<&str> = zh.iter().map(|spec| spec.action).collect();
        assert_eq!(actions, vec!["allow", "block", "allow_target"]);
        let labels: Vec<&str> = zh.iter().map(|spec| spec.label).collect();
        assert_eq!(labels, vec!["允许联网", "禁止联网", "仅允许该目标 IP"]);
        assert!(zh.iter().all(|spec| !spec.hint.trim().is_empty()));
        assert_eq!(first_request_dismiss_label(Lang::Zh), "稍后处理");
        assert!(first_request_dialog_hint(Lang::Zh).contains("目标 IP"));

        let en = first_request_action_specs(Lang::En);
        let labels: Vec<&str> = en.iter().map(|spec| spec.label).collect();
        assert_eq!(labels, vec!["Allow", "Block", "Allow target IP only"]);
        let actions: Vec<&str> = en.iter().map(|spec| spec.action).collect();
        assert_eq!(actions, vec!["allow", "block", "allow_target"]);
        assert_eq!(first_request_dismiss_label(Lang::En), "Decide later");
        assert!(!first_request_dialog_hint(Lang::En).trim().is_empty());
    }

    #[test]
    fn first_request_dialog_metrics_keep_sections_separated() {
        let metrics = first_request_dialog_metrics();
        assert!(metrics.card_margin > 0.0);
        assert!(metrics.item_gap > 0.0);
        assert!(metrics.section_gap > metrics.item_gap);
        assert!(metrics.button_gap > 0.0);
        assert!(metrics.label_width > 0.0);
        assert!(metrics.inner_size[0] >= 480.0 && metrics.inner_size[1] >= 380.0);
        assert!(metrics.label_width < metrics.inner_size[0] / 3.0);
    }

    #[test]
    fn incident_export_writes_json_and_markdown_under_exports() {
        let dir = std::env::temp_dir().join(format!(
            "wag-ui-export-{}-{}",
            std::process::id(),
            corelib::clock::compact_timestamp()
        ));
        let incident = sample_incident(77, "active", 90);
        let json_path = export_incident_file(&incident, &dir, IncidentExportFormat::Json).unwrap();
        let md_path =
            export_incident_file(&incident, &dir, IncidentExportFormat::Markdown).unwrap();
        assert_eq!(json_path.file_name().unwrap(), "incident-77.json");
        assert_eq!(md_path.file_name().unwrap(), "incident-77.md");
        assert!(json_path.starts_with(dir.join("exports")));
        let raw = std::fs::read_to_string(&json_path).unwrap();
        assert!(raw.contains("\"id\": 77"));
        let md = std::fs::read_to_string(&md_path).unwrap();
        assert!(md.contains("incident 77"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tray_tooltip_reflects_alert_sources() {
        assert_eq!(lang_tray_tooltip(Lang::En, false, false), "WinAppGuard");
        assert!(lang_tray_tooltip(Lang::En, true, false).contains("New program"));
        assert!(lang_tray_tooltip(Lang::En, false, true).contains("incident"));
        assert!(lang_tray_tooltip(Lang::Zh, true, true).contains("事件链"));
    }


#[test]
fn config_export_bundle_contains_rules_and_ui_config() {
    let allow_rules = r#"{"Format":"WinAppGuard.Rules","Version":1,"Scope":"allow","Rules":[]}"#;
    let block_rules = r#"{"Format":"WinAppGuard.Rules","Version":1,"Scope":"block","Rules":[]}"#;
    let snapshot = ConfigExportSnapshot {
        language: "zh",
        theme_mode: "dark",
        ip_geolocation_enabled: true,
        close_action: Some("minimize_to_tray"),
        autostart_enabled: true,
        run_as_admin_enabled: true,
        firewall_enabled: false,
        firewall_allow_lan: true,
        rules_allow_json: Some(allow_rules),
        rules_block_json: Some(block_rules),
        exported_utc: "2026-12-27T00:00:00Z",
        app_version: "1.0.2",
        warnings: vec!["demo warning".to_string()],
    };
    let json = build_config_export_json(&snapshot).unwrap();
    let value: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["format"], "WinAppGuard.Export");
    assert_eq!(value["version"], 1);
    assert_eq!(value["appVersion"], "1.0.2");
    assert_eq!(value["rules"]["allow"]["Format"], "WinAppGuard.Rules");
    assert_eq!(value["rules"]["allow"]["Scope"], "allow");
    assert_eq!(value["rules"]["block"]["Scope"], "block");
    assert_eq!(value["config"]["language"], "zh");
    assert_eq!(value["config"]["themeMode"], "dark");
    assert_eq!(value["config"]["ipGeolocationEnabled"], true);
    assert_eq!(value["config"]["closeAction"], "minimize_to_tray");
    assert_eq!(value["config"]["autostartEnabled"], true);
    assert_eq!(value["config"]["runAsAdmin"], true);
    assert_eq!(value["config"]["firewall"]["enabled"], false);
    assert_eq!(value["config"]["firewall"]["allowLan"], true);
    assert_eq!(value["warnings"][0], "demo warning");

    let offline = ConfigExportSnapshot {
        rules_allow_json: None,
        rules_block_json: None,
        close_action: None,
        warnings: Vec::new(),
        ..snapshot
    };
    let offline_json = build_config_export_json(&offline).unwrap();
    let offline_value: Value = serde_json::from_str(&offline_json).unwrap();
    assert!(offline_value["rules"]["allow"].is_null());
    assert!(offline_value["rules"]["block"].is_null());
    assert!(offline_value["config"]["closeAction"].is_null());
}

#[test]
fn config_export_file_name_and_extension_are_sanitized() {
    assert_eq!(
        config_export_file_name("20261227-123456"),
        "winappguard-export-20261227-123456.json"
    );
    assert_eq!(
        config_export_file_name("2026/12/27 12:34"),
        "winappguard-export-2026-12-27-12-34.json"
    );
    assert_eq!(
        ensure_json_extension(Path::new(r"C:\Exports\rules")),
        Path::new(r"C:\Exports\rules.json")
    );
    assert_eq!(
        ensure_json_extension(Path::new(r"C:\Exports\rules.JSON")),
        Path::new(r"C:\Exports\rules.JSON")
    );
}

#[test]
fn config_import_parses_export_and_rejects_invalid_documents() {
    let allow_rules = r#"{"Format":"WinAppGuard.Rules","Version":1,"Scope":"allow","Rules":[]}"#;
    let block_rules = r#"{"Format":"WinAppGuard.Rules","Version":1,"Scope":"block","Rules":[]}"#;
    let snapshot = ConfigExportSnapshot {
        language: "en",
        theme_mode: "light",
        ip_geolocation_enabled: true,
        close_action: Some("close"),
        autostart_enabled: true,
        run_as_admin_enabled: true,
        firewall_enabled: false,
        firewall_allow_lan: true,
        rules_allow_json: Some(allow_rules),
        rules_block_json: Some(block_rules),
        exported_utc: "2026-12-27T00:00:00Z",
        app_version: "1.0.2",
        warnings: Vec::new(),
    };
    let json = build_config_export_json(&snapshot).unwrap();
    let imported = parse_config_export(&json).unwrap();
    assert_eq!(imported.language, "en");
    assert_eq!(imported.theme_mode, ThemeMode::Light);
    assert!(imported.ip_geolocation_enabled);
    assert_eq!(imported.close_action, Some(CloseAction::Close));
    assert!(imported.autostart_enabled);
    assert!(imported.run_as_admin);
    assert!(!imported.firewall_enabled);
    assert!(imported.firewall_allow_lan);
    let allow_json = imported.rules_allow_json.unwrap();
    assert!(allow_json.contains("WinAppGuard.Rules"));
    assert!(allow_json.contains("\"Scope\":\"allow\""));
    let block_json = imported.rules_block_json.unwrap();
    assert!(block_json.contains("\"Scope\":\"block\""));

    assert!(parse_config_export("not json").is_err());
    assert!(parse_config_export(r#"{"format":"Other","version":1,"config":{}}"#).is_err());
    assert!(parse_config_export(r#"{"format":"WinAppGuard.Export","version":2,"config":{}}"#).is_err());
    assert!(parse_config_export(r#"{"format":"WinAppGuard.Export","version":1}"#).is_err());
    let bad_rules = r#"{"format":"WinAppGuard.Export","version":1,"config":{},"rules":{"allow":{"Format":"Bad"}}}"#;
    assert!(parse_config_export(bad_rules).is_err());
}

#[test]
fn settings_helpers_keep_privacy_and_recovery_guidance() {
    let zh = ip_privacy_notice(Lang::Zh);
    assert!(zh.contains("ipwho.is:443"));
    assert!(zh.contains("whois.cymru.com:43"));
    assert!(zh.contains("默认关闭"));
    let en = ip_privacy_notice(Lang::En);
    assert!(en.contains("ipwho.is:443"));
    assert!(en.contains("Off by default"));
    let help_zh = service_offline_help(Lang::Zh);
    assert!(help_zh.contains("WinAppGuardSvc"));
    assert!(help_zh.contains("启动服务"));
    let help_en = service_offline_help(Lang::En);
    assert!(help_en.contains("Start service"));
    assert!(help_en.contains("WinAppGuardSvc"));
}

#[test]
fn load_rule_editor_maps_program_and_ip_rules_into_policy_fields() {
    let program = RuleDto {
        name: "AppGuard_Block_Demo".to_string(),
        kind: "program".to_string(),
        value: r"C:\Apps\Demo.exe".to_string(),
        action: "block".to_string(),
        scope: String::new(),
        group: "G".to_string(),
        enabled: true,
        remote_ip: Some("203.0.113.9".to_string()),
        comment: "备注".to_string(),
        ..Default::default()
    };
    let mut editor = RuleEditorState::default();
    load_rule_editor(&mut editor, &program);
    assert_eq!(editor.replace_name.as_deref(), Some("AppGuard_Block_Demo"));
    assert_eq!(editor.action, "block");
    assert_eq!(editor.direction, "outbound");
    assert!(!editor.all_programs);
    assert_eq!(editor.programs, vec![r"C:\Apps\Demo.exe".to_string()]);
    assert_eq!(editor.remote_ips, vec!["203.0.113.9".to_string()]);
    assert_eq!(editor.group, "G");
    assert_eq!(editor.comment, "备注");

    let scoped = RuleDto {
        kind: "program".to_string(),
        value: r"C:\Apps\Scoped.exe".to_string(),
        action: "allow".to_string(),
        scope: "tcp-443-443".to_string(),
        enabled: true,
        ..Default::default()
    };
    load_rule_editor(&mut editor, &scoped);
    assert_eq!(editor.action, "allow");
    assert_eq!(
        editor.port_rows,
        vec![RulePortRow {
            protocol: "tcp".to_string(),
            from: "443".to_string(),
            to: String::new(),
        }]
    );

    let ip = RuleDto {
        name: "AppGuard_BlockIp_1".to_string(),
        kind: "ip".to_string(),
        value: "198.51.100.7".to_string(),
        action: "block".to_string(),
        enabled: true,
        ..Default::default()
    };
    load_rule_editor(&mut editor, &ip);
    assert!(editor.all_programs);
    assert!(editor.programs.is_empty());
    assert_eq!(editor.remote_ips, vec!["198.51.100.7".to_string()]);
    assert_eq!(editor.action, "block");
}

#[test]
fn rule_event_names_list_specific_events_in_both_languages() {
    assert_eq!(
        rule_event_names(true, false, Lang::Zh),
        vec!["规则冲突"]
    );
    assert_eq!(
        rule_event_names(false, true, Lang::En),
        vec!["Invalid process"]
    );
    assert_eq!(
        rule_event_names(true, true, Lang::Zh),
        vec!["规则冲突", "无效进程"]
    );
    assert!(rule_event_names(false, false, Lang::Zh).is_empty());
}
