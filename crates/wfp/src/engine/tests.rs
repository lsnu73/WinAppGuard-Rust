    use super::*;
    use crate::guid::WEIGHT_ALLOW;

    #[test]
    fn filter_spec_builder_sets_fields() {
        let key = build_filter_key("spec");
        let spec = FilterSpec::new(
            key,
            "AppGuard_Test",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_description("AppGuard|1|Test|x")
        .with_app_path(r"C:\Tools\a.exe")
        .with_persistent(true);
        assert_eq!(spec.name, "AppGuard_Test");
        assert_eq!(spec.action.to_wfp_type(), FWP_ACTION_BLOCK);
        assert_eq!(spec.action.token(), "Block");
        assert_eq!(FilterAction::Permit.token(), "Allow");
        assert_eq!(FilterAction::Permit.to_wfp_type(), FWP_ACTION_PERMIT);
        assert!(spec.persistent);
        assert_eq!(spec.description.as_deref(), Some("AppGuard|1|Test|x"));
        assert_eq!(spec.app_path.as_deref(), Some(r"C:\Tools\a.exe"));
    }

    #[test]
    fn open_and_sublayer_fail_cleanly_without_admin() {
        // 非管理员环境下：打开引擎可能成功，但写入/枚举操作应返回 AccessDenied 而不是 panic。
        match WfpEngine::open(false) {
            Err(err) => {
                assert!(err.is_access_denied(), "unexpected error: {err}");
            }
            Ok(engine) => match engine.ensure_sublayer(false) {
                Ok(info) => {
                    assert!(guid_eq(&info.key, &SUBLAYER_KEY));
                    assert_eq!(info.weight, SUBLAYER_WEIGHT);
                    match engine.list_our_filters() {
                        Ok(_) => {}
                        Err(err) => assert!(
                            err.is_access_denied(),
                            "unexpected list filters error: {err}"
                        ),
                    }
                }
                Err(err) => {
                    assert!(
                        err.is_access_denied(),
                        "unexpected ensure sublayer error: {err}"
                    );
                }
            },
        }
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wag-wfp-spec-{tag}-{}-{}",
            std::process::id(),
            crate::guid::format_guid(&build_filter_key(tag))
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn program_filter_specs_pair_v4_v6_and_encode_description() {
        let dir = temp_dir("pair");
        let exe = dir.join("Tool.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let raw = exe.to_str().unwrap().to_string();
        let full_path = validate_program_path(&raw, true).unwrap();

        let specs = program_filter_specs(
            "Block",
            &raw,
            FilterAction::Block,
            WEIGHT_BLOCK,
            true,
            "detail",
        )
        .unwrap();
        assert_eq!(specs.len(), 2);
        assert!(guid_eq(&specs[0].layer_key, &OUTBOUND_LAYERS[0]));
        assert!(guid_eq(&specs[1].layer_key, &OUTBOUND_LAYERS[1]));
        assert!(!guid_eq(&specs[0].key, &specs[1].key));
        for spec in &specs {
            assert_eq!(spec.name, "AppGuard_Block");
            assert_eq!(
                spec.description.as_deref(),
                Some(format!("AppGuard|1|Block|detail|{full_path}").as_str())
            );
            assert_eq!(spec.app_path.as_deref(), Some(full_path.as_str()));
            assert_eq!(spec.action, FilterAction::Block);
            assert_eq!(spec.weight, WEIGHT_BLOCK);
            assert!(spec.persistent);
        }

        // 相同输入生成确定性 key；空 detail 时 payload 只有路径
        let again = program_filter_specs(
            "Block",
            &raw,
            FilterAction::Block,
            WEIGHT_BLOCK,
            true,
            "detail",
        )
        .unwrap();
        assert!(guid_eq(&specs[0].key, &again[0].key));
        let plain = program_filter_specs(
            "Allow",
            &raw,
            FilterAction::Permit,
            WEIGHT_ALLOW,
            false,
            "  ",
        )
        .unwrap();
        assert_eq!(plain.len(), 2);
        assert_eq!(
            plain[0].description.as_deref(),
            Some(format!("AppGuard|1|Allow|{full_path}").as_str())
        );
        assert!(!plain[0].persistent);
        assert_eq!(plain[0].action, FilterAction::Permit);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn program_filter_specs_reject_invalid_inputs() {
        let dir = temp_dir("invalid");
        let exe = dir.join("Tool.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let raw = exe.to_str().unwrap().to_string();

        assert!(matches!(
            program_filter_specs("  ", &raw, FilterAction::Block, WEIGHT_BLOCK, false, ""),
            Err(WfpError::InvalidFilter(_))
        ));
        assert!(matches!(
            program_filter_specs(
                "Block",
                dir.join("missing.exe").to_str().unwrap(),
                FilterAction::Block,
                WEIGHT_BLOCK,
                false,
                ""
            ),
            Err(WfpError::InvalidProgramPath(_))
        ));

        let lsass = dir.join("lsass.exe");
        std::fs::write(&lsass, b"MZ").unwrap();
        let lsass_raw = lsass.to_str().unwrap();
        assert!(matches!(
            program_filter_specs(
                "Block",
                lsass_raw,
                FilterAction::Block,
                WEIGHT_BLOCK,
                false,
                ""
            ),
            Err(WfpError::ProtectedProcess(_))
        ));
        // 允许规则仍可为受保护进程生成规格
        assert!(program_filter_specs(
            "Allow",
            lsass_raw,
            FilterAction::Permit,
            WEIGHT_ALLOW,
            false,
            ""
        )
        .is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dynamic_session_rejects_persistent_filter_before_writing() {
        let engine = match WfpEngine::open(true) {
            Ok(engine) => engine,
            Err(err) if err.is_access_denied() => return,
            Err(err) => panic!("unexpected open error: {err}"),
        };
        let blank = FilterSpec::new(
            build_filter_key("blank-name"),
            "   ",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FilterAction::Block,
            WEIGHT_BLOCK,
        );
        assert!(matches!(
            engine.add_filter(&blank),
            Err(WfpError::InvalidFilter(_))
        ));

        let persistent = FilterSpec::new(
            build_filter_key("dynamic-persistent"),
            "Valid_Name",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_persistent(true);
        assert!(matches!(
            engine.add_filter(&persistent),
            Err(WfpError::DynamicSessionPersistentObject("filter"))
        ));
    }

    #[test]
    fn inbound_ip_filter_key_is_deterministic_and_layer_scoped() {
        let v4 = "198.51.100.88";
        let v6 = "2001:db8::88";
        let key = inbound_ip_filter_key("AntiScan", v4, &INBOUND_LAYERS[0]);
        let again = inbound_ip_filter_key("AntiScan", v4, &INBOUND_LAYERS[0]);
        let expected = build_filter_key(&format!(
            "AntiScan|{v4}|{}",
            crate::guid::format_guid(&INBOUND_LAYERS[0])
        ));
        assert!(guid_eq(&key, &again));
        assert!(guid_eq(&key, &expected));
        // 与出站 key、其他层、其他 feature、其他地址均不同
        assert!(!guid_eq(
            &key,
            &ip_filter_key("AntiScan", v4, &OUTBOUND_LAYERS[0])
        ));
        assert!(!guid_eq(
            &key,
            &inbound_ip_filter_key("AntiScan", v4, &INBOUND_LAYERS[1])
        ));
        assert!(!guid_eq(
            &key,
            &inbound_ip_filter_key("Other", v4, &INBOUND_LAYERS[0])
        ));
        let key_v6 = inbound_ip_filter_key("AntiScan", v6, &INBOUND_LAYERS[1]);
        assert!(!guid_eq(&key, &key_v6));
        assert!(guid_eq(
            &key_v6,
            &inbound_ip_filter_key("AntiScan", v6, &INBOUND_LAYERS[1])
        ));
        for index in 0..2 {
            assert!(!guid_eq(&INBOUND_LAYERS[index], &OUTBOUND_LAYERS[index]));
        }
    }

    #[test]
    fn ip_layer_matches_family_for_outbound_and_inbound_layers() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 7));
        assert!(ip_layer_matches_family(v4, &OUTBOUND_LAYERS[0]));
        assert!(ip_layer_matches_family(v4, &INBOUND_LAYERS[0]));
        assert!(!ip_layer_matches_family(v4, &OUTBOUND_LAYERS[1]));
        assert!(!ip_layer_matches_family(v4, &INBOUND_LAYERS[1]));
        assert!(ip_layer_matches_family(v6, &OUTBOUND_LAYERS[1]));
        assert!(ip_layer_matches_family(v6, &INBOUND_LAYERS[1]));
        assert!(!ip_layer_matches_family(v6, &OUTBOUND_LAYERS[0]));
        assert!(!ip_layer_matches_family(v6, &INBOUND_LAYERS[0]));
        let foreign = build_filter_key("foreign-layer");
        assert!(!ip_layer_matches_family(v4, &foreign));
        assert!(!ip_layer_matches_family(v6, &foreign));
    }

    #[test]
    fn validate_spec_fields_accepts_inbound_and_rejects_family_mismatch() {
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));

        let inbound_v4 = FilterSpec::new(
            inbound_ip_filter_key("AntiScan", &v4.to_string(), &INBOUND_LAYERS[0]),
            display_name("AntiScan"),
            INBOUND_LAYERS[0],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_description("AppGuard|1|AntiScan|detail|198.51.100.1")
        .with_ip_address(v4);
        assert!(validate_spec_fields(&inbound_v4).is_ok());

        let inbound_v6 = FilterSpec::new(
            inbound_ip_filter_key("AntiScan", &v6.to_string(), &INBOUND_LAYERS[1]),
            display_name("AntiScan"),
            INBOUND_LAYERS[1],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_ip_address(v6);
        assert!(validate_spec_fields(&inbound_v6).is_ok());

        // 出站层行为保持不变
        let outbound_v4 = FilterSpec::new(
            ip_filter_key("RuleIp", &v4.to_string(), &OUTBOUND_LAYERS[0]),
            display_name("RuleIp"),
            OUTBOUND_LAYERS[0],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_ip_address(v4);
        assert!(validate_spec_fields(&outbound_v4).is_ok());
        let outbound_v6 = FilterSpec::new(
            ip_filter_key("RuleIp", &v6.to_string(), &OUTBOUND_LAYERS[1]),
            display_name("RuleIp"),
            OUTBOUND_LAYERS[1],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_ip_address(v6);
        assert!(validate_spec_fields(&outbound_v6).is_ok());

        // 交叉协议族与非授权层必须被拒绝
        for (ip, layer) in [
            (v4, INBOUND_LAYERS[1]),
            (v6, INBOUND_LAYERS[0]),
            (v4, OUTBOUND_LAYERS[1]),
            (v6, OUTBOUND_LAYERS[0]),
            (v4, build_filter_key("foreign-layer-v4")),
            (v6, build_filter_key("foreign-layer-v6")),
        ] {
            let spec = FilterSpec::new(
                build_filter_key("mismatch"),
                "AppGuard_Test",
                layer,
                FilterAction::Block,
                WEIGHT_BLOCK,
            )
            .with_ip_address(ip);
            assert!(
                matches!(validate_spec_fields(&spec), Err(WfpError::InvalidFilter(_))),
                "expected mismatch rejection for {ip} on layer {}",
                crate::guid::format_guid(&layer)
            );
        }

        // 基础字段校验保持有效
        let blank = FilterSpec::new(
            build_filter_key("blank"),
            "   ",
            INBOUND_LAYERS[0],
            FilterAction::Block,
            WEIGHT_BLOCK,
        );
        assert!(matches!(
            validate_spec_fields(&blank),
            Err(WfpError::InvalidFilter(_))
        ));
        let both = FilterSpec::new(
            build_filter_key("both"),
            "AppGuard_Test",
            INBOUND_LAYERS[0],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_app_path(r"C:\Tools\a.exe")
        .with_ip_address(v4);
        assert!(
            validate_spec_fields(&both).is_ok(),
            "允许同时指定程序路径与同协议族远端 IP"
        );

        // 同时指定程序路径与跨协议族 IP 仍被拒绝
        let both_mismatch = FilterSpec::new(
            build_filter_key("both-mismatch"),
            "AppGuard_Test",
            INBOUND_LAYERS[1],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_app_path(r"C:\Tools\a.exe")
        .with_ip_address(v4);
        assert!(matches!(
            validate_spec_fields(&both_mismatch),
            Err(WfpError::InvalidFilter(_))
        ));

        // 端口范围仍要求同时指定协议
        let port_without_protocol = FilterSpec::new(
            build_filter_key("port-no-proto"),
            "AppGuard_Test",
            OUTBOUND_LAYERS[0],
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_app_path(r"C:\Tools\a.exe")
        .with_ip_address(v4)
        .with_scope(None, Some((443, 443)));
        assert!(matches!(
            validate_spec_fields(&port_without_protocol),
            Err(WfpError::InvalidFilter(_))
        ));
    }

    #[test]
    fn program_target_filter_key_is_deterministic_and_scoped() {
        let path = r"C:\Tools\App.exe";
        let layer_v4 = OUTBOUND_LAYERS[0];
        let layer_v6 = OUTBOUND_LAYERS[1];

        let base = program_target_filter_key("RuleAllow", path, "203.0.113.9", &layer_v4);
        let again =
            program_target_filter_key("ruleallow", r"c:\tools\app.exe", " 203.0.113.9 ", &layer_v4);
        assert!(guid_eq(&base, &again), "feature/路径大小写与 IP 空白应稳定");

        let other_ip = program_target_filter_key("RuleAllow", path, "203.0.113.10", &layer_v4);
        assert!(!guid_eq(&base, &other_ip));

        let other_layer = program_target_filter_key("RuleAllow", path, "203.0.113.9", &layer_v6);
        assert!(!guid_eq(&base, &other_layer));

        let plain = program_filter_key("RuleAllow", path, &layer_v4);
        assert!(!guid_eq(&base, &plain), "不得与普通程序规则 key 冲突");

        let v6_lower = program_target_filter_key("RuleBlock", path, "2001:db8::1", &layer_v6);
        let v6_upper = program_target_filter_key("RuleBlock", path, "2001:DB8::1", &layer_v6);
        assert!(guid_eq(&v6_lower, &v6_upper), "IPv6 大小写规范化后应一致");
        let v6_other = program_target_filter_key("RuleBlock", path, "2001:db8::2", &layer_v6);
        assert!(!guid_eq(&v6_lower, &v6_other));
    }

    #[test]
    fn program_target_filter_validates_inputs_before_writing() {
        let dir = temp_dir("target-invalid");
        let exe = dir.join("Tool.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let raw = exe.to_str().unwrap().to_string();
        let engine = match WfpEngine::open(true) {
            Ok(engine) => engine,
            Err(err) if err.is_access_denied() => return,
            Err(err) => panic!("unexpected open error: {err}"),
        };

        assert!(matches!(
            engine.add_program_target_filter_scoped(
                "  ",
                &raw,
                "203.0.113.9",
                FilterAction::Permit,
                0,
                false,
                "",
                None,
                None
            ),
            Err(WfpError::InvalidFilter(_))
        ));
        assert!(matches!(
            engine.add_program_target_filter_scoped(
                "RuleAllow",
                dir.join("missing.exe").to_str().unwrap(),
                "203.0.113.9",
                FilterAction::Permit,
                0,
                false,
                "",
                None,
                None
            ),
            Err(WfpError::InvalidProgramPath(_))
        ));
        for bad in [
            "not-an-ip",
            "127.0.0.1",
            "::1",
            "224.0.0.1",
            "0.0.0.0",
            "::",
        ] {
            assert!(
                matches!(
                    engine.add_program_target_filter_scoped(
                        "RuleAllow",
                        &raw,
                        bad,
                        FilterAction::Permit,
                        0,
                        false,
                        "",
                        None,
                        None
                    ),
                    Err(WfpError::InvalidFilter(_))
                ),
                "expected rejection for target ip {bad}"
            );
        }
        assert!(matches!(
            engine.delete_program_target_filter("RuleAllow", &raw, "not-an-ip"),
            Err(WfpError::InvalidFilter(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn program_target_filter_writes_single_matching_family_layer() {
        let dir = temp_dir("target-layer");
        let exe = dir.join("Tool.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let raw = exe.to_str().unwrap().to_string();
        let engine = match WfpEngine::open(false) {
            Ok(engine) => engine,
            Err(err) if err.is_access_denied() => return,
            Err(err) => panic!("unexpected open error: {err}"),
        };
        let sublayer = match engine.ensure_sublayer(false) {
            Ok(info) => info,
            Err(err) if err.is_access_denied() => return,
            Err(err) => panic!("unexpected ensure sublayer error: {err}"),
        };
        // 持久化请求在非持久子层上应直接被拒绝（不会写入）
        if !sublayer.persistent {
            assert!(matches!(
                engine.add_program_target_filter_scoped(
                    "RuleAllowTarget",
                    &raw,
                    "203.0.113.9",
                    FilterAction::Permit,
                    0x3000,
                    true,
                    "detail",
                    Some(6),
                    Some((443, 443))
                ),
                Err(WfpError::InvalidFilter(_))
            ));
        }
        match engine.add_program_target_filter_scoped(
            "RuleAllowTarget",
            &raw,
            "203.0.113.9",
            FilterAction::Permit,
            0x3000,
            false,
            "detail",
            Some(6),
            Some((443, 443)),
        ) {
            Ok((filter_id, layer)) => {
                assert_ne!(filter_id, 0);
                assert!(crate::guid::guid_eq(&layer, &OUTBOUND_LAYERS[0]));
                let full_path = validate_program_path(&raw, false).unwrap();
                let v4_key = program_target_filter_key(
                    "RuleAllowTarget",
                    &full_path,
                    "203.0.113.9",
                    &OUTBOUND_LAYERS[0],
                );
                let v6_key = program_target_filter_key(
                    "RuleAllowTarget",
                    &full_path,
                    "203.0.113.9",
                    &OUTBOUND_LAYERS[1],
                );
                assert!(engine.filter_exists(&v4_key).unwrap());
                assert!(!engine.filter_exists(&v6_key).unwrap());
                assert!(engine
                    .delete_program_target_filter("RuleAllowTarget", &raw, "203.0.113.9")
                    .unwrap());
                assert!(!engine.filter_exists(&v4_key).unwrap());
            }
            Err(err) => assert!(
                err.is_access_denied(),
                "unexpected add target filter error: {err}"
            ),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dynamic_sessions_share_static_sublayer_without_wrong_session() {
        let dir = temp_dir("dynamic-shared");
        let exe = dir.join("Tool.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let raw = exe.to_str().unwrap().to_string();
        let full_path = validate_program_path(&raw, true).unwrap();
        let open = |tag: &str| match WfpEngine::open(true) {
            Ok(engine) => Some(engine),
            Err(err) if err.is_access_denied() => None,
            Err(err) => panic!("unexpected open error ({tag}): {err}"),
        };
        let Some(first) = open("first") else {
            let _ = std::fs::remove_dir_all(dir);
            return;
        };
        let Some(second) = open("second") else {
            let _ = std::fs::remove_dir_all(dir);
            return;
        };
        for engine in [&first, &second] {
            match engine.ensure_sublayer(false) {
                Ok(info) => assert_eq!(info.weight, SUBLAYER_WEIGHT),
                Err(err) if err.is_access_denied() => {
                    let _ = std::fs::remove_dir_all(dir);
                    return;
                }
                Err(err) => panic!("unexpected ensure sublayer error: {err}"),
            }
        }
        // 两个独立动态会话先后向同一共享子层写入过滤器，都不得返回 FWP_E_WRONG_SESSION。
        for (index, engine) in [&first, &second].into_iter().enumerate() {
            let spec = FilterSpec::new(
                build_filter_key(&format!("dynamic-shared-{index}")),
                "AppGuard_TestDynamic",
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FilterAction::Block,
                WEIGHT_BLOCK,
            )
            .with_app_path(full_path.as_str());
            let id = engine
                .add_filter(&spec)
                .unwrap_or_else(|err| panic!("dynamic session {index} 写入过滤器失败: {err}"));
            assert_ne!(id, 0);
            assert!(engine.delete_filter_by_key(&spec.key).unwrap());
        }
        // 关闭其中一个动态会话后，共享子层仍然可用，其他动态会话还能继续写入。
        drop(second);
        let Some(third) = open("third") else {
            let _ = std::fs::remove_dir_all(dir);
            return;
        };
        let info = third
            .ensure_sublayer(false)
            .expect("共享子层不随单个动态会话关闭而消失");
        assert_eq!(info.weight, SUBLAYER_WEIGHT);
        let spec = FilterSpec::new(
            build_filter_key("dynamic-shared-third"),
            "AppGuard_TestDynamic",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_app_path(full_path.as_str());
        let id = third
            .add_filter(&spec)
            .expect("第三个动态会话应能写入共享子层");
        assert_ne!(id, 0);
        assert!(third.delete_filter_by_key(&spec.key).unwrap());
        drop(first);
        drop(third);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ipv4_filter_values_use_network_order_numbers() {
        assert_eq!(
            ipv4_wfp_value(Ipv4Addr::new(192, 168, 0, 0)),
            0xC0A8_0000
        );
        let low = ipv4_wfp_value(Ipv4Addr::new(10, 0, 0, 0));
        let high = ipv4_wfp_value(Ipv4Addr::new(10, 255, 255, 255));
        assert_eq!((low, high), (0x0A00_0000, 0x0AFF_FFFF));
        let public = ipv4_wfp_value(Ipv4Addr::new(47, 102, 128, 206));
        assert!(!(low..=high).contains(&public), "公网 IP 不应落入 10/8 范围");
        let lan = ipv4_wfp_value(Ipv4Addr::new(192, 168, 30, 57));
        assert!((0xC0A8_0000..=0xC0A8_FFFF).contains(&lan));
    }

    #[test]
    fn validate_spec_fields_checks_ip_range_family_and_order() {
        let low = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0));
        let high = IpAddr::V4(Ipv4Addr::new(192, 168, 255, 255));
        let ok = FilterSpec::new(
            build_filter_key("lan-range-ok"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[0],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_range(low, high);
        assert!(validate_spec_fields(&ok).is_ok());

        let wrong_layer = FilterSpec::new(
            build_filter_key("lan-range-layer"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[1],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_range(low, high);
        assert!(matches!(
            validate_spec_fields(&wrong_layer),
            Err(WfpError::InvalidFilter(_))
        ));

        let reversed = FilterSpec::new(
            build_filter_key("lan-range-reversed"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[0],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_range(high, low);
        assert!(matches!(
            validate_spec_fields(&reversed),
            Err(WfpError::InvalidFilter(_))
        ));

        let mixed_family = FilterSpec::new(
            build_filter_key("lan-range-mixed"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[0],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_range(low, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(matches!(
            validate_spec_fields(&mixed_family),
            Err(WfpError::InvalidFilter(_))
        ));

        let both = FilterSpec::new(
            build_filter_key("lan-range-both"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[0],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_address(low)
        .with_ip_range(low, high);
        assert!(matches!(
            validate_spec_fields(&both),
            Err(WfpError::InvalidFilter(_))
        ));

        let v6_low = IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0));
        let v6_high = IpAddr::V6(Ipv6Addr::new(
            0xfdff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ));
        let v6_ok = FilterSpec::new(
            build_filter_key("lan-range-v6"),
            "AppGuard_Lan",
            OUTBOUND_LAYERS[1],
            FilterAction::Permit,
            WEIGHT_ALLOW,
        )
        .with_ip_range(v6_low, v6_high);
        assert!(validate_spec_fields(&v6_ok).is_ok());
    }

    #[test]
    fn inbound_block_fails_cleanly_without_admin_and_cleans_up() {
        // 非管理员环境下：打开引擎可能成功，但写入应返回 AccessDenied 而不是 panic。
        match WfpEngine::open(false) {
            Err(err) => assert!(err.is_access_denied(), "unexpected error: {err}"),
            Ok(engine) => match engine.ensure_sublayer(false) {
                Ok(_) => {
                    let address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
                    let key = inbound_ip_filter_key(
                        "InboundProbe",
                        &address.to_string(),
                        &INBOUND_LAYERS[0],
                    );
                    match engine.add_inbound_ip_block(
                        "InboundProbe",
                        address,
                        WEIGHT_BLOCK,
                        "probe",
                    ) {
                        Ok(_) => {
                            // 若具备权限则验证写入后立即清理，不残留过滤器。
                            assert!(engine.filter_exists(&key).unwrap());
                            assert!(engine.delete_filter_by_key(&key).unwrap());
                            assert!(!engine.filter_exists(&key).unwrap());
                        }
                        Err(err) => assert!(
                            err.is_access_denied(),
                            "unexpected inbound block error: {err}"
                        ),
                    }
                }
                Err(err) => assert!(
                    err.is_access_denied(),
                    "unexpected ensure sublayer error: {err}"
                ),
            },
        }
    }
