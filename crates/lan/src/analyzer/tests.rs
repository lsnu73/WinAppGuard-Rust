use super::*;

    fn seeded_analyzer() -> LanAnalyzer {
        let mut analyzer = LanAnalyzer::new();
        analyzer.set_trusted(&["192.168.1.1".to_string(), "192.168.1.2".to_string()]);
        analyzer.add_device("192.168.1.50", "02:00:00:00:00:50", "host", 1_000);
        analyzer.dhcp_server = Some("192.168.1.1".to_string());
        analyzer.dhcp_gateway = Some("192.168.1.1".to_string());
        analyzer.dhcpv6_server = Some("2001:db8::1".to_string());
        analyzer.ra_router = Some("2001:db8::1".to_string());
        analyzer.ra_prefix = Some("2001:db8::/64".to_string());
        analyzer.dns_servers.push("192.168.1.1".to_string());
        analyzer.learned_extras.push("192.168.1.2".to_string());
        analyzer
    }

    #[test]
    fn prune_runtime_state_drops_expired_entries_but_keeps_baselines() {
        let mut analyzer = seeded_analyzer();
        let t0 = 1_000_000i64;
        for i in 0..10i64 {
            analyzer.arp_bindings.insert(
                format!("10.0.0.{i}"),
                Timed::new(format!("02:00:00:00:00:{i:02x}"), t0 + i),
            );
            analyzer.na_bindings.insert(
                format!("2001:db8::{i}"),
                Timed::new("02:00:00:00:00:aa".to_string(), t0 + i),
            );
            analyzer.hostname_hints.insert(
                format!("02:00:00:00:01:{i:02x}"),
                Timed::new(format!("host{i}"), t0 + i),
            );
            analyzer.dns_name_answers.insert(
                format!("n{i}.example"),
                Timed::new(BTreeSet::from([format!("10.1.0.{i}")]), t0 + i),
            );
            analyzer.name_to_ips.insert(
                format!("n{i}.example"),
                Timed::new(BTreeSet::from([format!("10.1.0.{i}")]), t0 + i),
            );
            analyzer.ip_to_name.insert(
                format!("10.1.0.{i}"),
                Timed::new(format!("n{i}.example"), t0 + i),
            );
            analyzer.cooldowns.insert(format!("arp|10.0.0.{i}"), t0 + i);
        }

        // 30 分钟内不应被清理。
        assert_eq!(analyzer.prune_runtime_state(t0 + RUNTIME_TTL_MS - 1), 0);
        assert_eq!(analyzer.arp_bindings.len(), 10);

        // 超过 30 分钟全部运行时观察状态被清理，关键基线/设备/信任保留。
        let removed = analyzer.prune_runtime_state(t0 + RUNTIME_TTL_MS + 10);
        assert_eq!(removed, 70);
        assert!(analyzer.arp_bindings.is_empty());
        assert!(analyzer.na_bindings.is_empty());
        assert!(analyzer.hostname_hints.is_empty());
        assert!(analyzer.dns_name_answers.is_empty());
        assert!(analyzer.name_to_ips.is_empty());
        assert!(analyzer.ip_to_name.is_empty());
        assert!(analyzer.cooldowns.is_empty());

        assert_eq!(analyzer.trusted.len(), 2);
        assert!(analyzer.is_trusted("192.168.1.1"));
        assert!(analyzer.devices().iter().any(|d| d.ip == "192.168.1.50"));
        assert_eq!(analyzer.dhcp_server.as_deref(), Some("192.168.1.1"));
        assert_eq!(analyzer.dhcp_gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(analyzer.dhcpv6_server.as_deref(), Some("2001:db8::1"));
        assert_eq!(analyzer.ra_router.as_deref(), Some("2001:db8::1"));
        assert_eq!(analyzer.ra_prefix.as_deref(), Some("2001:db8::/64"));
        assert_eq!(analyzer.dns_servers, vec!["192.168.1.1".to_string()]);
        assert_eq!(analyzer.learned_extras, vec!["192.168.1.2".to_string()]);
    }

    #[test]
    fn prune_runtime_state_enforces_caps_by_evicting_oldest() {
        let mut analyzer = LanAnalyzer::new();
        let t0 = 5_000_000i64;
        for i in 0..5000i64 {
            analyzer.cooldowns.insert(format!("key{i}"), t0 + i);
            analyzer.arp_bindings.insert(
                format!("ip{i}"),
                Timed::new("02:00:00:00:00:01".to_string(), t0 + i),
            );
            analyzer.dns_name_answers.insert(
                format!("name{i}.example"),
                Timed::new(BTreeSet::from(["10.0.0.1".to_string()]), t0 + i),
            );
        }
        let removed = analyzer.prune_runtime_state(t0 + 5000);
        assert_eq!(removed, 3 * (5000 - MAX_RUNTIME_ENTRIES * 9 / 10));
        assert!(analyzer.cooldowns.len() <= MAX_RUNTIME_ENTRIES);
        assert!(analyzer.arp_bindings.len() <= MAX_RUNTIME_ENTRIES);
        assert!(analyzer.dns_name_answers.len() <= MAX_RUNTIME_ENTRIES);
        assert!(!analyzer.cooldowns.contains_key("key0"));
        assert!(analyzer.cooldowns.contains_key("key4999"));
        assert!(!analyzer.arp_bindings.contains_key("ip0"));
        assert!(analyzer.arp_bindings.contains_key("ip4999"));
    }

    #[test]
    fn cooldown_allow_still_honors_cooldown_ms_and_prune_clears_it() {
        let mut analyzer = LanAnalyzer::new();
        let t0 = 10_000i64;
        assert!(analyzer.cooldown_allow("arp", "x", t0));
        assert!(!analyzer.cooldown_allow("arp", "x", t0 + COOLDOWN_MS - 1));
        assert!(analyzer.cooldown_allow("arp", "x", t0 + COOLDOWN_MS));
        assert_eq!(
            analyzer.prune_runtime_state(t0 + COOLDOWN_MS + RUNTIME_TTL_MS - 1),
            0
        );
        assert_eq!(
            analyzer.prune_runtime_state(t0 + COOLDOWN_MS + RUNTIME_TTL_MS),
            1
        );
        assert!(analyzer.cooldowns.is_empty());
    }

    #[test]
    fn runtime_collections_are_bounded_on_insert() {
        // trusted 去重并截断到上限。
        let mut analyzer = LanAnalyzer::new();
        let list: Vec<String> = (1..=200u8).map(|i| format!("10.0.1.{i}")).collect();
        analyzer.set_trusted(&list);
        assert_eq!(analyzer.trusted.len(), MAX_TRUSTED);
        assert!(!analyzer.is_trusted("10.0.1.1"));
        assert!(analyzer.is_trusted("10.0.1.200"));

        // hostname_hints 超限淘汰最旧而非整表清空。
        let t0 = 20_000i64;
        for i in 0..1100i64 {
            analyzer.insert_hostname_hint(
                format!("02:00:00:00:02:{:02x}", i % 256),
                format!("host{i}"),
                t0 + i,
            );
            if i >= 256 {
                // 使用唯一 MAC 前缀避免 key 冲突。
                analyzer.insert_hostname_hint(
                    format!(
                        "02:00:00:01:{:02x}:{:02x}",
                        (i >> 8) as u8,
                        (i & 0xff) as u8
                    ),
                    format!("unique{i}"),
                    t0 + i,
                );
            }
        }
        assert!(analyzer.hostname_hints.len() <= MAX_HOSTNAME_HINTS);
        assert!(analyzer
            .hostname_hints
            .values()
            .any(|h| h.value == "unique1099"));

        // dns answers 每组最多 MAX_DNS_ANSWERS；name→IP 最多 MAX_IPS_PER_NAME。
        let mut analyzer = LanAnalyzer::new();
        let many_answers: BTreeSet<String> = (1..=60u8).map(|i| format!("10.2.0.{i}")).collect();
        analyzer.insert_dns_answers("big.example".to_string(), many_answers, t0);
        assert_eq!(
            analyzer
                .dns_name_answers
                .get("big.example")
                .unwrap()
                .value
                .len(),
            MAX_DNS_ANSWERS
        );

        let pairs: Vec<(String, String)> = (1..=20u8)
            .map(|i| ("many.local".to_string(), format!("10.3.0.{i}")))
            .collect();
        let mac = "02:00:00:00:03:01";
        analyzer.process_name_pairs("10.3.0.1", mac, pairs, t0, &mut Vec::new());
        let entry = analyzer.name_to_ips.get("many.local").unwrap();
        assert_eq!(entry.value.len(), MAX_IPS_PER_NAME);
        assert_eq!(analyzer.ip_to_name.len(), MAX_IPS_PER_NAME);
        assert_eq!(
            analyzer.ip_to_name.get("10.3.0.1").unwrap().value,
            "many.local"
        );
    }

    #[test]
    fn arp_binding_conflict_still_detected_and_prune_expires_old_binding() {
        let mut analyzer = LanAnalyzer::new();
        let t0 = 30_000i64;
        assert!(record_binding(
            &mut analyzer.arp_bindings,
            "10.4.0.1".to_string(),
            "02:00:00:00:04:01".to_string(),
            t0
        )
        .is_none());
        assert!(record_binding(
            &mut analyzer.arp_bindings,
            "10.4.0.1".to_string(),
            "02:00:00:00:04:01".to_string(),
            t0 + 5_000
        )
        .is_none());
        let conflict = record_binding(
            &mut analyzer.arp_bindings,
            "10.4.0.1".to_string(),
            "02:00:00:00:04:02".to_string(),
            t0 + 10_000,
        );
        assert_eq!(conflict.as_deref(), Some("02:00:00:00:04:01"));
        // 冲突不覆盖原绑定，但刷新最近时间。
        assert_eq!(
            analyzer.arp_bindings.get("10.4.0.1").unwrap().value,
            "02:00:00:00:04:01"
        );
        assert_eq!(analyzer.prune_runtime_state(t0 + RUNTIME_TTL_MS - 1), 0);
        assert_eq!(
            analyzer.prune_runtime_state(t0 + RUNTIME_TTL_MS + 10_000),
            1
        );
        assert!(analyzer.arp_bindings.is_empty());
    }

    #[test]
    fn dns_event_summaries_use_structured_format() {
        assert_eq!(
            super::protocols::dns_untrusted_server_summary("192.168.1.53", "192.168.1.1"),
            "【DNS 服务器 192.168.1.53】非信任应答：预期【基线 192.168.1.1】，实际【192.168.1.53 应答】，疑似【DNS 劫持】"
        );
        assert_eq!(
            super::protocols::dns_untrusted_server_summary("192.168.2.2", "无"),
            "【DNS 服务器 192.168.2.2】非信任应答：预期【无基线】，实际【192.168.2.2 应答】，疑似【DNS 劫持】"
        );
        assert_eq!(
            super::protocols::dns_answer_change_summary(
                "example.com",
                "93.184.216.34",
                "5.6.7.8"
            ),
            "【域名 example.com】解析结果变化：预期【93.184.216.34】，实际【5.6.7.8】，疑似【DNS 劫持】"
        );
    }

    #[test]
    fn legacy_dns_summaries_are_normalized_to_structured_format() {
        assert_eq!(
            super::normalize_legacy_dns_summary(
                "非信任 DNS 服务器应答/疑似 DNS 劫持: 2408:844d:910:635f::75 (基线 10.72.70.102)"
            ),
            "【DNS 服务器 2408:844d:910:635f::75】非信任应答：预期【基线 10.72.70.102】，实际【2408:844d:910:635f::75 应答】，疑似【DNS 劫持】"
        );
        assert_eq!(
            super::normalize_legacy_dns_summary(
                "DNS 解析结果变化/疑似 DNS 劫持: example.com 原 1.1.1.1 现 2.2.2.2"
            ),
            "【域名 example.com】解析结果变化：预期【1.1.1.1】，实际【2.2.2.2】，疑似【DNS 劫持】"
        );
        let unchanged = "【域名 example.com】解析结果变化：预期【1.1.1.1】，实际【2.2.2.2】，疑似【DNS 劫持】";
        assert_eq!(super::normalize_legacy_dns_summary(unchanged), unchanged);
        assert_eq!(
            super::normalize_legacy_dns_summary("无法解析的旧摘要"),
            "无法解析的旧摘要"
        );
    }
