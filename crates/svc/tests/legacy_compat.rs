//! 兼容旧 C# 状态文件与设置格式的回归测试。

use contracts::AuditSettingsDto;
use corelib::{AppPaths, FileLog};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use svc::records::SettingsStore;
use svc::{AntiScanService, ConfigIntegrityService, LanService};

fn temp_paths(tag: &str) -> (AppPaths, PathBuf) {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let base = std::env::temp_dir().join(format!(
        "wag-svc-legacy-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let paths = AppPaths::with_roots(base.join("service"), base.join("local"));
    fs::create_dir_all(paths.service_data_dir()).unwrap();
    (paths, base)
}

fn log_for(paths: &AppPaths) -> FileLog {
    FileLog::new("test", paths.service_logs_dir(), 1)
}

#[test]
fn legacy_csharp_service_state_files_load_without_overwrite() {
    let (paths, base) = temp_paths("state");
    let service_dir = paths.service_data_dir();

    let audit_settings = r#"{
  "Enabled": true,
  "DomainLookup": false,
  "RetentionDays": 30,
  "DnsRetentionDays": 3
}"#;
    fs::write(service_dir.join("audit-settings.json"), audit_settings).unwrap();
    let settings = SettingsStore::new(&paths, log_for(&paths));
    let current: AuditSettingsDto = settings.current();
    assert!(current.enabled);
    assert!(!current.domain_lookup);
    assert_eq!(current.retention_days, 30);
    assert_eq!(current.dns_retention_days, 3);

    let antiscan = r#"{
  "schema": 1,
  "savedAtUtc": "2026-12-16T08:15:49.0876001Z",
  "data": {
    "settings": {
      "version": 1,
      "enabled": true,
      "sensitivity": "conservative",
      "detectUdp": false,
      "detectIcmp": true,
      "autoBlock": true,
      "blockMinutes": 15,
      "allowlist": ["203.0.113.9"]
    },
    "blocks": [
      {
        "address": "203.0.113.50",
        "blockedUntilUtc": "2099-01-01T00:00:00Z",
        "reason": "legacy block"
      }
    ]
  }
}"#;
    fs::create_dir_all(service_dir.join("antiscan")).unwrap();
    let antiscan_path = service_dir.join("antiscan/state.json");
    fs::write(&antiscan_path, antiscan).unwrap();
    let antiscan_service = AntiScanService::new_with_intervals(
        &paths,
        log_for(&paths),
        Duration::from_secs(60),
        Duration::from_secs(60),
    );
    let view = antiscan_service.query();
    assert!(view.settings.enabled);
    assert_eq!(view.settings.sensitivity, "conservative");
    assert!(!view.settings.detect_udp);
    assert!(view.settings.detect_icmp);
    assert!(view.settings.auto_block);
    assert_eq!(view.settings.block_ttl_minutes, 15);
    assert_eq!(view.settings.allow_list, vec!["203.0.113.9"]);
    assert_eq!(view.blocks.len(), 1);
    assert_eq!(view.blocks[0].source_ip, "203.0.113.50");
    assert!(view.blocks[0].expires_unix_ms > 0);
    assert_eq!(view.blocks[0].summary, "legacy block");
    drop(antiscan_service);
    assert_eq!(fs::read_to_string(&antiscan_path).unwrap(), antiscan);

    let lan = r#"{
  "schema": 1,
  "savedAtUtc": "2026-12-16T08:16:17.8962063Z",
  "data": {
    "settings": {
      "retentionDays": 30,
      "dhcpBlockEnabled": true
    },
    "gateways": [],
    "dhcpServers": [],
    "blocks": [
      {
        "serverIp": "192.168.1.9",
        "untilUtc": "2099-01-01T00:00:00Z",
        "reason": "rogue dhcp"
      }
    ],
    "trustedDnsServers": ["8.8.8.8"],
    "trustedDevices": ["02:00:00:00:00:01"],
    "devices": [
      {
        "mac": "02:00:00:00:00:01",
        "ip": "192.168.1.5",
        "name": "office-pc",
        "vendor": "Acme",
        "source": "scan",
        "adapter": "Wi-Fi",
        "firstSeenUtc": "2026-12-16T01:00:00Z",
        "lastSeenUtc": "2026-12-16T02:00:00Z"
      }
    ],
    "baselineReadyUtc": "2026-12-16T01:25:40.5812575Z"
  }
}"#;
    fs::create_dir_all(service_dir.join("lan")).unwrap();
    let lan_path = service_dir.join("lan/state.json");
    fs::write(&lan_path, lan).unwrap();
    let lan_service = LanService::new_with_intervals(
        &paths,
        log_for(&paths),
        Duration::from_secs(60),
        Duration::from_secs(60),
    );
    let view = lan_service.query();
    assert!(view.settings.auto_block_dhcp);
    assert_eq!(view.settings.retention_days, 30);
    assert!(view.trusted.contains(&"02:00:00:00:00:01".to_string()));
    assert!(view.trusted.contains(&"8.8.8.8".to_string()));
    let security = lan_service.security_view("dhcp");
    assert_eq!(security.blocks.len(), 1);
    assert_eq!(security.blocks[0].source_ip, "192.168.1.9");
    assert_eq!(security.blocks[0].summary, "rogue dhcp");
    assert_eq!(view.devices.len(), 1);
    assert_eq!(view.devices[0].mac, "02:00:00:00:00:01");
    assert_eq!(view.devices[0].hostname, "office-pc");
    assert_eq!(view.devices[0].vendor, "Acme");
    assert!(view.devices[0].trusted);
    assert!(view.devices[0].first_seen_unix_ms > 0);
    assert!(view.devices[0].last_seen_unix_ms > view.devices[0].first_seen_unix_ms);
    drop(lan_service);
    assert_eq!(fs::read_to_string(&lan_path).unwrap(), lan);

    let config = r#"{
  "schema": 1,
  "savedAtUtc": "2026-12-16T08:16:17.8672079Z",
  "data": {
    "baselineUtc": "2026-12-16T01:15:23.5170421Z",
    "baseline": [
      {"kind": "dns", "scope": "", "value": "1.1.1.1", "summary": "1.1.1.1"}
    ],
    "observed": [
      {"kind": "dns", "scope": "", "value": "1.1.1.1", "summary": "1.1.1.1"}
    ]
  }
}"#;
    fs::create_dir_all(service_dir.join("config")).unwrap();
    let config_path = service_dir.join("config/state.json");
    fs::write(&config_path, config).unwrap();
    let config_service =
        ConfigIntegrityService::new(&paths, log_for(&paths), Duration::from_secs(60));
    let view = config_service.query();
    assert!(view.status.baseline_ready);
    assert!(view.status.baseline_unix_ms.is_some());
    assert_eq!(view.items.len(), 1);
    assert_eq!(view.items[0].kind, "dns");
    drop(config_service);
    assert_eq!(fs::read_to_string(&config_path).unwrap(), config);

    let _ = fs::remove_dir_all(base);
}
