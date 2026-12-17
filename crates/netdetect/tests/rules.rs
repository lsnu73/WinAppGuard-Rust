use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use netdetect::{
    build_rules_plan, count_rules, render_suricata_yaml, write_active_rules, RulesPlan,
};

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "wag-netdetect-rules-{}-{}-{}",
        label,
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

#[test]
fn count_rules_skips_blank_comments_bom_and_crlf() {
    let text = "\u{feff}alert tcp any any -> any any (msg:\"a\"; sid:1;)\r\n\
                # comment\n\
                \n\
                   # indented comment\n\
                alert tcp any any -> any any (msg:\"b\"; sid:2;)\n";
    assert_eq!(count_rules(text), 2);
    assert_eq!(count_rules(""), 0);
    assert_eq!(count_rules("# only\n\n"), 0);
}

#[test]
fn build_curated_plan_concatenates_standard_and_fallback_files() {
    let dir = temp_dir("curated");
    write_file(
        &dir.join("standard").join("malware.rules"),
        "# malware header\nalert tcp any any -> any any (msg:\"m1\"; sid:1;)\n\n  # c\nalert tcp any any -> any any (msg:\"m2\"; sid:2;)\n",
    );
    write_file(
        &dir.join("standard").join("dns.rules"),
        "# dns\nalert dns any any -> any any (msg:\"d1\"; sid:3;)\n",
    );
    // 没有 standard/other.rules，但有 rules_dir/other.rules 兜底。
    write_file(
        &dir.join("other.rules"),
        "alert tcp any any -> any any (msg:\"o1\"; sid:4;)\n",
    );

    let categories: Vec<String> = ["dns", "malware", "other", "bogus"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let plan = build_rules_plan(&dir, "curated", &categories).unwrap();
    assert_eq!(plan.profile, "curated");
    assert_eq!(plan.categories, vec!["malware", "dns", "other"]);
    assert_eq!(plan.rule_count, 4);
    assert_eq!(count_rules(&plan.content), 4);
    assert!(plan.missing_files.is_empty());
    assert!(plan.content.contains("# profile: curated"));
    assert!(plan.content.contains("# categories: malware,dns,other"));
    assert!(plan.content.contains("msg:\"m1\""));
    assert!(plan.content.contains("msg:\"d1\""));
    assert!(plan.content.contains("msg:\"o1\""));
    assert!(!plan.content.contains("malware header"));
    assert!(!plan.content.contains(
        "
  # c"
    ));

    // 未知 profile 归一化为 standard。
    let plan = build_rules_plan(&dir, "weird", &categories).unwrap();
    assert_eq!(plan.profile, "standard");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn build_curated_plan_records_missing_files_but_succeeds_with_some_files() {
    let dir = temp_dir("missing");
    write_file(
        &dir.join("standard").join("malware.rules"),
        "alert tcp any any -> any any (msg:\"m\"; sid:1;)\n",
    );
    let categories: Vec<String> = ["malware", "phishing", "dns"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let plan = build_rules_plan(&dir, "standard", &categories).unwrap();
    assert_eq!(plan.rule_count, 1);
    assert_eq!(plan.missing_files, vec!["dns.rules", "phishing.rules"]);
    assert_eq!(plan.categories, vec!["malware", "dns", "phishing"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn build_curated_plan_errors_when_no_category_file_exists() {
    let dir = temp_dir("nofiles");
    assert!(build_rules_plan(&dir, "standard", &["malware".to_string()]).is_err());
    assert!(build_rules_plan(&dir, "curated", &[]).is_err());
    assert!(build_rules_plan(&dir, "curated", &["bogus".to_string()]).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn build_full_plan_uses_all_rules_and_ignores_categories() {
    let dir = temp_dir("full");
    write_file(
        &dir.join("all.rules"),
        "# all\n\nalert tcp any any -> any any (msg:\"f1\"; sid:1;)\nalert tcp any any -> any any (msg:\"f2\"; sid:2;)\n",
    );
    write_file(
        &dir.join("standard").join("malware.rules"),
        "alert tcp any any -> any any (msg:\"m\"; sid:3;)\n",
    );
    let plan = build_rules_plan(&dir, "FULL", &["malware".to_string()]).unwrap();
    assert_eq!(plan.profile, "full");
    assert_eq!(plan.rule_count, 2);
    assert!(plan.categories.is_empty());
    assert!(plan.missing_files.is_empty());
    assert!(plan.content.contains("# profile: full"));
    assert!(plan.content.contains("msg:\"f1\""));
    assert!(!plan.content.contains("msg:\"m\""));
    let _ = std::fs::remove_dir_all(&dir);

    let missing_dir = temp_dir("fullmissing");
    assert!(build_rules_plan(&missing_dir, "full", &[]).is_err());
    let _ = std::fs::remove_dir_all(&missing_dir);
}

#[test]
fn write_active_rules_is_atomic_replace_and_reports_errors() {
    let dir = temp_dir("write");
    let target = dir.join("active.rules");
    let plan1 = RulesPlan {
        content: "alert 1\n".to_string(),
        rule_count: 1,
        profile: "curated".to_string(),
        categories: vec!["malware".to_string()],
        missing_files: vec![],
    };
    write_active_rules(&target, &plan1).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "alert 1\n");

    let plan2 = RulesPlan {
        content: "alert 2\n".to_string(),
        ..plan1
    };
    write_active_rules(&target, &plan2).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "alert 2\n");

    // 父路径是文件 -> 失败且不产生目标文件。
    let blocker = dir.join("blocker");
    std::fs::write(&blocker, "x").unwrap();
    let impossible = blocker.join("active.rules");
    assert!(write_active_rules(&impossible, &plan2).is_err());
    assert_eq!(std::fs::read_to_string(&blocker).unwrap(), "x");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn renders_minimal_suricata_yaml() {
    let rules = Path::new(r"C:\ProgramData\WinAppGuard\suricata\rules\active.rules");
    let eve = Path::new(r"C:\ProgramData\WinAppGuard\suricata\logs\eve.json");
    let log = Path::new(r"C:\ProgramData\WinAppGuard\suricata\logs\suricata.log");
    let yaml = render_suricata_yaml(r"\Device\NPF_{GUID-1}", rules, eve, log);
    assert!(yaml.contains("%YAML 1.1"));
    assert!(yaml.contains("default-rule-path:"));
    assert!(yaml.contains("rule-files:"));
    assert!(yaml.contains("active.rules"));
    assert!(yaml.contains("af-packet:"));
    assert!(yaml.contains(r"\Device\NPF_{GUID-1}"));
    assert!(yaml.contains("eve-log:"));
    assert!(yaml.contains("alert:"));
    assert!(yaml.contains("payload: no"));
    assert!(yaml.contains("eve.json"));
    assert!(yaml.contains("suricata.log"));
    assert!(yaml.contains("types:"));
    // 路径使用正斜杠避免 YAML 转义问题。
    assert!(yaml.contains("C:/ProgramData/WinAppGuard/suricata/rules"));
    assert!(yaml.contains("C:/ProgramData/WinAppGuard/suricata/logs/eve.json"));
}
