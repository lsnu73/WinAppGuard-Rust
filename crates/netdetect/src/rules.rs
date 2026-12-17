//! 规则分类、规则拼接、原子写盘与最小 Suricata 配置渲染。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use contracts::NETWORK_RULE_CATEGORIES;

use crate::NetDetectError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesPlan {
    pub content: String,
    pub rule_count: u32,
    pub profile: String,
    pub categories: Vec<String>,
    pub missing_files: Vec<String>,
}

/// 过滤合法分类、去重（忽略大小写）并按标准顺序输出。
pub fn normalize_enabled_categories(enabled: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    for category in NETWORK_RULE_CATEGORIES {
        let wanted = enabled
            .iter()
            .any(|value| value.trim().eq_ignore_ascii_case(category));
        if wanted {
            result.push(category.to_string());
        }
    }
    result
}

fn profile_name(profile: &str) -> &'static str {
    match profile.trim().to_ascii_lowercase().as_str() {
        "full" => "full",
        "curated" => "curated",
        _ => "standard",
    }
}

fn is_rule_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches('\u{feff}').trim_start();
    !trimmed.is_empty() && !trimmed.starts_with('#')
}

fn clean_rule_line(line: &str) -> &str {
    line.trim_start_matches('\u{feff}')
}

/// 按 profile 拼装生效规则内容，不写盘。
pub fn build_rules_plan(
    rules_dir: &Path,
    profile: &str,
    enabled_categories: &[String],
) -> Result<RulesPlan, NetDetectError> {
    let normalized_profile = profile_name(profile);
    let mut content = String::from("# WinAppGuard active rule set\n");

    if normalized_profile == "full" {
        let all_rules = rules_dir.join("all.rules");
        if !all_rules.is_file() {
            return Err(NetDetectError::MissingRules(format!(
                "missing full rules file: {}",
                all_rules.display()
            )));
        }
        content.push_str("# profile: full (ET Open all rules)\n");
        let text = std::fs::read_to_string(&all_rules)?;
        let mut rules: Vec<&str> = Vec::new();
        for line in text.lines() {
            if is_rule_line(line) {
                rules.push(clean_rule_line(line));
            }
        }
        let rule_count = u32::try_from(rules.len()).unwrap_or(u32::MAX);
        if !rules.is_empty() {
            content.push_str(&rules.join("\n"));
            content.push('\n');
        }
        return Ok(RulesPlan {
            content,
            rule_count,
            profile: normalized_profile.to_string(),
            categories: Vec::new(),
            missing_files: Vec::new(),
        });
    }

    let categories = normalize_enabled_categories(enabled_categories);
    content.push_str(&format!("# profile: {normalized_profile}\n"));
    if !categories.is_empty() {
        content.push_str(&format!("# categories: {}\n", categories.join(",")));
    }

    let mut rules: Vec<String> = Vec::new();
    let mut missing_files: Vec<String> = Vec::new();
    let mut found_files = 0usize;

    for category in &categories {
        let file_name = format!("{category}.rules");
        let primary = rules_dir.join("standard").join(&file_name);
        let fallback = rules_dir.join(&file_name);
        let path = if primary.is_file() {
            Some(primary)
        } else if fallback.is_file() {
            Some(fallback)
        } else {
            None
        };
        let Some(path) = path else {
            missing_files.push(file_name);
            continue;
        };
        found_files += 1;
        let text = std::fs::read_to_string(&path)?;
        for line in text.lines() {
            if is_rule_line(line) {
                rules.push(clean_rule_line(line).to_string());
            }
        }
    }

    if found_files == 0 {
        return Err(NetDetectError::NoRuleFiles(format!(
            "no rule category files found under {}",
            rules_dir.display()
        )));
    }

    let rule_count = u32::try_from(rules.len()).unwrap_or(u32::MAX);
    if !rules.is_empty() {
        content.push_str(&rules.join("\n"));
        content.push('\n');
    }

    Ok(RulesPlan {
        content,
        rule_count,
        profile: normalized_profile.to_string(),
        categories,
        missing_files,
    })
}

/// 原子写入 active.rules：先写同目录临时文件再替换；失败不改旧文件。
pub fn write_active_rules(path: &Path, plan: &RulesPlan) -> Result<(), NetDetectError> {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }

    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "active.rules".to_string());
    let temp_name = format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    );
    let temp_path: PathBuf = match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join(temp_name),
        None => PathBuf::from(temp_name),
    };

    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::File::create(&temp_path)?;
        file.write_all(plan.content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp_path, path)
    })();

    if write_result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    write_result.map_err(NetDetectError::Io)
}

/// 统计非空非注释规则行数。
pub fn count_rules(rules_text: &str) -> u32 {
    let count = rules_text.lines().filter(|line| is_rule_line(line)).count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn yaml_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// 生成最小可用的 suricata.yaml（af-packet 接口、规则路径、eve-log alert、日志路径）。
pub fn render_suricata_yaml(
    device: &str,
    active_rules_path: &Path,
    eve_path: &Path,
    log_path: &Path,
) -> String {
    let device = device.trim().replace('\'', "''");
    let rule_file = active_rules_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "active.rules".to_string());
    let rule_dir = active_rules_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(yaml_path)
        .unwrap_or_else(|| ".".to_string());
    let eve = yaml_path(eve_path);
    let log = yaml_path(log_path);

    format!(
        "%YAML 1.1\n\
---\n\
vars:\n\
\x20 address-groups:\n\
\x20   HOME_NET: \"any\"\n\
\x20   EXTERNAL_NET: \"any\"\n\
\n\
default-rule-path: \"{rule_dir}\"\n\
rule-files:\n\
\x20 - \"{rule_file}\"\n\
\n\
af-packet:\n\
\x20 - interface: '{device}'\n\
\x20   cluster-id: 99\n\
\x20   cluster-type: cluster_flow\n\
\x20   defrag: yes\n\
\x20   use-mmap: yes\n\
\x20   tpacket-v3: yes\n\
\x20   checksum-validation: yes\n\
\n\
outputs:\n\
\x20 - eve-log:\n\
\x20     enabled: yes\n\
\x20     filetype: regular\n\
\x20     filename: \"{eve}\"\n\
\x20     community-id: true\n\
\x20     types:\n\
\x20       - alert:\n\
\x20           payload: no\n\
\x20           payload-printable: no\n\
\x20           packet: no\n\
\x20           http: yes\n\
\x20           dns: yes\n\
\x20           tls: yes\n\
\x20 - fast:\n\
\x20     enabled: no\n\
\n\
logging:\n\
\x20 default-log-level: notice\n\
\x20 outputs:\n\
\x20   - console:\n\
\x20       enabled: no\n\
\x20   - file:\n\
\x20       enabled: yes\n\
\x20       filename: \"{log}\"\n\
\x20       level: info\n"
    )
}
