//! 规则分类、规则拼接、原子写盘、规则包导入与最小 Suricata 配置渲染。

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use contracts::NETWORK_RULE_CATEGORIES;

use crate::NetDetectError;

const MAX_RULE_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_TOTAL_RULES_BYTES: u64 = 64 * 1024 * 1024;

/// 将 ET Open 规则文件名或 `<category>.rules` 映射到本项目规则分类。
pub fn rule_category_for_source_name(file_name: &str) -> Option<&'static str> {
    let lower = file_name.trim().to_ascii_lowercase();
    for category in NETWORK_RULE_CATEGORIES {
        if lower == format!("{category}.rules") || lower == format!("emerging-{category}.rules") {
            return Some(category);
        }
    }
    match lower.as_str() {
        "emerging-misc.rules" => Some("other"),
        _ => None,
    }
}

fn tar_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn tar_size(bytes: &[u8]) -> Result<u64, NetDetectError> {
    let text = tar_string(bytes);
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text.trim(), 8)
        .map_err(|_| NetDetectError::Archive(format!("非法 tar 文件大小字段: {text}")))
}

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, NetDetectError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

fn skip_exact<R: Read>(reader: &mut R, mut bytes: u64) -> Result<(), NetDetectError> {
    let mut scratch = [0u8; 8192];
    while bytes > 0 {
        let want = bytes.min(scratch.len() as u64) as usize;
        let read = read_up_to(reader, &mut scratch[..want])?;
        if read == 0 {
            return Err(NetDetectError::Archive("tar 数据被截断".to_string()));
        }
        bytes -= read as u64;
    }
    Ok(())
}

fn extract_rules_tar_gz<R: Read>(
    mut reader: R,
    staging: &Path,
) -> Result<Vec<String>, NetDetectError> {
    let mut categories: Vec<String> = Vec::new();
    let mut total_bytes = 0u64;
    loop {
        let mut header = [0u8; 512];
        let read = read_up_to(&mut reader, &mut header)?;
        if read == 0 {
            break;
        }
        if read < header.len() {
            return Err(NetDetectError::Archive("tar 头不完整".to_string()));
        }
        if header.iter().all(|&byte| byte == 0) {
            break;
        }
        let name_field = tar_string(&header[..100]);
        let prefix = tar_string(&header[345..500]);
        let name = if prefix.is_empty() {
            name_field
        } else {
            format!("{prefix}/{name_field}")
        };
        let size = tar_size(&header[124..136])?;
        let padded = size.div_ceil(512).saturating_mul(512);
        let typeflag = header[156];
        let is_file = typeflag == 0 || typeflag == b'0';
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name.as_str());
        if let (true, Some(category)) = (is_file, rule_category_for_source_name(base)) {
            if size > MAX_RULE_FILE_BYTES {
                return Err(NetDetectError::Archive(format!(
                    "规则文件 {base} 过大"
                )));
            }
            total_bytes = total_bytes.saturating_add(size);
            if total_bytes > MAX_TOTAL_RULES_BYTES {
                return Err(NetDetectError::Archive("规则包解压后过大".to_string()));
            }
            let mut data = vec![0u8; size as usize];
            if size > 0 {
                let got = read_up_to(&mut reader, &mut data)?;
                if got < data.len() {
                    return Err(NetDetectError::Archive("tar 规则内容被截断".to_string()));
                }
            }
            skip_exact(&mut reader, padded - size)?;
            std::fs::create_dir_all(staging)?;
            std::fs::write(staging.join(format!("{category}.rules")), &data)?;
            if !categories.iter().any(|existing| existing == category) {
                categories.push(category.to_string());
            }
        } else {
            skip_exact(&mut reader, padded)?;
        }
    }
    if categories.is_empty() {
        return Err(NetDetectError::InvalidInput(
            "规则包中没有可识别的分类规则文件".to_string(),
        ));
    }
    Ok(categories)
}

/// 从 `.tar.gz`/`.tgz` ET Open 规则包或单个 `.rules` 文件导入到
/// `rules_dir/standard/<category>.rules`，成功后返回已安装分类。
pub fn install_rules_source(source: &Path, rules_dir: &Path) -> Result<Vec<String>, NetDetectError> {
    if !source.is_file() {
        return Err(NetDetectError::InvalidInput(format!(
            "找不到规则文件: {}",
            source.display()
        )));
    }
    let file_name = source
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| NetDetectError::InvalidInput("规则文件名无效".to_string()))?;
    let lower = file_name.to_ascii_lowercase();
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let staging = rules_dir.join(format!(
        ".import-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&staging)?;
    let extracted = (|| -> Result<Vec<String>, NetDetectError> {
        if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            let file = File::open(source)?;
            let decoder = flate2::read::GzDecoder::new(BufReader::new(file));
            extract_rules_tar_gz(decoder, &staging)
        } else if lower.ends_with(".rules") {
            let category = rule_category_for_source_name(file_name).ok_or_else(|| {
                NetDetectError::InvalidInput(format!(
                    "无法识别的规则文件名 {file_name}，应为 emerging-<分类>.rules 或 <分类>.rules"
                ))
            })?;
            std::fs::copy(source, staging.join(format!("{category}.rules")))?;
            Ok(vec![category.to_string()])
        } else {
            Err(NetDetectError::InvalidInput(
                "请选择 ET Open 的 .tar.gz 规则包或 .rules 规则文件".to_string(),
            ))
        }
    })();
    match extracted {
        Ok(categories) => {
            let standard = rules_dir.join("standard");
            std::fs::create_dir_all(&standard)?;
            let result = (|| -> Result<(), NetDetectError> {
                for category in &categories {
                    let from = staging.join(format!("{category}.rules"));
                    let to = standard.join(format!("{category}.rules"));
                    let _ = std::fs::remove_file(&to);
                    std::fs::rename(&from, &to)?;
                }
                Ok(())
            })();
            let _ = std::fs::remove_dir_all(&staging);
            result?;
            Ok(categories)
        }
        Err(err) => {
            let _ = std::fs::remove_dir_all(&staging);
            Err(err)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesPlan {
    pub content: String,
    pub rule_count: u32,
    pub profile: String,
    pub categories: Vec<String>,
    pub missing_files: Vec<String>,
}

impl RulesPlan {
    /// 追加 ThreatFox Suricata dataset 规则（两文件都存在时 +3 条）或缺失说明注释。
    pub fn with_threatfox_datasets(
        mut self,
        ips_path: Option<&Path>,
        domains_path: Option<&Path>,
    ) -> Self {
        let (content, added) = append_dataset_rules(self.content, ips_path, domains_path);
        self.content = content;
        self.rule_count = self.rule_count.saturating_add(added);
        self
    }
}

const THREATFOX_DATASET_HEADER: &str = "# ThreatFox IOC datasets (ipv4 + domains)";
const THREATFOX_DATASET_MISSING: &str =
    "# ThreatFox datasets not installed; IOC matching still runs in-process.";

fn forward_slashes(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// 生成 C# 6.2 等价的 3 条 ThreatFox dataset 告警规则（路径转正斜杠）。
pub fn build_threatfox_dataset_rules(ips_path: &Path, domains_path: &Path) -> Vec<String> {
    let ips = forward_slashes(ips_path);
    let domains = forward_slashes(domains_path);
    vec![
        format!("alert ip $HOME_NET any -> any any (msg:\"ThreatFox IOC IP hit\"; ip.dst; dataset:isset,threatfox_ips,type ipv4,load {ips}; classtype:trojan-activity; sid:9300001; rev:1; metadata: source threatfox;)"),
        format!("alert dns $HOME_NET any -> any any (msg:\"ThreatFox IOC domain hit (DNS)\"; dns.query; dataset:isset,threatfox_domains,type string,load {domains}; classtype:trojan-activity; sid:9300002; rev:1; metadata: source threatfox;)"),
        format!("alert tls $HOME_NET any -> any any (msg:\"ThreatFox IOC domain hit (SNI)\"; tls.sni; dataset:isset,threatfox_domains,type string,load {domains}; classtype:trojan-activity; sid:9300003; rev:1; metadata: source threatfox;)"),
    ]
}

/// 在规则内容末尾追加 ThreatFox dataset 规则或缺失注释，返回新内容与新增规则数。
pub fn append_dataset_rules(
    content: String,
    ips_path: Option<&Path>,
    domains_path: Option<&Path>,
) -> (String, u32) {
    let mut out = content;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    let ips = ips_path.filter(|path| path.is_file());
    let domains = domains_path.filter(|path| path.is_file());
    let (Some(ips), Some(domains)) = (ips, domains) else {
        out.push_str(THREATFOX_DATASET_MISSING);
        out.push('\n');
        return (out, 0);
    };
    out.push_str(THREATFOX_DATASET_HEADER);
    out.push('\n');
    let rules = build_threatfox_dataset_rules(ips, domains);
    for rule in &rules {
        out.push_str(rule);
        out.push('\n');
    }
    let added = u32::try_from(rules.len()).unwrap_or(u32::MAX);
    (out, added)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(label: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wag-netdetect-ruleunit-{}-{}-{}",
            label,
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn build_threatfox_dataset_rules_matches_reference_and_uses_forward_slashes() {
        let ips = Path::new(r"C:\ProgramData\WinAppGuard\threatfox\threatfox-ips.txt");
        let domains = Path::new(r"C:\ProgramData\WinAppGuard\threatfox\threatfox-domains.b64");
        let rules = build_threatfox_dataset_rules(ips, domains);
        assert_eq!(rules.len(), 3);
        assert!(rules[0].contains("alert ip $HOME_NET any -> any any"));
        assert!(rules[0].contains(
            "ip.dst; dataset:isset,threatfox_ips,type ipv4,load C:/ProgramData/WinAppGuard/threatfox/threatfox-ips.txt;"
        ));
        assert!(rules[0].contains("sid:9300001; rev:1; metadata: source threatfox;)"));
        assert!(rules[1].contains("alert dns $HOME_NET any -> any any"));
        assert!(rules[1].contains(
            "dns.query; dataset:isset,threatfox_domains,type string,load C:/ProgramData/WinAppGuard/threatfox/threatfox-domains.b64;"
        ));
        assert!(rules[1].contains("sid:9300002; rev:1; metadata: source threatfox;)"));
        assert!(rules[2].contains("alert tls $HOME_NET any -> any any"));
        assert!(rules[2].contains(
            "tls.sni; dataset:isset,threatfox_domains,type string,load C:/ProgramData/WinAppGuard/threatfox/threatfox-domains.b64;"
        ));
        assert!(rules[2].contains("sid:9300003; rev:1; metadata: source threatfox;)"));
        assert!(rules
            .iter()
            .all(|rule| rule.contains("classtype:trojan-activity;")));
        assert!(rules.iter().all(|rule| !rule.contains('\\')));
    }

    #[test]
    fn append_dataset_rules_adds_three_rules_only_when_both_files_exist() {
        let dir = temp_dir("append");
        let ips = dir.join("threatfox-ips.txt");
        let domains = dir.join("threatfox-domains.b64");

        let base = "# base\n".to_string();
        let (content, added) = append_dataset_rules(base.clone(), None, None);
        assert_eq!(added, 0);
        assert!(!content.contains(THREATFOX_DATASET_HEADER));
        assert!(content.ends_with(
            "# ThreatFox datasets not installed; IOC matching still runs in-process.\n"
        ));
        assert_eq!(count_rules(&content), 0);

        // 只存在 ips：仍按缺失处理，不追加规则。
        std::fs::write(&ips, "203.0.113.1\n").unwrap();
        let (content, added) = append_dataset_rules(base.clone(), Some(&ips), Some(&domains));
        assert_eq!(added, 0);
        assert!(content.contains(THREATFOX_DATASET_MISSING));
        assert!(!content.contains("sid:9300001"));
        assert_eq!(count_rules(&content), 0);

        // 两个文件都存在：追加注释头 + 3 条规则。
        std::fs::write(&domains, "ZXZpbA==\n").unwrap();
        let (content, added) =
            append_dataset_rules("# base".to_string(), Some(&ips), Some(&domains));
        assert_eq!(added, 3);
        assert!(content.contains("# base\n# ThreatFox IOC datasets (ipv4 + domains)\n"));
        assert!(content.contains(&format!("load {}", forward_slashes(&ips))));
        assert!(content.contains(&format!("load {}", forward_slashes(&domains))));
        assert!(!content.contains(THREATFOX_DATASET_MISSING));
        assert_eq!(count_rules(&content), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rules_plan_with_threatfox_datasets_updates_content_and_rule_count() {
        let dir = temp_dir("plan");
        let rules_dir = dir.join("rules");
        std::fs::create_dir_all(rules_dir.join("standard")).unwrap();
        std::fs::write(
            rules_dir.join("standard").join("malware.rules"),
            "alert tcp any any -> any any (msg:\"m\"; sid:1;)\n",
        )
        .unwrap();
        let plan = build_rules_plan(&rules_dir, "standard", &["malware".to_string()]).unwrap();
        assert_eq!(plan.rule_count, 1);

        let missing = plan
            .clone()
            .with_threatfox_datasets(Some(&dir.join("ips.txt")), Some(&dir.join("domains.b64")));
        assert_eq!(missing.rule_count, 1);
        assert!(missing.content.contains(THREATFOX_DATASET_MISSING));
        assert!(!missing.content.contains("sid:9300001"));

        let ips = dir.join("ips.txt");
        let domains = dir.join("domains.b64");
        std::fs::write(&ips, "203.0.113.1\n").unwrap();
        std::fs::write(&domains, "ZXZpbA==\n").unwrap();
        let with_rules = plan.with_threatfox_datasets(Some(&ips), Some(&domains));
        assert_eq!(with_rules.rule_count, 4);
        assert_eq!(with_rules.profile, "standard");
        assert!(with_rules.content.contains("sid:1;"));
        assert!(with_rules.content.contains(THREATFOX_DATASET_HEADER));
        assert!(with_rules.content.contains("sid:9300001"));
        assert!(with_rules.content.contains("sid:9300002"));
        assert!(with_rules.content.contains("sid:9300003"));
        assert_eq!(count_rules(&with_rules.content), 4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn push_tar_entry(tar: &mut Vec<u8>, name: &str, data: &[u8]) {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        header[156] = b'0';
        tar.extend_from_slice(&header);
        tar.extend_from_slice(data);
        let padding = (512 - data.len() % 512) % 512;
        tar.extend(std::iter::repeat(0u8).take(padding));
    }

    #[test]
    fn rule_category_mapping_covers_et_open_names() {
        assert_eq!(rule_category_for_source_name("emerging-malware.rules"), Some("malware"));
        assert_eq!(rule_category_for_source_name("emerging-exploit.rules"), Some("exploit"));
        assert_eq!(rule_category_for_source_name("emerging-web_client.rules"), Some("web_client"));
        assert_eq!(rule_category_for_source_name("malware.rules"), Some("malware"));
        assert_eq!(rule_category_for_source_name("emerging-misc.rules"), Some("other"));
        assert_eq!(rule_category_for_source_name("emerging-unknown.rules"), None);
        assert_eq!(rule_category_for_source_name("../escape.rules"), None);
    }

    #[test]
    fn installs_single_rules_file_and_et_tar_gz_categories() {
        let dir = temp_dir("import");
        let rules_dir = dir.join("rules");
        let single = dir.join("emerging-malware.rules");
        std::fs::write(&single, "alert tcp any any -> any any (msg:\"m\"; sid:1;)\n").unwrap();
        let installed = install_rules_source(&single, &rules_dir).unwrap();
        assert_eq!(installed, vec!["malware"]);
        let saved = rules_dir.join("standard").join("malware.rules");
        assert!(saved.is_file());

        let mut tar = Vec::new();
        push_tar_entry(
            &mut tar,
            "rules/emerging-exploit.rules",
            b"alert tcp any any -> any any (msg:\"e\"; sid:2;)\n",
        );
        push_tar_entry(&mut tar, "rules/LICENSE", b"ignored");
        let unk = dir.join("emerging-unknown.rules");
        std::fs::write(&unk, "ignored").unwrap();
        let archive = dir.join("emerging.rules.tar.gz");
        {
            let file = File::create(&archive).unwrap();
            let mut encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            std::io::Write::write_all(&mut encoder, &tar).unwrap();
            encoder.finish().unwrap();
        }
        let installed = install_rules_source(&archive, &rules_dir).unwrap();
        assert_eq!(installed, vec!["exploit"]);
        assert!(rules_dir.join("standard").join("exploit.rules").is_file());
        assert!(!rules_dir.join("standard").join("LICENSE").exists());

        let empty = dir.join("empty.tar.gz");
        {
            let file = File::create(&empty).unwrap();
            let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            encoder.finish().unwrap();
        }
        assert!(install_rules_source(&empty, &rules_dir).is_err());
        assert!(install_rules_source(&dir.join("missing.tar.gz"), &rules_dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
