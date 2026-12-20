use crate::expiry::RuleExpiry;
use crate::model::{
    normalize_group, normalize_rule_comment, paths_equal, Rule, RuleAction, RuleBook,
    RuleDirection, RuleError, RuleKind,
};
use crate::scope::RuleScope;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;

pub const FORMAT_NAME: &str = "WinAppGuard.Rules";
pub const FORMAT_VERSION: u32 = 1;
pub const MAX_RULES: usize = 5000;
pub const MAX_BYTES: usize = 2 * 1024 * 1024;

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RuleExportEntry {
    pub kind: String,
    pub value: String,
    pub action: String,
    pub expiry: String,
    pub group: String,
    pub scope: String,
    /// 可选目标 IP；旧导出文件没有该字段时默认为 None。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub all_programs: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub direction: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RuleExportDocument {
    pub format: String,
    pub version: u32,
    #[serde(default)]
    pub scope: String,
    pub exported_utc: String,
    pub rules: Vec<RuleExportEntry>,
}

pub fn build_export_document(
    rules: &[Rule],
    action: RuleAction,
    exported_utc: &str,
) -> RuleExportDocument {
    let entries = rules
        .iter()
        .filter(|r| r.action == action)
        .map(|r| {
            let policy = r.kind == RuleKind::Policy;
            RuleExportEntry {
                kind: r.kind.as_str().to_string(),
                value: r.value.clone(),
                action: r.action.as_str().to_string(),
                expiry: r.expiry.encode(),
                group: r.group.clone(),
                scope: if policy {
                    r.scopes
                        .first()
                        .map(|scope| scope.encode())
                        .unwrap_or_default()
                } else {
                    r.scope.encode()
                },
                remote_ip: r.remote_ip.clone(),
                programs: if policy {
                    r.programs.clone()
                } else {
                    Vec::new()
                },
                all_programs: policy && r.all_programs,
                remote_ips: if policy {
                    r.remote_ips.clone()
                } else {
                    Vec::new()
                },
                exclude_ips: if policy {
                    r.exclude_ips.clone()
                } else {
                    Vec::new()
                },
                scopes: if policy {
                    r.scopes.iter().map(|scope| scope.encode()).collect()
                } else {
                    Vec::new()
                },
                direction: if policy {
                    r.direction.as_str().to_string()
                } else {
                    String::new()
                },
                comment: r.comment.clone(),
            }
        })
        .collect();
    RuleExportDocument {
        format: FORMAT_NAME.to_string(),
        version: FORMAT_VERSION,
        scope: action.as_str().to_string(),
        exported_utc: exported_utc.to_string(),
        rules: entries,
    }
}

pub fn serialize_export(doc: &RuleExportDocument) -> Result<String, RuleError> {
    serde_json::to_string_pretty(doc)
        .map_err(|e| RuleError::Invalid(format!("导出序列化失败: {e}")))
}

/// 解析并严格校验导入文档；任何一条不合法都整份拒绝，不产生部分导入。
pub fn parse_export_document(
    json: &str,
    expected_action: RuleAction,
) -> Result<(Vec<Rule>, usize), RuleError> {
    if json.trim().is_empty() {
        return Err(RuleError::Invalid("文件是空的。".to_string()));
    }
    if json.len() > MAX_BYTES {
        return Err(RuleError::Invalid(format!(
            "文件太大（超过 {} MB），不像是规则文件。",
            MAX_BYTES / 1024 / 1024
        )));
    }
    let doc: RuleExportDocument = serde_json::from_str(json)
        .map_err(|e| RuleError::Invalid(format!("不是合法的 JSON：{e}")))?;
    if doc.format != FORMAT_NAME {
        return Err(RuleError::Invalid(format!(
            "不是 WinAppGuard 规则文件（Format = {}）。",
            doc.format
        )));
    }
    if doc.version == 0 || doc.version > FORMAT_VERSION {
        return Err(RuleError::Invalid(format!(
            "规则文件版本 {} 不受支持（本程序支持到 {}）。",
            doc.version, FORMAT_VERSION
        )));
    }
    let doc_scope = doc.scope.trim().to_ascii_lowercase();
    if !doc_scope.is_empty() && doc_scope != expected_action.as_str() {
        return Err(RuleError::Invalid(format!(
            "规则文件导出范围是 {}，不能导入到 {} 页面。",
            doc_scope,
            expected_action.as_str()
        )));
    }
    if doc.rules.len() > MAX_RULES {
        return Err(RuleError::Invalid(format!(
            "规则太多（{} 条，上限 {MAX_RULES}）。",
            doc.rules.len()
        )));
    }

    let mut rules = Vec::with_capacity(doc.rules.len());
    let mut skipped_protected = 0usize;
    for (index, entry) in doc.rules.iter().enumerate() {
        let position = format!("第 {} 条", index + 1);
        let kind = RuleKind::parse(&entry.kind)
            .map_err(|e| RuleError::Invalid(format!("{position}的{}", e)))?;
        let action = RuleAction::parse(&entry.action)
            .map_err(|e| RuleError::Invalid(format!("{position}的{}", e)))?;
        if action != expected_action {
            return Err(RuleError::Invalid(format!(
                "{position}的动作 {} 与导入页 {} 不一致。",
                action.as_str(),
                expected_action.as_str()
            )));
        }
        let value = entry.value.trim();
        let expiry = RuleExpiry::parse(&entry.expiry);
        let group = normalize_group(&entry.group);
        match kind {
            RuleKind::Policy => {
                let direction = RuleDirection::parse(&entry.direction)
                    .map_err(|e| RuleError::Invalid(format!("{position}：{e}")))?;
                let mut scopes = Vec::new();
                for token in &entry.scopes {
                    scopes.push(
                        RuleScope::parse(token)
                            .map_err(|e| RuleError::Invalid(format!("{position}：{e}")))?,
                    );
                }
                let parsed = Rule::new_policy_with_excludes(
                    action,
                    direction,
                    entry.all_programs,
                    &entry.programs,
                    &entry.remote_ips,
                    &entry.exclude_ips,
                    &scopes,
                    expiry,
                    &group,
                );
                match parsed {
                    Ok(mut rule) => {
                        rule.comment = normalize_rule_comment(&entry.comment)
                            .map_err(|e| RuleError::Invalid(format!("{position}：{e}")))?;
                        rules.push(rule);
                    }
                    Err(RuleError::Protected(_)) => skipped_protected += 1,
                    Err(err) => return Err(RuleError::Invalid(format!("{position}：{err}"))),
                }
            }
            RuleKind::Program => {
                if value.is_empty() {
                    return Err(RuleError::Invalid(format!(
                        "{position}没有值（路径或 IP）。"
                    )));
                }
                let scope = RuleScope::parse(&entry.scope)
                    .map_err(|e| RuleError::Invalid(format!("{position}：{e}")))?;
                if !entry.programs.is_empty()
                    || entry.all_programs
                    || !entry.remote_ips.is_empty()
                    || !entry.exclude_ips.is_empty()
                    || !entry.scopes.is_empty()
                    || !entry.direction.trim().is_empty()
                {
                    return Err(RuleError::Invalid(format!(
                        "{position}的普通程序规则不支持策略扩展字段。"
                    )));
                }
                if !Path::new(value).is_absolute() {
                    return Err(RuleError::Invalid(format!(
                        "{position}的程序路径不是完整路径：{value}"
                    )));
                }
                let parsed = match entry.remote_ip.as_deref() {
                    Some(remote_ip) => {
                        Rule::new_program_target(value, action, remote_ip, expiry, scope, &group)
                    }
                    None => Rule::new_program(value, action, expiry, scope, &group),
                };
                match parsed {
                    Ok(mut rule) => {
                        rule.comment = normalize_rule_comment(&entry.comment)
                            .map_err(|e| RuleError::Invalid(format!("{position}：{e}")))?;
                        rules.push(rule);
                    }
                    Err(RuleError::Protected(_)) => skipped_protected += 1,
                    Err(err) => return Err(RuleError::Invalid(format!("{position}：{err}"))),
                }
            }
            RuleKind::Ip => {
                if value.is_empty() {
                    return Err(RuleError::Invalid(format!(
                        "{position}没有值（路径或 IP）。"
                    )));
                }
                let _scope = RuleScope::parse(&entry.scope)
                    .map_err(|e| RuleError::Invalid(format!("{position}：{e}")))?;
                if action != RuleAction::Block {
                    return Err(RuleError::Invalid(format!(
                        "{position}的 IP 规则只支持 block 动作。"
                    )));
                }
                if entry.remote_ip.is_some() {
                    return Err(RuleError::Invalid(format!(
                        "{position}的 IP 规则不支持目标 IP。"
                    )));
                }
                if !entry.exclude_ips.is_empty() {
                    return Err(RuleError::Invalid(format!(
                        "{position}的 IP 规则不支持排除 IP。"
                    )));
                }
                if value.parse::<IpAddr>().is_err() {
                    return Err(RuleError::Invalid(format!(
                        "{position}的 IP 不合法：{value}"
                    )));
                }
                let mut rule = Rule::new_ip(value, expiry, &group)
                    .map_err(|e| RuleError::Invalid(format!("{position}：{e}")))?;
                rule.comment = normalize_rule_comment(&entry.comment)
                    .map_err(|e| RuleError::Invalid(format!("{position}：{e}")))?;
                rules.push(rule);
            }
        }
    }
    Ok((rules, skipped_protected))
}

impl RuleBook {
    pub fn export(&self, action: RuleAction, exported_utc: &str) -> Result<String, RuleError> {
        serialize_export(&build_export_document(&self.rules, action, exported_utc))
    }

    /// 批量导入：整份解析校验通过后合并；已存在的同名规则跳过。
    pub fn import(
        &mut self,
        expected_action: RuleAction,
        json: &str,
    ) -> Result<crate::model::BatchOutcome, RuleError> {
        let (rules, skipped_protected) = parse_export_document(json, expected_action)?;
        let mut outcome = crate::model::BatchOutcome {
            skipped: skipped_protected,
            ..Default::default()
        };
        for rule in rules {
            if self.find(&rule.name).is_some() {
                outcome.skipped += 1;
                continue;
            }
            self.upsert(rule.clone());
            outcome.added.push(rule);
        }
        Ok(outcome)
    }

    /// 兼容旧接口：把已有规则列表直接按动作筛选成导入文档。
    pub fn contains_program(&self, path: &str, action: RuleAction) -> bool {
        self.rules.iter().any(|r| {
            r.kind == RuleKind::Program && r.action == action && paths_equal(&r.value, path)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_exe(tag: &str, name: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "wag-export-test-{tag}-{}-{}",
            std::process::id(),
            crate::naming::short_hash(&format!("{tag}-{name}"))
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(name);
        std::fs::write(&exe, b"MZ").unwrap();
        (dir, exe.to_string_lossy().into_owned())
    }

    #[test]
    fn export_serializes_pascal_case_and_roundtrips() {
        let (dir, path) = temp_exe("roundtrip", "App.exe");
        let mut book = RuleBook::new();
        book.add_program(
            &path,
            RuleAction::Block,
            RuleExpiry::at(1_700_000_000_000),
            RuleScope::ANY,
            "work",
        )
        .unwrap();
        book.add_ip("1.2.3.4", RuleExpiry::Never, "servers")
            .unwrap();
        book.add_program(
            &path,
            RuleAction::Allow,
            RuleExpiry::Never,
            RuleScope::ANY,
            "",
        )
        .unwrap();

        let json = book
            .export(RuleAction::Block, "2026-12-17T00:00:00Z")
            .unwrap();
        assert!(json.contains("\"Format\": \"WinAppGuard.Rules\""));
        let doc: RuleExportDocument = serde_json::from_str(&json).unwrap();
        assert_eq!(doc.scope, "block");
        assert_eq!(doc.rules.len(), 2);

        let mut target = RuleBook::new();
        let outcome = target.import(RuleAction::Block, &json).unwrap();
        assert_eq!(outcome.added.len(), 2);
        assert_eq!(target.block_count(), 2);
        assert_eq!(target.ip_block_count(), 1);
        let program = target
            .list()
            .iter()
            .find(|r| r.kind == RuleKind::Program)
            .unwrap();
        assert_eq!(program.group, "work");
        assert_eq!(program.expiry, RuleExpiry::at(1_700_000_000_000));

        // 重复导入跳过
        let again = target.import(RuleAction::Block, &json).unwrap();
        assert_eq!(again.added.len(), 0);
        assert_eq!(again.skipped, 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn import_rejects_wrong_scope_and_malformed_whole_file() {
        let bad_json = "";
        assert!(parse_export_document(bad_json, RuleAction::Block).is_err());
        assert!(parse_export_document("{not json", RuleAction::Block).is_err());

        let allow_doc = RuleExportDocument {
            format: FORMAT_NAME.to_string(),
            version: FORMAT_VERSION,
            scope: "allow".to_string(),
            exported_utc: "2026-12-17T00:00:00Z".to_string(),
            rules: vec![RuleExportEntry {
                kind: "program".to_string(),
                value: r"C:\Tools\a.exe".to_string(),
                action: "allow".to_string(),
                expiry: String::new(),
                group: String::new(),
                scope: String::new(),
                remote_ip: None,
                ..Default::default()
            }],
        };
        let json = serde_json::to_string(&allow_doc).unwrap();
        assert!(matches!(
            parse_export_document(&json, RuleAction::Block),
            Err(RuleError::Invalid(_))
        ));
        assert!(
            parse_export_document(&json, RuleAction::Allow).is_err(),
            "路径不存在应整份拒绝"
        );
    }

    #[test]
    fn import_rejects_bad_entries_and_skips_protected() {
        let (dir, path) = temp_exe("entries", "Tool.exe");
        let doc = |rules: Vec<RuleExportEntry>| {
            serde_json::to_string(&RuleExportDocument {
                format: FORMAT_NAME.to_string(),
                version: 1,
                scope: "block".to_string(),
                exported_utc: "2026-12-17T00:00:00Z".to_string(),
                rules,
            })
            .unwrap()
        };
        let base = RuleExportEntry {
            kind: "program".to_string(),
            value: path.clone(),
            action: "block".to_string(),
            expiry: String::new(),
            group: String::new(),
            scope: String::new(),
            remote_ip: None,
            ..Default::default()
        };

        let mut bad_format = doc(vec![base.clone()]);
        bad_format = bad_format.replace("WinAppGuard.Rules", "Other.Format");
        assert!(matches!(
            parse_export_document(&bad_format, RuleAction::Block),
            Err(RuleError::Invalid(_))
        ));

        let mut relative = base.clone();
        relative.value = "relative.exe".to_string();
        assert!(matches!(
            parse_export_document(&doc(vec![relative]), RuleAction::Block),
            Err(RuleError::Invalid(_))
        ));

        let mut bad_ip = base.clone();
        bad_ip.kind = "ip".to_string();
        bad_ip.value = "999.1.1.1".to_string();
        assert!(matches!(
            parse_export_document(&doc(vec![bad_ip]), RuleAction::Block),
            Err(RuleError::Invalid(_))
        ));

        let mut wrong_action = base.clone();
        wrong_action.action = "allow".to_string();
        assert!(matches!(
            parse_export_document(&doc(vec![wrong_action]), RuleAction::Block),
            Err(RuleError::Invalid(_))
        ));

        let lsass = dir.join("lsass.exe");
        std::fs::write(&lsass, b"MZ").unwrap();
        let protected = RuleExportEntry {
            kind: "program".to_string(),
            value: lsass.to_string_lossy().into_owned(),
            action: "block".to_string(),
            expiry: String::new(),
            group: "g".to_string(),
            scope: String::new(),
            remote_ip: None,
            ..Default::default()
        };
        let (rules, skipped) =
            parse_export_document(&doc(vec![base, protected]), RuleAction::Block).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(skipped, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn export_roundtrips_target_rules_and_omits_empty_field() {
        let (dir, path) = temp_exe("target", "Target.exe");
        let mut book = RuleBook::new();
        let target = book
            .add_program_target(
                &path,
                RuleAction::Allow,
                "203.0.113.9",
                RuleExpiry::Never,
                RuleScope::ANY,
                "grp",
            )
            .unwrap();
        book.add_program(
            &path,
            RuleAction::Allow,
            RuleExpiry::Never,
            RuleScope::ANY,
            "",
        )
        .unwrap();

        let json = book
            .export(RuleAction::Allow, "2026-12-17T00:00:00Z")
            .unwrap();
        assert!(json.contains("\"RemoteIp\": \"203.0.113.9\""));
        // 普通规则不输出 RemoteIp（兼容旧文件）
        let doc: RuleExportDocument = serde_json::from_str(&json).unwrap();
        let plain_entry = doc
            .rules
            .iter()
            .find(|entry| entry.remote_ip.is_none())
            .unwrap();
        assert!(!serde_json::to_string(plain_entry)
            .unwrap()
            .contains("RemoteIp"));

        let mut imported = RuleBook::new();
        let outcome = imported.import(RuleAction::Allow, &json).unwrap();
        assert_eq!(outcome.added.len(), 2);
        let restored = imported.find(&target.name).unwrap();
        assert_eq!(restored.remote_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(restored.name, target.name);

        // 旧格式（无 RemoteIp 字段）仍可导入为普通规则
        let mut legacy_doc = doc.clone();
        for entry in &mut legacy_doc.rules {
            entry.remote_ip = None;
        }
        let legacy_json = serialize_export(&legacy_doc).unwrap();
        assert!(!legacy_json.contains("RemoteIp"));
        let mut legacy = RuleBook::new();
        let outcome = legacy.import(RuleAction::Allow, &legacy_json).unwrap();
        // 去掉目标 IP 后与普通 allow 规则同名，合并为一条、另一条跳过
        assert_eq!(outcome.added.len(), 1);
        assert_eq!(outcome.skipped, 1);
        assert!(legacy.list().iter().all(|r| r.remote_ip.is_none()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn import_rejects_bad_remote_ip_and_ip_rule_with_remote_ip() {
        let (dir, path) = temp_exe("bad-target", "Tool.exe");
        let doc = |entries: Vec<RuleExportEntry>| {
            serde_json::to_string(&RuleExportDocument {
                format: FORMAT_NAME.to_string(),
                version: 1,
                scope: "allow".to_string(),
                exported_utc: "2026-12-17T00:00:00Z".to_string(),
                rules: entries,
            })
            .unwrap()
        };
        let base = RuleExportEntry {
            kind: "program".to_string(),
            value: path.clone(),
            action: "allow".to_string(),
            expiry: String::new(),
            group: String::new(),
            scope: String::new(),
            remote_ip: Some("not-an-ip".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            parse_export_document(&doc(vec![base.clone()]), RuleAction::Allow),
            Err(RuleError::Invalid(_))
        ));

        for bad in ["127.0.0.1", "::1", "224.0.0.1", "0.0.0.0"] {
            let mut entry = base.clone();
            entry.remote_ip = Some(bad.to_string());
            assert!(
                matches!(
                    parse_export_document(&doc(vec![entry]), RuleAction::Allow),
                    Err(RuleError::Invalid(_))
                ),
                "expected bad target ip {bad} rejection"
            );
        }

        let ip_rule = RuleExportEntry {
            kind: "ip".to_string(),
            value: "203.0.113.9".to_string(),
            action: "block".to_string(),
            expiry: String::new(),
            group: String::new(),
            scope: String::new(),
            remote_ip: Some("203.0.113.10".to_string()),
            ..Default::default()
        };
        let block_doc = serde_json::to_string(&RuleExportDocument {
            format: FORMAT_NAME.to_string(),
            version: 1,
            scope: "block".to_string(),
            exported_utc: "2026-12-17T00:00:00Z".to_string(),
            rules: vec![ip_rule],
        })
        .unwrap();
        assert!(matches!(
            parse_export_document(&block_doc, RuleAction::Block),
            Err(RuleError::Invalid(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn export_roundtrips_policy_rules_with_new_fields() {
        let (dir, path) = temp_exe("policy-export", "App.exe");
        let mut book = RuleBook::new();
        let rule = Rule::new_policy_with_excludes(
            RuleAction::Allow,
            RuleDirection::Inbound,
            false,
            std::slice::from_ref(&path),
            &["203.0.113.0/24".to_string()],
            &["203.0.113.9".to_string()],
            &[RuleScope::new(crate::scope::RuleProtocol::Tcp, 443, 443)],
            RuleExpiry::Never,
            "policy",
        )
        .unwrap();
        book.upsert(rule.clone());
        let json = book
            .export(RuleAction::Allow, "2026-12-20T00:00:00Z")
            .unwrap();
        assert!(json.contains("\"Kind\": \"policy\""));
        assert!(json.contains("\"Programs\""));
        assert!(json.contains("\"RemoteIps\""));
        assert!(json.contains("\"ExcludeIps\""));
        assert!(json.contains("\"Scopes\""));
        assert!(json.contains("\"Direction\": \"inbound\""));
        let mut target = RuleBook::new();
        let outcome = target.import(RuleAction::Allow, &json).unwrap();
        assert_eq!(outcome.added.len(), 1);
        let restored = &target.list()[0];
        assert_eq!(restored, &rule);
        let _ = std::fs::remove_dir_all(dir);
    }
}
