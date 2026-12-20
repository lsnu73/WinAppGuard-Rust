use crate::model::{Rule, RuleAction, RuleKind};
use crate::scope::RuleScope;use std::collections::HashMap;
use std::path::Path;

/// 严格模式里的一条放行项：程序路径 + 允许的范围。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictAllowEntry {
    pub path: String,
    pub scope: RuleScope,
}

/// 把允许规则 + 额外程序整理成严格模式会话需要的放行清单。
///
/// 关键规则：
///   - 只考虑 `kind == Program && action == Allow` 的规则与 extras；
///   - 路径必须存在，按去掉 `\\?\` 前缀后的小写路径去重，保留首次出现顺序；
///   - 同一程序只要有一条任意范围规则或出现在 extras 中，就只保留一条 `RuleScope::ANY`；
///   - 否则按 `scope.encode()` 去重，不同范围各保留一条；
///   - 带 `remote_ip` 的允许规则只针对指定目标生效，不能在严格模式里扩大成整程序放行，
///     因此这里直接跳过（保守处理，避免借目标规则放宽整个程序）。
pub fn plan_strict_entries(allow_rules: &[Rule], extras: &[String]) -> Vec<StrictAllowEntry> {
    struct ProgramEntry {
        path: String,
        any: bool,
        scopes: Vec<RuleScope>,
    }

    let mut order: Vec<String> = Vec::new();
    let mut programs: HashMap<String, ProgramEntry> = HashMap::new();

    let mut track = |raw_path: &str, scope: RuleScope, force_any: bool| {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() || !Path::new(trimmed).is_file() {
            return;
        }
        let key = trimmed
            .strip_prefix(r"\\?\")
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        if !programs.contains_key(&key) {
            order.push(key.clone());
            programs.insert(
                key.clone(),
                ProgramEntry {
                    path: trimmed.to_string(),
                    any: false,
                    scopes: Vec::new(),
                },
            );
        }
        let entry = programs.get_mut(&key).expect("entry inserted above");
        if force_any || scope.is_any() {
            entry.any = true;
            return;
        }
        let encoded = scope.encode();
        if !entry
            .scopes
            .iter()
            .any(|existing| existing.encode() == encoded)
        {
            entry.scopes.push(scope);
        }
    };

    for rule in allow_rules {
        if !rule.enabled || rule.action != RuleAction::Allow {
            continue;
        }
        match rule.kind {
            RuleKind::Program => {
                // 带目标 IP 的允许规则不得扩大为整程序放行（也不把其 scope 当作整程序范围）。
                if rule.remote_ip.is_some() {
                    continue;
                }
                track(&rule.value, rule.scope, false);
            }
            RuleKind::Policy => {
                if rule.all_programs
                    || !rule.direction.includes_outbound()
                    || !rule.remote_ips.is_empty()
                    || !rule.exclude_ips.is_empty()
                {
                    continue;
                }
                for path in &rule.programs {
                    if rule.scopes.is_empty() {
                        track(path, RuleScope::ANY, false);
                    } else {
                        for scope in &rule.scopes {
                            track(path, *scope, false);
                        }
                    }
                }
            }
            RuleKind::Ip => {}
        }
    }
    for path in extras {
        track(path, RuleScope::ANY, true);
    }

    let mut result = Vec::new();
    for key in order {
        let Some(entry) = programs.remove(&key) else {
            continue;
        };
        if entry.any {
            result.push(StrictAllowEntry {
                path: entry.path,
                scope: RuleScope::ANY,
            });
            continue;
        }
        for scope in entry.scopes {
            result.push(StrictAllowEntry {
                path: entry.path.clone(),
                scope,
            });
        }
    }
    result
}

/// 严格模式实际放行清单：允许规则中的程序 + 额外程序（服务自身、界面、系统必需进程）。
/// 去重（路径大小写不敏感）并跳过不存在的文件；返回去重后的程序路径列表。
pub fn plan_strict_permitted(allow_rules: &[Rule], extras: &[String]) -> Vec<String> {
    let mut permitted: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for entry in plan_strict_entries(allow_rules, extras) {
        let key = entry
            .path
            .strip_prefix(r"\\?\")
            .unwrap_or(&entry.path)
            .to_ascii_lowercase();
        if seen.insert(key) {
            permitted.push(entry.path);
        }
    }
    permitted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expiry::RuleExpiry;
    use crate::model::RuleBook;
    use crate::scope::RuleProtocol;

    fn temp_exe(tag: &str, name: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "wag-strict-test-{tag}-{}-{}",
            std::process::id(),
            crate::naming::short_hash(&format!("{tag}-{name}"))
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, b"MZ").unwrap();
        (dir, p.to_string_lossy().into_owned())
    }

    #[test]
    fn permits_allow_programs_and_extras_deduped() {
        let (dir_a, allow_a) = temp_exe("a", "A.exe");
        let (dir_b, allow_b) = temp_exe("b", "B.exe");
        let (dir_x, extra) = temp_exe("x", "Extra.exe");
        let mut book = RuleBook::new();
        book.add_program(
            &allow_a,
            RuleAction::Allow,
            RuleExpiry::Never,
            RuleScope::ANY,
            "",
        )
        .unwrap();
        // 同名不同动作会覆盖，不放在这里；加入一条阻止规则验证被忽略
        book.add_program(
            &allow_b,
            RuleAction::Block,
            RuleExpiry::Never,
            RuleScope::ANY,
            "",
        )
        .unwrap();

        let permitted = plan_strict_permitted(
            book.list(),
            &[
                extra.clone(),
                extra.to_uppercase(),
                allow_a.to_uppercase(),
                r"C:\definitely\missing.exe".to_string(),
                "  ".to_string(),
            ],
        );
        assert_eq!(permitted.len(), 2);
        assert!(permitted.iter().any(|p| p.eq_ignore_ascii_case(&allow_a)));
        assert!(permitted.iter().any(|p| p.eq_ignore_ascii_case(&extra)));
        assert!(!permitted.iter().any(|p| p.eq_ignore_ascii_case(&allow_b)));
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
        let _ = std::fs::remove_dir_all(dir_x);
    }

    #[test]
    fn any_scope_overrides_narrow_scopes_for_same_program() {
        let (dir, path) = temp_exe("any-override", "App.exe");
        let mut book = RuleBook::new();
        let tcp = RuleScope::new(RuleProtocol::Tcp, 443, 443);
        let udp = RuleScope::new(RuleProtocol::Udp, 53, 53);
        book.add_program(&path, RuleAction::Allow, RuleExpiry::Never, tcp, "")
            .unwrap();
        book.add_program(&path, RuleAction::Allow, RuleExpiry::Never, udp, "")
            .unwrap();
        book.add_program(
            &path,
            RuleAction::Allow,
            RuleExpiry::Never,
            RuleScope::ANY,
            "",
        )
        .unwrap();

        let entries = plan_strict_entries(book.list(), &[]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, path);
        assert!(entries[0].scope.is_any());
        let permitted = plan_strict_permitted(book.list(), &[]);
        assert_eq!(permitted, vec![path]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn narrow_scopes_produce_one_entry_per_distinct_scope() {
        let (dir, path) = temp_exe("scopes", "Scoped.exe");
        let mut book = RuleBook::new();
        let tcp = RuleScope::new(RuleProtocol::Tcp, 443, 443);
        let udp = RuleScope::new(RuleProtocol::Udp, 53, 53);
        book.add_program(&path, RuleAction::Allow, RuleExpiry::Never, tcp, "")
            .unwrap();
        book.add_program(&path, RuleAction::Allow, RuleExpiry::Never, udp, "")
            .unwrap();

        let entries = plan_strict_entries(book.list(), &[]);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, path);
        assert_eq!(entries[0].scope, tcp);
        assert_eq!(entries[1].path, path);
        assert_eq!(entries[1].scope, udp);
        // 去重后的程序路径只有一条
        assert_eq!(plan_strict_permitted(book.list(), &[]), vec![path]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dedupes_case_missing_files_and_extras_force_any() {
        let (dir_a, a) = temp_exe("dedupe-a", "A.exe");
        let (dir_b, b) = temp_exe("dedupe-b", "B.exe");
        let mut book = RuleBook::new();
        let tcp = RuleScope::new(RuleProtocol::Tcp, 443, 443);
        let udp = RuleScope::new(RuleProtocol::Udp, 53, 53);
        // 同路径同范围重复、大小写不同、阻止规则、不存在文件
        book.add_program(&a, RuleAction::Allow, RuleExpiry::Never, tcp, "")
            .unwrap();
        book.upsert(Rule::new_program(&a, RuleAction::Allow, RuleExpiry::Never, tcp, "").unwrap());
        book.add_program(&b, RuleAction::Allow, RuleExpiry::Never, udp, "")
            .unwrap();
        book.add_program(&a, RuleAction::Block, RuleExpiry::Never, tcp, "")
            .unwrap();

        let extras = vec![
            a.to_uppercase(),
            r"C:\definitely\missing.exe".to_string(),
            "   ".to_string(),
        ];
        let entries = plan_strict_entries(book.list(), &extras);
        assert_eq!(entries.len(), 2, "A 提升为 Any，B 保留窄范围");
        assert_eq!(entries[0].path, a);
        assert!(entries[0].scope.is_any());
        assert_eq!(entries[1].path, b);
        assert_eq!(entries[1].scope, udp);
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[test]
    fn remote_ip_allow_rules_do_not_broaden_whole_program() {
        let (dir, path) = temp_exe("remote-ip", "Target.exe");
        let mut book = RuleBook::new();
        let tcp = RuleScope::new(RuleProtocol::Tcp, 443, 443);
        // 仅带目标 IP 的 Allow 规则：不得产生任何整程序放行条目
        book.add_program_target(
            &path,
            RuleAction::Allow,
            "203.0.113.9",
            RuleExpiry::Never,
            RuleScope::ANY,
            "",
        )
        .unwrap();
        assert!(plan_strict_entries(book.list(), &[]).is_empty());

        // 叠加一条普通窄范围 Allow 规则：仍只按窄范围放行，不因目标规则扩大为 Any
        book.add_program(&path, RuleAction::Allow, RuleExpiry::Never, tcp, "")
            .unwrap();
        let entries = plan_strict_entries(book.list(), &[]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, path);
        assert_eq!(entries[0].scope, tcp);
        assert!(!entries[0].scope.is_any());
        let _ = std::fs::remove_dir_all(dir);
    }
}
