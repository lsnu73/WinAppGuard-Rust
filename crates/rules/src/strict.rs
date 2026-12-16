use crate::model::{Rule, RuleAction, RuleKind};
use std::path::Path;

/// 严格模式实际放行清单：允许规则中的程序 + 额外程序（服务自身、界面、系统必需进程）。
/// 去重（路径大小写不敏感）并跳过不存在的文件。
pub fn plan_strict_permitted(allow_rules: &[Rule], extras: &[String]) -> Vec<String> {
    let mut permitted: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for rule in allow_rules {
        if rule.kind == RuleKind::Program && rule.action == RuleAction::Allow {
            push_if_exists(&rule.value, &mut permitted, &mut seen);
        }
    }
    for path in extras {
        push_if_exists(path, &mut permitted, &mut seen);
    }
    permitted
}

fn push_if_exists(
    path: &str,
    permitted: &mut Vec<String>,
    seen: &mut std::collections::HashSet<String>,
) {
    let trimmed = path.trim();
    if trimmed.is_empty() || !Path::new(trimmed).is_file() {
        return;
    }
    let key = trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if seen.insert(key) {
        permitted.push(trimmed.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expiry::RuleExpiry;
    use crate::scope::RuleScope;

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
        let mut book = crate::model::RuleBook::new();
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
}
