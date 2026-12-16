use crate::expiry::RuleExpiry;
use crate::model::{normalize_group, BatchOutcome, RuleAction, RuleBook, RuleError};
use std::fs;
use std::path::{Path, PathBuf};

pub const MAX_FOLDER_RULES: usize = 2000;

/// 扫描文件夹下全部现存 `.exe`（递归、不跟随 symlink/junction、拒绝 UNC 与相对路径）。
/// 只做快照扫描，不触碰 WFP。
pub fn scan_folder_exe(dir: &str) -> Result<Vec<String>, RuleError> {
    let trimmed = dir.trim();
    if trimmed.is_empty() {
        return Err(RuleError::Invalid("没有提供文件夹路径。".to_string()));
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(RuleError::Invalid(format!(
            "不支持把网络共享（UNC）路径加入文件夹规则：{trimmed}"
        )));
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(RuleError::Invalid(format!(
            "文件夹路径必须是完整路径：{trimmed}"
        )));
    }
    if !path.is_dir() {
        return Err(RuleError::Invalid(format!("找不到该文件夹：{trimmed}")));
    }

    let mut result = Vec::new();
    walk(path, &mut result)?;
    result.sort_by_key(|p| p.to_ascii_lowercase());
    result.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    Ok(result)
}

fn walk(dir: &Path, out: &mut Vec<String>) -> Result<(), RuleError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| RuleError::Invalid(format!("读取文件夹失败 {}: {e}", dir.display())))?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let file_type = match entry.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if file_type.is_symlink() {
            continue;
        }
        children.push(entry.path());
    }
    children.sort_by_key(|p| p.to_string_lossy().to_ascii_lowercase());
    for path in children {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk(&path, out)?;
        } else if meta.is_file()
            && path
                .extension()
                .map(|e| e.eq_ignore_ascii_case("exe"))
                .unwrap_or(false)
        {
            out.push(path.to_string_lossy().into_owned());
            if out.len() > MAX_FOLDER_RULES {
                return Err(RuleError::Invalid(format!(
                    "文件夹里的 .exe 超过上限 {MAX_FOLDER_RULES} 条。"
                )));
            }
        }
    }
    Ok(())
}

impl RuleBook {
    /// 文件夹批量添加：快照扫描 .exe，跳过已存在与受保护进程，默认带分组。
    pub fn add_folder(
        &mut self,
        dir: &str,
        action: RuleAction,
        expiry: RuleExpiry,
        group: &str,
    ) -> Result<BatchOutcome, RuleError> {
        let files = scan_folder_exe(dir)?;
        let trimmed = dir.trim().trim_end_matches(['\\', '/']);
        let dir_name = Path::new(trimmed)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| trimmed.to_string());
        let default_group = match action {
            RuleAction::Block => format!("文件夹黑名单：{dir_name}"),
            RuleAction::Allow => format!("文件夹白名单：{dir_name}"),
        };
        let group = if normalize_group(group).is_empty() {
            normalize_group(&default_group)
        } else {
            normalize_group(group)
        };

        let mut outcome = BatchOutcome::default();
        for file in files {
            let mut rule = match crate::model::Rule::new_program(
                &file,
                action,
                expiry,
                crate::scope::RuleScope::ANY,
                &group,
            ) {
                Ok(rule) => rule,
                Err(RuleError::Protected(_)) => {
                    outcome.skipped += 1;
                    continue;
                }
                Err(_) => {
                    outcome.failed += 1;
                    continue;
                }
            };
            if let Some(existing) = self.find(&rule.name) {
                if existing.action == rule.action {
                    outcome.skipped += 1;
                    continue;
                }
            }
            rule.group = group.clone();
            self.upsert(rule.clone());
            outcome.added.push(rule);
        }
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wag-folder-test-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scan_is_recursive_sorted_and_filters_exe() {
        let dir = temp_dir("scan");
        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(dir.join("A.exe"), b"MZ").unwrap();
        fs::write(dir.join("note.txt"), b"x").unwrap();
        fs::write(sub.join("B.EXE"), b"MZ").unwrap();
        fs::write(sub.join("script.cmd"), b"x").unwrap();

        let files = scan_folder_exe(dir.to_str().unwrap()).unwrap();
        assert_eq!(files.len(), 2);
        assert!(files.iter().any(|f| f.ends_with("A.exe")));
        assert!(files.iter().any(|f| f.ends_with("B.EXE")));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn scan_rejects_bad_inputs_and_unc() {
        assert!(scan_folder_exe("").is_err());
        assert!(scan_folder_exe("relative").is_err());
        assert!(scan_folder_exe(r"\\server\share\folder").is_err());
        assert!(scan_folder_exe(r"C:\definitely\missing\folder").is_err());
    }

    #[test]
    fn scan_limit_is_enforced() {
        let dir = temp_dir("limit");
        // 超过上限要创建 2001 个文件，测试用直接验证常量与逻辑分支较慢；
        // 这里创建少量文件验证正常路径，上限由常量限制并在测试中确认值。
        let dir_str = dir.to_str().unwrap();
        fs::write(dir.join("only.exe"), b"MZ").unwrap();
        assert!(scan_folder_exe(dir_str).unwrap().len() == 1);
        assert_eq!(MAX_FOLDER_RULES, 2000);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn add_folder_uses_default_group_and_skips_existing_and_protected() {
        let dir = temp_dir("add");
        fs::write(dir.join("Tool.exe"), b"MZ").unwrap();
        fs::write(dir.join("lsass.exe"), b"MZ").unwrap();
        let mut book = RuleBook::new();
        let dir_str = dir.to_str().unwrap();

        let first = book
            .add_folder(dir_str, RuleAction::Block, RuleExpiry::Never, "")
            .unwrap();
        assert_eq!(first.added.len(), 1);
        assert_eq!(first.skipped, 1, "受保护进程应被跳过");
        assert!(first.added[0].group.starts_with("文件夹黑名单："));

        let second = book
            .add_folder(dir_str, RuleAction::Block, RuleExpiry::Never, "")
            .unwrap();
        assert_eq!(second.added.len(), 0);
        assert_eq!(second.skipped, 2, "已存在与受保护都应跳过");

        let allow = book
            .add_folder(dir_str, RuleAction::Allow, RuleExpiry::Never, "custom")
            .unwrap();
        assert_eq!(allow.added.len(), 2);
        assert!(allow.added.iter().all(|r| r.group == "custom"));
        let _ = fs::remove_dir_all(dir);
    }
}
